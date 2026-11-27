"""Authorization policy: object state, proposals, synthetic approvals.

A *generation* is an integer that increments on every committed ACL/lock
change. A *same-generation* commit points at the exact tip of the object's
current chain, so two surviving same-generation commits form an explicit
fork and the checker may never use frame counts ("simple majority") to pick
a winner.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Mapping

from . import canonical
from . import frames

GENESIS_DIGEST = "0" * 64

# Proposal / commit operations
OP_REPLACE_ACL = "REPLACE_ACL"
OP_TRANSFER_LOCK = "TRANSFER_LOCK"
OP_REVOKE_TOKEN = "REVOKE_TOKEN"
OP_ADVANCE = "ADVANCE"
WRITE_OPS = frozenset(
    {OP_REPLACE_ACL, OP_TRANSFER_LOCK, OP_REVOKE_TOKEN, OP_ADVANCE})


@dataclass(frozen=True)
class ObjectState:
    object_id: str
    gen: int
    acl: dict            # principal -> set of permission names
    lock: str            # current scope-lock holder (principal)
    roles: dict          # role name -> set of approver principals
    quorum: int          # distinct approvers required
    revoked: frozenset = frozenset()  # irreversibly revoked token codes
    tip: str = GENESIS_DIGEST         # digest of last committed commit

    def summary(self) -> str:
        data = {
            "object_id": self.object_id,
            "gen": self.gen,
            "acl": {k: sorted(v) for k, v in sorted(self.acl.items())},
            "lock": self.lock,
            "roles": {k: sorted(v) for k, v in sorted(self.roles.items())},
            "quorum": self.quorum,
            "revoked": sorted(self.revoked),
            "tip": self.tip,
        }
        return canonical.digest(data)

    def allows(self, principal: str, permission: str,
               token: str | None = None,
               token_principals: Mapping[str, str] | None = None) -> bool:
        """Current effective permission for *principal* (or a token)."""
        if token is not None:
            if token in self.revoked:
                return False
            token_principals = token_principals or {}
            principal = token_principals.get(token, principal)
        return permission in self.acl.get(principal, frozenset())


def boot_state(boot_payload: Mapping) -> ObjectState:
    """Materialize the gen-0 state recorded by a BOOT frame."""
    return ObjectState(
        object_id=boot_payload["object_id"],
        gen=0,
        acl={k: frozenset(v) for k, v in boot_payload["acl"].items()},
        lock=boot_payload["lock"],
        roles={k: frozenset(v) for k, v in boot_payload["roles"].items()},
        quorum=int(boot_payload["quorum"]),
        revoked=frozenset(boot_payload.get("revoked", ())),
        tip=GENESIS_DIGEST,
    )


def effect_of(operation: str, params: Mapping,
              state: ObjectState) -> dict:
    """Compute the post-op fields a well-formed commit must carry."""
    if operation == OP_REPLACE_ACL:
        acl = {k: frozenset(v) for k, v in params["acl"].items()}
        return {"gen": state.gen + 1, "acl": acl}
    if operation == OP_TRANSFER_LOCK:
        return {"gen": state.gen + 1, "lock": params["new_lock"]}
    if operation == OP_REVOKE_TOKEN:
        return {"gen": state.gen + 1,
                "revoked": state.revoked | frozenset((params["token"],))}
    if operation == OP_ADVANCE:
        return {"gen": state.gen + 1}
    raise frames.FrameError(frames.E_BAD_FORMAT,
                            f"unknown operation {operation!r}")


def apply_effect(state: ObjectState, effect: Mapping, tip: str) -> ObjectState:
    return replace(
        state,
        gen=int(effect["gen"]),
        acl=dict(effect.get("acl", state.acl)),
        lock=effect.get("lock", state.lock),
        revoked=frozenset(effect.get("revoked", state.revoked)),
        tip=tip,
    )


def role_members(roles: Mapping[str, frozenset], role_names) -> frozenset:
    out: set[str] = set()
    for role in role_names:
        out.update(roles.get(role, ()))
    return frozenset(out)


def validate_proposal(proposal: Mapping, state: ObjectState) -> str | None:
    """Return an error string, or None when the proposal is well-founded."""
    if proposal.get("object_id") != state.object_id:
        return "OBJECT_MISMATCH"
    if proposal.get("gen") != state.gen:
        return "GEN_MISMATCH"
    if proposal.get("proposer") != state.lock:
        return "PROPOSER_NOT_LOCK_HOLDER"
    if proposal.get("operation") not in WRITE_OPS:
        return "BAD_OPERATION"
    if proposal.get("pred_tip") != state.tip:
        return "PRED_TIP_MISMATCH"
    return None


def evaluate_approvals(approvals: list[Mapping], proposal: Mapping,
                       state: ObjectState) -> tuple[frozenset, list]:
    """Deduplicate and validate synthetic approval records.

    Two approvals from the same stable approver for the same
    ``(object_id, gen)`` are a conflict: neither counts, and the conflict is
    reported for diagnosis. Surviving approvals must come from one of the
    proposal's designated roles.

    Returns ``(distinct_approvers, diagnoses)``.
    """
    diagnoses: list[dict] = []
    seen: dict[str, Mapping] = {}
    conflicts: set[str] = set()
    for ap in approvals:
        if ap.get("proposal_digest") != proposal.get("digest"):
            diagnoses.append({"reason": "APPROVAL_WRONG_PROPOSAL",
                              "approver": ap.get("approver")})
            continue
        if ap.get("object_id") != state.object_id or \
                ap.get("gen") != state.gen:
            diagnoses.append({"reason": "APPROVAL_SCOPE_MISMATCH",
                              "approver": ap.get("approver")})
            continue
        approver = ap.get("approver")
        if approver in seen:
            if canonical.dumps(seen[approver]) != canonical.dumps(ap):
                conflicts.add(approver)
                diagnoses.append({"reason": "APPROVAL_CONFLICT",
                                  "approver": approver})
            else:
                diagnoses.append({"reason": "APPROVAL_DUP_IGNORED",
                                  "approver": approver})
            continue
        seen[approver] = ap
    eligible = role_members(state.roles, proposal.get("required_roles", ()))
    accepted: set[str] = set()
    for approver, ap in seen.items():
        if approver in conflicts:
            continue
        if approver == proposal.get("proposer"):
            diagnoses.append({"reason": "APPROVER_IS_PROPOSER",
                              "approver": approver})
            continue
        if approver not in eligible:
            diagnoses.append({"reason": "APPROVER_NOT_IN_ROLE",
                              "approver": approver})
            continue
        accepted.add(approver)
    return frozenset(accepted), diagnoses


def quorum_satisfied(approvers: frozenset, state: ObjectState) -> bool:
    return len(approvers) >= state.quorum


def proposal_payload(object_id: str, gen: int, proposer: str, operation: str,
                     params: Mapping, required_roles, pred_tip: str) -> dict:
    # The embedded digest must equal the frame payload digest. It is computed
    # self-referentially with a fixed placeholder, then substituted, so
    # digest(payload including its digest field) == payload["digest"].
    payload = {
        "object_id": object_id,
        "gen": gen,
        "proposer": proposer,
        "operation": operation,
        "params": dict(params),
        "required_roles": list(required_roles),
        "pred_tip": pred_tip,
        "digest": "",
    }
    payload["digest"] = canonical.digest(payload)
    return payload


def approval_payload(proposal_digest: str, object_id: str, gen: int,
                     approver: str) -> dict:
    return {
        "proposal_digest": proposal_digest,
        "object_id": object_id,
        "gen": gen,
        "approver": approver,
    }
