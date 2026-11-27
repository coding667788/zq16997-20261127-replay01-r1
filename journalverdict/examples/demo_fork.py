"""Standalone small-example: same-generation fork, no majority guessing.

Two competing gen-1 commits survive (a token revocation vs an ACL
replacement). The checker must not pick a winner by counting frames. It
emits DIVERGENT_DENY for any permission on which the legal worlds disagree,
and shows both witnesses. A published receipt then pins exactly one branch
and turns the verdict deterministic.

Run (project root)::

    python -I examples/demo_fork.py
"""
import copy
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from journalverdict import canonical, frames, policy  # noqa: E402
from journalverdict.engine import Engine  # noqa: E402
from journalverdict.recover import Recoverer  # noqa: E402

sys.path.insert(0, os.path.join(ROOT, "tests"))
from scenarios import base_scenario, MIRRORS, DEVICE_KEY, APPROVER_KEYS  # noqa: E402


def _jsonable(effect):
    out = {}
    for k, v in effect.items():
        if isinstance(v, frozenset):
            out[k] = sorted(v)
        elif isinstance(v, dict):
            out[k] = {kk: sorted(vv) for kk, vv in v.items()}
        else:
            out[k] = v
    return out


def build_fork():
    scenario = base_scenario()
    scenario["transactions"] = []
    engine = Engine(scenario)
    engine.build_baseline()
    boot = engine._find_boot("doc1")
    state = policy.boot_state(boot.payload)
    device_key = DEVICE_KEY.encode()
    approver_keys = {k: v.encode() for k, v in APPROVER_KEYS.items()}
    next_j1, next_j2 = engine.seq[frames.J1], engine.seq[frames.J2]

    def branch(operation, params, approvers):
        nonlocal next_j1, next_j2
        proposal = policy.proposal_payload(
            "doc1", state.gen, state.lock, operation, params, ["sec"],
            state.tip)
        j1 = [frames.build_frame(
            frames.PROPOSAL, frames.J1, next_j1, proposal,
            device_key, approver_keys)]
        for i, approver in enumerate(approvers):
            ap = policy.approval_payload(
                proposal["digest"], "doc1", state.gen, approver)
            j1.append(frames.build_frame(
                frames.APPROVAL, frames.J1, next_j1 + 1 + i, ap,
                device_key, approver_keys))
        next_j1 += 1 + len(approvers)
        effect = policy.effect_of(operation, params, state)
        commit = {"object_id": "doc1", "gen": 0,
                  "proposal_digest": proposal["digest"],
                  "pred_tip": state.tip, "operation": operation,
                  "effect": _jsonable(effect)}
        raw = frames.build_frame(
            frames.COMMIT, frames.J2, next_j2, commit,
            device_key, approver_keys)
        next_j2 += 1
        return j1, raw

    a_j1, a_commit = branch(
        policy.OP_REVOKE_TOKEN, {"token": "TK7"}, ["alice", "bob"])
    b_j1, b_commit = branch(
        policy.OP_REPLACE_ACL,
        {"acl": {"owner": ["read", "write"], "auditor": ["read"],
                 "world": ["write"]}},
        ["alice", "carol"])
    for raw in a_j1 + b_j1:
        for name in MIRRORS[frames.J1]:
            engine.images[name].j1.append(raw)
    for raw in (a_commit, b_commit):
        for name in MIRRORS[frames.J2]:
            engine.images[name].j2.append(raw)
    return engine, scenario


def main() -> int:
    engine, scenario = build_fork()
    device_key = DEVICE_KEY.encode()
    approver_keys = {k: v.encode() for k, v in APPROVER_KEYS.items()}
    queries = [{"object_id": "doc1", "principal": "world",
                "permission": "write"}]

    r = Recoverer({n: copy.deepcopy(i) for n, i in engine.images.items()},
                  MIRRORS, device_key, approver_keys)
    verdict = r.run(queries)
    print("without a receipt:")
    print("  forks detected :", verdict["metrics"]["forks"])
    print("  legal worlds   :", verdict["world_count"])
    print("  world write    :", verdict["queries"][0]["verdict"])

    # A published receipt for the ACL branch pins one legal prefix.
    acl_commit = next(
        d for d, node in r.nodes.items()
        if not node.is_boot and
        node.frame.payload["operation"] == policy.OP_REPLACE_ACL)
    receipt = {"receipt_id": "R-FORK-PIN", "object_id": "doc1", "gen": 1,
               "commit_digest": acl_commit,
               "operation": policy.OP_REPLACE_ACL}
    r2 = Recoverer({n: copy.deepcopy(i) for n, i in engine.images.items()},
                   MIRRORS, device_key, approver_keys, receipts=[receipt])
    pinned = r2.run(queries)
    print("with a receipt pinning the ACL branch:")
    print("  legal worlds   :", pinned["world_count"])
    print("  world write    :", pinned["queries"][0]["verdict"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
