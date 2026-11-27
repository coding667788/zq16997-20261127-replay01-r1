"""Prefix reconstruction, legal-world recovery and verdicts.

The checker never guesses between two same-generation branches. Every
surviving commit whose authorization can be proven from the observed frames
becomes a node of a per-object DAG; every reachable path (including stopping
before a fork) is one *legal recovery world*. Worlds are deduplicated by
canonical state snapshot, never by counting frames.

Published receipts are facts: a world that cannot explain every receipt with
a commit it actually contains is discarded. If no world explains all
receipts, every queried permission is denied with the contradiction exposed.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from . import canonical
from . import frames
from . import policy
from .topology import collect_observed_frames, DomainImage

GENESIS = policy.GENESIS_DIGEST
MAX_WORLDS = 5000


@dataclass(frozen=True)
class Node:
    digest: str
    frame: frames.Frame
    object_id: str
    gen: int
    pred: str
    is_boot: bool
    basis: tuple           # frame digests that prove this node


class Recoverer:
    def __init__(self, images: Mapping[str, DomainImage],
                 mirrors: Mapping[int, list[str]],
                 device_key: bytes,
                 approver_keys: Mapping[str, bytes],
                 receipts: list[dict] | None = None,
                 max_worlds: int | None = None):
        self.images = images
        self.mirrors = {int(k): list(v) for k, v in mirrors.items()}
        self.device_key = device_key
        self.approver_keys = approver_keys
        self.external_receipts = list(receipts or [])
        self.max_worlds = max_worlds or MAX_WORLDS
        self.diagnostics: list[dict] = []

    # ------------------------------------------------------------------ #
    # Stage 1: physical read -> observed frame sets
    # ------------------------------------------------------------------ #
    def observe(self) -> dict:
        obs = collect_observed_frames(
            self.images, self.mirrors, self.device_key, self.approver_keys)
        self.diagnostics.extend(obs.pop("diagnostics"))
        self.prefixes_raw = obs["prefixes_raw"]
        self.prefixes_unique = obs["prefixes_unique"]
        self.j1 = obs["frames_j1"]
        self.j2 = obs["frames_j2"]
        return obs

    # ------------------------------------------------------------------ #
    # Stage 2: proposals / approvals / token issuance indexes
    # ------------------------------------------------------------------ #
    def index_frames(self) -> None:
        self.proposals: dict[str, dict] = {}
        self.approvals_by_proposal: dict[str, list[dict]] = {}
        self.token_issues: dict[str, dict] = {}
        for frame in self.j1.values():
            p = frame.payload
            if frame.ftype == frames.PROPOSAL:
                # A proposal is identified by its embedded stable digest,
                # which commits and approvals reference explicitly.
                self.proposals[p["digest"]] = p
            elif frame.ftype == frames.APPROVAL:
                self.approvals_by_proposal.setdefault(
                    p["proposal_digest"], []).append(p)
            elif frame.ftype == frames.TOKEN_ISSUE:
                self.token_issues[p["token"]] = p

        # RCPT frames persisted in J2 are themselves published facts.
        self.observed_receipts: list[dict] = [
            f.payload for f in self.j2.values() if f.ftype == frames.RCPT
        ] + list(self.external_receipts)

        self.rcpt_by_commit: dict[str, list[dict]] = {}
        for rcpt in self.observed_receipts:
            self.rcpt_by_commit.setdefault(
                rcpt.get("commit_digest"), []).append(rcpt)

        # Global irreversible fact: observed revocation frames exist even if
        # no chosen world reaches them; a token may only be treated as live
        # in worlds that do not contain the revocation. The token being
        # revoked lives in the referenced proposal's params, not the commit.
        revoked = set()
        for f in self.j2.values():
            if f.ftype == frames.COMMIT and \
                    f.payload.get("operation") == policy.OP_REVOKE_TOKEN:
                proposal = self.proposals.get(
                    f.payload.get("proposal_digest"))
                if proposal is not None:
                    revoked.add(proposal["params"]["token"])
        self.observed_revocation_tokens = frozenset(revoked)

    # ------------------------------------------------------------------ #
    # Stage 3: per-object DAG of provable commits
    # ------------------------------------------------------------------ #
    def build_dag(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.boots: dict[str, Node] = {}
        self.successors: dict[str, list[str]] = {}

        for frame in self.j2.values():
            if frame.ftype == frames.BOOT:
                node = self._make_boot(frame)
                if node is not None:
                    self.nodes[node.digest] = node
                    self.boots[node.object_id] = node
                    self.successors.setdefault(node.digest, [])
            elif frame.ftype == frames.COMMIT:
                node = self._make_commit(frame)
                if node is not None:
                    if node.digest in self.nodes:
                        self.diagnostics.append(
                            {"reason": "COMMIT_DUP_DIGEST",
                             "digest": node.digest})
                        continue
                    self.nodes[node.digest] = node
                    self.successors.setdefault(node.digest, [])
                    self.successors.setdefault(node.pred, []).append(
                        node.digest)

        # Stable, deterministic ordering of branches.
        for key in self.successors:
            self.successors[key].sort()

    def _make_boot(self, frame: frames.Frame) -> Node | None:
        p = frame.payload
        required = ("object_id", "acl", "lock", "roles", "quorum")
        if any(k not in p for k in required):
            self._drop(frame, "BOOT_MISSING_FIELDS")
            return None
        digest = frame.digest
        return Node(digest=digest, frame=frame, object_id=p["object_id"],
                    gen=0, pred=GENESIS, is_boot=True,
                    basis=(digest,))

    def _make_commit(self, frame: frames.Frame) -> Node | None:
        p = frame.payload
        digest = frame.digest
        required = ("object_id", "gen", "proposal_digest", "pred_tip",
                    "operation", "effect")
        if any(k not in p for k in required):
            self._drop(frame, "COMMIT_MISSING_FIELDS")
            return None
        proposal = self.proposals.get(p["proposal_digest"])
        if proposal is None:
            self._drop(frame, "PROPOSAL_UNOBSERVED")
            return None
        if proposal["object_id"] != p["object_id"] or \
                proposal["gen"] != p["gen"] or \
                proposal["operation"] != p["operation"]:
            self._drop(frame, "COMMIT_PROPOSAL_SCOPE_MISMATCH")
            return None
        if p["pred_tip"] != proposal["pred_tip"]:
            self._drop(frame, "COMMIT_PRED_MISMATCH")
            return None

        # Need the predecessor state to validate generation, lock and effect.
        boot = self.boots.get(p["object_id"])
        if p["pred_tip"] == GENESIS:
            # The first commit of an object chains directly from its BOOT.
            pred_node = boot
            if pred_node is None:
                self._drop(frame, "NO_BOOT_ANCHOR")
                return None
        else:
            pred_node = self.nodes.get(p["pred_tip"])
            if pred_node is None:
                self._drop(frame, "PRED_UNOBSERVED")
                return None
            if pred_node.object_id != p["object_id"]:
                self._drop(frame, "PRED_OBJECT_MISMATCH")
                return None
        if boot is None:
            self._drop(frame, "NO_BOOT_ANCHOR")
            return None

        pred_state = self._state_at(pred_node)
        err = policy.validate_proposal(proposal, pred_state)
        if err is not None:
            self._drop(frame, err)
            return None
        approvals = self.approvals_by_proposal.get(proposal["digest"], [])
        approvers, ap_diag = policy.evaluate_approvals(
            approvals, proposal, pred_state)
        for d in ap_diag:
            d["commit"] = canonical.short(digest)
            self.diagnostics.append(d)
        if not policy.quorum_satisfied(approvers, pred_state):
            self._drop(frame, "QUORUM_NOT_MET",
                       {"distinct_approvers": sorted(approvers),
                        "quorum": pred_state.quorum})
            return None

        expected = policy.effect_of(
            p["operation"], proposal["params"], pred_state)
        if not self._effect_matches(expected, p["effect"]):
            self._drop(frame, "EFFECT_MISMATCH",
                       {"expected": self._jsonable(expected)})
            return None

        approval_digests = tuple(sorted(
            canonical.digest(a)
            for a in approvals
            if a["approver"] in approvers))
        basis = (pred_node.digest, p["proposal_digest"]) + approval_digests
        return Node(digest=digest, frame=frame, object_id=p["object_id"],
                    gen=int(p["gen"]), pred=pred_node.digest,
                    is_boot=False, basis=basis)

    # ------------------------------------------------------------------ #
    # Stage 4: legal worlds (every reachable path, stop anywhere)
    # ------------------------------------------------------------------ #
    def enumerate_worlds(self) -> list[dict]:
        worlds: list[dict] = []
        seen_snapshots: set[str] = set()
        capped = False

        for object_id, boot in sorted(self.boots.items()):
            state = policy.boot_state(boot.frame.payload)
            # The BOOT-only world is itself a legal prefix choice.
            self._record_world(worlds, seen_snapshots, {object_id: state},
                               {object_id: [boot.digest]})
            stack: list[tuple[Node, policy.ObjectState, list[str]]] = [
                (boot, state, [boot.digest])]
            while stack:
                node, st, chain = stack.pop()
                for child_digest in self.successors.get(node.digest, ()):
                    child = self.nodes[child_digest]
                    child_state = policy.apply_effect(
                        st, child.frame.payload["effect"], child.digest)
                    child_chain = chain + [child_digest]
                    if self._record_world(
                            worlds, seen_snapshots,
                            {object_id: child_state},
                            {object_id: child_chain}):
                        if len(worlds) >= self.max_worlds:
                            capped = True
                            break
                    stack.append((child, child_state, child_chain))
                if capped:
                    break
            if capped:
                break

        self.worlds = worlds
        self.worlds_capped = capped
        return worlds

    def _record_world(self, worlds: list[dict], seen: set[str],
                      states: dict[str, policy.ObjectState],
                      chains: dict[str, list[str]]) -> bool:
        snapshot = self._snapshot(states)
        if snapshot in seen:
            return False
        seen.add(snapshot)
        worlds.append({"snapshot": snapshot, "states": states,
                       "chains": chains})
        return True

    @staticmethod
    def _snapshot(states: Mapping[str, policy.ObjectState]) -> str:
        return canonical.digest(
            {oid: st.summary() for oid, st in sorted(states.items())})

    def _state_at(self, node: Node) -> policy.ObjectState:
        """Reconstruct object state at *node* by walking its chain."""
        chain = [node]
        cur = node
        while not cur.is_boot:
            cur = self.nodes[cur.pred]
            chain.append(cur)
        chain.reverse()
        state = policy.boot_state(chain[0].frame.payload)
        for n in chain[1:]:
            state = policy.apply_effect(
                state, n.frame.payload["effect"], n.digest)
        return state

    # ------------------------------------------------------------------ #
    # Stage 5: receipts are mandatory facts
    # ------------------------------------------------------------------ #
    def filter_by_receipts(self) -> dict:
        unexplained: list[dict] = []
        surviving: list[dict] = []
        for world in self.worlds:
            chains = world["chains"]
            ok = True
            for rcpt in self.observed_receipts:
                commit = self.nodes.get(rcpt.get("commit_digest"))
                if commit is None:
                    ok = False
                    unexplained.append({
                        "receipt_id": rcpt.get("receipt_id"),
                        "reason": "COMMIT_UNOBSERVED",
                        "commit_digest": rcpt.get("commit_digest")})
                    continue
                if commit.object_id not in chains or \
                        rcpt["commit_digest"] not in \
                        chains[commit.object_id]:
                    ok = False
                    unexplained.append({
                        "receipt_id": rcpt.get("receipt_id"),
                        "reason": "WORLD_LACKS_COMMIT",
                        "commit_digest": rcpt.get("commit_digest"),
                        "object_id": commit.object_id})
            if ok:
                surviving.append(world)
        self.surviving_worlds = surviving
        self.unexplained_receipts = unexplained
        return {"surviving": surviving, "unexplained": unexplained}

    # ------------------------------------------------------------------ #
    # Stage 6: verdicts across all legal worlds
    # ------------------------------------------------------------------ #
    def classify(self, queries: list[dict]) -> dict:
        token_principals = {
            p["token"]: p["principal"] for p in self.token_issues.values()}
        objects = sorted({q["object_id"] for q in queries})

        if not self.surviving_worlds:
            return self._no_world_result(queries, objects)

        results: list[dict] = []
        for q in queries:
            results.append(self._classify_one(q, token_principals))

        token_verdicts = self._classify_tokens(token_principals)
        return {
            "status": "LEGAL_WORLDS",
            "world_count": len(self.surviving_worlds),
            "worlds_deduplicated": True,
            "worlds_capped": self.worlds_capped,
            "object_ids": objects,
            "queries": results,
            "tokens": token_verdicts,
        }

    def _classify_one(self, query: dict,
                      token_principals: Mapping[str, str]) -> dict:
        oid = query["object_id"]
        principal = query.get("principal")
        permission = query["permission"]
        token = query.get("token")

        allow_worlds: list[dict] = []
        deny_worlds: list[dict] = []
        for world in self.surviving_worlds:
            state = world["states"].get(oid)
            if state is None:
                deny_worlds.append(world)
                continue
            granted = state.allows(principal, permission, token,
                                   token_principals)
            (allow_worlds if granted else deny_worlds).append(world)

        base = {"object_id": oid, "permission": permission,
                "principal": principal, "token": token}
        if allow_worlds and not deny_worlds:
            return {**base, "verdict": "DETERMINED_ALLOW",
                    **self._minimal_evidence(allow_worlds, oid)}
        if deny_worlds and not allow_worlds:
            return {**base, "verdict": "DETERMINED_DENY",
                    **self._minimal_evidence(deny_worlds, oid)}
        return {
            **base, "verdict": "DIVERGENT_DENY",
            "allow_world_count": len(allow_worlds),
            "deny_world_count": len(deny_worlds),
            "witness_allow": self._witness(allow_worlds, oid),
            "witness_deny": self._witness(deny_worlds, oid),
        }

    def _minimal_evidence(self, worlds: list[dict], object_id: str) -> dict:
        """Smallest frame basis (fewest, then lexicographic) proving denial."""
        best = None
        for world in worlds:
            chain = world["chains"].get(object_id, [])
            basis: list[str] = []
            for digest in chain:
                basis.extend(self.nodes[digest].basis)
            basis_sorted = tuple(sorted(set(basis)))
            key = (len(basis_sorted), basis_sorted)
            if best is None or key < best[0]:
                best = (key, basis_sorted, world)
        basis = list(best[1])
        return {
            "minimal_evidence": basis,
            "evidence_frame_count": len(basis),
            "chosen_world_snapshot": best[2]["snapshot"],
            "tip": best[2]["states"][object_id].tip,
            "gen": best[2]["states"][object_id].gen,
        }

    def _witness(self, worlds: list[dict], object_id: str) -> dict:
        world = worlds[0]
        state = world["states"].get(object_id)
        return {
            "snapshot": world["snapshot"],
            "tip": state.tip if state else None,
            "gen": state.gen if state else None,
            "chain": world["chains"].get(object_id, []),
        }

    def _classify_tokens(self,
                         token_principals: Mapping[str, str]) -> list[dict]:
        out = []
        for token, principal in sorted(token_principals.items()):
            live, revoked = [], []
            for world in self.surviving_worlds:
                states = world["states"].values()
                if any(token in st.revoked for st in states):
                    revoked.append(world)
                else:
                    live.append(world)
            if live and not revoked:
                verdict = "TOKEN_LIVE_EVERYWHERE"
            elif revoked and not live:
                verdict = "TOKEN_REVOKED_EVERYWHERE"
            else:
                verdict = "TOKEN_DIVERGENT_DENY"
            out.append({"token": token, "principal": principal,
                        "verdict": verdict,
                        "live_worlds": len(live),
                        "revoked_worlds": len(revoked)})
        return out

    def _no_world_result(self, queries: list[dict],
                         objects: list[str]) -> dict:
        return {
            "status": "NO_LEGAL_WORLD",
            "world_count": 0,
            "worlds_deduplicated": True,
            "worlds_capped": self.worlds_capped,
            "object_ids": objects,
            "queries": [{
                "object_id": q["object_id"], "permission": q["permission"],
                "principal": q.get("principal"), "token": q.get("token"),
                "verdict": "NO_WORLD_DENY",
            } for q in queries],
            "tokens": [],
            "explained_commit_digests": [],
            "contradiction": {
                "reason": "RECEIPTS_UNEXPLAINABLE"
                if self.unexplained_receipts else "NO_RECONSTRUCTABLE_STATE",
                "unexplained_receipts": self.unexplained_receipts,
            },
        }

    # ------------------------------------------------------------------ #
    def run(self, queries: list[dict]) -> dict:
        self.observe()
        self.index_frames()
        self.build_dag()
        self.enumerate_worlds()
        self.filter_by_receipts()
        verdict = self.classify(queries)
        verdict["metrics"] = {
            "raw_prefixes": len(self.prefixes_raw),
            "unique_prefixes": len(self.prefixes_unique),
            "observed_frames_j1": len(self.j1),
            "observed_frames_j2": len(self.j2),
            "dag_nodes": len(self.nodes),
            "forks": sum(1 for v in self.successors.values() if len(v) > 1),
            "worlds_before_receipt_filter": len(self.worlds),
            "legal_worlds": len(self.surviving_worlds),
            "receipts_considered": len(self.observed_receipts),
        }
        verdict["explained_commit_digests"] = sorted({
            digest
            for world in self.surviving_worlds
            for chain in world["chains"].values()
            for digest in chain
            if digest in self.nodes and not self.nodes[digest].is_boot
        })
        verdict["diagnostics"] = self.diagnostics
        return verdict

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #
    def _drop(self, frame: frames.Frame, reason: str,
              extra: Mapping | None = None) -> None:
        entry = {"reason": reason, "frame": frame.fid,
                 "ftype": frame.ftype}
        if extra:
            entry.update(extra)
        self.diagnostics.append(entry)

    @staticmethod
    def _effect_matches(expected: Mapping, observed: Mapping) -> bool:
        if set(observed) != set(expected):
            return False
        for key, value in expected.items():
            obs = observed[key]
            if isinstance(value, frozenset):
                if frozenset(obs) != value:
                    return False
            elif isinstance(value, dict):
                if {k: sorted(v) for k, v in obs.items()} != \
                        {k: sorted(v) for k, v in value.items()}:
                    return False
            else:
                if obs != value:
                    return False
        return True

    @staticmethod
    def _jsonable(effect: Mapping) -> dict:
        out = {}
        for k, v in effect.items():
            if isinstance(v, frozenset):
                out[k] = sorted(v)
            elif isinstance(v, dict):
                out[k] = {kk: sorted(vv) for kk, vv in v.items()}
            else:
                out[k] = v
        return out
