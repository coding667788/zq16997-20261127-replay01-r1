"""Same-generation fork: two competing commits must never be guessed away."""
import copy
import unittest

import _path  # noqa: F401
from journalverdict import canonical, frames, policy
from journalverdict.engine import Engine
from journalverdict.recover import Recoverer
from scenarios import base_scenario, DEVICE_KEY, APPROVER_KEYS, MIRRORS


def _keys():
    return (DEVICE_KEY.encode(),
            {k: v.encode() for k, v in APPROVER_KEYS.items()})


class ForkTests(unittest.TestCase):
    def _forked_engine(self):
        scenario = base_scenario()
        # Keep only the BOOT baseline for manual fork construction.
        scenario["transactions"] = []
        engine = Engine(scenario)
        engine.build_baseline()
        boot = engine._find_boot("doc1")
        state = policy.boot_state(boot.payload)
        device_key, approver_keys = _keys()
        # Continue the per-journal sequence after the baseline frames.
        next_j1 = engine.seq[frames.J1]
        next_j2 = engine.seq[frames.J2]

        def make_commit(operation, params, approvers):
            nonlocal next_j1, next_j2
            proposal = policy.proposal_payload(
                "doc1", state.gen, state.lock, operation, params,
                ["sec"], state.tip)
            seq_proposal = next_j1
            p_raw = frames.build_frame(
                frames.PROPOSAL, frames.J1, seq_proposal, proposal,
                device_key, approver_keys)
            j1_frames = [p_raw]
            for i, approver in enumerate(approvers):
                ap = policy.approval_payload(
                    proposal["digest"], "doc1", state.gen, approver)
                j1_frames.append(frames.build_frame(
                    frames.APPROVAL, frames.J1,
                    seq_proposal + 1 + i, ap,
                    device_key, approver_keys))
            next_j1 = seq_proposal + 1 + len(approvers)
            effect = policy.effect_of(operation, params, state)
            commit = {
                "object_id": "doc1", "gen": 0,
                "proposal_digest": proposal["digest"],
                "pred_tip": state.tip, "operation": operation,
                "effect": _jsonable(effect),
            }
            c_raw = frames.build_frame(
                frames.COMMIT, frames.J2, next_j2, commit,
                device_key, approver_keys)
            next_j2 += 1
            return j1_frames, c_raw, canonical.digest(commit)

        # Branch A: revoke TK7. Branch B: replace ACL granting world write.
        a_j1, a_commit, a_digest = make_commit(
            policy.OP_REVOKE_TOKEN, {"token": "TK7"},
            ["alice", "bob"])
        b_j1, b_commit, b_digest = make_commit(
            policy.OP_REPLACE_ACL,
            {"acl": {"owner": ["read", "write"],
                     "auditor": ["read", "write"], "world": ["write"]}},
            ["alice", "carol"])
        self.assertNotEqual(a_digest, b_digest)

        for raw in a_j1 + b_j1:
            for name in MIRRORS[frames.J1]:
                engine.images[name].j1.append(raw)
        for raw in (a_commit, b_commit):
            for name in MIRRORS[frames.J2]:
                engine.images[name].j2.append(raw)
        engine.seq[frames.J1] = next_j1
        engine.seq[frames.J2] = next_j2
        return engine, scenario

    def test_fork_produces_divergent_deny_not_majority_guess(self):
        engine, scenario = self._forked_engine()
        images = {n: copy.deepcopy(img) for n, img in engine.images.items()}
        device_key, approver_keys = _keys()
        queries = [
            {"object_id": "doc1", "principal": "world",
             "permission": "write"},
            {"object_id": "doc1", "principal": "auditor",
             "permission": "read", "token": "TK7"},
        ]
        r = Recoverer(images, MIRRORS, device_key, approver_keys)
        verdict = r.run(queries)
        self.assertEqual(verdict["metrics"]["forks"], 1)
        # Three legal worlds: BOOT-only, branch A, branch B.
        self.assertGreaterEqual(verdict["world_count"], 3)
        world_write = verdict["queries"][0]
        self.assertEqual(world_write["verdict"], "DIVERGENT_DENY")
        self.assertIn("witness_allow", world_write)
        self.assertIn("witness_deny", world_write)
        token_q = verdict["queries"][1]
        self.assertEqual(token_q["verdict"], "DIVERGENT_DENY")

    def test_receipt_pins_one_branch_and_makes_it_determined(self):
        engine, scenario = self._forked_engine()
        # Find the branch-B commit digest (the ACL replacement, gen 1).
        images = {n: copy.deepcopy(img) for n, img in engine.images.items()}
        device_key, approver_keys = _keys()
        r0 = Recoverer(images, MIRRORS, device_key, approver_keys)
        r0.observe()
        r0.index_frames()
        r0.build_dag()
        r0.enumerate_worlds()
        acl_commit = next(
            d for d, n in r0.nodes.items()
            if not n.is_boot and
            n.frame.payload["operation"] == policy.OP_REPLACE_ACL)
        receipt = {"receipt_id": "R-FORK-PIN", "object_id": "doc1",
                   "gen": 1, "commit_digest": acl_commit,
                   "operation": policy.OP_REPLACE_ACL}
        r = Recoverer({n: copy.deepcopy(img)
                       for n, img in engine.images.items()},
                      MIRRORS, device_key, approver_keys, receipts=[receipt])
        verdict = r.run([
            {"object_id": "doc1", "principal": "world",
             "permission": "write"}])
        self.assertEqual(verdict["status"], "LEGAL_WORLDS")
        self.assertEqual(verdict["world_count"], 1)
        self.assertEqual(verdict["queries"][0]["verdict"],
                         "DETERMINED_ALLOW")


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


if __name__ == "__main__":
    unittest.main()
