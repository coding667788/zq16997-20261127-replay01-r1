import unittest

import _path  # noqa: F401
from journalverdict import policy
from scenarios import base_scenario
from journalverdict.engine import Engine


def gen0_state():
    scenario = base_scenario()
    engine = Engine(scenario)
    engine.build_baseline()
    boot = engine._find_boot("doc1")
    return policy.boot_state(boot.payload)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.state = gen0_state()
        self.proposal = policy.proposal_payload(
            "doc1", 0, "owner", policy.OP_REVOKE_TOKEN,
            {"token": "TK7"}, ["sec"], policy.GENESIS_DIGEST)

    def _ap(self, approver):
        return policy.approval_payload(
            self.proposal["digest"], "doc1", 0, approver)

    def test_quorum_requires_distinct_approvers(self):
        approvers, diag = policy.evaluate_approvals(
            [self._ap("alice"), self._ap("alice")],
            self.proposal, self.state)
        self.assertEqual(approvers, frozenset({"alice"}))
        self.assertFalse(policy.quorum_satisfied(approvers, self.state))
        self.assertTrue(any(d["reason"] == "APPROVAL_DUP_IGNORED"
                            for d in diag))

    def test_conflicting_approvals_void_each_other(self):
        first = self._ap("alice")
        second = dict(first, note="different-payload")
        approvers, diag = policy.evaluate_approvals(
            [first, second, self._ap("bob")], self.proposal, self.state)
        self.assertNotIn("alice", approvers)
        self.assertIn("bob", approvers)
        self.assertTrue(any(d["reason"] == "APPROVAL_CONFLICT"
                            for d in diag))
        self.assertFalse(policy.quorum_satisfied(approvers, self.state))

    def test_role_membership_enforced(self):
        approvers, diag = policy.evaluate_approvals(
            [self._ap("dave"), self._ap("bob")], self.proposal,
            self.state)
        self.assertEqual(approvers, frozenset({"bob"}))
        self.assertTrue(any(d["reason"] == "APPROVER_NOT_IN_ROLE"
                            for d in diag))

    def test_proposer_cannot_approve(self):
        proposal = policy.proposal_payload(
            "doc1", 0, "alice", policy.OP_REPLACE_ACL,
            {"acl": {"owner": ["read"]}}, ["sec"],
            policy.GENESIS_DIGEST)
        # owner is not in the sec role here; craft an in-role lock holder.
        state = policy.ObjectState(
            object_id="doc1", gen=0,
            acl={"owner": ["read"]}, lock="alice",
            roles={"sec": frozenset({"alice", "bob"})}, quorum=2)
        ap = policy.approval_payload(proposal["digest"], "doc1", 0,
                                     "alice")
        approvers, diag = policy.evaluate_approvals(
            [ap, policy.approval_payload(
                proposal["digest"], "doc1", 0, "bob")],
            proposal, state)
        self.assertEqual(approvers, frozenset({"bob"}))
        self.assertTrue(any(d["reason"] == "APPROVER_IS_PROPOSER"
                            for d in diag))

    def test_proposal_must_come_from_lock_holder(self):
        bad = dict(self.proposal, proposer="auditor")
        bad["digest"] = "irrelevant"
        self.assertEqual(
            policy.validate_proposal(bad, self.state),
            "PROPOSER_NOT_LOCK_HOLDER")

    def test_generation_mismatch_rejected(self):
        bad = dict(self.proposal, gen=9)
        self.assertEqual(policy.validate_proposal(bad, self.state),
                         "GEN_MISMATCH")

    def test_revocation_is_cumulative_and_irreversible(self):
        effect1 = policy.effect_of(
            policy.OP_REVOKE_TOKEN, {"token": "TK7"}, self.state)
        s1 = policy.apply_effect(self.state, effect1, "c1")
        self.assertIn("TK7", s1.revoked)
        effect2 = policy.effect_of(
            policy.OP_REVOKE_TOKEN, {"token": "TK8"}, s1)
        s2 = policy.apply_effect(s1, effect2, "c2")
        self.assertEqual(s2.revoked, frozenset({"TK7", "TK8"}))
        self.assertFalse(s2.allows("auditor", "read", token="TK7",
                                   token_principals={"TK7": "auditor"}))


if __name__ == "__main__":
    unittest.main()
