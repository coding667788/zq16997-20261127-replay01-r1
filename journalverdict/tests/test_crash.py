import unittest

import _path  # noqa: F401
from journalverdict.crashspace import enumerate_crash_points, run_crash_proof
from journalverdict.writeplan import search_minimum_plan, _ordered_subsets
from scenarios import base_scenario, DOMAINS


class CrashSpaceTests(unittest.TestCase):
    def test_enumeration_is_bounded_and_deduped(self):
        points = enumerate_crash_points(DOMAINS)
        ids = [p["id"] for p in points]
        self.assertEqual(len(ids), len(set(ids)))
        # 1 clean + dead-domain family (domains * 2 dup * 2 broadcast)
        # + partial-frame family (4 phases * 2 modes * 2 broadcast).
        expected = 1 + len(DOMAINS) * 2 * 2 + 4 * 2 * 2
        self.assertEqual(len(points), expected)
        self.assertEqual(points[0]["id"], "C0_CLEAN")
        # The two fault families never occur together.
        for point in points[1:]:
            self.assertFalse(
                point["dead_domain"] is not None
                and point["partial_action"] is not None)

    def test_every_declared_single_domain_fault_is_safe(self):
        scenario = base_scenario()
        report = run_crash_proof(scenario, scenario["queries"])
        self.assertTrue(
            report["all_safe"],
            msg=f"unsafe crash points: {report['unsafe']}")

    def test_partial_commit_denies_but_never_widens(self):
        from journalverdict.crashspace import evaluate_scenario
        from journalverdict.crashspace import _permission_map
        from journalverdict.engine import Engine
        scenario = base_scenario()
        clean = Engine(scenario)
        clean.build_baseline()
        clean.run_transaction(scenario["transactions"][0])
        baseline = _permission_map(
            clean.restart_and_recover(scenario["queries"])["verdict"])
        crash = {"id": "X", "dead_domain": None,
                 "partial_action": "A3_COMMIT",
                 "partial_mode": "TRUNCATE",
                 "duplicate_commit": False, "lose_broadcast": False}
        result = evaluate_scenario(scenario, crash, scenario["queries"],
                                   baseline)
        self.assertTrue(result["safe"])
        # A truncated commit never lands, so no allow appears out of nowhere
        # and no receipt for a durable commit can have been emitted.
        self.assertEqual(result["widened_permissions"], [])
        self.assertEqual(result["lost_receipts"], [])

    def test_receipt_emitted_before_lost_broadcast_survives(self):
        from journalverdict.crashspace import evaluate_scenario
        from journalverdict.crashspace import _permission_map
        from journalverdict.engine import Engine
        scenario = base_scenario()
        clean = Engine(scenario)
        clean.build_baseline()
        clean.run_transaction(scenario["transactions"][0])
        baseline = _permission_map(
            clean.restart_and_recover(scenario["queries"])["verdict"])
        crash = {"id": "Y", "dead_domain": "D5",
                 "partial_action": None, "partial_mode": None,
                 "duplicate_commit": True, "lose_broadcast": True}
        result = evaluate_scenario(scenario, crash, scenario["queries"],
                                   baseline)
        self.assertTrue(result["safe"])
        self.assertEqual(result["lost_receipts"], [])


class WritePlanTests(unittest.TestCase):
    def test_subset_ordering_uses_size_then_action_id(self):
        subs = _ordered_subsets(["a", "b"])
        self.assertEqual(subs, [[], ["a"], ["b"], ["a", "b"]])

    def test_minimum_plan_is_dual_mirror_and_feasible(self):
        scenario = base_scenario()
        result = search_minimum_plan(scenario, scenario["queries"])
        self.assertIsNotNone(result["minimum_plan"])
        plan = result["minimum_plan"]["actions"]
        # Every durable frame type must appear on both mirror domains.
        for frame_name in ("PROPOSAL", "APPROVALS", "COMMIT", "RECEIPT"):
            hits = [a for a in plan if frame_name in a]
            self.assertEqual(len(hits), 2, msg=plan)
        self.assertIn("W15_BROADCAST", plan)
        # The single-copy menu variant must be flagged infeasible.
        single = next(v for v in result["menu"]
                      if v["name"] == "single_copy")
        self.assertFalse(single["feasible"])
        minimum = next(v for v in result["menu"]
                       if v["name"] == "dual_mirror_minimum")
        self.assertTrue(minimum["feasible"])

    def test_tie_break_is_action_id_sequence(self):
        # Two plans of equal size sort lexicographically; search keeps first.
        scenario = base_scenario()
        result = search_minimum_plan(scenario, scenario["queries"])
        plan = result["minimum_plan"]["actions"]
        self.assertEqual(plan, sorted(plan))


if __name__ == "__main__":
    unittest.main()
