import copy
import unittest

import _path  # noqa: F401
from journalverdict import frames
from journalverdict.engine import Engine
from journalverdict.recover import Recoverer
from scenarios import base_scenario, MIRRORS


def run_clean(scenario=None):
    scenario = scenario or base_scenario()
    engine = Engine(scenario)
    engine.build_baseline()
    for txn in scenario["transactions"]:
        engine.run_transaction(txn)
    return engine, scenario


def recover(engine, scenario, receipts=None):
    images = {n: copy.deepcopy(img) for n, img in engine.images.items()}
    device_key = scenario["device_key"].encode()
    approver_keys = {k: v.encode()
                     for k, v in scenario["approver_keys"].items()}
    r = Recoverer(images, MIRRORS, device_key, approver_keys,
                  receipts=receipts)
    return r, r.run(scenario["queries"])


class PrefixAndDedupTests(unittest.TestCase):
    def test_mirror_prefixes_deduplicated(self):
        engine, scenario = run_clean()
        r, verdict = recover(engine, scenario)
        self.assertEqual(verdict["status"], "LEGAL_WORLDS")
        # Four mirrors (J1x2, J2x2) but each pair has identical prefixes.
        self.assertEqual(verdict["metrics"]["raw_prefixes"], 4)
        self.assertEqual(verdict["metrics"]["unique_prefixes"], 2)

    def test_dead_domain_still_recoverable(self):
        engine, scenario = run_clean()
        engine.images["D1"].dead = True  # one J1 mirror lost entirely
        r, verdict = recover(engine, scenario)
        self.assertEqual(verdict["status"], "LEGAL_WORLDS")
        self.assertTrue(any(d["reason"] == "DOMAIN_DEAD"
                            for d in verdict["diagnostics"]))

    def test_corrupt_tail_identified_not_repaired(self):
        engine, scenario = run_clean()
        sectors = engine.images["D1"].j1
        # Locate the unpadded frame content: the CRC is its final byte.
        good = sectors[-1]
        parsed = frames.parse_sector(good, engine.frame_size)
        content_len = len(parsed.raw)
        arr = bytearray(good)
        arr[content_len - 1] ^= 0xFF  # last byte of the stored CRC
        sectors[-1] = bytes(arr)
        r, verdict = recover(engine, scenario)
        reasons = {d["reason"] for d in verdict["diagnostics"]}
        self.assertIn(frames.E_BAD_CRC, reasons)
        # The good mirror still provides the full frame set.
        self.assertEqual(verdict["status"], "LEGAL_WORLDS")

    def test_truncated_frame_ends_prefix(self):
        engine, scenario = run_clean()
        raw = engine.images["D2"].j2[-1]
        # Physically shorter sector: tail truncation at power loss.
        engine.images["D2"].j2[-1] = raw[:40]
        r, verdict = recover(engine, scenario)
        self.assertTrue(
            any(d["reason"] == frames.E_TRUNCATED
                for d in verdict["diagnostics"]))


class VerdictTests(unittest.TestCase):
    def test_revocation_is_irreversible_and_determined_deny(self):
        engine, scenario = run_clean()
        r, verdict = recover(engine, scenario)
        token_query = verdict["queries"][1]
        self.assertEqual(token_query["verdict"], "DETERMINED_DENY")
        self.assertIn("minimal_evidence", token_query)
        self.assertGreater(token_query["evidence_frame_count"], 0)
        token = next(t for t in verdict["tokens"] if t["token"] == "TK7")
        self.assertEqual(token["verdict"], "TOKEN_REVOKED_EVERYWHERE")

    def test_receipt_is_mandatory_fact(self):
        engine, scenario = run_clean()
        # Publish a receipt externally, then erase the commit on all mirrors.
        rcpt = engine.emitted_receipts[0]
        for name in MIRRORS[frames.J2]:
            img = engine.images[name]
            # remove the COMMIT sector (index 1, between BOOT and RCPT)
            del img.j2[1]
        r, verdict = recover(engine, scenario, receipts=[rcpt])
        self.assertEqual(verdict["status"], "NO_LEGAL_WORLD")
        self.assertTrue(
            verdict["contradiction"]["unexplained_receipts"])
        self.assertTrue(
            all(q["verdict"] == "NO_WORLD_DENY"
                for q in verdict["queries"]))

    def test_worlds_deduplicated_by_state_snapshot(self):
        engine, scenario = run_clean()
        r, verdict = recover(engine, scenario)
        snapshots = {w["snapshot"] for w in r.surviving_worlds}
        self.assertEqual(len(snapshots), len(r.surviving_worlds))


if __name__ == "__main__":
    unittest.main()
