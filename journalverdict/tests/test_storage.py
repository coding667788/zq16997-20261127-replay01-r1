import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
from journalverdict import frames
from journalverdict.engine import Engine
from journalverdict.recover import Recoverer
from journalverdict.storage import write_bundle, load_bundle
from scenarios import base_scenario, MIRRORS


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jv-bundle-")
        scenario = base_scenario()
        engine = Engine(scenario)
        engine.build_baseline()
        for txn in scenario["transactions"]:
            engine.run_transaction(txn)
        self.scenario = scenario
        self.engine = engine

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_roundtrip_bundle(self):
        write_bundle(self.tmp, self.scenario, self.engine.images)
        bundle = load_bundle(self.tmp)
        self.assertEqual(sorted(bundle["images"]),
                         sorted(self.scenario["domains"]))
        dk = self.scenario["device_key"].encode()
        ak = {k: v.encode()
              for k, v in self.scenario["approver_keys"].items()}
        verdict = Recoverer(
            bundle["images"], MIRRORS, dk, ak).run(
            self.scenario["queries"])
        self.assertEqual(verdict["status"], "LEGAL_WORLDS")

    def test_declared_dead_domain_and_crc_faults(self):
        write_bundle(self.tmp, self.scenario, self.engine.images)
        manifest_path = os.path.join(self.tmp, "manifest.json")
        import json
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        manifest["faults"] = [
            {"type": "DEAD_DOMAIN", "domain": "D3"},
            {"type": "FLIP_CRC", "domain": "D2", "journal": frames.J2},
        ]
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh)
        bundle = load_bundle(self.tmp)
        dk = manifest["device_key"].encode()
        ak = {k: v.encode() for k, v in manifest["approver_keys"].items()}
        verdict = Recoverer(
            bundle["images"], MIRRORS, dk, ak).run(
            manifest["queries"])
        reasons = {d["reason"] for d in verdict["diagnostics"]}
        self.assertIn("DOMAIN_DEAD", reasons)
        self.assertIn(frames.E_BAD_CRC, reasons)
        self.assertEqual(verdict["status"], "LEGAL_WORLDS")


if __name__ == "__main__":
    unittest.main()
