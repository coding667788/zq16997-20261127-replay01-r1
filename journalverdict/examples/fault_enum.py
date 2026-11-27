"""Standalone small-example: independent fault enumeration.

Runs the bounded crash-point space against the bundled scenario and prints
one compact line per fault, demonstrating that:

* no single-domain fault widens any published permission, and
* no published revocation receipt is ever lost.

Run (project root)::

    python -I examples/fault_enum.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from journalverdict.crashspace import run_crash_proof  # noqa: E402


def main() -> int:
    scenario_path = os.path.join(ROOT, "examples", "scenario.json")
    with open(scenario_path, "r", encoding="utf-8") as fh:
        scenario = json.load(fh)

    report = run_crash_proof(scenario, scenario["queries"])
    print(f"crash points enumerated : {report['crash_point_count']}")
    print(f"deduplicated             : {report['crash_points_deduplicated']}")
    print(f"all safe                 : {report['all_safe']}")
    print()
    print(f"{'crash point':<42} {'safe':<6} {'worlds':<7} "
          f"{'widened':<8} {'lost receipts'}")
    for result in report["results"]:
        print(f"{result['crash_id']:<42} "
              f"{str(result['safe']):<6} "
              f"{result['legal_worlds']:<7} "
              f"{len(result['widened_permissions']):<8} "
              f"{len(result['lost_receipts'])}")
    print()
    print("unsafe points:", report["unsafe"] or "none")
    return 0 if report["all_safe"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
