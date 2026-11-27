"""Standalone small-example: recovery under physical log damage.

Builds a synthetic bundle, then loads it three times with different declared
faults and runs the legal-world checker each time:

1. a whole physical domain dead (all its mirrors unreadable together);
2. a tail-truncated final sector;
3. a CRC-bad final sector.

Each defect is *identified and reported, never repaired*. The surviving
mirror keeps every published fact explainable, so the revocation verdict
stays DETERMINED_DENY.

Run (project root)::

    python -I examples/demo_recover_faults.py
"""
import copy
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from journalverdict.engine import Engine  # noqa: E402
from journalverdict.recover import Recoverer  # noqa: E402
from journalverdict import frames  # noqa: E402


def _keys(scenario):
    return (scenario["device_key"].encode("utf-8"),
            {k: v.encode("utf-8")
             for k, v in scenario["approver_keys"].items()})


def _recover_with_receipts(scenario, images, receipts):
    device_key, approver_keys = _keys(scenario)
    recoverer = Recoverer(
        images, scenario["mirrors"], device_key, approver_keys,
        receipts=copy.deepcopy(receipts))
    return recoverer, recoverer.run(scenario["queries"])


def main() -> int:
    scenario_path = os.path.join(ROOT, "examples", "scenario.json")
    with open(scenario_path, "r", encoding="utf-8") as fh:
        scenario = json.load(fh)

    engine = Engine(scenario)
    engine.build_baseline()
    for txn in scenario["transactions"]:
        engine.run_transaction(txn)
    receipts = list(engine.emitted_receipts)

    def fresh_images():
        return {n: copy.deepcopy(img) for n, img in engine.images.items()}

    # --- fault 1: one whole J2 mirror domain is dead ------------------- #
    images = fresh_images()
    images["D5"].dead = True
    r, verdict = _recover_with_receipts(scenario, images, receipts)
    _report("dead domain D5", verdict)

    # --- fault 2: tail truncation on the surviving J2 mirror ------------ #
    images = fresh_images()
    last = images["D2"].j2[-1]
    images["D2"].j2[-1] = last[: len(last) // 2]
    r, verdict = _recover_with_receipts(scenario, images, receipts)
    _report("truncated tail on D2", verdict)

    # --- fault 3: bad CRC on a J1 mirror -------------------------------- #
    images = fresh_images()
    good = images["D1"].j1[-1]
    parsed = frames.parse_sector(good, engine.frame_size)
    damaged = bytearray(good)
    damaged[len(parsed.raw) - 1] ^= 0xFF
    images["D1"].j1[-1] = bytes(damaged)
    r, verdict = _recover_with_receipts(scenario, images, receipts)
    _report("bad CRC on D1 J1 tail", verdict)
    return 0


def _report(name, verdict):
    reasons = sorted({d["reason"] for d in verdict["diagnostics"]})
    token_verdict = next(
        q["verdict"] for q in verdict["queries"]
        if q.get("token") == "TK7")
    print(f"[{name}]")
    print(f"  status            : {verdict['status']}")
    print(f"  legal worlds      : {verdict['world_count']}")
    print(f"  TK7 read verdict  : {token_verdict}")
    print(f"  diagnosed defects : {reasons or 'none'}")
    print()


if __name__ == "__main__":
    raise SystemExit(main())
