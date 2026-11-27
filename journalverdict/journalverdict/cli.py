"""JSON command-line interface (Python 3.12 standard library only).

Subcommands::

    build        build synthetic sectors from a scenario JSON
    recover      run prefix reconstruction + legal-world verdicts
    simulate     online commit simulation (one optional crash point)
    crashproof   enumerate all declared single-domain crash points
    writeplan    minimum-cost durable write-path search
    menu         print the write-path modification menu catalogue

All output is one JSON document on stdout; human diagnostics live inside it.
"""
from __future__ import annotations

import argparse
import json
import sys

from .engine import Engine
from .recover import Recoverer
from .crashspace import run_crash_proof
from .writeplan import search_minimum_plan, CATALOGUE, MENU_VARIANTS
from .storage import write_bundle, load_bundle


def _load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _keys(manifest: dict) -> tuple[bytes, dict]:
    device_key = manifest["device_key"].encode("utf-8")
    approver_keys = {k: v.encode("utf-8")
                     for k, v in manifest["approver_keys"].items()}
    return device_key, approver_keys


def cmd_build(args) -> dict:
    scenario = _load(args.scenario)
    engine = Engine(scenario)
    engine.build_baseline()
    for txn in scenario.get("transactions", []):
        engine.run_transaction(txn)
    write_bundle(args.out, scenario, engine.images)
    return {"ok": True, "out": args.out,
            "domains": list(engine.images),
            "frames": {name: {"j1": len(img.j1), "j2": len(img.j2)}
                       for name, img in engine.images.items()},
            "emitted_receipts": engine.emitted_receipts}


def cmd_recover(args) -> dict:
    bundle = load_bundle(args.bundle)
    manifest = bundle["manifest"]
    device_key, approver_keys = _keys(manifest)
    queries = manifest.get("queries", [])
    if args.queries:
        queries = _load(args.queries)["queries"]
    recoverer = Recoverer(
        bundle["images"], manifest["mirrors"], device_key,
        approver_keys, receipts=manifest.get("external_receipts", []))
    verdict = recoverer.run(queries)
    verdict["bundle"] = args.bundle
    return verdict


def cmd_simulate(args) -> dict:
    scenario = _load(args.scenario)
    queries = scenario.get("queries", [])
    crash = _load(args.crash) if args.crash else None
    engine = Engine(scenario)
    engine.install_crash(crash)
    engine.build_baseline()
    txn_results = []
    for txn in scenario.get("transactions", []):
        txn_results.append(engine.run_transaction(txn))
    recovery = engine.restart_and_recover(queries)
    return {"crash": crash, "transactions": txn_results,
            "recovery": recovery}


def cmd_crashproof(args) -> dict:
    scenario = _load(args.scenario)
    return run_crash_proof(scenario, scenario.get("queries", []))


def cmd_writeplan(args) -> dict:
    scenario = _load(args.scenario)
    return search_minimum_plan(
        scenario, scenario.get("queries", []),
        max_candidates=args.max_candidates)


def cmd_menu(args) -> dict:
    return {"catalogue": CATALOGUE, "variants": MENU_VARIANTS,
            "limits": {"max_candidate_actions": 18,
                       "max_physical_domains": 5}}


def _json_default(obj):
    """Make tuples (permission-map keys) and sets JSON serializable."""
    if isinstance(obj, (tuple, set, frozenset)):
        return list(obj)
    return str(obj)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="journalverdict",
        description="Two-journal local security-lock verdict engine")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("build", help="build synthetic sectors")
    p.add_argument("scenario")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("recover", help="recover and classify permissions")
    p.add_argument("bundle")
    p.add_argument("--queries")
    p.set_defaults(func=cmd_recover)

    p = sub.add_parser("simulate", help="online commit simulation")
    p.add_argument("scenario")
    p.add_argument("--crash")
    p.set_defaults(func=cmd_simulate)

    p = sub.add_parser("crashproof", help="enumerate crash points")
    p.add_argument("scenario")
    p.set_defaults(func=cmd_crashproof)

    p = sub.add_parser("writeplan", help="minimum-cost write path")
    p.add_argument("scenario")
    p.add_argument("--max-candidates", type=int, default=18)
    p.set_defaults(func=cmd_writeplan)

    p = sub.add_parser("menu", help="print write-path menu")
    p.set_defaults(func=cmd_menu)

    args = parser.parse_args(argv)
    try:
        result = args.func(args)
    except Exception as exc:  # surface failures as structured JSON
        result = {"ok": False, "error": type(exc).__name__,
                  "detail": str(exc)}
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False,
                     default=_json_default))
    return 0


if __name__ == "__main__":
    sys.exit(main())
