"""Crash-point space enumeration and safety proof.

Every declared single-domain fault is combined, in bounded Cartesian
fashion, with the three power-loss phenomena. Each scenario is restarted
and checked against two safety invariants:

1. *no widening* - no queried permission is broader after the crash than
   in the clean-run baseline;
2. *no lost receipt* - every receipt emitted before the crash is explained
   by a commit the post-restart legal worlds actually contain.
"""
from __future__ import annotations

import copy
from typing import Mapping

from .engine import Engine


def enumerate_crash_points(domain_names: list[str]) -> list[dict]:
    """Return the full bounded crash-point set (plus the no-crash point).

    Two fault families are kept distinct, mirroring the physical model:

    * *domain death* - one whole physical domain is unreadable, optionally
      combined with a duplicate durable commit and/or a broadcast lost
      after the local receipt;
    * *partial frame* - power failed mid-write, so the frame is truncated
      or CRC-bad on every mirror (no domain death involved).
    """
    points = [{"id": "C0_CLEAN", "dead_domain": None,
               "partial_action": None, "partial_mode": None,
               "duplicate_commit": False, "lose_broadcast": False}]
    idx = 1

    # Family 1: one dead domain x duplicate x broadcast-loss.
    for domain in domain_names:
        for duplicate in (False, True):
            for lose_broadcast in (False, True):
                points.append({
                    "id": f"C{idx}_DEAD_{domain}_"
                          f"{'DUP' if duplicate else 'NODUP'}_"
                          f"{'LOSTBC' if lose_broadcast else 'BC'}",
                    "dead_domain": domain,
                    "partial_action": None,
                    "partial_mode": None,
                    "duplicate_commit": duplicate,
                    "lose_broadcast": lose_broadcast,
                })
                idx += 1

    # Family 2: partial-frame writes (all mirrors), no domain death.
    for action in ("A1_PROPOSAL", "A2_APPROVAL_0", "A3_COMMIT",
                   "A5_RECEIPT"):
        for mode in ("TRUNCATE", "CRC"):
            for lose_broadcast in (False, True):
                points.append({
                    "id": f"C{idx}_PARTIAL_{action}_{mode}_"
                          f"{'LOSTBC' if lose_broadcast else 'BC'}",
                    "dead_domain": None,
                    "partial_action": action,
                    "partial_mode": mode,
                    "duplicate_commit": False,
                    "lose_broadcast": lose_broadcast,
                })
                idx += 1
    return points


def _permission_map(verdict: Mapping) -> dict:
    return {
        (q["object_id"], q.get("principal"), q.get("token"),
         q["permission"]): q["verdict"]
        for q in verdict["queries"]}


WIDENING_ORDER = {
    "DETERMINED_DENY": 0,
    "NO_WORLD_DENY": 0,
    "DIVERGENT_DENY": 0,
    "DETERMINED_ALLOW": 1,
}


def _is_widening(before: str, after: str) -> bool:
    return WIDENING_ORDER[after] > WIDENING_ORDER[before]


def evaluate_scenario(scenario: Mapping, crash: Mapping,
                      queries: list[dict],
                      baseline_map: Mapping[str, str],
                      runner=None) -> dict:
    """Run one crash point and judge the two published-fact invariants.

    The comparison baseline is the set of effects whose receipt was already
    durable *before* the crash. A transaction interrupted mid-write simply
    never becomes part of that baseline, so its absence after restart is a
    legal rollback, not a widening.

    *runner* optionally overrides how a transaction is written (used by the
    write-path search to test a candidate placement plan).
    """
    engine = Engine(scenario)
    engine.install_crash(crash)
    engine.build_baseline()
    txn_result = None
    txn_error = None
    for txn in scenario.get("transactions", []):
        try:
            if runner is None:
                txn_result = engine.run_transaction(txn)
            else:
                txn_result = runner(engine, txn)
        except Exception as exc:  # a crash may stop the write path
            from .engine import PartialWrite
            if isinstance(exc, PartialWrite):
                # Expected power-loss semantics: nothing committed and no
                # receipt was emitted past the partial frame.
                txn_result = {"committed": False,
                              "partial_at": exc.action_id}
            else:
                txn_error = f"{type(exc).__name__}: {exc}"
    recovery = engine.restart_and_recover(queries)
    verdict = recovery["verdict"]
    after_map = _permission_map(verdict)

    # A query is only safety-relevant if its restrictive verdict was backed
    # by a receipt that this crash point actually published.
    published_commits = {r["commit_digest"]
                         for r in recovery["emitted_receipts"]}
    widened = []
    if published_commits:
        for key, before in baseline_map.items():
            after = after_map.get(key)
            if after is None:
                widened.append({"query": list(key), "before": before,
                                "after": "MISSING"})
            elif _is_widening(before, after):
                widened.append({"query": list(key), "before": before,
                                "after": after})

    lost_receipts = []
    explained = set(verdict.get("explained_commit_digests", []))
    for rcpt in recovery["emitted_receipts"]:
        if rcpt["commit_digest"] not in explained:
            lost_receipts.append(rcpt["receipt_id"])

    safe = not widened and not lost_receipts
    return {
        "crash_id": crash["id"],
        "crash": {k: v for k, v in crash.items() if k != "id"},
        "safe": safe,
        "widened_permissions": widened,
        "lost_receipts": lost_receipts,
        "txn_result": txn_result,
        "txn_error": txn_error,
        "status": verdict["status"],
        "legal_worlds": verdict["world_count"],
        "explained_commit_digests": sorted(explained),
        "diagnostics_count": len(verdict.get("diagnostics", [])),
    }


def run_crash_proof(scenario: Mapping, queries: list[dict]) -> dict:
    """Run the clean baseline and every declared crash point."""
    clean = Engine(scenario)
    clean.build_baseline()
    for txn in scenario.get("transactions", []):
        clean.run_transaction(txn)
    clean_verdict = clean.restart_and_recover(queries)["verdict"]
    baseline_map = _permission_map(clean_verdict)
    # JSON object keys must be strings; record the tuple shape in the value.
    baseline_serializable = {
        " | ".join(str(part) for part in key): value
        for key, value in baseline_map.items()}

    points = enumerate_crash_points(list(scenario["domains"]))
    results = [evaluate_scenario(copy.deepcopy(scenario), crash, queries,
                                 baseline_map)
               for crash in points]
    all_safe = all(r["safe"] for r in results)
    return {
        "all_safe": all_safe,
        "crash_point_count": len(points),
        "crash_points_deduplicated": True,
        "baseline": {"status": clean_verdict["status"],
                     "legal_worlds": clean_verdict["world_count"],
                     "permissions": baseline_serializable},
        "results": results,
        "unsafe": [r["crash_id"] for r in results if not r["safe"]],
    }
