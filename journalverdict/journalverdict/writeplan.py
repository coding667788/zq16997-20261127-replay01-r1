"""Write-path modification menu and minimum-cost search.

The authorization rules are fixed; only the *placement and ordering* of
durable writes change. The candidate action catalogue is capped at 18
actions and 5 physical domains. A plan is only feasible if:

* every pre-staged legal transaction completes (its commit survives in
  every declared single-domain-fault restart), and
* every emitted receipt stays explainable after the same faults.

Plans are deduplicated by their exact action-ID sequence during search, and
ties on cost are broken lexicographically by that sequence.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from . import frames
from . import policy
from .engine import Engine
from .crashspace import enumerate_crash_points, evaluate_scenario, \
    _permission_map

# Fixed catalogue (ids sort lexicographically in execution order).
CATALOGUE = [
    {"id": "W01_PROPOSAL_D1", "frame": "PROPOSAL", "journal": frames.J1,
     "mirror_role": 0},
    {"id": "W02_PROPOSAL_D2", "frame": "PROPOSAL", "journal": frames.J1,
     "mirror_role": 1},
    {"id": "W03_PROPOSAL_SPARE", "frame": "PROPOSAL", "journal": frames.J1,
     "mirror_role": "spare"},
    {"id": "W04_APPROVALS_D1", "frame": "APPROVAL", "journal": frames.J1,
     "mirror_role": 0},
    {"id": "W05_APPROVALS_D2", "frame": "APPROVAL", "journal": frames.J1,
     "mirror_role": 1},
    {"id": "W06_APPROVALS_SPARE", "frame": "APPROVAL", "journal": frames.J1,
     "mirror_role": "spare"},
    {"id": "W07_COMMIT_D1", "frame": "COMMIT", "journal": frames.J2,
     "mirror_role": 0},
    {"id": "W08_COMMIT_D2", "frame": "COMMIT", "journal": frames.J2,
     "mirror_role": 1},
    {"id": "W09_COMMIT_SPARE", "frame": "COMMIT", "journal": frames.J2,
     "mirror_role": "spare"},
    {"id": "W10_RECEIPT_D1", "frame": "RCPT", "journal": frames.J2,
     "mirror_role": 0},
    {"id": "W11_RECEIPT_D2", "frame": "RCPT", "journal": frames.J2,
     "mirror_role": 1},
    {"id": "W12_RECEIPT_SPARE", "frame": "RCPT", "journal": frames.J2,
     "mirror_role": "spare"},
    {"id": "W13_COMMIT_ACK", "frame": "ACK", "journal": frames.J2,
     "mirror_role": "ack"},
    {"id": "W14_RECEIPT_ACK", "frame": "ACK", "journal": frames.J2,
     "mirror_role": "ack"},
    {"id": "W15_BROADCAST", "frame": "BROADCAST", "journal": 0,
     "mirror_role": "net"},
]

MENU_VARIANTS = [
    {"name": "single_copy",
     "actions": ["W01_PROPOSAL_D1", "W04_APPROVALS_D1", "W07_COMMIT_D1",
                 "W10_RECEIPT_D1", "W15_BROADCAST"],
     "note": "One copy per frame; cheapest, survives no domain death."},
    {"name": "dual_mirror_minimum",
     "actions": ["W01_PROPOSAL_D1", "W02_PROPOSAL_D2",
                 "W04_APPROVALS_D1", "W05_APPROVALS_D2",
                 "W07_COMMIT_D1", "W08_COMMIT_D2",
                 "W10_RECEIPT_D1", "W11_RECEIPT_D2",
                 "W15_BROADCAST"],
     "note": "Two disjoint mirrors per frame; minimum feasible plan."},
    {"name": "dual_mirror_with_acks",
     "actions": ["W01_PROPOSAL_D1", "W02_PROPOSAL_D2",
                 "W04_APPROVALS_D1", "W05_APPROVALS_D2",
                 "W07_COMMIT_D1", "W08_COMMIT_D2", "W13_COMMIT_ACK",
                 "W10_RECEIPT_D1", "W11_RECEIPT_D2", "W14_RECEIPT_ACK",
                 "W15_BROADCAST"],
     "note": "Adds durable ack points; extra writes, same safety envelope."},
    {"name": "triple_mirror_spare",
     "actions": ["W01_PROPOSAL_D1", "W02_PROPOSAL_D2", "W03_PROPOSAL_SPARE",
                 "W04_APPROVALS_D1", "W05_APPROVALS_D2",
                 "W06_APPROVALS_SPARE",
                 "W07_COMMIT_D1", "W08_COMMIT_D2", "W09_COMMIT_SPARE",
                 "W10_RECEIPT_D1", "W11_RECEIPT_D2", "W12_RECEIPT_SPARE",
                 "W15_BROADCAST"],
     "note": "Three copies; tolerates a second domain fault, highest cost."},
]


@dataclass
class PlanResult:
    plan: list[str]
    cost: int
    bytes_written: int
    feasible: bool
    failures: list
    action_count: int


def _domain_for(journal: int, mirror_role: str,
                mirrors: Mapping[int, list[str]],
                spare: str | None) -> str | None:
    if mirror_role == "ack" or mirror_role == "net":
        return None
    if mirror_role == "spare":
        return spare
    return mirrors[journal][int(mirror_role)]


def _cost_of(plan: list[str], engine: Engine) -> tuple[int, int]:
    """Durable write cost = sector writes; tie-break bytes."""
    writes = 0
    total_bytes = 0
    for outcome in engine.write_log:
        writes += 1
        total_bytes += outcome.bytes_written
    return writes, total_bytes


def _run_plan(scenario: Mapping, plan: list[str], queries: list[dict],
              crash_points: list[dict]) -> PlanResult:
    """Execute *plan* under every crash point and judge feasibility.

    Feasibility requires both safety and *completion*: every pre-staged
    legal transaction must commit (its commit digest survives in the legal
    worlds) after every declared single-domain fault.
    """
    def runner(engine: Engine, txn: Mapping):
        _execute_transaction(engine, txn, plan)
        return {"committed": True}

    # Clean run first to build the baseline permission map under this plan.
    clean = Engine(scenario)
    clean.build_baseline()
    for txn in scenario.get("transactions", []):
        runner(clean, txn)
    clean_verdict = clean.restart_and_recover(queries)["verdict"]
    baseline_map = _permission_map(clean_verdict)
    required_commits = {r["commit_digest"]
                        for r in clean.emitted_receipts}

    failures = []
    if not required_commits:
        # A plan that never durably commits the staged transaction cannot
        # satisfy the completion requirement.
        failures.append({"crash_id": "CLEAN",
                         "reason": "TRANSACTION_NOT_COMMITTED"})

    # Every emitted receipt must be sealed on at least two distinct domains
    # so no single-domain death can make it unexplainable.
    receipt_domains = {
        outcome.domain for outcome in clean.write_log
        if outcome.action_id == "A5_RECEIPT"}
    if required_commits and len(receipt_domains) < 2:
        failures.append({"crash_id": "CLEAN",
                         "reason": "RECEIPT_NOT_MIRRORED",
                         "domains": sorted(receipt_domains)})

    for crash in crash_points:
        result = evaluate_scenario(scenario, crash, queries, baseline_map,
                                   runner=runner)
        if not result["safe"]:
            failures.append({"crash_id": crash["id"],
                             "widened": result["widened_permissions"],
                             "lost_receipts": result["lost_receipts"]})
            continue
        # Completion under domain death (partial-frame points are allowed to
        # roll back because power failed before the write finished).
        if crash["dead_domain"] is not None:
            explained = set(result.get("explained_commit_digests", []))
            missing = required_commits - explained
            if missing:
                failures.append({"crash_id": crash["id"],
                                 "reason": "COMMIT_LOST_UNDER_DOMAIN_FAULT",
                                 "missing": sorted(missing)})

    cost, total_bytes = _cost_of(plan, clean)
    return PlanResult(plan=plan, cost=cost, bytes_written=total_bytes,
                      feasible=not failures, failures=failures,
                      action_count=len(plan))


def _execute_transaction(engine: Engine, txn: Mapping,
                         plan: list[str]) -> None:
    """Run one transaction honoring only the placements named in *plan*."""
    oid = txn["object_id"]
    boot = engine._find_boot(oid)
    state = engine._state_at_tip(oid, policy.boot_state(boot.payload))
    spare = engine.scenario.get("spare_domain")

    def targets(frame_name: str) -> list[str]:
        out = []
        for action in CATALOGUE:
            if action["frame"] == frame_name and action["id"] in plan:
                domain = _domain_for(action["journal"], action["mirror_role"],
                                     engine.mirrors, spare)
                if domain is not None:
                    out.append(domain)
        # Keep mirror order deterministic.
        return list(dict.fromkeys(out))

    proposal = policy.proposal_payload(
        oid, state.gen, state.lock, txn["operation"],
        txn.get("params", {}), txn["required_roles"], state.tip)
    p_domains = targets("PROPOSAL")
    if p_domains:
        engine.write_frame(
            "A1_PROPOSAL", frames.PROPOSAL, frames.J1, proposal, p_domains)
    # Reference the proposal's embedded stable digest regardless of whether
    # it was durably written under this particular plan.
    p_digest = proposal["digest"]

    ap_domains = targets("APPROVAL")
    if ap_domains:
        for approver in txn["approvers"]:
            ap = policy.approval_payload(p_digest, oid, state.gen, approver)
            engine.write_frame("A2_APPROVAL", frames.APPROVAL, frames.J1,
                               ap, ap_domains)

    effect = policy.effect_of(txn["operation"], txn.get("params", {}),
                              state)
    commit_payload = {
        "object_id": oid, "gen": state.gen,
        "proposal_digest": p_digest, "pred_tip": state.tip,
        "operation": txn["operation"],
        "effect": engine._jsonable(effect)}
    c_domains = targets("COMMIT")
    commit_digest = None
    if c_domains:
        commit_digest = engine.write_frame(
            "A3_COMMIT", frames.COMMIT, frames.J2, commit_payload,
            c_domains)

    r_domains = targets("RCPT")
    # A receipt is a published fact only when it is durably sealed, and it
    # may never be emitted for a commit that did not itself land.
    if c_domains and r_domains and commit_digest is not None:
        receipt = {
            "receipt_id": txn["receipt_id"], "object_id": oid,
            "gen": state.gen + 1, "commit_digest": commit_digest,
            "operation": txn["operation"]}
        engine.write_frame("A5_RECEIPT", frames.RCPT, frames.J2, receipt,
                           r_domains)
        engine.emitted_receipts.append(receipt)
        if "W15_BROADCAST" in plan:
            engine.broadcast_receipts.append(receipt)


# Per-frame-kind placement options, ordered from cheapest to most durable.
# Each entry lists the catalogue action IDs that place one logical frame.
PLACEMENT_OPTIONS = {
    "PROPOSAL": [
        [],
        ["W01_PROPOSAL_D1"],
        ["W01_PROPOSAL_D1", "W02_PROPOSAL_D2"],
        ["W01_PROPOSAL_D1", "W02_PROPOSAL_D2", "W03_PROPOSAL_SPARE"],
    ],
    "APPROVALS": [
        [],
        ["W04_APPROVALS_D1"],
        ["W04_APPROVALS_D1", "W05_APPROVALS_D2"],
        ["W04_APPROVALS_D1", "W05_APPROVALS_D2", "W06_APPROVALS_SPARE"],
    ],
    "COMMIT": [
        [],
        ["W07_COMMIT_D1"],
        ["W07_COMMIT_D1", "W08_COMMIT_D2"],
        ["W07_COMMIT_D1", "W08_COMMIT_D2", "W09_COMMIT_SPARE"],
    ],
    "RECEIPT": [
        [],
        ["W10_RECEIPT_D1"],
        ["W10_RECEIPT_D1", "W11_RECEIPT_D2"],
        ["W10_RECEIPT_D1", "W11_RECEIPT_D2", "W12_RECEIPT_SPARE"],
    ],
}
FRAME_KINDS = ("PROPOSAL", "APPROVALS", "COMMIT", "RECEIPT")


def _candidate_plans() -> list[list[str]]:
    """All structural plans ordered by (action count, action-ID sequence).

    The broadcast is mandatory; ack actions are evaluated only via the
    explicit menu variants (they can never lower the minimum cost).
    """
    plans: list[list[str]] = []

    def grow(kind_idx: int, chosen: list[str]) -> None:
        if kind_idx == len(FRAME_KINDS):
            plans.append(sorted(chosen + ["W15_BROADCAST"]))
            return
        for option in PLACEMENT_OPTIONS[FRAME_KINDS[kind_idx]]:
            grow(kind_idx + 1, chosen + option)

    grow(0, [])
    plans.sort(key=lambda p: (len(p), p))
    return plans


def search_minimum_plan(scenario: Mapping, queries: list[dict],
                        max_candidates: int = 18) -> dict:
    """Find the minimum-cost feasible write plan.

    Structural plans are considered in (action count, lexicographic action-ID
    sequence) order, so the first feasible hit is simultaneously the cheapest
    plan and, on cost ties, the one with the smallest ID sequence. Visited
    sequences are deduplicated before evaluation.
    """
    catalogue = CATALOGUE[:max_candidates]
    catalogue_ids = {a["id"] for a in catalogue}
    crash_points = enumerate_crash_points(list(scenario["domains"]))

    # Every durable frame kind needs >=2 distinct domains to survive any
    # single-domain death. This structural pre-filter is O(1) per plan and
    # removes the vast majority before the expensive crash enumeration.
    durable_frames = ("PROPOSAL", "APPROVAL", "COMMIT", "RCPT")

    def structurally_sound(plan: list[str]) -> bool:
        if "W15_BROADCAST" not in plan:
            return False
        plan_set = set(plan)
        for frame_name in durable_frames:
            placements = [
                action["id"] for action in CATALOGUE
                if action["id"] in plan_set
                and action["frame"] == frame_name
                and action["mirror_role"] in (0, 1, "spare")]
            if len(placements) < 2:
                return False
        return True

    seen_sequences: set[tuple[str, ...]] = set()
    evaluated = 0
    best: PlanResult | None = None

    for plan in _candidate_plans():
        if any(a not in catalogue_ids for a in plan):
            continue
        if not structurally_sound(plan):
            continue
        key = tuple(plan)
        if key in seen_sequences:
            continue
        seen_sequences.add(key)
        evaluated += 1
        result = _run_plan(scenario, plan, queries, crash_points)
        if result.feasible:
            best = result
            break

    menu = []
    for variant in MENU_VARIANTS:
        pr = _run_plan(scenario, variant["actions"], queries, crash_points)
        menu.append({
            "name": variant["name"], "actions": variant["actions"],
            "note": variant["note"], "feasible": pr.feasible,
            "sector_writes": pr.cost, "bytes_written": pr.bytes_written,
            "failures": pr.failures[:5],
        })

    return {
        "catalogue_size": len(catalogue),
        "max_candidates": max_candidates,
        "sequences_evaluated": evaluated,
        "sequences_deduplicated": True,
        "crash_points_per_plan": len(crash_points),
        "minimum_plan": None if best is None else {
            "actions": best.plan, "sector_writes": best.cost,
            "bytes_written": best.bytes_written,
            "action_count": best.action_count,
        },
        "menu": menu,
    }


def _ordered_subsets(ids: list[str]) -> list[list[str]]:
    """All subsets sorted by (size, lexicographic sequence)."""
    out: list[list[str]] = []

    def grow(start: int, current: list[str]) -> None:
        out.append(list(current))
        for i in range(start, len(ids)):
            current.append(ids[i])
            grow(i + 1, current)
            current.pop()

    grow(0, [])
    out.sort(key=lambda s: (len(s), s))
    return out


# Avoid a circular import at module import time.
from . import policy  # noqa: E402
