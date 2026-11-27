"""Online commit simulation with crash-point injection.

The engine replays a scenario against in-memory physical domains and models
the three declared power-loss phenomena:

* a *partial frame* write (sector present but truncated or with a bad CRC),
* a *duplicate durable commit* (the same sealed frame written twice),
* a local receipt emitted *before* the broadcast is lost (the receipt stays
  a fact the recovery must explain; remote observers may never see it).

A crash point selects one declared single physical-domain fault (or no
fault), one partial-write phase and an optional pre-broadcast power loss.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Mapping

from . import canonical
from . import frames
from . import policy
from .recover import Recoverer
from .topology import DomainImage


@dataclass
class WriteOutcome:
    action_id: str
    domain: str
    journal: int
    digest: str
    bytes_written: int
    duplicated: bool = False
    partial: bool = False


class PartialWrite(Exception):
    """Raised when power fails while a frame is being sealed."""

    def __init__(self, action_id: str, mode: str | None):
        super().__init__(f"partial write at {action_id} ({mode})")
        self.action_id = action_id
        self.mode = mode


class Engine:
    def __init__(self, scenario: Mapping):
        self.scenario = scenario
        self.frame_size = int(scenario.get("frame_size",
                                           frames.DEFAULT_FRAME_SIZE))
        self.device_key = scenario["device_key"].encode("utf-8")
        self.approver_keys = {
            k: v.encode("utf-8")
            for k, v in scenario["approver_keys"].items()}
        self.domain_names = list(scenario["domains"])
        self.mirrors = {int(k): list(v) for k, v in
                        scenario["mirrors"].items()}
        self.images: dict[str, DomainImage] = {
            name: DomainImage(name=name, frame_size=self.frame_size)
            for name in self.domain_names}
        self.seq = {frames.J1: 0, frames.J2: 0}
        self.emitted_receipts: list[dict] = []
        self.broadcast_receipts: list[dict] = []
        self.crash: dict | None = None
        self.write_log: list[WriteOutcome] = []

    # ------------------------------------------------------------------ #
    def install_crash(self, crash: Mapping | None) -> None:
        self.crash = dict(crash) if crash else None

    def _crashed_domain(self) -> str | None:
        if not self.crash:
            return None
        return self.crash.get("dead_domain")

    def _partial_at(self, action_id: str) -> bool:
        return bool(self.crash) and \
            self.crash.get("partial_action") == action_id

    def _power_before_broadcast(self) -> bool:
        return bool(self.crash) and \
            self.crash.get("lose_broadcast", False)

    # ------------------------------------------------------------------ #
    def write_frame(self, action_id: str, ftype: str, journal: int,
                    payload: Mapping, domains: list[str] | None = None
                    ) -> str:
        """Durably write one sealed frame to every mirrored domain.

        A partial-write crash point makes the sector unreadable on every
        mirror and *stops the write path*: the logical sequence number does
        not advance, no later frame is written, and no receipt is emitted.
        """
        targets = domains or self.mirrors[journal]
        digest = canonical.digest(payload)
        seq = self.seq[journal]
        full = frames.build_frame(
            ftype, journal, seq, payload, self.device_key,
            self.approver_keys, frame_size=self.frame_size)
        partial = self._partial_at(action_id)
        if partial:
            damaged = self._damage(full,
                                   self.crash.get("partial_mode", "TRUNCATE"))
            for name in targets:
                self.images[name].append(journal, damaged)
                self.write_log.append(WriteOutcome(
                    action_id=action_id, domain=name, journal=journal,
                    digest=digest, bytes_written=len(damaged),
                    partial=True))
            # Power fails mid-write: nothing after this frame happens.
            raise PartialWrite(action_id, self.crash.get("partial_mode"))
        for name in targets:
            if name == self._crashed_domain():
                continue  # declared single-domain fault: whole domain dead
            self.images[name].append(journal, full)
            self.write_log.append(WriteOutcome(
                action_id=action_id, domain=name, journal=journal,
                digest=digest, bytes_written=len(full)))
        self.seq[journal] += 1
        return digest

    def duplicate_last(self, action_id: str, journal: int,
                       domains: list[str] | None = None) -> None:
        """Model a duplicate durable frame after a retry."""
        targets = domains or self.mirrors[journal]
        image_refs = [self.images[n] for n in targets
                      if n != self._crashed_domain() and
                      (self.images[n].j1 if journal == frames.J1
                       else self.images[n].j2)]
        for image in image_refs:
            sectors = image.j1 if journal == frames.J1 else image.j2
            raw = sectors[-1]
            sectors.append(raw)
            self.write_log.append(WriteOutcome(
                action_id=action_id, domain=image.name, journal=journal,
                digest="(duplicate)", bytes_written=len(raw),
                duplicated=True))

    def _damage(self, raw: bytes, mode: str) -> bytes:
        if mode == "CRC":
            arr = bytearray(raw)
            arr[-1] ^= 0xFF  # flip a CRC byte
            return bytes(arr)
        # TRUNCATE: a physically shorter sector (tail cut at power loss).
        return raw[:max(1, len(raw) // 2)]

    # ------------------------------------------------------------------ #
    def build_baseline(self) -> dict:
        """Materialize BOOT/initial worlds from the scenario."""
        baseline = self.scenario.get("baseline", [])
        frame_index = {}
        for item in baseline:
            kind = item["ftype"]
            if kind == frames.BOOT:
                d = self.write_frame("A0_BOOT", frames.BOOT, frames.J2,
                                     item["payload"])
            elif kind == frames.TOKEN_ISSUE:
                d = self.write_frame("A0_TOKEN", frames.TOKEN_ISSUE,
                                     frames.J1, item["payload"])
            else:
                raise ValueError(f"unsupported baseline frame {kind}")
            frame_index[item.get("id") or kind] = d
        return frame_index

    # ------------------------------------------------------------------ #
    def run_transaction(self, txn: Mapping) -> dict:
        """Execute one staged transaction up to the injected crash point."""
        oid = txn["object_id"]
        boot = self._find_boot(oid)
        state = policy.boot_state(boot.payload)
        state = self._state_at_tip(oid, state)

        proposal = policy.proposal_payload(
            oid, state.gen, state.lock, txn["operation"],
            txn.get("params", {}), txn["required_roles"], state.tip)
        p_digest = self.write_frame(
            "A1_PROPOSAL", frames.PROPOSAL, frames.J1, proposal)
        # Commits/approvals reference the proposal's embedded stable digest.
        p_ref = proposal["digest"]

        for i, approver in enumerate(txn["approvers"]):
            ap = policy.approval_payload(
                p_ref, oid, state.gen, approver)
            self.write_frame(
                f"A2_APPROVAL_{i}", frames.APPROVAL, frames.J1, ap)

        # Nothing commits before the durable COMMIT frame below.
        effect = policy.effect_of(txn["operation"], txn.get("params", {}),
                                  state)
        commit_payload = {
            "object_id": oid,
            # The commit addresses the same (current) generation as the
            # proposal; the successor generation appears inside effect.
            "gen": state.gen,
            "proposal_digest": p_ref,
            "pred_tip": state.tip,
            "operation": txn["operation"],
            "effect": self._jsonable(effect),
        }
        commit_digest = self.write_frame(
            "A3_COMMIT", frames.COMMIT, frames.J2, commit_payload)

        if self.crash and self.crash.get("duplicate_commit", False):
            self.duplicate_last("A4_DUP_COMMIT", frames.J2)

        receipt = {
            "receipt_id": txn["receipt_id"],
            "object_id": oid,
            "gen": state.gen + 1,
            "commit_digest": commit_digest,
            "operation": txn["operation"],
        }
        # The local receipt is emitted before the broadcast.
        self.emitted_receipts.append(receipt)
        rcpt_digest = self.write_frame(
            "A5_RECEIPT", frames.RCPT, frames.J2, receipt)

        if self._power_before_broadcast():
            # Power lost after local receipt, before broadcast: the receipt
            # remains a mandatory fact; remote observers never get it.
            return {"committed": True, "broadcast": False,
                    "commit_digest": commit_digest,
                    "receipt_digest": rcpt_digest}

        self.broadcast_receipts.append(receipt)
        return {"committed": True, "broadcast": True,
                "commit_digest": commit_digest,
                "receipt_digest": rcpt_digest}

    # ------------------------------------------------------------------ #
    def restart_and_recover(self, queries: list[dict]) -> dict:
        """Simulate reboot: dead domains stay dead, then run the checker."""
        images = {name: copy.deepcopy(img)
                  for name, img in self.images.items()}
        dead = self._crashed_domain()
        if dead is not None:
            images[dead].dead = True
        facts = [r for r in self.emitted_receipts]
        recoverer = Recoverer(
            images, self.mirrors, self.device_key, self.approver_keys,
            receipts=facts)
        verdict = recoverer.run(queries)
        return {"verdict": verdict,
                "dead_domain": dead,
                "emitted_receipts": facts,
                "broadcast_receipts": list(self.broadcast_receipts),
                "write_log": [w.__dict__ for w in self.write_log]}

    # ------------------------------------------------------------------ #
    def _find_boot(self, object_id: str) -> frames.Frame:
        for frame in self._all_j2():
            if frame.ftype == frames.BOOT and \
                    frame.payload["object_id"] == object_id:
                return frame
        raise KeyError(f"no BOOT for {object_id}")

    def _all_j2(self) -> list[frames.Frame]:
        out: dict[str, frames.Frame] = {}
        for name in self.mirrors[frames.J2]:
            img = self.images.get(name)
            if img is None or img.dead:
                continue
            for sector in img.j2:
                try:
                    fr = frames.parse_sector(sector, self.frame_size)
                    out.setdefault(fr.digest, fr)
                except frames.FrameError:
                    continue
        return list(out.values())

    def _state_at_tip(self, object_id: str,
                      state: policy.ObjectState) -> policy.ObjectState:
        commits = [f for f in self._all_j2()
                   if f.ftype == frames.COMMIT
                   and f.payload["object_id"] == object_id]
        commits.sort(key=lambda f: f.payload["gen"])
        for fr in commits:
            state = policy.apply_effect(
                state, fr.payload["effect"], fr.digest)
        return state

    @staticmethod
    def _jsonable(effect: Mapping) -> dict:
        out = {}
        for k, v in effect.items():
            if isinstance(v, frozenset):
                out[k] = sorted(v)
            elif isinstance(v, dict):
                out[k] = {kk: sorted(vv) for kk, vv in v.items()}
            else:
                out[k] = v
        return out
