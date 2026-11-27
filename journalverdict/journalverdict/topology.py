"""Physical domains, mirrors and prefix reconstruction.

A *domain* is one physical failure unit (a flash die, a partition, ...).
Each logical journal is mirrored on several domains. A domain can be
*dead*: all its sectors are unreadable together. A surviving domain may
still carry a tail-truncated or CRC-bad sector; such a defect ends the
reconstructable prefix at that point and is reported, never repaired.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from . import frames


@dataclass
class DomainImage:
    """Sector arrays for both journals on one physical domain."""
    name: str
    j1: list[bytes] = field(default_factory=list)
    j2: list[bytes] = field(default_factory=list)
    dead: bool = False
    frame_size: int = frames.DEFAULT_FRAME_SIZE

    def append(self, journal: int, raw: bytes) -> None:
        (self.j1 if journal == frames.J1 else self.j2).append(raw)


@dataclass
class Prefix:
    journal: int
    domain: str
    frames: list           # list[frames.Frame]
    diagnostics: list      # list[dict]

    @property
    def key(self) -> tuple:
        return (self.journal, tuple(f.digest for f in self.frames))


def reconstruct_prefix(domain: DomainImage, journal: int,
                       device_key: bytes,
                       approver_keys: Mapping[str, bytes]) -> Prefix:
    """Walk sectors in order until the first unreadable frame.

    Truncation / bad CRC / bad seal all stop the prefix. Subsequent good
    sectors are not consumed: the log is append-only, so nothing may follow
    a hole.
    """
    sectors = domain.j1 if journal == frames.J1 else domain.j2
    out: list = []
    diagnostics: list[dict] = []
    if domain.dead:
        diagnostics.append({"reason": "DOMAIN_DEAD", "domain": domain.name,
                            "journal": journal})
        return Prefix(journal, domain.name, out, diagnostics)
    for idx, sector in enumerate(sectors):
        try:
            frame = frames.parse_sector(sector, domain.frame_size)
        except frames.FrameError as exc:
            if exc.reason == frames.E_BAD_FORMAT and exc.detail == "EMPTY":
                break  # clean end of log
            diagnostics.append({
                "reason": exc.reason, "detail": exc.detail,
                "domain": domain.name, "journal": journal,
                "sector_index": idx,
            })
            break
        try:
            frames.verify_frame(frame, device_key, approver_keys)
        except frames.FrameError as exc:
            diagnostics.append({
                "reason": exc.reason, "detail": exc.detail,
                "domain": domain.name, "journal": journal,
                "sector_index": idx,
            })
            break
        if frame.seq != idx:
            diagnostics.append({
                "reason": "SEQ_GAP", "domain": domain.name,
                "journal": journal, "sector_index": idx,
                "expected": idx, "observed": frame.seq,
            })
            break
        out.append(frame)
    return Prefix(journal, domain.name, out, diagnostics)


def collect_observed_frames(images: Mapping[str, DomainImage],
                            mirrors: Mapping[int, list[str]],
                            device_key: bytes,
                            approver_keys: Mapping[str, bytes]
                            ) -> dict:
    """Reconstruct every mirror prefix and merge them into frame sets.

    Returns a dict with:
      ``prefixes_raw``    - one entry per mirror (before dedup)
      ``prefixes_unique`` - distinct prefixes by exact digest sequence
      ``frames_j1/j2``    - frames.Frame keyed by payload digest
      ``diagnostics``     - all per-prefix diagnoses
    """
    raw_prefixes: list[Prefix] = []
    diagnostics: list[dict] = []
    for journal, domain_names in mirrors.items():
        for name in domain_names:
            image = images.get(name)
            if image is None:
                diagnostics.append({"reason": "DOMAIN_MISSING",
                                    "domain": name, "journal": journal})
                continue
            prefix = reconstruct_prefix(image, journal, device_key,
                                        approver_keys)
            raw_prefixes.append(prefix)
            diagnostics.extend(prefix.diagnostics)

    # Deduplicate identical mirror prefixes (same journal, same frame chain).
    unique: dict[tuple, Prefix] = {}
    for prefix in raw_prefixes:
        unique.setdefault(prefix.key, prefix)

    frame_sets: dict[int, dict[str, object]] = {frames.J1: {}, frames.J2: {}}
    for prefix in unique.values():
        for frame in prefix.frames:
            frame_sets[frame.journal].setdefault(frame.digest, frame)

    return {
        "prefixes_raw": raw_prefixes,
        "prefixes_unique": list(unique.values()),
        "frames_j1": frame_sets[frames.J1],
        "frames_j2": frame_sets[frames.J2],
        "diagnostics": diagnostics,
    }
