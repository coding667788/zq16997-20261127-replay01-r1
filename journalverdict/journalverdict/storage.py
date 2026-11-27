"""Synthetic sector storage: JSON manifests plus raw sector binaries.

A *bundle* is one directory holding::

    manifest.json   - topology, keys, mirrors, receipts, queries
    j1_<domain>.bin - concatenated fixed-size sectors (J1 mirror)
    j2_<domain>.bin - concatenated fixed-size sectors (J2 mirror)

Faults (dead domain, truncated tail, flipped CRC) are declared in the
manifest and applied when loading, so the same bundle can be re-verified
independently.
"""
from __future__ import annotations

import json
import os
from typing import Mapping

from . import frames
from .topology import DomainImage


def write_bundle(directory: str, scenario: Mapping,
                 images: Mapping[str, DomainImage]) -> None:
    os.makedirs(directory, exist_ok=True)
    manifest = {k: v for k, v in scenario.items()
                if k not in ("baseline", "transactions")}
    manifest["faults"] = scenario.get("faults", [])
    with open(os.path.join(directory, "manifest.json"), "w",
              encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
    for name, image in images.items():
        for journal, sectors in ((frames.J1, image.j1),
                                 (frames.J2, image.j2)):
            path = os.path.join(
                directory, f"j{journal}_{name}.bin")
            with open(path, "wb") as fh:
                fh.write(b"".join(sectors))


def load_bundle(directory: str) -> dict:
    with open(os.path.join(directory, "manifest.json"), "r",
              encoding="utf-8") as fh:
        manifest = json.load(fh)
    frame_size = int(manifest.get("frame_size", frames.DEFAULT_FRAME_SIZE))
    images: dict[str, DomainImage] = {}
    for name in manifest["domains"]:
        image = DomainImage(name=name, frame_size=frame_size)
        for journal in (frames.J1, frames.J2):
            path = os.path.join(directory, f"j{journal}_{name}.bin")
            if not os.path.exists(path):
                continue
            with open(path, "rb") as fh:
                blob = fh.read()
            sectors = [blob[i:i + frame_size]
                       for i in range(0, len(blob), frame_size)]
            target = image.j1 if journal == frames.J1 else image.j2
            target.extend(sectors)
        images[name] = image

    for fault in manifest.get("faults", []):
        kind = fault["type"]
        if kind == "DEAD_DOMAIN":
            images[fault["domain"]].dead = True
        elif kind == "TRUNCATE_TAIL":
            image = images[fault["domain"]]
            sectors = image.j1 if fault["journal"] == frames.J1 \
                else image.j2
            if sectors:
                # Physically shorter final sector (power-loss tail cut).
                last = sectors.pop()
                sectors.append(last[:max(1, len(last) // 2)])
        elif kind == "FLIP_CRC":
            image = images[fault["domain"]]
            sectors = image.j1 if fault["journal"] == frames.J1 \
                else image.j2
            if sectors:
                # Flip the final byte of the frame's real CRC, not a
                # trailing zero-padding byte.
                try:
                    parsed = frames.parse_sector(sectors[-1], frame_size)
                    pos = len(parsed.raw) - 1
                except frames.FrameError:
                    pos = frame_size - frames.CRC_SIZE
                arr = bytearray(sectors[-1])
                arr[pos] ^= 0xFF
                sectors[-1] = bytes(arr)
    return {"manifest": manifest, "images": images}
