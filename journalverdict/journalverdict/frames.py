"""Sealed log frames and synthetic signature records.

Binary frame layout (one frame per sector, zero padded)::

    magic(4)=b'JVRD' | ver(1) | ftype(1) | journal(1) | seq(8 BE)
    | plen(2 BE) | payload(plen, canonical JSON)
    | sig(32, HMAC-SHA256 synthetic signature)
    | crc(32-bit CRC over everything preceding it)

A damaged frame is *identified*, never repaired: callers receive a
:class:`FrameError` with a precise reason (truncation, bad CRC, unknown
synthetic key, journal/type mismatch, malformed payload).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import zlib
from dataclasses import dataclass
from typing import Mapping

from . import canonical

MAGIC = b"JVRD"
VERSION = 1
HEADER = struct.Struct(">4sBBBBHQ")  # magic, ver, ftype, journal, rsv, seq, plen
HEADER_SIZE = HEADER.size  # 17
SIG_SIZE = 32
CRC_SIZE = 4
OVERHEAD = HEADER_SIZE + SIG_SIZE + CRC_SIZE
DEFAULT_FRAME_SIZE = 512

# Frame types
BOOT = "BOOT"
PROPOSAL = "PROPOSAL"
APPROVAL = "APPROVAL"
TOKEN_ISSUE = "TOKEN_ISSUE"
COMMIT = "COMMIT"
RCPT = "RCPT"

# Logical journals
J1 = 1  # proposals, synthetic approvals, token issuance
J2 = 2  # genesis boot, commits, local receipts

J1_TYPES = frozenset({PROPOSAL, APPROVAL, TOKEN_ISSUE})
J2_TYPES = frozenset({BOOT, COMMIT, RCPT})

# Decode error reasons (part of the machine-readable diagnosis)
E_TRUNCATED = "TRUNCATED"
E_BAD_CRC = "BAD_CRC"
E_BAD_MAGIC = "BAD_MAGIC"
E_BAD_FORMAT = "BAD_FORMAT"
E_BAD_SIG = "BAD_SIG"
E_BAD_JOURNAL = "BAD_JOURNAL"
E_UNKNOWN_KEY = "UNKNOWN_KEY"


class FrameError(ValueError):
    """Raised when a sector cannot be decoded into a sealed frame."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Frame:
    ftype: str
    journal: int
    seq: int
    payload: dict
    raw: bytes

    @property
    def digest(self) -> str:
        return canonical.digest(self.payload)

    @property
    def fid(self) -> str:
        return f"{self.journal}:{self.seq}:{canonical.short(self.digest)}"


def synthetic_sign(key: bytes, payload: Mapping) -> bytes:
    """HMAC-SHA256 over the canonical payload (the synthetic seal)."""
    return hmac.new(key, canonical.dumps(payload), hashlib.sha256).digest()


def _sealing_key(ftype: str, payload: Mapping, device_key: bytes,
                 approver_keys: Mapping[str, bytes]) -> bytes:
    if ftype == APPROVAL:
        approver = payload.get("approver")
        key = approver_keys.get(approver)
        if key is None:
            raise FrameError(E_UNKNOWN_KEY, f"approver={approver!r}")
        return key
    return device_key


def build_frame(ftype: str, journal: int, seq: int, payload: Mapping,
                device_key: bytes, approver_keys: Mapping[str, bytes] | None = None,
                frame_size: int = DEFAULT_FRAME_SIZE) -> bytes:
    """Serialize, seal and pad one frame to exactly *frame_size* bytes."""
    approver_keys = approver_keys or {}
    if ftype in J1_TYPES and journal != J1:
        raise FrameError(E_BAD_JOURNAL, f"{ftype} must live in J1")
    if ftype in J2_TYPES and journal != J2:
        raise FrameError(E_BAD_JOURNAL, f"{ftype} must live in J2")
    body = canonical.dumps(payload)
    if len(body) > frame_size - OVERHEAD:
        raise FrameError(E_BAD_FORMAT, "payload larger than one sector")
    key = _sealing_key(ftype, payload, device_key, approver_keys)
    sig = synthetic_sign(key, payload)
    head = HEADER.pack(MAGIC, VERSION, ftype_to_code(ftype), journal, 0, seq,
                       len(body))
    pre_crc = head + body + sig
    crc = zlib.crc32(pre_crc) & 0xFFFFFFFF
    raw = pre_crc + struct.pack(">I", crc)
    if len(raw) > frame_size:
        raise FrameError(E_BAD_FORMAT, "frame larger than sector")
    return raw + b"\x00" * (frame_size - len(raw))


def ftype_to_code(ftype: str) -> int:
    table = {BOOT: 1, PROPOSAL: 2, APPROVAL: 3, TOKEN_ISSUE: 4,
             COMMIT: 5, RCPT: 6}
    if ftype not in table:
        raise FrameError(E_BAD_FORMAT, f"unknown ftype {ftype!r}")
    return table[ftype]


def code_to_ftype(code: int) -> str:
    table = {1: BOOT, 2: PROPOSAL, 3: APPROVAL, 4: TOKEN_ISSUE,
             5: COMMIT, 6: RCPT}
    if code not in table:
        raise FrameError(E_BAD_FORMAT, f"unknown ftype code {code}")
    return table[code]


def parse_sector(sector: bytes, frame_size: int = DEFAULT_FRAME_SIZE) -> Frame:
    """Decode one sector. Raises :class:`FrameError` on any defect.

    An all-zero sector is reported as ``BAD_FORMAT/EMPTY`` so the prefix
    walker can distinguish end-of-log from corruption. A sector shorter than
    *frame_size* is a physical tail truncation and is identified, never
    silently zero-filled back into a parseable frame.
    """
    if not sector or sector == b"\x00" * len(sector):
        raise FrameError(E_BAD_FORMAT, "EMPTY")
    # A sector too short to even hold a header is a physical truncation.
    if len(sector) < HEADER_SIZE:
        raise FrameError(E_TRUNCATED,
                         f"{len(sector)}/{frame_size} bytes present")
    try:
        magic, ver, fcode, journal, _rsv, seq, plen = HEADER.unpack(
            sector[:HEADER_SIZE])
    except struct.error as exc:
        raise FrameError(E_BAD_FORMAT, str(exc)) from exc
    if magic != MAGIC:
        raise FrameError(E_BAD_MAGIC, repr(magic))
    if ver != VERSION:
        raise FrameError(E_BAD_FORMAT, f"version={ver}")
    if len(sector) < frame_size:
        raise FrameError(E_TRUNCATED,
                         f"{len(sector)}/{frame_size} bytes present")
    end = HEADER_SIZE + plen
    needed = end + SIG_SIZE + CRC_SIZE
    if needed > frame_size:
        raise FrameError(E_TRUNCATED, f"declared plen={plen} overflows sector")
    body = sector[HEADER_SIZE:end]
    sig = sector[end:end + SIG_SIZE]
    (stored_crc,) = struct.unpack(
        ">I", sector[end + SIG_SIZE:end + SIG_SIZE + CRC_SIZE])
    actual_crc = zlib.crc32(sector[:end + SIG_SIZE]) & 0xFFFFFFFF
    if stored_crc != actual_crc:
        raise FrameError(E_BAD_CRC, f"seq={seq}")
    try:
        ftype = code_to_ftype(fcode)
        payload = json.loads(body.decode("utf-8"))
    except (FrameError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FrameError(E_BAD_FORMAT, str(exc)) from exc
    if not isinstance(payload, dict):
        raise FrameError(E_BAD_FORMAT, "payload is not an object")
    return Frame(ftype=ftype, journal=journal, seq=seq, payload=payload,
                 raw=sector[:end + SIG_SIZE + CRC_SIZE])


def verify_frame(frame: Frame, device_key: bytes,
                 approver_keys: Mapping[str, bytes]) -> None:
    """Verify the synthetic seal. Raises FrameError on failure."""
    expected_journal = J1 if frame.ftype in J1_TYPES else J2
    if frame.journal != expected_journal:
        raise FrameError(E_BAD_JOURNAL,
                         f"{frame.ftype} found in J{frame.journal}")
    try:
        key = _sealing_key(frame.ftype, frame.payload, device_key,
                           approver_keys)
    except FrameError:
        raise
    want = synthetic_sign(key, frame.payload)
    if not hmac.compare_digest(want, frame.raw[
            len(frame.raw) - SIG_SIZE - CRC_SIZE:
            len(frame.raw) - CRC_SIZE]):
        raise FrameError(E_BAD_SIG, f"frame {frame.fid}")
