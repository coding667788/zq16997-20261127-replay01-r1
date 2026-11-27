"""Deterministic canonical JSON encoding.

All payloads, proposals and state summaries are hashed after being encoded
with :func:`dumps`, so two semantically equal structures always produce the
same digest regardless of key insertion order.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any


def dumps(obj: Any) -> bytes:
    """Canonical UTF-8 JSON bytes: sorted keys, compact separators."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def digest(obj: Any) -> str:
    """SHA-256 hex digest of the canonical encoding of *obj*."""
    return hashlib.sha256(dumps(obj)).hexdigest()


def short(d: str, n: int = 12) -> str:
    """Truncate a hex digest for human-facing output."""
    return d[:n]
