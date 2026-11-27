import unittest

import _path  # noqa: F401
from journalverdict import canonical, frames
from scenarios import DEVICE_KEY, APPROVER_KEYS


class FrameTests(unittest.TestCase):
    def setUp(self):
        self.device_key = DEVICE_KEY.encode()
        self.keys = {k: v.encode() for k, v in APPROVER_KEYS.items()}
        self.payload = {"object_id": "o1", "gen": 0, "v": [1, 2, 3]}

    def test_roundtrip(self):
        raw = frames.build_frame(frames.PROPOSAL, frames.J1, 0,
                                 self.payload, self.device_key, self.keys)
        self.assertEqual(len(raw), frames.DEFAULT_FRAME_SIZE)
        frame = frames.parse_sector(raw)
        self.assertEqual(frame.ftype, frames.PROPOSAL)
        self.assertEqual(frame.payload, self.payload)
        frames.verify_frame(frame, self.device_key, self.keys)

    def test_digest_stable_and_order_independent(self):
        a = {"a": 1, "b": [2, 3]}
        b = {"b": [2, 3], "a": 1}
        self.assertEqual(canonical.digest(a), canonical.digest(b))

    def test_truncation_detected_not_repaired(self):
        raw = frames.build_frame(frames.BOOT, frames.J2, 1, self.payload,
                                 self.device_key, self.keys)
        # Physical tail truncation: the sector is genuinely shorter.
        cut = len(raw) // 2
        with self.assertRaises(frames.FrameError) as ctx:
            frames.parse_sector(raw[:cut])
        self.assertEqual(ctx.exception.reason, frames.E_TRUNCATED)

    def test_bad_crc_detected(self):
        raw_full = frames.build_frame(
            frames.COMMIT, frames.J2, 2, self.payload,
            self.device_key, self.keys)
        frame = frames.parse_sector(raw_full)
        raw = bytearray(raw_full)
        # Flip the last byte of the actual CRC (end of unpadded content),
        # not a trailing zero-padding byte.
        raw[len(frame.raw) - 1] ^= 0x01
        with self.assertRaises(frames.FrameError) as ctx:
            frames.parse_sector(bytes(raw))
        self.assertEqual(ctx.exception.reason, frames.E_BAD_CRC)

    def test_bad_magic_and_empty(self):
        with self.assertRaises(frames.FrameError) as ctx:
            frames.parse_sector(b"XXXX" + b"\x00" * 252)
        self.assertEqual(ctx.exception.reason, frames.E_BAD_MAGIC)
        with self.assertRaises(frames.FrameError) as ctx:
            frames.parse_sector(b"\x00" * 256)
        self.assertEqual(ctx.exception.detail, "EMPTY")

    def test_synthetic_approval_needs_approver_key(self):
        payload = {"proposal_digest": "x", "object_id": "o1", "gen": 0,
                   "approver": "alice"}
        raw = frames.build_frame(frames.APPROVAL, frames.J1, 0, payload,
                                 self.device_key, self.keys)
        frame = frames.parse_sector(raw)
        frames.verify_frame(frame, self.device_key, self.keys)
        with self.assertRaises(frames.FrameError) as ctx:
            frames.verify_frame(frame, self.device_key, {})
        self.assertEqual(ctx.exception.reason, frames.E_UNKNOWN_KEY)

    def test_tampered_signature_rejected(self):
        payload = {"proposal_digest": "x", "object_id": "o1", "gen": 0,
                   "approver": "alice"}
        raw = bytearray(frames.build_frame(
            frames.APPROVAL, frames.J1, 0, payload,
            self.device_key, self.keys))
        raw[20] ^= 0xFF  # payload byte; CRC then fails first
        with self.assertRaises(frames.FrameError):
            frames.parse_sector(bytes(raw))

    def test_journal_type_mismatch_rejected(self):
        with self.assertRaises(frames.FrameError) as ctx:
            frames.build_frame(frames.COMMIT, frames.J1, 0, self.payload,
                               self.device_key, self.keys)
        self.assertEqual(ctx.exception.reason, frames.E_BAD_JOURNAL)


if __name__ == "__main__":
    unittest.main()
