#!/usr/bin/env python3
"""End-to-end data-fidelity and crash-recovery tests for mwal.

This module deliberately reuses ``test_mwal`` for compiler discovery, library
loading, ctypes bindings, scratch directories, and cleanup.  It adds a small
application-level record format and a deterministic state machine so that a
replayed WAL can be compared byte-for-byte with a pure-Python reference state.

Typical use::

    python test_mwal_recovery.py -v
    python test_mwal_recovery.py --compiler clang
    MWAL_CC=clang python test_mwal_recovery.py -k Fuzz

The tests never modify ``mwal.c``/``mwal.h``.
"""

import argparse
import atexit
import base64
import ctypes
import json
import os
import random
import struct
import sys
import unittest
import zlib

import test_mwal as harness


# ---------------------------------------------------------------------------
# Application-level record format and reference state machine
# ---------------------------------------------------------------------------

_MAGIC = b"MWALR1\x00"
_OP_SET = 1
_OP_DELETE = 2
_OP_INCREMENT = 3

_HEADER_SIZE = len(_MAGIC) + struct.calcsize("<BHIQ") + 4
_MAX_RECORD_SIZE = 1 << 20
_INT64_BYTES = 8
_INT64_SIGN = 1 << 63
_UINT64_MASK = (1 << 64) - 1


def _encode_record(op, key, value=b"", seq=0):
    """Encode one self-framing, checksummed application record."""
    key = bytes(key)
    value = bytes(value)
    if len(key) > 0xFFFF:
        raise ValueError("key too long")
    if len(value) > 0xFFFFFFFF:
        raise ValueError("value too long")
    body = (
        _MAGIC
        + struct.pack("<BHIQ", op, len(key), len(value), seq)
        + key
        + value
    )
    return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)


def _signed_add(existing, delta):
    """Add two signed 64-bit values with deterministic two's-complement wrap."""
    if len(existing) != _INT64_BYTES:
        old = 0
    else:
        old = struct.unpack("<q", existing)[0]
    result = ((old + delta + _INT64_SIGN) & _UINT64_MASK) - _INT64_SIGN
    return struct.pack("<q", result)


def _apply_operation(state, op, key, value, seq):
    """Apply one decoded operation to a mutable reference-state dictionary."""
    del seq  # Sequence numbers are metadata; they do not change the state.
    if op == _OP_SET:
        state[key] = value
    elif op == _OP_DELETE:
        state.pop(key, None)
    elif op == _OP_INCREMENT:
        if len(value) != _INT64_BYTES:
            raise ValueError("increment payload is not an int64")
        state[key] = _signed_add(state.get(key, b""), struct.unpack("<q", value)[0])
    else:
        raise ValueError("unknown operation %r" % (op,))


def _canonical_state(state):
    """Return a stable, byte-for-byte representation of the state dictionary."""
    encoded = {
        base64.b64encode(key).decode("ascii"): base64.b64encode(value).decode("ascii")
        for key, value in state.items()
    }
    return json.dumps(
        encoded, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


class FrameParser:
    """Decode a stream of application frames, rejecting torn or corrupt tails.

    The parser never raises out of a ctypes callback.  Instead it records the
    first validation error, leaves the rest of the stream unapplied, and keeps
    the state that was recovered from the valid prefix.
    """

    def __init__(self):
        self.buffer = bytearray()
        self.state = {}
        self.applied = 0
        self.bytes_seen = 0
        self.error = None
        self.torn_tail = False

    def feed(self, data):
        data = bytes(data)
        self.bytes_seen += len(data)
        if self.error is not None:
            return

        self.buffer.extend(data)
        while True:
            if len(self.buffer) < _HEADER_SIZE:
                if self.buffer:
                    self.torn_tail = True
                return

            if self.buffer[: len(_MAGIC)] != _MAGIC:
                self.error = "bad magic at byte %d" % (
                    self.bytes_seen - len(self.buffer)
                )
                return

            op, key_len, value_len, seq = struct.unpack_from(
                "<BHIQ", self.buffer, len(_MAGIC)
            )
            total = _HEADER_SIZE + key_len + value_len
            record_start = self.bytes_seen - len(self.buffer)

            if total > _MAX_RECORD_SIZE:
                self.error = "oversized frame at byte %d" % record_start
                return
            if len(self.buffer) < total:
                self.torn_tail = True
                return

            record = bytes(self.buffer[:total])
            stored_crc = struct.unpack_from("<I", record, total - 4)[0]
            actual_crc = zlib.crc32(record[:-4]) & 0xFFFFFFFF
            if stored_crc != actual_crc:
                self.error = "checksum mismatch at byte %d" % record_start
                return

            key_start = _HEADER_SIZE - 4
            key = record[key_start:key_start + key_len]
            value = record[key_start + key_len:key_start + key_len + value_len]

            try:
                _apply_operation(self.state, op, key, value, seq)
            except ValueError as exc:
                self.error = "%s at byte %d" % (exc, record_start)
                return

            del self.buffer[:total]
            self.applied += 1
            self.torn_tail = False

    def snapshot(self):
        return dict(self.state)


def _state_after(records, count=None):
    """Build a parser and return it after consuming ``records[:count]``."""
    parser = FrameParser()
    for record in records if count is None else records[:count]:
        parser.feed(record)
    return parser


def _expected_layout(payloads, max_file_size):
    """Return the exact preallocated log-file image for the payload stream."""
    image = bytearray(max_file_size)
    position = 0
    for payload in payloads:
        payload = bytes(payload)
        index = 0
        while index < len(payload):
            amount = min(len(payload) - index, max_file_size - position)
            if amount <= 0:
                raise ValueError("max_file_size must be positive")
            image[position:position + amount] = payload[index:index + amount]
            position = (position + amount) % max_file_size
            index += amount
    return bytes(image)


def _expected_offsets(total, max_file_size):
    """Return the start/end offset pair mwal should report after ``total`` bytes."""
    end = total
    start = end - max_file_size if end >= max_file_size else 0
    return start, end


# ---------------------------------------------------------------------------
# Reusable test harness
# ---------------------------------------------------------------------------


class RecoveryBase(harness.Base):
    """Scratch-directory and replay helpers shared by recovery tests."""

    def log_path(self):
        return self.p("mwal.log")

    def meta_path(self):
        return self.p("mwal.meta")

    def open_wal(self, **overrides):
        return self.open(**overrides)

    def sync_and_close(self, wal):
        self.assertIsNotNone(wal.handle, "attempted to close a consumed WAL")
        self.assert_rc(harness.LIB.mwal_sync(wal.handle), 0, "mwal_sync")
        self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0,
                       "mwal_sync_meta")
        self.assert_rc(wal.close(), 0, "mwal_close")

    def raw_log(self):
        with open(self.log_path(), "rb") as fh:
            return fh.read()

    def write_raw_log(self, data):
        with open(self.log_path(), "wb") as fh:
            fh.write(data)

    def replay_frames(self, wal, offset=0, limit=-1, parser=None):
        """Replay into a FrameParser and return (rc, presented bytes, parser)."""
        parser = parser or FrameParser()
        chunks = []

        def callback(pointer, length, _user):
            data = ctypes.string_at(pointer, length) if length else b""
            chunks.append(data)
            parser.feed(data)
            return length

        callback_obj = harness.REPLAY_FUNC(callback)
        rc = harness.LIB.mwal_replay(
            wal.handle,
            ctypes.c_size_t(offset),
            ctypes.c_int64(limit),
            callback_obj,
            None,
        )
        return rc, b"".join(chunks), parser

    def assert_recovered(self, wal, expected_state, expected_applied,
                         expected_presented_len, expect_clean, context,
                         seed=None, history=None):
        """Assert replay produced exactly the expected reference state."""
        rc, presented, parser = self.replay_frames(wal)
        problems = []
        if rc != 0:
            problems.append("mwal_replay returned %r" % (rc,))
        if len(presented) != expected_presented_len:
            problems.append(
                "callback saw %d bytes, expected %d"
                % (len(presented), expected_presented_len)
            )
        if parser.bytes_seen != expected_presented_len:
            problems.append(
                "parser saw %d bytes, expected %d"
                % (parser.bytes_seen, expected_presented_len)
            )
        if parser.applied != expected_applied:
            problems.append(
                "applied %d records, expected %d"
                % (parser.applied, expected_applied)
            )
        if expect_clean:
            if parser.error is not None:
                problems.append("unexpected validation error: %s" % parser.error)
            if parser.torn_tail:
                problems.append("unexpected torn tail")
        elif parser.error is None and not parser.torn_tail:
            problems.append("corrupt stream was accepted without an error")

        actual_state = _canonical_state(parser.state)
        wanted_state = _canonical_state(expected_state)
        if actual_state != wanted_state:
            problems.append(
                "state mismatch:\n  actual  = %r\n  expected= %r"
                % (actual_state, wanted_state)
            )

        if problems:
            detail = "%s: %s" % (context, "; ".join(problems))
            if seed is not None:
                print("\n[FUZZ MISMATCH] seed=%r context=%s" % (seed, context))
                print("operation history:")
                for entry in history or []:
                    print("  " + entry)
            self.fail(detail)


# ---------------------------------------------------------------------------
# Exact append fidelity
# ---------------------------------------------------------------------------


class TestExactAppendFidelity(RecoveryBase):
    def test_binary_structured_and_empty_payloads_are_preserved(self):
        """Every appended byte lands in order, with no padding or dropping."""
        max_size = 2048
        wal = self.open_wal(max_file_size=max_size, ring_cache_size=32)
        records = [
            _encode_record(_OP_SET, b"alpha", b"\x00\xff\x10binary", 1),
            _encode_record(_OP_INCREMENT, b"counter", struct.pack("<q", 7), 2),
            _encode_record(_OP_DELETE, b"alpha", b"", 3),
        ]
        payloads = [
            b"",
            b"A",
            b"\x00",
            b"\xff" * 17,
            records[0],
            b"\x00\xff" * 80,  # Larger than ring_cache_size.
            records[1],
            b"",
            records[2],
            bytes(range(64)),
            b"",
        ]
        stream = b"".join(payloads)
        expected_end = 0

        for index, payload in enumerate(payloads):
            self.assert_rc(wal.append(payload), 0, "append #%d" % index)
            expected_end += len(payload)
            expected_start = max(0, expected_end - max_size)
            self.assertEqual(
                wal.end, expected_end,
                "end offset after append #%d" % index,
            )
            self.assertEqual(
                wal.start, expected_start,
                "start offset after append #%d" % index,
            )

        self.assert_rc(harness.LIB.mwal_sync(wal.handle), 0, "sync")
        self.assertEqual(
            self.raw_log(), _expected_layout(payloads, max_size),
            "on-disk log image differs from the exact append stream",
        )

        rc, consumed, presented, _counts = wal.replay(0, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(presented, [stream], "replay callback chunks changed")
        self.assertEqual(consumed, stream, "replay returned reordered/dropped bytes")

        self.sync_and_close(wal)
        reopened = self.open_wal(max_file_size=max_size, ring_cache_size=32)
        rc, consumed, presented, _counts = reopened.replay(0, -1)
        self.assert_rc(rc, 0, "replay after reopen")
        self.assertEqual(consumed, stream, "reopen changed the replayed stream")
        self.assertEqual(self.raw_log(), _expected_layout(payloads, max_size))

    def test_large_payload_wraps_file_and_exceeds_ring_cache(self):
        """Raw file layout, wrap offsets, mmap replay, and ring replay agree."""
        max_size = 257
        ring_size = 16
        payloads = [
            b"L" * 600,  # Much larger than both ring_cache_size and the log.
            _encode_record(_OP_SET, b"wrapped", b"\x00\xffpayload", 9),
            b"\xaa\x55" * 40,
        ]
        stream = b"".join(payloads)

        wal = self.open_wal(
            max_file_size=max_size, ring_cache_size=ring_size
        )
        for index, payload in enumerate(payloads):
            self.assert_rc(wal.append(payload), 0, "append #%d" % index)

        expected_start, expected_end = _expected_offsets(len(stream), max_size)
        self.assertEqual((wal.start, wal.end),
                         (expected_start, expected_end),
                         "wrapped offset pair")
        self.assertEqual(
            self.raw_log(), _expected_layout(payloads, max_size),
            "wrapped on-disk image is not the exact append stream",
        )

        self.assert_rc(wal.replay(0, -1)[0], -1,
                       "replay below log_start_offset must fail")
        rc, consumed, _presented, _counts = wal.replay(wal.start, -1)
        self.assert_rc(rc, 0, "wrapped replay")
        self.assertEqual(consumed, stream[-max_size:],
                         "wrapped replay did not return the retained suffix")

        tail_offset = max(wal.start, len(stream) - ring_size)
        rc, consumed, _presented, _counts = wal.replay(tail_offset, -1)
        self.assert_rc(rc, 0, "ring-cache replay")
        self.assertEqual(consumed, stream[-ring_size:],
                         "ring cache returned the wrong tail bytes")

    def test_user_meta_is_isolated_from_log_appends(self):
        """Log writes never bleed into the separately mapped user metadata."""
        max_size = 1024
        meta_size = 128
        pattern = bytes((index * 7 + 3) & 0xFF for index in range(meta_size))
        wal = self.open_wal(
            max_file_size=max_size,
            user_meta_size=meta_size,
            ring_cache_size=0,
        )
        meta_ptr = harness.LIB.mwal_user_meta(wal.handle)
        self.assertTrue(meta_ptr, "mwal_user_meta returned NULL")
        ctypes.memmove(meta_ptr, pattern, meta_size)
        self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0, "sync meta")

        records = [
            _encode_record(_OP_SET, b"k%d" % index, b"v" * (index + 1), index)
            for index in range(12)
        ]
        stream = b"".join(records)
        for index, record in enumerate(records):
            self.assert_rc(wal.append(record), 0, "append #%d" % index)
        self.assert_rc(harness.LIB.mwal_sync(wal.handle), 0, "sync log")

        self.assertEqual(
            self.raw_log(), _expected_layout(records, max_size),
            "log image contains bytes outside the appended stream",
        )
        self.assertEqual(
            ctypes.string_at(meta_ptr, meta_size), pattern,
            "user metadata changed during log appends",
        )

        self.sync_and_close(wal)
        reopened = self.open_wal(
            max_file_size=max_size,
            user_meta_size=meta_size,
            ring_cache_size=0,
        )
        meta_ptr = harness.LIB.mwal_user_meta(reopened.handle)
        self.assertTrue(meta_ptr, "mwal_user_meta returned NULL after reopen")
        self.assertEqual(
            ctypes.string_at(meta_ptr, meta_size), pattern,
            "user metadata did not survive close/reopen",
        )
        self.assert_recovered(
            reopened, _state_after(records).state, len(records), len(stream),
            True, "user-meta recovery",
        )


# ---------------------------------------------------------------------------
# Full state recovery through replay
# ---------------------------------------------------------------------------


class TestStateRecovery(RecoveryBase):
    @staticmethod
    def _operation_records(count, seed, start_seq=0):
        rng = random.Random(seed)
        records = []
        keys = [b"acct-%02d" % index for index in range(12)]
        for index in range(count):
            key = rng.choice(keys)
            kind = rng.choice((_OP_SET, _OP_DELETE, _OP_INCREMENT))
            if kind == _OP_SET:
                value = bytes(
                    rng.randrange(256) for _ in range(rng.randrange(0, 10))
                )
            elif kind == _OP_INCREMENT:
                value = struct.pack("<q", rng.randrange(-1000, 1001))
            else:
                value = b""
            records.append(
                _encode_record(kind, key, value, start_seq + index)
            )
        return records

    def test_state_machine_survives_close_and_reopen(self):
        """Hundreds of operations reconstruct to the exact reference state."""
        max_size = 1 << 20
        records = self._operation_records(400, 0xA11CE)
        reference = _state_after(records)
        self.assertIsNone(reference.error, "reference stream failed to parse")

        wal = self.open_wal(
            max_file_size=max_size, ring_cache_size=64
        )
        for index, record in enumerate(records):
            self.assert_rc(wal.append(record), 0, "append #%d" % index)
        stream = b"".join(records)
        self.assertEqual(wal.end, len(stream))

        self.sync_and_close(wal)
        reopened = self.open_wal(
            max_file_size=max_size, ring_cache_size=64
        )
        self.assert_recovered(
            reopened, reference.state, len(records), len(stream), True,
            "close/reopen recovery",
        )

        # Clearing the replay mmap must not lose any logical bytes.
        self.assertIn(harness.LIB.mwal_clear_replay_cache(reopened.handle), (0, 1))
        self.assert_recovered(
            reopened, reference.state, len(records), len(stream), True,
            "recovery after clear_replay_cache",
        )

    def test_multi_cycle_append_recover_reset_recover(self):
        """Append/recover across two cycles, then reset and recover a new log."""
        max_size = 1 << 20
        wal = self.open_wal(max_file_size=max_size, ring_cache_size=0)

        cycle1 = self._operation_records(120, 0x1111, 0)
        reference1 = _state_after(cycle1)
        for index, record in enumerate(cycle1):
            self.assert_rc(wal.append(record), 0, "cycle1 append #%d" % index)
        stream1 = b"".join(cycle1)
        self.sync_and_close(wal)

        wal = self.open_wal(max_file_size=max_size, ring_cache_size=0)
        self.assert_recovered(
            wal, reference1.state, len(cycle1), len(stream1), True,
            "first reopen",
        )

        cycle2 = self._operation_records(130, 0x2222, 120)
        reference2 = _state_after(cycle1 + cycle2)
        for index, record in enumerate(cycle2):
            self.assert_rc(wal.append(record), 0, "cycle2 append #%d" % index)
        stream2 = stream1 + b"".join(cycle2)
        self.sync_and_close(wal)

        wal = self.open_wal(max_file_size=max_size, ring_cache_size=0)
        self.assert_recovered(
            wal, reference2.state, len(cycle1) + len(cycle2), len(stream2),
            True, "second reopen",
        )

        # Reset is a checkpoint: old records are logically discarded even
        # though their bytes may remain in the preallocated log file.
        self.assert_rc(harness.LIB.mwal_reset(wal.handle, 0, 0), 0, "reset")
        self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0,
                       "sync reset metadata")
        self.assertEqual((wal.start, wal.end), (0, 0), "offsets after reset")
        self.sync_and_close(wal)

        wal = self.open_wal(max_file_size=max_size, ring_cache_size=0)
        self.assert_recovered(wal, {}, 0, 0, True, "empty replay after reset")

        cycle3 = self._operation_records(90, 0x3333, 250)
        reference3 = _state_after(cycle3)
        for index, record in enumerate(cycle3):
            self.assert_rc(wal.append(record), 0, "cycle3 append #%d" % index)
        stream3 = b"".join(cycle3)
        self.sync_and_close(wal)

        wal = self.open_wal(max_file_size=max_size, ring_cache_size=0)
        self.assert_recovered(
            wal, reference3.state, len(cycle3), len(stream3), True,
            "recovery after reset and append",
        )


# ---------------------------------------------------------------------------
# Crash, torn-write, and corruption handling
# ---------------------------------------------------------------------------


class TestCrashRecovery(RecoveryBase):
    def _valid_log(self, count=4):
        records = [
            _encode_record(
                _OP_SET,
                b"crash-%d" % index,
                bytes((index * 13 + offset) & 0xFF for offset in range(24)),
                index,
            )
            for index in range(count)
        ]
        wal = self.open_wal(
            max_file_size=2048, ring_cache_size=0
        )
        for index, record in enumerate(records):
            self.assert_rc(wal.append(record), 0, "append #%d" % index)
        stream = b"".join(records)
        self.sync_and_close(wal)
        raw = self.raw_log()
        boundaries = [0]
        for record in records:
            boundaries.append(boundaries[-1] + len(record))
        return records, boundaries, raw

    def test_torn_tail_cuts_stop_at_last_valid_record(self):
        """One-byte, half-header, and half-payload tears never apply garbage."""
        records, boundaries, raw = self._valid_log()
        states = [_state_after(records, index).state
                  for index in range(len(records) + 1)]
        last_start = boundaries[-2]
        last_end = boundaries[-1]
        cuts = {
            "one byte short": last_end - 1,
            "half a header": last_start + 3,
            "half a payload": last_start + _HEADER_SIZE + 2,
        }

        for label, keep in cuts.items():
            with self.subTest(label=label):
                self.write_raw_log(raw)
                with open(self.log_path(), "r+b") as fh:
                    fh.truncate(keep)
                wal = self.open_wal(
                    max_file_size=2048, ring_cache_size=0
                )
                self.assert_recovered(
                    wal, states[-2], len(records) - 1, last_end, False,
                    "torn tail: " + label,
                )
                self.sync_and_close(wal)

    def test_trailing_zero_fill_is_rejected(self):
        """Zero-filled tail bytes are not mistaken for a valid record."""
        records, boundaries, raw = self._valid_log(count=5)
        states = [_state_after(records, index).state
                  for index in range(len(records) + 1)]
        last_start = boundaries[-2]
        zero_from = last_start + _HEADER_SIZE + 3
        mutated = bytearray(raw)
        mutated[zero_from:boundaries[-1]] = b"\x00" * (
            boundaries[-1] - zero_from
        )
        self.write_raw_log(mutated)

        wal = self.open_wal(max_file_size=2048, ring_cache_size=0)
        self.assert_recovered(
            wal, states[-2], len(records) - 1, boundaries[-1], False,
            "trailing zero-fill",
        )
        self.sync_and_close(wal)

    def test_payload_and_header_bit_flips_are_rejected(self):
        """CRC, magic, and declared-length corruption recover only the prefix."""
        records, boundaries, raw = self._valid_log(count=4)
        states = [_state_after(records, index).state
                  for index in range(len(records) + 1)]
        cases = {
            "payload bit flip": (
                1, boundaries[1] + _HEADER_SIZE + 1, 0x40, 1
            ),
            "magic bit flip": (
                2, boundaries[2], 0xFF, 2
            ),
            "length bit flip": (
                3, boundaries[3] + len(_MAGIC) + 3, 0x80, 3
            ),
        }

        for label, (record_index, offset, mask, prefix_count) in cases.items():
            with self.subTest(label=label):
                mutated = bytearray(raw)
                mutated[offset] ^= mask
                self.write_raw_log(mutated)
                wal = self.open_wal(
                    max_file_size=2048, ring_cache_size=0
                )
                self.assert_recovered(
                    wal, states[prefix_count], prefix_count, boundaries[-1],
                    False, label,
                )
                self.sync_and_close(wal)


# ---------------------------------------------------------------------------
# Randomized stateful fuzzing
# ---------------------------------------------------------------------------


class TestRandomizedRecovery(RecoveryBase):
    def test_seeded_stateful_fuzz_with_recovery_cycles(self):
        """1,000+ mixed operations stay byte-exact across repeated recovery."""
        seed = 0x4D57414C
        rng = random.Random(seed)
        max_size = 1 << 20
        ring_size = 64
        history = []
        wal = self.open_wal(
            max_file_size=max_size, ring_cache_size=ring_size
        )
        reference = FrameParser()
        stream = b""
        boundaries = [0]
        snapshots = [{}]
        append_count = 0
        sync_count = 0
        clear_count = 0
        reset_count = 0
        reopen_count = 0
        truncate_count = 0
        seq = 0

        def fail(context, detail):
            print("\n[FUZZ MISMATCH] seed=%r context=%s" % (seed, context))
            print("operation history:")
            for entry in history:
                print("  " + entry)
            self.fail(detail)

        def check_recovered(context, expected_state, expected_applied,
                            expected_len, expect_clean):
            try:
                self.assert_recovered(
                    wal, expected_state, expected_applied, expected_len,
                    expect_clean, context, seed=seed, history=history,
                )
            except AssertionError:
                raise

        def reset_model():
            nonlocal reference, stream, boundaries, snapshots, seq
            reference = FrameParser()
            stream = b""
            boundaries = [0]
            snapshots = [{}]
            seq = 0

        for step in range(1600):
            draw = rng.random()

            if draw < 0.76 or append_count < 1000:
                kind = rng.choice((_OP_SET, _OP_DELETE, _OP_INCREMENT))
                key = b"fuzz-key-%02d" % rng.randrange(12)
                if kind == _OP_SET:
                    value = bytes(
                        rng.randrange(256)
                        for _ in range(rng.randrange(0, 12))
                    )
                elif kind == _OP_INCREMENT:
                    value = struct.pack("<q", rng.randrange(-500, 501))
                else:
                    value = b""
                record = _encode_record(kind, key, value, seq)
                rc = wal.append(record)
                if rc != 0:
                    fail("append step %d" % step, "append returned %r" % (rc,))
                reference.feed(record)
                if reference.error is not None:
                    fail("append step %d" % step,
                         "reference parser failed: %s" % reference.error)
                stream += record
                boundaries.append(len(stream))
                snapshots.append(reference.snapshot())
                append_count += 1
                seq += 1
                history.append(
                    "step %04d append op=%d key=%r value=%r seq=%d"
                    % (step, kind, key, value, seq - 1)
                )
                continue

            if draw < 0.82:
                rc = harness.LIB.mwal_sync(wal.handle)
                if rc != 0:
                    fail("sync step %d" % step, "sync returned %r" % (rc,))
                sync_count += 1
                history.append("step %04d sync" % step)
                continue

            if draw < 0.87:
                rc = harness.LIB.mwal_clear_replay_cache(wal.handle)
                if rc not in (0, 1):
                    fail("clear-cache step %d" % step,
                         "clear_replay_cache returned %r" % (rc,))
                clear_count += 1
                history.append(
                    "step %04d clear_replay_cache -> %d" % (step, rc)
                )
                continue

            if draw < 0.91:
                rc = harness.LIB.mwal_reset(wal.handle, 0, 0)
                if rc != 0:
                    fail("reset step %d" % step, "reset returned %r" % (rc,))
                rc = harness.LIB.mwal_sync_meta(wal.handle)
                if rc != 0:
                    fail("reset step %d" % step,
                         "sync_meta returned %r" % (rc,))
                reset_model()
                reset_count += 1
                history.append("step %04d reset(offset=0)" % step)
                continue

            if draw < 0.96:
                self.sync_and_close(wal)
                wal = self.open_wal(
                    max_file_size=max_size, ring_cache_size=ring_size
                )
                history.append("step %04d close/reopen" % step)
                check_recovered(
                    "after reopen at step %d" % step,
                    reference.state, len(boundaries) - 1, len(stream), True,
                )
                continue

            # Simulated unclean tail truncation, followed by an explicit
            # checkpoint reset to zero.  The prefix must still be recoverable.
            if len(boundaries) < 3:
                history.append(
                    "step %04d truncation skipped (too few records)" % step
                )
                continue
            keep_index = rng.randrange(1, len(boundaries) - 1)
            keep = boundaries[keep_index]
            expected_state = dict(snapshots[keep_index])
            old_len = len(stream)
            self.sync_and_close(wal)
            with open(self.log_path(), "r+b") as fh:
                fh.truncate(keep)
            wal = self.open_wal(
                max_file_size=max_size, ring_cache_size=ring_size
            )
            history.append(
                "step %04d truncate to %d (drop tail of %d bytes)"
                % (step, keep, old_len - keep)
            )
            check_recovered(
                "after truncation at step %d" % step,
                expected_state, keep_index, old_len, False,
            )
            rc = harness.LIB.mwal_reset(wal.handle, 0, 0)
            if rc != 0:
                fail("truncation reset step %d" % step,
                     "reset returned %r" % (rc,))
            rc = harness.LIB.mwal_sync_meta(wal.handle)
            if rc != 0:
                fail("truncation reset step %d" % step,
                     "sync_meta returned %r" % (rc,))
            reset_model()
            history.append("step %04d reset(offset=0) after truncation" % step)

        self.assertGreaterEqual(append_count, 1000, "fuzz did not append enough")
        self.sync_and_close(wal)
        wal = self.open_wal(
            max_file_size=max_size, ring_cache_size=ring_size
        )
        history.append("final close/reopen")
        check_recovered(
            "final recovery", reference.state, len(boundaries) - 1,
            len(stream), True,
        )


# ---------------------------------------------------------------------------
# Standalone CLI that reuses test_mwal's build/compiler machinery
# ---------------------------------------------------------------------------

_ARGS = None
_CONFIGURED = False
_CLEANUP_REGISTERED = False


def _configure(args=None):
    """Build/load mwal once, using test_mwal's compiler discovery."""
    global _CONFIGURED, _CLEANUP_REGISTERED
    if _CONFIGURED:
        return
    if harness.LIB is not None:
        _CONFIGURED = True
        return

    if args is None:
        args = harness.parse_args([])

    harness.KEEP = bool(args.keep or os.environ.get("MWAL_KEEP"))
    harness.COVERAGE = bool(
        args.coverage or os.environ.get("MWAL_COVERAGE")
    )
    use_sanitize = bool(
        args.sanitize or os.environ.get("MWAL_SANITIZE")
    )
    if use_sanitize and harness.COVERAGE:
        raise RuntimeError("--sanitize and --coverage cannot be combined")

    if not _CLEANUP_REGISTERED:
        atexit.register(harness.cleanup)
        _CLEANUP_REGISTERED = True

    lib = harness.build_and_load(
        use_sanitize, args.compiler, harness.COVERAGE
    )
    harness.LIB = lib
    harness.bind(lib)
    _CONFIGURED = True


def setUpModule():
    _configure(_ARGS)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Build mwal.c and run data-fidelity/recovery tests.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "-k", "--pattern", default=None,
        help="only run tests whose id matches this fnmatch pattern",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="show every test name",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="suppress per-test PASS lines; failures are still shown",
    )
    parser.add_argument(
        "--sanitize", action="store_true",
        help="build with AddressSanitizer/UBSan when available",
    )
    parser.add_argument(
        "--coverage", action="store_true",
        help="build with clang source coverage and print an llvm-cov report",
    )
    parser.add_argument(
        "--compiler", default=None,
        help="compiler executable; otherwise test_mwal auto-detects one",
    )
    parser.add_argument(
        "--keep", action="store_true",
        help="keep the build and scratch directories for inspection",
    )
    return parser.parse_args(argv)


def main(argv=None):
    global _ARGS
    _ARGS = parse_args(sys.argv[1:] if argv is None else argv)

    print("mwal recovery/data-fidelity test suite")
    print("  python   :", sys.version.split()[0])
    print("  platform :", sys.platform)
    print("  source   :", harness.SRC)
    print("  header   :", harness.HDR)

    try:
        _configure(_ARGS)
    except harness.BuildError as exc:
        print("\n[error] %s" % exc, file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print("\n[error] %s" % exc, file=sys.stderr)
        return 2

    loader = unittest.TestLoader()
    if _ARGS.pattern:
        loader.testNamePatterns = ["*%s*" % _ARGS.pattern]
    suite = loader.loadTestsFromModule(sys.modules[__name__])

    result_class = (
        unittest.TextTestResult if _ARGS.quiet else harness.HumanResult
    )
    runner = unittest.TextTestRunner(
        stream=sys.stdout,
        verbosity=2 if _ARGS.verbose else 0,
        descriptions=True,
        resultclass=result_class,
    )
    result = runner.run(suite)

    if harness.COVERAGE:
        harness.report_coverage()

    print()
    if result.wasSuccessful():
        print(
            "RESULT: PASS (%d tests, %d skipped, %d expected failures)"
            % (
                result.testsRun,
                len(result.skipped),
                len(result.expectedFailures),
            )
        )
        return 0
    print(
        "RESULT: FAIL (%d tests, %d failures, %d errors)"
        % (result.testsRun, len(result.failures), len(result.errors))
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
