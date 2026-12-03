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
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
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
# UTF-8 / wide-character fidelity, truncation, and corruption
# ---------------------------------------------------------------------------


def _safe_decode(data):
    """Decode UTF-8 without ever raising; return (ok, text_or_error).

    Recovery tests must never let a ``UnicodeDecodeError`` escape the harness:
    a WAL is an untyped byte stream, so a torn or corrupt tail can leave an
    incomplete multibyte sequence that only a *reader* would choke on.
    """
    try:
        return True, bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        return False, exc


class _Utf8Case(RecoveryBase):
    """Per-scenario isolation helpers for the UTF-8 tests.

    Each scenario/sub-test gets its own scratch directory so that log files,
    ``log_end_offset`` metadata, and open handles never leak between cases
    (the shared ``self.dir`` is reused for the whole test method otherwise).
    """

    def _fresh(self, prefix):
        directory = tempfile.mkdtemp(prefix=prefix + "_", dir=harness.TMP_ROOT)
        self.addCleanup(shutil.rmtree, directory, True)
        return directory

    def _open_in(self, directory, **overrides):
        return self._open_at(directory, harness.options(**overrides), 0)

    def _log(self, directory):
        return os.path.join(directory, "mwal.log")

    def _write_log(self, directory, data):
        with open(self._log(directory), "wb") as fh:
            fh.write(data)

    def _read_log(self, directory):
        with open(self._log(directory), "rb") as fh:
            return fh.read()


class TestUtf8MultibyteRoundTrip(_Utf8Case):
    """Valid multibyte/wide-char payloads survive append + recovery byte-exact."""

    CASES = [
        ("simplified-chinese-3byte", "你好，世界！"),
        ("traditional-chinese-3byte", "繁體中文測試資料"),
        ("russian-cyrillic-2byte", "Привет, мир!"),
        ("cjk-ext-b-4byte", "\U00020000\U00020001\U00020002"),
        ("emoji-4byte", "\U0001F600\U0001F680\U0001F525"),
        ("grapheme-e-combining", "e\u0301"),
        ("grapheme-zwj-family", "\U0001F468\u200D\U0001F469\u200D\U0001F467\u200D\U0001F466"),
        ("grapheme-regional-flags", "\U0001F1F7\U0001F1FA\U0001F1E8\U0001F1F3"),
        ("mixed-scripts", "abcПривет你好\U0001F600"),
    ]

    def test_round_trip(self):
        for label, text in self.CASES:
            with self.subTest(case=label):
                directory = self._fresh("utf8rt")
                value = text.encode("utf-8")
                record = _encode_record(_OP_SET, b"k", value, 1)

                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=64)
                self.assert_rc(wal.append(record), 0, "append")
                self.sync_and_close(wal)

                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=64)
                rc, presented, parser = self.replay_frames(wal)
                self.assert_rc(rc, 0, "replay")
                self.assertEqual(presented, record, "presented bytes changed")
                self.assertIsNone(parser.error, "unexpected parse error")
                self.assertFalse(parser.torn_tail, "unexpected torn tail")
                self.assertEqual(parser.applied, 1, "record not applied")
                self.assertEqual(parser.state[b"k"], value, "value bytes differ")
                self.assertEqual(value.decode("utf-8"), text, "utf-8 round-trip")
                self.sync_and_close(wal)


class TestUtf8ByteLength(_Utf8Case):
    """Record headers must carry UTF-8 byte length, not ``len(str)`` char count."""

    CASES = [
        ("chinese", "你好世界"),   # 4 chars -> 12 bytes
        ("russian", "Привет"),     # 6 chars -> 12 bytes
        ("emoji", "\U0001F600\U0001F600"),  # 2 chars -> 8 bytes
        ("mixed", "a你П\U0001F600"),  # 4 chars -> 10 bytes
    ]

    def test_header_uses_byte_length(self):
        for label, text in self.CASES:
            with self.subTest(case=label):
                directory = self._fresh("utf8len")
                value = text.encode("utf-8")
                self.assertNotEqual(len(value), len(text), "case must differ chars vs bytes")

                record = _encode_record(_OP_SET, b"key", value, 7)
                _op, key_len, value_len, seq = struct.unpack_from(
                    "<BHIQ", record, len(_MAGIC)
                )
                self.assertEqual(value_len, len(value), "header value_len != byte length")
                self.assertEqual(key_len, 3, "key byte length")
                self.assertEqual(seq, 7, "seq preserved")

                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                self.assert_rc(wal.append(record), 0, "append")
                self.assertEqual(wal.end, len(record), "end offset is byte-based")
                self.sync_and_close(wal)

                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                rc, presented, parser = self.replay_frames(wal)
                self.assert_rc(rc, 0, "replay")
                self.assertEqual(presented, record, "replayed bytes changed")
                self.assertEqual(parser.state[b"key"], value, "recovered value bytes")
                self.assertEqual(len(parser.state[b"key"]), len(value))
                self.sync_and_close(wal)


class TestUtf8MidCharTruncation(_Utf8Case):
    """A crash mid-multibyte-char keeps the committed prefix, drops the tail."""

    CASES = [
        ("chinese-3byte", "中"),
        ("russian-2byte", "П"),
        ("emoji-4byte", "\U0001F600"),
    ]

    @staticmethod
    def _cuts_inside(char_bytes):
        # Leave 1..n-1 bytes of the final character on disk.
        return [char_bytes - k for k in range(1, char_bytes)]

    def test_truncated_tail_is_discarded(self):
        for label, text in self.CASES:
            char = text.encode("utf-8")
            committed = _encode_record(_OP_SET, b"committed", b"ok", 1)
            tail = _encode_record(_OP_SET, b"tail", char, 2)
            full_end = len(committed) + len(tail)
            expected = _state_after([committed]).state

            for keep in self._cuts_inside(len(char)):
                with self.subTest(case=label, keep=keep):
                    directory = self._fresh("utf8trunc")
                    wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                    self.assert_rc(wal.append(committed), 0, "append committed")
                    self.assert_rc(wal.append(tail), 0, "append tail")
                    self.sync_and_close(wal)

                    # Drop the last `keep` bytes so the final character is split.
                    with open(self._log(directory), "r+b") as fh:
                        fh.truncate(full_end - keep)

                    wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                    self.assert_recovered(
                        wal, expected, 1, full_end, False,
                        "mid-char truncation %s keep=%d" % (label, keep),
                    )
                    # The surviving fragment must not decode as a character.
                    ok, _ = _safe_decode(char[: len(char) - keep])
                    self.assertFalse(ok, "truncated char decoded without error")
                    self.sync_and_close(wal)


class TestUtf8Corruption(_Utf8Case):
    """Malformed UTF-8 is contained: no ``UnicodeDecodeError`` escapes."""

    FRAGMENTS = [
        ("lone-continuation", b"\x80"),
        ("overlong", b"\xc0\xaf"),
        ("truncated-3byte", b"\xe4\xbd"),
        ("truncated-4byte", b"\xf0\x9f"),
        ("invalid-ff", b"\xff"),
        ("invalid-fe", b"\xfe"),
        # Flip a continuation byte's high bit so it is no longer 10xxxxxx.
        ("bitflip-cjk", bytes([0xE4, 0xB8, 0xAD ^ 0x80])),
        ("bitflip-cyrillic", bytes([0xD0, 0x9F ^ 0x80])),
    ]

    def test_framed_invalid_value_is_contained(self):
        good_value = "你好".encode("utf-8")
        for label, fragment in self.FRAGMENTS:
            with self.subTest(case=label):
                directory = self._fresh("utf8frame")
                good = _encode_record(_OP_SET, b"good", good_value, 1)
                bad = _encode_record(_OP_SET, b"bad", fragment, 2)

                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                self.assert_rc(wal.append(good), 0, "append good")
                self.assert_rc(wal.append(bad), 0, "append bad")
                self.sync_and_close(wal)

                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                rc, _presented, parser = self.replay_frames(wal)
                self.assert_rc(rc, 0, "replay")
                self.assertIsNone(parser.error, "framed record wrongly rejected")
                self.assertFalse(parser.torn_tail, "framed record wrongly torn")
                self.assertEqual(parser.state[b"good"], good_value, "good record lost")

                ok_good, _ = _safe_decode(parser.state[b"good"])
                self.assertTrue(ok_good, "valid value failed to decode")
                ok_bad, err = _safe_decode(parser.state[b"bad"])
                self.assertFalse(ok_bad, "malformed value decoded without error")
                self.assertIsInstance(err, UnicodeDecodeError)
                self.sync_and_close(wal)

    def test_raw_malformed_tail_does_not_crash(self):
        for label, fragment in self.FRAGMENTS:
            with self.subTest(case=label):
                directory = self._fresh("utf8raw")
                records = [
                    _encode_record(_OP_SET, b"g%d" % i, "值".encode("utf-8"), i)
                    for i in range(3)
                ]
                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                for record in records:
                    self.assert_rc(wal.append(record), 0, "append")
                self.sync_and_close(wal)

                # Corrupt the final record's header in place (within the
                # replayed range) so the parser must reject the bad tail.
                raw = bytearray(self._read_log(directory))
                end = sum(len(record) for record in records)
                start = end - len(records[-1])
                raw[start:start + len(fragment)] = fragment
                self._write_log(directory, bytes(raw))

                wal = self._open_in(directory, max_file_size=1 << 16, ring_cache_size=0)
                rc, _presented, parser = self.replay_frames(wal)
                self.assert_rc(rc, 0, "replay")
                self.assertTrue(
                    parser.error is not None or parser.torn_tail,
                    "corrupt tail was not flagged",
                )
                self.assertEqual(parser.state.get(b"g0"), "值".encode("utf-8"))
                self.assertEqual(parser.state.get(b"g1"), "值".encode("utf-8"))
                self.assertNotIn(b"g2", parser.state, "corrupt record was applied")
                # Every committed prefix value must still decode cleanly.
                for value in parser.state.values():
                    ok, _ = _safe_decode(value)
                    self.assertTrue(ok, "prefix value failed to decode")
                self.sync_and_close(wal)


# ---------------------------------------------------------------------------
# Hard-crash, torn-write, and chaos disaster simulations (stdlib only)
# ---------------------------------------------------------------------------

_CHILD_FLAG = "--_wal_child"

_DISASTER_POOL = [
    ("zh-Hans", "你好，世界"),                                  # 3-byte CJK
    ("zh-Hant", "繁體中文測試資料"),                            # 3-byte CJK
    ("ru", "Привет, мир"),                                     # 2-byte Cyrillic
    ("ru-long", "Съешь ещё этих мягких французских булок"),    # 2-byte Cyrillic
    ("emoji", "\U0001F600\U0001F680\U0001F525"),               # 4-byte
    ("ext-b", "\U00020000\U00020001\U00020002"),               # 4-byte CJK Ext-B
    ("mixed", "abcПривет你好\U0001F600"),                      # mixed widths
]


def _disaster_record(seq, rng):
    """Build one framed SET record with a deterministic multibyte payload."""
    label, text = _DISASTER_POOL[rng.randrange(len(_DISASTER_POOL))]
    key = ("k%04d:%s" % (seq, label)).encode("utf-8")
    value = text.encode("utf-8")
    return key, value, _encode_record(_OP_SET, key, value, seq)


def _disaster_records(total, seed):
    """Deterministic record stream shared by the parent and the child process."""
    rng = random.Random(seed)
    return [_disaster_record(i, rng) for i in range(total)]


class _SimulatedCrash(RuntimeError):
    """Raised to emulate an abrupt power loss in the middle of a write."""


def _short_write_then_crash(path, data, keep):
    """Write only ``keep`` bytes of ``data`` via ``os.write``, then crash.

    Exercises the short-write / power-loss path with one-byte writes so a
    multibyte UTF-8 sequence or a frame header can be split at any boundary.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        written = 0
        while written < keep:
            written += os.write(fd, data[written:written + 1])
        raise _SimulatedCrash("power loss after %d of %d bytes" % (written, len(data)))
    finally:
        os.close(fd)


def _crash(crash_mode):
    if crash_mode == "kill":
        try:
            os.kill(os.getpid(), getattr(signal, "SIGKILL", 9))
            return
        except Exception:
            pass
    os._exit(1)


def _child_main(args):
    """Child process entry: append records, then die without close()/flush()."""
    directory, lib_path = args[0], args[1]
    crash_at, total, seed = int(args[2]), int(args[3]), int(args[4])
    max_file_size, ring_cache_size = int(args[5]), int(args[6])
    flush = bool(int(args[7]))
    crash_mode = args[8] if len(args) > 8 else "exit"

    lib = ctypes.CDLL(lib_path)
    harness.bind(lib)
    harness.LIB = lib
    opts = harness.options(max_file_size=max_file_size, ring_cache_size=ring_cache_size)
    handle = ctypes.c_void_p()
    if lib.mwal_open(os.fsencode(directory), ctypes.byref(opts), ctypes.byref(handle)) != 0:
        os._exit(2)

    for i, (_key, _value, record) in enumerate(_disaster_records(total, seed)):
        if i == crash_at:
            _crash(crash_mode)  # abrupt death: no mwal_close, no atexit, no flush
        buf = ctypes.create_string_buffer(record, len(record))
        if lib.mwal_append(handle, ctypes.cast(buf, ctypes.c_void_p), len(record)) != 0:
            os._exit(3)
        if flush:
            lib.mwal_sync(handle)
            lib.mwal_sync_meta(handle)

    lib.mwal_sync(handle)
    lib.mwal_sync_meta(handle)
    lib.mwal_close(handle)
    os._exit(0)


def _spawn_child(directory, crash_at, total, seed, max_file_size, ring_cache_size,
                 flush, crash_mode="exit"):
    cmd = [
        sys.executable, os.path.abspath(__file__), _CHILD_FLAG,
        str(directory), harness.LIB_PATH, str(crash_at), str(total), str(seed),
        str(max_file_size), str(ring_cache_size), "1" if flush else "0", crash_mode,
    ]
    return subprocess.Popen(cmd)


class TestDisasterProcessKill(_Utf8Case):
    """SIGKILL/os._exit mid-stream: the parent recovers only flushed records."""

    MAX = 1 << 16

    def test_flushed_prefix_recovers_exactly(self):
        total, crash_at, seed = 14, 8, 0x1234ABCD
        directory = self._fresh("pkill_flush")
        records = _disaster_records(total, seed)

        proc = _spawn_child(directory, crash_at, total, seed, self.MAX, 0, True)
        proc.wait(timeout=60)
        self.assertEqual(proc.returncode, 1, "child must die via os._exit(1)")

        wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=0)
        rc, presented, parser = self.replay_frames(wal)
        self.assert_rc(rc, 0, "replay")
        expected = _state_after([r for _, _, r in records[:crash_at]]).state
        self.assertEqual(parser.applied, crash_at, "only flushed records survive")
        self.assertEqual(parser.state, expected, "flushed state mismatch")
        self.assertIsNone(parser.error, "flushed prefix must be clean")
        self.assertFalse(parser.torn_tail, "flushed prefix must not be torn")
        self.assertEqual(len(presented), sum(len(r) for _, _, r in records[:crash_at]))
        for value in parser.state.values():
            ok, _ = _safe_decode(value)
            self.assertTrue(ok, "flushed value is not valid UTF-8")
        self.sync_and_close(wal)

    def test_unflushed_writes_are_a_clean_prefix(self):
        total, seed = 12, 0x0BADF00D
        crash_at = total - 1  # crash before appending the final record
        directory = self._fresh("pkill_noflush")
        records = _disaster_records(total, seed)

        proc = _spawn_child(directory, crash_at, total, seed, self.MAX, 0, False)
        proc.wait(timeout=60)
        self.assertEqual(proc.returncode, 1)

        wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=0)
        rc, _presented, parser = self.replay_frames(wal)
        self.assert_rc(rc, 0, "replay")
        applied = parser.applied
        self.assertLessEqual(applied, total, "recovered more than was appended")
        self.assertEqual(
            parser.state,
            _state_after([r for _, _, r in records[:applied]]).state,
            "unflushed recovery is not a clean prefix",
        )
        self.assertIsNone(parser.error, "unflushed tail produced a parse error")
        self.assertFalse(parser.torn_tail, "unflushed tail produced a torn frame")
        for value in parser.state.values():
            ok, _ = _safe_decode(value)
            self.assertTrue(ok, "unflushed tail produced garbage (mojibake)")
        self.sync_and_close(wal)


class TestDisasterTornWrite(_Utf8Case):
    """Short write + crash at every byte of the final frame (header & payload)."""

    MAX = 1 << 16

    def test_short_write_then_crash_at_every_byte(self):
        seed = 0x0FF1CE
        records = _disaster_records(3, seed)
        directory = self._fresh("torn")

        wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=0)
        for _key, _value, record in records:
            self.assert_rc(wal.append(record), 0, "append")
        self.assert_rc(harness.LIB.mwal_sync(wal.handle), 0, "sync")
        self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0, "sync_meta")
        self.sync_and_close(wal)

        raw = self._read_log(directory)
        end = sum(len(r) for _, _, r in records)
        last_start = end - len(records[-1][2])

        for cut in range(last_start, end):
            with self.subTest(cut=cut):
                with self.assertRaises(_SimulatedCrash):
                    _short_write_then_crash(self._log(directory), raw, cut)
                self.assertEqual(os.path.getsize(self._log(directory)), cut)

                wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=0)
                rc, _presented, parser = self.replay_frames(wal)
                self.assert_rc(rc, 0, "replay")

                kept, acc = 0, 0
                for _key, _value, record in records:
                    if acc + len(record) <= cut:
                        acc += len(record)
                        kept += 1
                    else:
                        break
                self.assertEqual(parser.applied, kept, "cut=%d" % cut)
                self.assertEqual(
                    parser.state,
                    _state_after([r for _, _, r in records[:kept]]).state,
                    "cut=%d" % cut,
                )
                for value in parser.state.values():
                    ok, _ = _safe_decode(value)
                    self.assertTrue(ok, "cut=%d produced mojibake" % cut)
                self.sync_and_close(wal)


class TestDisasterChaosLoop(_Utf8Case):
    """Seeded crash-recover-append fuzz with truncation, bit-flips, and garbage."""

    MAX = 1 << 16
    STEPS = 140

    def _check(self, wal, records, expect_clean, context):
        expected = _state_after([r for _, _, r in records]).state
        for attempt in (1, 2):  # idempotent replay
            rc, _presented, parser = self.replay_frames(wal)
            self.assert_rc(rc, 0, "%s rc#%d" % (context, attempt))
            self.assertEqual(parser.applied, len(records), "%s applied#%d" % (context, attempt))
            self.assertEqual(parser.state, expected, "%s state#%d" % (context, attempt))
            if expect_clean:
                self.assertIsNone(parser.error, "%s err#%d" % (context, attempt))
                self.assertFalse(parser.torn_tail, "%s torn#%d" % (context, attempt))
            for value in parser.state.values():
                ok, _ = _safe_decode(value)
                self.assertTrue(ok, "%s decode#%d" % (context, attempt))

    def test_seeded_chaos_cycles(self):
        seed = 0x5EEDC0DE
        rng = random.Random(seed)
        ring = 64
        directory = self._fresh("chaos")
        wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=ring)
        records, seq = [], 0

        for step in range(self.STEPS):
            draw = rng.random()
            committed_end = sum(len(r) for _, _, r in records)

            if draw < 0.5 or not records:
                key, value, record = _disaster_record(seq, rng)
                self.assert_rc(wal.append(record), 0, "step %d append" % step)
                self.assert_rc(harness.LIB.mwal_sync(wal.handle), 0, "step %d sync" % step)
                self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0, "step %d sync_meta" % step)
                records.append((key, value, record))
                seq += 1
                self._check(wal, records, True, "step %d append" % step)

            elif draw < 0.62:
                self._check(wal, records, True, "step %d pre-restart" % step)
                self.sync_and_close(wal)
                wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=ring)
                self._check(wal, records, True, "step %d restart" % step)

            elif draw < 0.74 and len(records) >= 2:
                idx = rng.randrange(1, len(records))
                keep = sum(len(r) for _, _, r in records[:idx])
                self.sync_and_close(wal)
                with open(self._log(directory), "r+b") as fh:
                    fh.truncate(keep)
                wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=ring)
                self._check(wal, records[:idx], False, "step %d trunc" % step)
                self.assert_rc(harness.LIB.mwal_reset(wal.handle, 0, 0), 0, "step %d reset" % step)
                self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0, "step %d sync_meta" % step)
                records = []

            elif draw < 0.84 and records:
                self.sync_and_close(wal)
                raw = bytearray(self._read_log(directory))
                pos = committed_end - 1 - rng.randrange(min(8, committed_end))
                raw[pos] ^= 1 << rng.randrange(8)
                self._write_log(directory, bytes(raw))
                wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=ring)
                self._check(wal, records[:-1], False, "step %d bitflip" % step)
                self.assert_rc(harness.LIB.mwal_reset(wal.handle, 0, 0), 0, "step %d reset" % step)
                self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0, "step %d sync_meta" % step)
                records = []

            elif draw < 0.92:
                self.sync_and_close(wal)
                raw = bytearray(self._read_log(directory))
                for j in range(rng.randrange(1, 16)):
                    if committed_end + j < len(raw):
                        raw[committed_end + j] = rng.randrange(256)
                self._write_log(directory, bytes(raw))
                wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=ring)
                self._check(wal, records, True, "step %d garbage" % step)

            else:
                self.sync_and_close(wal)
                raw = bytearray(self._read_log(directory))
                start = committed_end + rng.randrange(0, 32)
                for j in range(start, min(start + 32, len(raw))):
                    raw[j] = 0
                self._write_log(directory, bytes(raw))
                wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=ring)
                self._check(wal, records, True, "step %d zerofill" % step)

        self.sync_and_close(wal)


class TestDisasterConsistency(_Utf8Case):
    """Idempotent replay, garbage-free tail, and safe append after recovery."""

    MAX = 1 << 16

    def test_idempotent_and_append_after_garbage(self):
        seed = 0xC0FFEE
        records = _disaster_records(4, seed)
        directory = self._fresh("consist")

        wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=0)
        for _key, _value, record in records:
            self.assert_rc(wal.append(record), 0, "append")
        self.assert_rc(harness.LIB.mwal_sync(wal.handle), 0, "sync")
        self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0, "sync_meta")
        self.sync_and_close(wal)

        wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=0)
        expected = _state_after([r for _, _, r in records]).state
        for attempt in (1, 2, 3):
            rc, _presented, parser = self.replay_frames(wal)
            self.assert_rc(rc, 0, "idempotent rc#%d" % attempt)
            self.assertEqual(parser.applied, len(records), "idempotent applied#%d" % attempt)
            self.assertEqual(parser.state, expected, "idempotent state#%d" % attempt)
            self.assertIsNone(parser.error)
            self.assertFalse(parser.torn_tail)

        # Trailing garbage in the preallocation area must be ignored.
        self.sync_and_close(wal)
        raw = bytearray(self._read_log(directory))
        end = sum(len(r) for _, _, r in records)
        for j in range(32):
            raw[end + j] = 0xFF
        self._write_log(directory, bytes(raw))

        wal = self._open_in(directory, max_file_size=self.MAX, ring_cache_size=0)
        rc, _presented, parser = self.replay_frames(wal)
        self.assert_rc(rc, 0, "garbage replay")
        self.assertEqual(parser.applied, len(records), "garbage was ingested")
        self.assertEqual(parser.state, expected)

        # A new multibyte append after garbage recovery must frame cleanly.
        key, value, record = _disaster_record(99, random.Random(seed))
        self.assert_rc(wal.append(record), 0, "append after garbage")
        self.assert_rc(harness.LIB.mwal_sync(wal.handle), 0, "sync")
        self.assert_rc(harness.LIB.mwal_sync_meta(wal.handle), 0, "sync_meta")
        records2 = records + [(key, value, record)]

        rc, _presented, parser = self.replay_frames(wal)
        self.assert_rc(rc, 0, "post-append replay")
        self.assertEqual(parser.applied, len(records2), "post-append applied")
        self.assertEqual(parser.state, _state_after([r for _, _, r in records2]).state)
        self.assertIsNone(parser.error)
        for value in parser.state.values():
            ok, _ = _safe_decode(value)
            self.assertTrue(ok, "post-append value is not valid UTF-8")
        self.sync_and_close(wal)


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
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == _CHILD_FLAG:
        return _child_main(argv[1:])
    _ARGS = parse_args(argv)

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
