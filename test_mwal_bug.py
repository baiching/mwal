#!/usr/bin/env python3
"""Adversarial bug-hunt tests for mwal: the write-ahead log in mwal.c/mwal.h.

Standard library only.  Everything reusable is borrowed from ``test_mwal`` --
``Base`` (scratch directory, ``open``/``open_error``, ``assert_rc``,
``assert_state``, ``replay_eq``, teardown), the ``Wal`` handle wrapper,
``options``, the ctypes bindings and the build/compiler machinery -- so this
module adds only attack patterns, not a second harness.  The tests are plain
``unittest.TestCase`` classes (matched by pytest's default ``test*.py``
pattern) and also run standalone::

    python test_mwal_bug.py                  # stdlib runner
    python test_mwal_bug.py -k Wrap --sanitize
    pytest test_mwal_bug.py -q               # pytest, if installed

Every test names the invariant it breaks.  The C sources are never modified.
"""

import argparse
import atexit
import ctypes
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

import test_mwal as harness
from test_mwal import (
    MWAL_ERR_INVALID_ARG,
    MwalOptions,
    REPLAY_FUNC,
    Wal,
    c_void_p,
    options,
)

SRC = os.path.join(harness.HERE, "mwal.c")
HDR = os.path.join(harness.HERE, "mwal.h")

_CHILD_FLAG = "--mwal-child"

# ---------------------------------------------------------------------------
# Frame format: magic | op:u8 keylen:u16 vallen:u32 seq:u64 | key | value | crc32
# ---------------------------------------------------------------------------

MAGIC = b"MWALR1\x00"
OP_SET, OP_DEL, OP_INC = 1, 2, 3
_FIELD = struct.calcsize("<BHIQ")
_FRAME_OVERHEAD = len(MAGIC) + _FIELD + 4


def frame(op, key=b"", value=b"", seq=0):
    """One self-describing frame with a trailing CRC-32."""
    key, value = bytes(key), bytes(value)
    body = MAGIC + struct.pack("<BHIQ", op, len(key), len(value), seq) + key + value
    return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)


def parse_frames(blob, skip_leading_garbage=False):
    """Decode a whole stream; raise on garbage, stop on a torn tail."""
    pos = blob.find(MAGIC) if skip_leading_garbage else 0
    if pos < 0:
        raise ValueError("no frame start")
    out = []
    while pos + _FRAME_OVERHEAD <= len(blob):
        if not blob.startswith(MAGIC, pos):
            raise ValueError("bad magic at byte %d" % pos)
        op, kl, vl, seq = struct.unpack_from("<BHIQ", blob, pos + len(MAGIC))
        total = _FRAME_OVERHEAD + kl + vl
        if pos + total > len(blob):
            break
        if struct.unpack_from("<I", blob, pos + total - 4)[0] != (
                zlib.crc32(blob[pos:pos + total - 4]) & 0xFFFFFFFF):
            raise ValueError("crc mismatch at byte %d" % pos)
        k0 = pos + len(MAGIC) + _FIELD
        out.append((op, blob[k0:k0 + kl], blob[k0 + kl:k0 + kl + vl], seq))
        pos += total
    return out


def apply_frames(state, frames):
    for op, key, value, _seq in frames:
        if op == OP_SET:
            state[key] = value
        elif op == OP_DEL:
            state.pop(key, None)
        elif op == OP_INC:
            old = struct.unpack("<q", state.get(key, b"\0" * 8))[0]
            state[key] = struct.pack("<q", old + struct.unpack("<q", value)[0])
    return state


# Payloads chosen to break len(str) vs len(bytes) and delimiter assumptions.
TORTURE_STRINGS = [
    "你好，世界",
    "繁體中文測試",
    "Привет, мир",
    "\U0001F600\U0001F680\U0001F525",
    "\U0001F468\u200D\U0001F469\u200D\U0001F467\u200D\U0001F466",
    "e\u0301",
    "a\x00b\x00c",
    "line\nfoo\r\nbar\ttab",
    MAGIC.decode("latin-1"),
    "\uFFFD\uFFFD",
]
INVALID_UTF8 = [
    b"\xff",
    b"\xfe\xfe",
    b"\x80",              # lone continuation byte
    b"\xc0\xaf",          # overlong '/'
    b"\xed\xa0\x80",      # UTF-16 surrogate half
    b"\xf4\x90\x80\x80",  # beyond U+10FFFF
]


# ---------------------------------------------------------------------------
# Harness: test_mwal.Base plus the few extras this file needs
# ---------------------------------------------------------------------------


class BugBase(harness.Base):
    """``harness.Base`` plus durability, framing and isolation helpers."""

    _EXPECTED_OPTIONS_SIZE = 6 * ctypes.sizeof(c_void_p)

    def fresh(self):
        """A second, independent WAL directory for multi-directory tests."""
        directory = tempfile.mkdtemp(prefix="bugcase_", dir=harness.TMP_ROOT)
        self.addCleanup(shutil.rmtree, directory, True)
        return directory

    def open_in(self, directory, **overrides):
        """Open a WAL in an explicit directory (``open`` always uses self.dir)."""
        return self._open_at(directory, options(**overrides), 0)

    # -- files -----------------------------------------------------------
    def path(self, name, directory=None):
        return os.path.join(directory or self.dir, name)

    def read_file(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def write_file(self, path, data):
        with open(path, "wb") as fh:
            fh.write(data)

    # -- durability ------------------------------------------------------
    def sync_all(self, wal):
        """Every persistence call mwal offers on a live handle."""
        self.assert_rc(self.lib.mwal_sync(wal.handle), 0, "mwal_sync")
        self.assert_rc(self.lib.mwal_sync_meta(wal.handle), 0, "mwal_sync_meta")

    def close_persisting(self, wal):
        self.sync_all(wal)
        return wal.close()

    def assert_reopen_state(self, overrides, expected, what):
        """Reopen ``self.dir`` and compare start/end/checksum."""
        wal = self.open(**overrides)
        self.assert_state(wal, *expected, msg=what)
        return wal

    # -- replay ----------------------------------------------------------
    def replay_all(self, wal):
        """Return (rc, joined bytes, chunks, parsed frames)."""
        rc, joined, chunks, _consumed = wal.replay(wal.start, -1)
        return rc, joined, chunks, parse_frames(joined)

    def replay_chunks(self, wal, offset=None, limit=-1):
        """Replay starting at ``offset`` (default: start_offset)."""
        return wal.replay(wal.start if offset is None else offset, limit)

    # -- white box (layout checked before use) ----------------------------
    def assert_options_layout_known(self):
        """The white-box tests below depend on the mirrored struct layout."""
        if ctypes.sizeof(MwalOptions) != self._EXPECTED_OPTIONS_SIZE:
            self.skipTest("mwal_options_t layout changed; mirror needs an update")

    def meta_of(self, wal):
        """Writable view of the live control header."""
        self.assert_options_layout_known()
        return self.view(wal).meta.contents


# ---------------------------------------------------------------------------
# 1. limit_len: signed/unsigned truncation inside mwal_replay
# ---------------------------------------------------------------------------


class TestReplayLimit(BugBase):
    """mwal_replay clamps ``total`` by ``limit_len < total`` (int64 vs size_t)."""

    def test_limit_zero_replays_nothing(self):
        """``limit_len`` is a maximum; a maximum of 0 is 0 bytes.

        mwal.c only clamps when ``limit_len > 0``, so 0 falls through to
        "replay to the end".  tests/mwal_test_all.c draws random limits and
        relies on 0 meaning 0, which is why that bundled test is flaky.
        """
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"abcdef"), 0, "append")
        rc, got, _chunks, _consumed = self.replay_chunks(wal, 0, 0)
        self.assert_rc(rc, 0, "replay limit=0")
        self.assertEqual(got, b"",
                         "limit_len=0 replayed %d bytes" % len(got))

    def test_negative_limits_mean_to_the_end(self):
        """Negative limits are documented as "replay until the end"."""
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"0123456789"), 0, "append")
        for limit in (-1, -2, -(1 << 63)):
            with self.subTest(limit=limit):
                rc, got, _chunks, _consumed = self.replay_chunks(wal, 0, limit)
                self.assert_rc(rc, 0, "replay limit=%d" % limit)
                self.assertEqual(got, b"0123456789",
                                 "negative limit %d truncated the stream"
                                 % limit)

    def test_limit_above_the_span_is_harmless(self):
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"abc"), 0, "append")
        for limit in (3, 4, 1 << 40, (1 << 63) - 1):
            with self.subTest(limit=limit):
                rc, got, _chunks, _consumed = self.replay_chunks(wal, 0, limit)
                self.assert_rc(rc, 0, "replay limit=%d" % limit)
                self.assertEqual(got, b"abc", "limit above span changed stream")

    def test_limit_is_never_exceeded_mmap_path(self):
        """Across a wrap, each callback call must respect limit_len."""
        wal = self.open(max_file_size=16)
        data = bytes(range(45))
        self.assert_rc(wal.append(data), 0, "append")
        self.assertEqual((wal.start, wal.end), (29, 45))
        for offset, limit in ((29, 1), (30, 2), (44, 1), (35, 10)):
            with self.subTest(offset=offset, limit=limit):
                rc, got, chunks, _consumed = self.replay_chunks(wal, offset, limit)
                self.assert_rc(rc, 0, "replay")
                self.assertLessEqual(len(got), limit,
                                     "callback saw %d bytes for limit_len=%d"
                                     % (len(got), limit))
                self.assertEqual(got, data[offset:offset + limit])

    def test_limit_is_never_exceeded_ring_path(self):
        """The ring path clamps ``total`` then serves from ``data_len``."""
        wal = self.open(max_file_size=64, ring_cache_size=16)
        data = bytes(range(40))
        self.assert_rc(wal.append(data), 0, "append")
        for offset, limit in ((24, 1), (24, 3), (24, 16), (25, 2), (39, 1)):
            with self.subTest(offset=offset, limit=limit):
                rc, got, _chunks, _consumed = self.replay_chunks(wal, offset, limit)
                self.assert_rc(rc, 0, "replay")
                self.assertLessEqual(len(got), limit)
                self.assertEqual(got, data[offset:offset + limit])


# ---------------------------------------------------------------------------
# 2. Wrap arithmetic and ring cache
# ---------------------------------------------------------------------------


class TestWrapArithmetic(BugBase):
    def test_every_offset_and_limit_is_byte_exact(self):
        """``start_pos`` and the amount served must agree for every pair.

        ``start_pos`` derives from the file cursor while ``total`` derives
        from the logical distance, so the two can disagree on a wrapped log.
        """
        wal = self.open(max_file_size=64)
        data = bytes(range(150))
        self.assert_rc(wal.append(data), 0, "append")
        self.assertEqual((wal.start, wal.end), (86, 150))
        cases = [(offset, limit)
                 for offset in range(wal.start, wal.end + 1)
                 for limit in (-1, 1, wal.end - offset)]
        for offset, limit in cases:
            with self.subTest(offset=offset, limit=limit):
                rc, got, _chunks, _consumed = self.replay_chunks(wal, offset, limit)
                self.assert_rc(rc, 0, "replay")
                want = data[offset:] if limit < 0 else data[offset:offset + limit]
                self.assertEqual(got, want,
                                 "offset=%d limit=%d served %d bytes, expected %d"
                                 % (offset, limit, len(got), len(want)))

    def test_ring_cache_window_matches_file(self):
        """Ring-cached and mmap replays must return identical bytes."""
        data = bytes(range(256)) * 2
        cached = self.open(max_file_size=4096, ring_cache_size=512)
        self.assert_rc(cached.append(data), 0, "append with ring cache")
        plain = self.open_in(self.fresh(), max_file_size=4096, ring_cache_size=0)
        self.assert_rc(plain.append(data), 0, "append without ring cache")
        for offset in range(0, len(data), 97):
            with self.subTest(offset=offset):
                rc_a, got_a, _c, _u = self.replay_chunks(cached, offset, -1)
                rc_b, got_b, _c, _u = self.replay_chunks(plain, offset, -1)
                self.assert_rc(rc_a, 0, "ring replay")
                self.assert_rc(rc_b, 0, "mmap replay")
                self.assertEqual(got_a, got_b,
                                 "ring cache returned different bytes than the file")
                self.assertEqual(got_a, data[offset:],
                                 "stream differs from what was appended")

    def test_ring_cache_shorter_than_the_span(self):
        """A cache smaller than the requested span must fall back to the file.

        The branch is chosen with ``ring_cache_idx >= data_len`` (index vs
        length); if the guard picks the cache the served range is negative.
        """
        wal = self.open(max_file_size=4096, ring_cache_size=7)
        self.assert_rc(wal.append(b"0123456789"), 0, "append")
        self.assert_rc(wal.append(bytes(range(200))), 0, "append")
        expected = b"0123456789" + bytes(range(200))
        for offset in (0, 5, 10, 100, 205, wal.end - 1):
            with self.subTest(offset=offset):
                rc, got, chunks, _consumed = self.replay_chunks(wal, offset, -1)
                self.assert_rc(rc, 0, "replay")
                self.assertEqual(got, expected[offset:],
                                 "ring cache served %d bytes for a %d-byte span"
                                 % (len(got), wal.end - offset))

    def test_log_file_pos_tracks_the_logical_offset(self):
        """``log_file_pos`` must equal ``log_end_offset %% max_file_size``."""
        wal = self.open(max_file_size=100)
        self.meta_of(wal)
        for n in (1, 37, 62, 1, 200, 3):
            self.assert_rc(wal.append(b"z" * n), 0, "append %d" % n)
            meta = self.view(wal).meta.contents
            self.assertEqual(meta.log_file_pos, meta.log_end_offset % 100,
                             "file cursor drifted from the logical offset")
            self.assertEqual(meta.log_end_offset - meta.log_start_offset,
                             min(meta.log_end_offset, 100),
                             "retained window is not bounded by max_file_size")

    def test_offset_zero_on_a_wrapped_log_is_rejected(self):
        """Below start_offset is out of range, even if it is 0."""
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(bytes(range(150))), 0, "append")
        self.assertEqual(wal.start, 86)
        rc, _got, _chunks, _consumed = self.replay_chunks(wal, 0, -1)
        self.assertNotEqual(rc, 0,
                            "replay(0) below start_offset=%d returned %d"
                            % (wal.start, rc))


# ---------------------------------------------------------------------------
# 3. Persistence of reset / checksum / offsets
# ---------------------------------------------------------------------------


class TestPersistence(BugBase):
    OPTS = {"max_file_size": 1024}

    def test_reset_is_persisted(self):
        """mwal_reset must survive reopen (it is the checkpoint primitive)."""
        wal = self.open(**self.OPTS)
        self.assert_rc(wal.append(b"A" * 100), 0, "append")
        self.assert_rc(self.lib.mwal_reset(wal.handle, 100, 12345), 0, "reset")
        self.close_persisting(wal)
        self.assert_reopen_state(self.OPTS, (100, 100, 12345),
                                 "state after reset + reopen")

    def test_checksum_seeded_by_reset_is_persisted(self):
        wal = self.open(**self.OPTS)
        self.assert_rc(self.lib.mwal_reset(wal.handle, 7, 0xDEADBEEF), 0, "reset")
        self.close_persisting(wal)
        wal = self.open(**self.OPTS)
        self.assertEqual(wal.cksm, 0xDEADBEEF, "checksum lost across reopen")

    def test_end_offset_survives_reopen_cycles(self):
        overrides = {"max_file_size": 4096}
        wal = self.open(**overrides)
        for cycle in range(4):
            self.assert_rc(wal.append(b"cycle%d|" % cycle), 0, "append")
            self.close_persisting(wal)
            wal = self.assert_reopen_state(overrides, (0, 7 * (cycle + 1)),
                                           "end offset after cycle %d" % cycle)
        self.assertEqual(self.replay_chunks(wal)[1],
                         b"".join(b"cycle%d|" % i for i in range(4)),
                         "stream changed across reopen cycles")

    def test_meta_header_offset_and_user_meta_window(self):
        """Control header is 1 KiB; user metadata starts right after it."""
        overrides = {"max_file_size": 1024, "user_meta_size": 32}
        wal = self.open(**overrides)
        self.assert_rc(wal.append(b"abc"), 0, "append")
        ctypes.memmove(self.lib.mwal_user_meta(wal.handle), b"U" * 32, 32)
        self.assert_rc(self.lib.mwal_reset(wal.handle, 0, 0), 0, "reset")
        self.close_persisting(wal)
        raw = self.read_file(self.path("mwal.meta"))
        self.assertEqual(len(raw), 1024 + 32, "meta file size")
        self.assertEqual(raw[1024:], b"U" * 32,
                         "user metadata window moved away from offset 1024")

    def test_smaller_user_meta_size_does_not_delete_metadata(self):
        """Opening with a smaller ``user_meta_size`` must not truncate data.

        mwal_open unconditionally ``mwal_ftruncate``s meta to
        ``user_meta_size + 1024``, so a reopen with a smaller configured size
        silently drops the previously synced metadata tail.
        """
        big = {"max_file_size": 4096, "user_meta_size": 256}
        small = {"max_file_size": 4096, "user_meta_size": 16}
        wal = self.open(**big)
        self.assert_rc(wal.append(b"record"), 0, "append")
        ctypes.memmove(self.lib.mwal_user_meta(wal.handle), b"S" * 256, 256)
        self.close_persisting(wal)

        self.close_persisting(self.open(**small))
        wal = self.open(**big)
        self.assertEqual(ctypes.string_at(self.lib.mwal_user_meta(wal.handle), 256),
                         b"S" * 256,
                         "user metadata destroyed by opening with a smaller "
                         "user_meta_size")

    def test_failed_open_leaves_the_meta_file_untouched(self):
        """mwal_open truncates+mmaps meta *before* the log is validated."""
        wal = self.open(max_file_size=4096)
        self.assert_rc(wal.append(b"durable-record"), 0, "append")
        self.close_persisting(wal)
        before = self.read_file(self.path("mwal.meta"))

        log = self.path("mwal.log")
        os.remove(log)
        os.mkdir(log)
        self.open_error(max_file_size=4096)
        os.rmdir(log)
        self.assertEqual(before, self.read_file(self.path("mwal.meta")),
                         "a failed mwal_open rewrote the meta file")


# ---------------------------------------------------------------------------
# 4. Crash, partial writes and flush lies
# ---------------------------------------------------------------------------


class TestCrashDurability(BugBase):
    @unittest.skipIf(os.name == "nt", "needs POSIX SIGKILL / fork")
    def test_synced_bytes_survive_a_killed_writer(self):
        """mwal_sync + mwal_sync_meta must be durable across SIGKILL."""
        chunks = [b"durable-%03d;" % i * 8 for i in range(32)]
        payload = b"".join(chunks)
        max_file_size = 1 << 16
        proc = self.spawn_writer(self.dir, chunks, sync=True, kill=True)
        out, err = self.wait(proc)
        self.assertIn("SYNCED", out, "writer never reached its sync point:\n" + err)

        wal = self.open(max_file_size=max_file_size)
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, payload,
                         "%d of %d synced bytes survived writer death"
                         % (len(got), len(payload)))

    def test_unflushed_writes_are_a_clean_prefix(self):
        """Unsynced appends may be lost but must never become garbage."""
        chunks = [b"u%03d|" % i * 40 for i in range(5)]
        expected = b"".join(chunks)
        proc = self.spawn_writer(self.dir, chunks, sync=False, kill=False)
        out, err = self.wait(proc)
        self.assertIn("UNSYNCED", out, "writer failed:\n" + err)

        wal = self.open(max_file_size=1 << 16)
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertTrue(expected.startswith(got),
                        "recovered %d bytes are not a prefix of what was "
                        "written" % len(got))

    def test_crash_with_sync_loses_nothing(self):
        """os._exit after a successful sync must lose no confirmed byte."""
        chunks = [b"rec-%02d:%s;" % (i, bytes([65 + i]) * 64) for i in range(6)]
        expected = b"".join(chunks)
        proc = self.spawn_writer(self.dir, chunks, sync=True, kill=False)
        out, err = self.wait(proc)
        self.assertIn("SYNCED", out, "writer failed:\n" + err)

        wal = self.open(max_file_size=1 << 16)
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, expected,
                         "recovery after os._exit returned %d of %d bytes"
                         % (len(got), len(expected)))

    def test_recovery_then_append_is_contiguous(self):
        overrides = {"max_file_size": 1024}
        wal = self.open(**overrides)
        self.assert_rc(wal.append(b"first|"), 0, "append")
        self.close_persisting(wal)
        self.assert_reopen_state(overrides, (0, 6), "after first record")
        wal = self.open(**overrides)
        self.assert_rc(wal.append(b"second|"), 0, "append")
        self.close_persisting(wal)
        wal = self.open(**overrides)
        self.assertEqual(self.replay_chunks(wal)[1], b"first|second|",
                         "records duplicated or overwritten after recovery")

    def test_wrap_then_reopen_keeps_the_window(self):
        overrides = {"max_file_size": 64}
        data = bytes(range(200))
        wal = self.open(**overrides)
        self.assert_rc(wal.append(data), 0, "append")
        self.close_persisting(wal)
        wal = self.assert_reopen_state(overrides, (136, 200), "after wrap")
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, data[136:], "wrapped window shifted after reopen")

    def test_truncate_at_every_byte_offset_yields_a_prefix(self):
        """Every truncation is a legal crash image: prefix or complete frames.

        ``cut == 0`` is the preallocation mask and is pinned by
        ``TestBoundaries.test_zero_byte_log``; from cut == 1 on, whatever does
        come back must be exactly a prefix of what was written.
        """
        records = [frame(OP_SET, b"alpha", b"1"),
                   frame(OP_SET, b"bravo", b"2"),
                   frame(OP_SET, b"caf\xe9", "Привет".encode("utf-8")),
                   frame(OP_SET, b"emoji", "\U0001F600".encode("utf-8"))]
        full = b"".join(records)
        for cut in range(1, len(full) + 1):
            with self.subTest(cut=cut):
                directory = self.fresh()
                wal = self.open_in(directory, max_file_size=4096)
                self.assert_rc(wal.append(full), 0, "append")
                self.close_persisting(wal)
                with open(os.path.join(directory, "mwal.log"), "r+b") as fh:
                    fh.truncate(cut)
                wal = self.open_in(directory, max_file_size=4096)
                rc, got, _chunks, _consumed = self.replay_chunks(wal)
                self.assert_rc(rc, 0, "replay after truncate(%d)" % cut)
                self.assertTrue(full.startswith(got),
                                "truncate(%d) returned bytes that are not a "
                                "prefix of the written stream" % cut)

    def test_truncate_to_zero_does_not_replay_zero_fill(self):
        """An externally emptied log must not replay NUL padding.

        The log is preallocated, so mwal_open ftruncates a short log straight
        back up with zeros; nothing validates the data against the metadata,
        so the zeros are served as if they had been appended.
        """
        directory = self.dir
        wal = self.open_in(directory, max_file_size=4096)
        self.assert_rc(wal.append(frame(OP_SET, b"alpha", b"1")), 0, "append")
        self.close_persisting(wal)
        with open(os.path.join(directory, "mwal.log"), "r+b") as fh:
            fh.truncate(0)
        wal = self.open_in(directory, max_file_size=4096)
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, b"",
                         "an emptied log replayed %d bytes of NUL padding"
                         % len(got))

    # -- child process plumbing -----------------------------------------
    def spawn_writer(self, directory, chunks, sync, kill):
        if kill and os.name == "nt":
            self.skipTest("SIGKILL unavailable on Windows")
        args = [sys.executable, os.path.abspath(__file__), _CHILD_FLAG,
                os.path.abspath(harness.LIB_PATH), directory,
                "1" if sync else "0", "1" if kill else "0"]
        args += [c.decode("latin-1") for c in chunks]
        return subprocess.Popen(args, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True,
                                encoding="utf-8", errors="replace")

    @staticmethod
    def wait(proc, timeout=120):
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            err = (err or "") + "\n[timeout]"
        return out or "", err or ""


def _run_child(argv):
    """Writer child: argv is lib, dir, sync:0|1, kill:0|1, chunks..."""
    lib_path, directory, sync, kill = argv[0], argv[1], argv[2] == "1", argv[3] == "1"
    chunks = [c.encode("latin-1") for c in argv[4:]]
    lib = ctypes.CDLL(lib_path)
    lib.mwal_open.argtypes = [ctypes.c_char_p, ctypes.POINTER(MwalOptions),
                              ctypes.POINTER(c_void_p)]
    lib.mwal_append.argtypes = [c_void_p, c_void_p, ctypes.c_size_t]
    opts = options(max_file_size=1 << 16)
    handle = c_void_p()
    if lib.mwal_open(os.fsencode(directory), ctypes.byref(opts),
                     ctypes.byref(handle)) != 0:
        print("OPENFAIL", flush=True)
        return 3
    for chunk in chunks:
        buf = ctypes.create_string_buffer(chunk, len(chunk))
        if lib.mwal_append(handle, ctypes.cast(buf, c_void_p), len(chunk)) != 0:
            print("APPENDFAIL", flush=True)
            return 4
    if sync:
        lib.mwal_sync(handle)
        lib.mwal_sync_meta(handle)
        print("SYNCED %d" % len(chunks), flush=True)
    else:
        print("UNSYNCED %d" % len(chunks), flush=True)
    if kill:
        import signal
        os.kill(os.getpid(), signal.SIGKILL)
    os._exit(0)  # no mwal_close, no atexit, no flush of our own


# ---------------------------------------------------------------------------
# 5. Silent corruption: encoding, separators, framing
# ---------------------------------------------------------------------------


class TestEncodingCorruption(BugBase):
    def test_torture_utf8_round_trip(self):
        """CJK, Cyrillic, 4-byte emoji, ZWJ, NUL, separators survive intact."""
        records = [frame(OP_SET, b"k%02d" % i, t.encode("utf-8"), i)
                   for i, t in enumerate(TORTURE_STRINGS)]
        wal = self.open(max_file_size=1 << 20)
        for record in records:
            self.assert_rc(wal.append(record), 0, "append")
        self.close_persisting(wal)
        wal = self.open(max_file_size=1 << 20)
        rc, blob, _chunks, parsed = self.replay_all(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(blob, b"".join(records), "byte stream changed")
        for i, text in enumerate(TORTURE_STRINGS):
            self.assertEqual(parsed[i][2], text.encode("utf-8"),
                             "mojibake in payload %d (%r)" % (i, text))

    def test_end_offset_is_a_byte_length_not_a_character_count(self):
        """``len(str)`` must never leak into a byte-oriented offset."""
        for text in TORTURE_STRINGS:
            encoded = text.encode("utf-8")
            if len(encoded) == len(text):
                continue
            with self.subTest(text=text):
                wal = self.open(max_file_size=1 << 16)
                record = frame(OP_SET, b"k", encoded)
                self.assert_rc(wal.append(record), 0, "append")
                self.assertEqual(wal.end, len(record),
                                 "end offset %d != byte length %d for %r"
                                 % (wal.end, len(record), text))

    def test_invalid_utf8_is_preserved_verbatim(self):
        records = [frame(OP_SET, b"bad%d" % i, frag, i)
                   for i, frag in enumerate(INVALID_UTF8)]
        wal = self.open(max_file_size=1 << 16)
        for record in records:
            self.assert_rc(wal.append(record), 0, "append")
        self.close_persisting(wal)
        wal = self.open(max_file_size=1 << 16)
        rc, _blob, _chunks, parsed = self.replay_all(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual([p[2] for p in parsed], INVALID_UTF8,
                         "invalid bytes were altered or rejected")

    def test_nul_and_separators_are_not_delimiters(self):
        value = b"a\x00b\n\tc\r\n\x00" + MAGIC + b"\x00\x00"
        record = frame(OP_SET, b"k", value)
        wal = self.open(max_file_size=1 << 16)
        self.assert_rc(wal.append(record), 0, "append")
        rc, blob, _chunks, parsed = self.replay_all(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(parsed[0][2], value,
                         "NUL / separators / magic bytes inside the payload changed")

    def test_record_boundary_split_by_the_wrap(self):
        """Ring wrap cuts the callback stream; frames must reassemble."""
        records = [frame(OP_SET, b"k%02d" % i, bytes([i]) * 7, i) for i in range(20)]
        stream = b"".join(records)
        wal = self.open(max_file_size=256, ring_cache_size=13)
        self.assert_rc(wal.append(stream), 0, "append")
        start = wal.start
        self.assertGreater(start, 0, "test needs a wrapped log")
        rc, blob, chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(blob, stream[len(stream) - (wal.end - start):],
                         "wrapped window mis-served")
        self.assertGreater(len(chunks), 1, "replay was not split by the wrap")
        known = set(records)
        for parsed in parse_frames(blob, skip_leading_garbage=True):
            self.assertIn(frame(parsed[0], parsed[1], parsed[2], parsed[3]), known,
                          "a frame recovered from the wrap was never written")

    def test_state_recovered_across_a_wrap_matches_the_model(self):
        """Frame the log by the record boundaries actually appended."""
        rng = random.Random(20261202)
        stream = b""
        wal = self.open(max_file_size=128, ring_cache_size=40)
        for seq in range(40):
            key = b"k%d" % rng.randrange(5)
            value = TORTURE_STRINGS[rng.randrange(len(TORTURE_STRINGS))]
            record = frame(OP_SET, key, value.encode("utf-8") + b"#%d" % seq, seq)
            self.assert_rc(wal.append(record), 0, "append seq %d" % seq)
            stream += record
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        retained = stream[len(stream) - (wal.end - wal.start):]
        self.assertEqual(got, retained,
                         "recovered window is not the tail of the stream")
        expected = apply_frames({}, parse_frames(retained, skip_leading_garbage=True))
        recovered = apply_frames({}, parse_frames(got, skip_leading_garbage=True))
        self.assertEqual(recovered, expected,
                         "state rebuilt from the wrapped window differs "
                         "from the model")


# ---------------------------------------------------------------------------
# 6. Boundaries and resource abuse
# ---------------------------------------------------------------------------


class TestBoundaries(BugBase):
    def test_zero_and_single_byte_log(self):
        for payload in (b"", b"\xff"):
            with self.subTest(payload=payload):
                directory = self.fresh()
                wal = self.open_in(directory, max_file_size=4096)
                self.close_persisting(wal)
                self.write_file(os.path.join(directory, "mwal.log"), payload)
                wal = self.open_in(directory, max_file_size=4096)
                rc, got, _chunks, _consumed = self.replay_chunks(wal)
                self.assert_rc(rc, 0, "replay of a %d-byte log" % len(payload))
                self.assertEqual(got, b"", "short log replayed data")

    def test_overflowing_length_header_stays_opaque(self):
        """A huge length inside a payload is data, never an allocation hint."""
        evil = MAGIC + struct.pack("<BHIQ", OP_SET, 0, 0xFFFFFFFF, 1) + b"xy"
        wal = self.open(max_file_size=8192)
        self.assert_rc(wal.append(evil), 0, "append")
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, evil, "opaque payload with a huge length changed")

    def test_multi_megabyte_multibyte_blob(self):
        blob = ("Привет你好\U0001F600" * 50000).encode("utf-8")
        self.assertGreater(len(blob), 1 << 20)
        overrides = {"max_file_size": len(blob) * 3, "ring_cache_size": 4096}
        wal = self.open(**overrides)
        self.assert_rc(wal.append(blob), 0, "bulk append")
        self.assertEqual(wal.end, len(blob), "end offset after bulk append")
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, blob, "multi-MB blob corrupted")

    def test_exact_fill_and_wrap_boundaries(self):
        for sizes in ((63, 1, 1), (64, 1, 63)):
            with self.subTest(sizes=sizes):
                directory = self.fresh()
                wal = self.open_in(directory, max_file_size=64)
                for size in sizes:
                    self.assert_rc(wal.append(b"x" * size), 0, "append %d" % size)
                total = sum(sizes)
                self.assertEqual(wal.end, total, "end offset after boundary appends")
                self.assertEqual(wal.start, max(0, total - 64), "start offset")
                rc, got, _chunks, _consumed = self.replay_chunks(wal)
                self.assert_rc(rc, 0, "replay")
                self.assertEqual(got, b"x" * (total - wal.start), "window length")

    def test_impossible_allocations_are_rejected(self):
        for name, overrides in (("ring", {"ring_cache_size": 1 << 63}),
                                ("meta", {"user_meta_size": (1 << 64) - 1})):
            with self.subTest(option=name):
                wal = self.open_error(**({"max_file_size": 64} | overrides))
                self.assertIsNone(wal, "impossible %s size was accepted" % name)

    def test_single_byte_segment_and_oversized_append(self):
        wal = self.open(max_file_size=1)
        self.assert_rc(wal.append(b"abc"), 0, "append larger than segment")
        self.assertEqual(wal.end, 3, "end offset")
        rc, got, _chunks, _consumed = self.replay_chunks(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, b"c", "only the last byte fits a 1-byte segment")

    def test_options_are_copied_at_open(self):
        """Destroying the options after open must not affect the handle."""
        ptr = self.lib.mwal_options_create()
        self.assertTrue(ptr, "mwal_options_create returned NULL")
        opts = MwalOptions.from_address(ptr)
        opts.max_file_size = 128
        handle = c_void_p()
        self.assert_rc(self.lib.mwal_open(os.fsencode(self.dir), ctypes.byref(opts),
                                     ctypes.byref(handle)), 0, "open")
        wal = Wal(handle)
        self._wals.append(wal)
        self.lib.mwal_options_destroy(ptr)
        self.assert_rc(wal.append(b"still-works"), 0, "append")
        self.assertEqual(wal.end, 11, "end offset after options were freed")


# ---------------------------------------------------------------------------
# 7. Source and contract checks that need no library call
# ---------------------------------------------------------------------------


class TestSourceContract(BugBase):
    def test_sources_have_no_byte_order_mark(self):
        for path in (SRC, HDR):
            with self.subTest(file=os.path.basename(path)):
                self.assertNotEqual(self.read_file(path)[:3], b"\xef\xbb\xbf",
                                    "%s starts with a UTF-8 BOM"
                                    % os.path.basename(path))

    def test_paths_are_joined_with_the_platform_separator(self):
        lines = [l.strip() for l in self.read_file(SRC).decode("utf-8-sig").splitlines()
                 if "sprintf" in l and "%s/%s" in l]
        self.assertEqual(lines, [],
                         "mwal.c joins paths with a hard-coded '/':\n" + "\n".join(lines))

    def test_open_contract_matches_header(self):
        """mwal.h documents NULL options as "defaults"; pin which one wins."""
        handle = c_void_p()
        rc = self.lib.mwal_open(os.fsencode(self.dir), None, ctypes.byref(handle))
        if rc == 0:
            self.lib.mwal_close(handle)
        self.assertEqual(rc, 0,
                         "mwal_open(dir, NULL, &wal) returned %d although "
                         "mwal.h documents NULL as the defaults" % rc)

    def test_replay_contract_uses_the_documented_error_code(self):
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"abc"), 0, "append")
        rc, _got, _chunks, _consumed = self.replay_chunks(wal, wal.end + 1, -1)
        self.assertEqual(rc, -104,
                         "mwal_replay returned %d for an out-of-range offset; "
                         "mwal.h documents MWAL_ERR_INVALID_OFFSET (-104)" % rc)


# ---------------------------------------------------------------------------
# Entry point (pytest collects the classes above on its own)
# ---------------------------------------------------------------------------


def _configure():
    """Build/load once through test_mwal's machinery, whatever runs us."""
    if harness.LIB is not None:
        return
    args = harness.parse_args([])
    atexit.register(harness.cleanup)
    lib = harness.build_and_load(False, args.compiler, False)
    harness.LIB = lib
    harness.bind(lib)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-k", "--pattern", help="only tests matching")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("--compiler")
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("--coverage", action="store_true")
    parser.add_argument("--keep", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == _CHILD_FLAG:
        return _run_child(argv[1:])
    args = parse_args(argv)
    harness.KEEP = bool(args.keep)
    harness.COVERAGE = bool(args.coverage)
    if harness.LIB is None:
        atexit.register(harness.cleanup)
        try:
            lib = harness.build_and_load(args.sanitize, args.compiler,
                                         harness.COVERAGE)
        except harness.BuildError as exc:
            print("[error] %s" % exc, file=sys.stderr)
            return 1
        harness.LIB = lib
        harness.bind(lib)

    loader = unittest.TestLoader()
    if args.pattern:
        loader.testNamePatterns = ["*%s*" % args.pattern]
    suite = loader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(
        stream=sys.stdout,
        verbosity=2 if args.verbose else 0,
        descriptions=True,
        resultclass=unittest.TextTestResult if args.quiet else harness.HumanResult,
    ).run(suite)
    if harness.COVERAGE:
        harness.report_coverage()
    print()
    if result.wasSuccessful():
        print("RESULT: PASS (%d tests, %d skipped)"
              % (result.testsRun, len(result.skipped)))
        return 0
    print("RESULT: FAIL (%d failures, %d errors)"
          % (len(result.failures), len(result.errors)))
    return 1


if __name__ == "__main__":
    sys.exit(main())
