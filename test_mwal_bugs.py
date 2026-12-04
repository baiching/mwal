"""Adversarial bug-hunt tests for mwal (the WAL in mwal.c / mwal.h).

Standard library only.  ``pytest`` is optional: these are plain
``unittest.TestCase`` classes (matched by the default ``test*.py`` pattern),
runnable as ``pytest test_mwal_bugs.py`` or ``python test_mwal_bugs.py``.

Every test names the invariant it breaks.  Targets: replay-length truncation,
wrap arithmetic, reset persistence, crash/durability, encoding and framing
corruption, and boundary abuse.
"""

from __future__ import annotations

import ctypes
import os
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
    REPLAY_FUNC,
    MwalHandle,
    MwalOptions,
    c_void_p,
    options,
)

SRC = os.path.join(harness.HERE, "mwal.c")
HDR = os.path.join(harness.HERE, "mwal.h")
LIB = harness.LIB  # rebound for every class by BugBase.setUpClass

_CHILD_FLAG = "--mwal-child"

# ---------------------------------------------------------------------------
# Frame format: magic + op/kl/vl/seq + key + value + crc32
# ---------------------------------------------------------------------------
MAGIC = b"MWALR1\x00"
OP_SET, OP_DEL, OP_INC = 1, 2, 3
_FRAME_HEAD = struct.calcsize("<BHIQ")          # op, keylen, vallen, seq
_FRAME_OVERHEAD = len(MAGIC) + _FRAME_HEAD + 4  # + crc32


def frame(op, key, value=b"", seq=0):
    """One self-describing frame with a trailing CRC-32."""
    key, value = bytes(key), bytes(value)
    body = MAGIC + struct.pack("<BHIQ", op, len(key), len(value), seq) + key + value
    return body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)


def parse_frames(blob):
    """Decode a full stream; raise on garbage, stop on a torn tail."""
    pos, out = 0, []
    while pos + _FRAME_OVERHEAD <= len(blob):
        if not blob.startswith(MAGIC, pos):
            raise ValueError("bad magic at byte %d" % pos)
        op, kl, vl, seq = struct.unpack_from("<BHIQ", blob, pos + len(MAGIC))
        total = _FRAME_OVERHEAD + kl + vl
        if pos + total > len(blob):
            break
        stored = struct.unpack_from("<I", blob, pos + total - 4)[0]
        if stored != zlib.crc32(blob[pos:pos + total - 4]) & 0xFFFFFFFF:
            raise ValueError("crc mismatch at byte %d" % pos)
        k0 = pos + len(MAGIC) + _FRAME_HEAD
        out.append((op, blob[k0:k0 + kl], blob[k0 + kl:k0 + kl + vl], seq))
        pos += total
    return out


# Payloads that break len(str) vs len(bytes) and delimiter assumptions.
TORTURE = [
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


class BugBase(harness.Base):
    """Per-test scratch dir in the harness TMP_ROOT plus small helpers."""

    @classmethod
    def setUpClass(cls):
        global LIB
        LIB = harness.LIB
        super().setUpClass()

    # -- scratch files ---------------------------------------------------
    def open_in(self, directory, **opts):
        return self._open_at(directory, options(**opts), 0)

    def log(self, directory=None):
        return os.path.join(directory or self.dir, "mwal.log")

    def read(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def write(self, path, data):
        with open(path, "wb") as fh:
            fh.write(data)

    def persist(self, wal):
        self.assert_rc(LIB.mwal_sync(wal.handle), 0, "mwal_sync")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0, "mwal_sync_meta")
        return wal.close()

    # -- replay ----------------------------------------------------------
    def replay(self, wal, offset=0, limit=-1):
        chunks = []

        def _cb(ptr, length, _user):
            chunks.append(ctypes.string_at(ptr, length) if length else b"")
            return length

        rc = LIB.mwal_replay(wal.handle, ctypes.c_size_t(offset),
                             ctypes.c_int64(limit), REPLAY_FUNC(_cb), None)
        return rc, b"".join(chunks), chunks

    def appended(self, wal, payload):
        self.assert_rc(wal.append(payload), 0, "append %d bytes" % len(payload))

    # -- white box -------------------------------------------------------
    def meta(self, wal):
        """Writable view of the live control header."""
        return ctypes.cast(wal.handle, ctypes.POINTER(MwalHandle)).contents.meta.contents


# ===========================================================================
# 1. limit_len: signed/unsigned truncation inside mwal_replay
# ===========================================================================


class TestReplayLimit(BugBase):
    """mwal_replay clamps ``total`` with ``limit_len < total`` (int64 vs size_t)."""

    def test_huge_request_is_clamped_by_unsigned_conversion(self):
        """A limit below ``total`` must clamp; a huge one must not matter.

        ``limit_len`` is int64 while ``total`` is size_t, so the comparison at
        mwal.c:520 runs in unsigned arithmetic.  Every negative limit becomes
        a huge unsigned value, and the ``limit_len > 0`` guard is the only
        thing keeping them out -- the guard hides the arithmetic bug instead
        of there not being one.
        """
        wal = self.open(max_file_size=4096)
        self.appended(wal, bytes(range(200)))
        # limit_len = -1 (documented "replay to the end")
        rc, got, _ = self.replay(wal, 0, -1)
        self.assert_rc(rc, 0, "negative limit")
        self.assertEqual(len(got), 200, "negative limit must replay everything")
        # limit_len = -2**63 (must also mean "everything", not empty)
        rc, got, _ = self.replay(wal, 0, -(1 << 63))
        self.assert_rc(rc, 0, "INT64_MIN limit")
        self.assertEqual(len(got), 200, "INT64_MIN limit replayed wrong amount")

    def test_limit_zero_replays_nothing(self):
        """``limit_len`` is a maximum: 0 means 0 bytes.

        The clamp is ``if (limit_len > 0 && limit_len < total)``, so 0 falls
        through and replays the whole tail.  ``tests/mwal_test_all.c`` draws
        a random limit and expects 0 to mean 0, which makes that test flaky.
        """
        wal = self.open(max_file_size=64)
        self.appended(wal, b"abcdef")
        rc, got, _ = self.replay(wal, 0, 0)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, b"", "limit_len=0 replayed %d bytes" % len(got))

    def test_limit_larger_than_span_is_harmless(self):
        wal = self.open(max_file_size=64)
        self.appended(wal, b"abc")
        for limit in (4, 1 << 40, (1 << 63) - 1):
            with self.subTest(limit=limit):
                rc, got, _ = self.replay(wal, 0, limit)
                self.assert_rc(rc, 0, "replay")
                self.assertEqual(got, b"abc", "limit above span changed mid-stream")

    def test_ring_cache_split_path_never_exceeds_limit(self):
        """The ring path clamps ``total`` but then serves from ``data_len``."""
        wal = self.open(max_file_size=64, ring_cache_size=16)
        data = bytes(range(40))
        self.appended(wal, data)
        for offset, limit in ((24, 1), (24, 3), (25, 2), (39, 1)):
            with self.subTest(offset=offset, limit=limit):
                rc, got, _ = self.replay(wal, offset, limit)
                self.assert_rc(rc, 0, "replay")
                self.assertLessEqual(len(got), limit,
                                     "callback got %d bytes for limit %d"
                                     % (len(got), limit))
                self.assertEqual(got, data[offset:offset + limit])

    def test_mmap_split_path_never_exceeds_limit(self):
        """Same clamp/serve disagreement on the mmap path across a wrap."""
        wal = self.open(max_file_size=16)
        data = bytes(range(45))
        self.appended(wal, data)
        for offset, limit in ((29, 1), (30, 2), (44, 1)):
            with self.subTest(offset=offset, limit=limit):
                rc, got, _ = self.replay(wal, offset, limit)
                self.assert_rc(rc, 0, "replay")
                self.assertLessEqual(len(got), limit)
                self.assertEqual(got, data[offset:offset + limit])


# ===========================================================================
# 2. Offset arithmetic on a wrapped log
# ===========================================================================


class TestWrapArithmetic(BugBase):
    def test_every_offset_and_limit_is_byte_exact(self):
        """The served span is derived from ``start_pos``/``total``.

        Those two are computed from different quantities (file position vs
        logical distance), so a wrap plus a limit can skip or duplicate bytes.
        """
        wal = self.open(max_file_size=64)
        data = bytes(range(150))
        self.appended(wal, data)
        self.assertEqual((wal.start, wal.end), (86, 150))
        # offset 0 lies below the retained window; it must be rejected, not
        # served as if it were start_offset.
        rc, got, _ = self.replay(wal, 0, -1)
        self.assertNotEqual(rc, 0,
                            "replay(0) on a wrapped log returned %r instead of "
                            "an out-of-range error (start_offset is %d)"
                            % (rc, wal.start))
        for offset in range(86, 151):
            for limit in (-1, 0, 1, 150 - offset, 151 - offset):
                with self.subTest(offset=offset, limit=limit):
                    rc, got, _ = self.replay(wal, offset, limit)
                    self.assert_rc(rc, 0, "replay")
                    want = data[offset:]
                    if limit >= 0:
                        want = want[:limit]
                    self.assertEqual(got, want,
                                     "offset=%d limit=%d: got %d bytes, want %d"
                                     % (offset, limit, len(got), len(want)))

    def test_ring_cache_shorter_than_span(self):
        """``ring_cache_idx >= data_len`` picks the cache branch.

        If the span exceeds the cache, replay must fall back to the file.
        The guard compares an index with a length, so a cache smaller than the
        span can select a negative ring position.
        """
        wal = self.open(max_file_size=4096, ring_cache_size=7)
        self.appended(wal, b"0123456789")
        self.appended(wal, bytes(range(200)))
        for offset in (190, 195, 200, 205, wal.end - 1):
            with self.subTest(offset=offset):
                rc, got, _ = self.replay(wal, offset, -1)
                self.assert_rc(rc, 0, "replay")
                self.assertEqual(len(got), wal.end - offset,
                                 "ring cache served %d bytes for a %d-byte span"
                                 % (len(got), wal.end - offset))

    def test_ring_cache_larger_than_span(self):
        wal = self.open(max_file_size=4096, ring_cache_size=1000)
        data = (bytes(range(256)) * 2)
        self.appended(wal, data)
        for offset in range(0, len(data), 37):
            with self.subTest(offset=offset):
                rc, got, _ = self.replay(wal, offset, -1)
                self.assert_rc(rc, 0, "replay")
                self.assertEqual(got, data[offset:], "wrong window from ring cache")

    def test_log_file_pos_equals_end_modulo_size(self):
        """``log_file_pos`` must always equal ``log_end_offset % max_file_size``."""
        wal = self.open(max_file_size=100)
        for n in (1, 37, 62, 1, 200, 3):
            self.appended(wal, b"z" * n)
            meta = self.meta(wal)
            self.assertEqual(meta.log_file_pos, meta.log_end_offset % 100,
                             "file cursor drifted from the logical offset")
            self.assertEqual(meta.log_end_offset - meta.log_start_offset,
                             min(meta.log_end_offset, 100),
                             "logical window is not bounded by max_file_size")


# ===========================================================================
# 3. Persistence of reset / checksum / offsets
# ===========================================================================


class TestPersistence(BugBase):
    def test_reset_is_persisted(self):
        directory = self.dir
        wal = self.open_in(directory, max_file_size=1024)
        self.appended(wal, b"A" * 100)
        self.assert_rc(LIB.mwal_reset(wal.handle, 100, 4242), 0, "reset")
        self.persist(wal)
        wal = self.open_in(directory, max_file_size=1024)
        self.assert_state(wal, 100, 100, 4242, "state after reset + reopen")

    def test_end_offset_survives_reopen_cycles(self):
        directory = self.dir
        wal = self.open_in(directory, max_file_size=4096)
        for cycle in range(4):
            self.appended(wal, b"cycle%d|" % cycle)
            self.persist(wal)
            wal = self.open_in(directory, max_file_size=4096)
            self.assertEqual(wal.end, 7 * (cycle + 1),
                             "end offset drifted on cycle %d" % cycle)
        self.assertEqual(self.replay(wal)[1], b"".join(b"cycle%d|" % i for i in range(4)),
                         "stream changed across reopen cycles")

    def test_failed_open_leaves_meta_untouched(self):
        """mwal_open truncates+mmaps the meta *before* validating the log."""
        wal = self.open_in(self.dir, max_file_size=4096)
        self.appended(wal, b"durable-record")
        self.persist(wal)
        before = self.read(self.p("mwal.meta"))
        log = self.log()
        os.remove(log)
        os.mkdir(log)
        opts = options(max_file_size=4096)
        rc = LIB.mwal_open(os.fsencode(self.dir), ctypes.byref(opts),
                           ctypes.byref(c_void_p()))
        self.assertNotEqual(rc, 0, "open of a WAL whose log is a directory")
        os.rmdir(log)
        self.assertEqual(before, self.read(self.p("mwal.meta")),
                         "a failed open rewrote the meta file")
        wal.close()

    def test_meta_offsets_are_published_before_the_log_is_synced(self):
        """Metadata must not describe records the log cannot deliver.

        The offsets live in the same mapping as user metadata, so a bare
        mwal_sync_meta publishes end_offset for bytes that were never
        fsynced.  A crash between the two leaves metadata that promises
        records the log may not hold.
        """
        wal = self.open(max_file_size=4096, user_meta_size=8)
        self.appended(wal, b"abc")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0, "sync_meta")
        published = int.from_bytes(self.read(self.p("mwal.meta"))[8:16], "little")
        self.assertEqual(published, 3,
                         "sync_meta published end_offset=%d before the log was "
                         "synced" % published)
        wal.close()

    def test_smaller_user_meta_size_does_not_delete_metadata(self):
        """mwal_open ftruncates meta to user_meta_size + 1024 on every open."""
        big = options(max_file_size=4096, user_meta_size=256)
        wal = self.open(big)
        ctypes.memmove(LIB.mwal_user_meta(wal.handle), b"S" * 256, 256)
        self.persist(wal)
        small = options(max_file_size=4096, user_meta_size=16)
        wal = self.open(small)
        self.persist(wal)
        wal = self.open(big)
        self.assertEqual(ctypes.string_at(LIB.mwal_user_meta(wal.handle), 256),
                         b"S" * 256, "user metadata destroyed by a smaller reopen")


# ===========================================================================
# 4. Crashes, partial writes, flush lies
# ===========================================================================


class TestCrashDurability(BugBase):
    def _spawn(self, directory, chunks, sync=True):
        # argv: flag, lib path, directory, sync, chunk...  (see _run_child)
        args = [sys.executable, os.path.abspath(__file__), _CHILD_FLAG,
                os.path.abspath(harness.LIB_PATH), directory,
                "1" if sync else "0"]
        args += [c.decode("latin-1") for c in chunks]
        return subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace")

    @staticmethod
    def _finish(proc):
        try:
            out, err = proc.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            err = (err or "") + "\n[timeout]"
        return out or "", err or ""

    def test_os_exit_without_close_keeps_synced_prefix(self):
        """``os._exit`` skips close and destructors; synced data must survive."""
        directory = self.dir
        chunks = [b"rec-%02d:%s;" % (i, bytes([65 + i]) * 64) for i in range(6)]
        proc = self._spawn(directory, chunks)
        out, err = self._finish(proc)
        self.assertIn("SYNCED", out, "child failed: %s %s" % (out, err))
        wal = self.open_in(directory, max_file_size=1 << 16)
        rc, got, _ = self.replay(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, b"".join(chunks),
                         "recovery after os._exit returned %d of %d confirmed bytes"
                         % (len(got), sum(map(len, chunks))))

    def test_unflushed_writes_are_a_clean_prefix(self):
        """Unsynced appends may be lost but must never be garbage."""
        directory = self.dir
        chunks = [b"u%03d" % i * 40 for i in range(5)]
        proc = self._spawn(directory, chunks, sync=False)
        out, err = self._finish(proc)
        self.assertIn("UNSYNCED", out, "child failed: %s %s" % (out, err))
        wal = self.open_in(directory, max_file_size=1 << 16)
        rc, got, _ = self.replay(wal)
        self.assert_rc(rc, 0, "replay")
        expected = b"".join(chunks)
        self.assertTrue(expected.startswith(got) or got == expected,
                        "recovered data is not a prefix of what was written")

    def test_truncate_at_every_byte_offset(self):
        """Truncating anywhere must yield a valid prefix of the frames.

        Every cut is a legal crash image: complete frames plus a torn one.
        Recovery may drop the torn frame, but every frame it *does* deliver
        must be byte-identical to an input frame and in order -- anything
        else is corruption manufactured by the WAL.  ``cut == 0`` is checked
        separately: the log is preallocated, so truncating to 0 is undone by
        mwal_open's ftruncate and the zero fill is served as a record.
        """
        records = [frame(OP_SET, b"alpha", b"1"),
                   frame(OP_SET, b"bravo", b"2"),
                   frame(OP_SET, b"caf\xe9", "Привет".encode("utf-8")),
                   frame(OP_SET, b"emoji", "\U0001F600".encode("utf-8"))]
        full = b"".join(records)
        boundaries = [sum(len(r) for r in records[:i]) for i in range(len(records) + 1)]
        # cut == 0 (and any cut inside the first frame) is the preallocation
        # mask: mwal_open ftruncates the log back to max_file_size and the
        # zero fill is then served as records.  Behaviour from cut == 1 on is
        # what this test pins; the zero-fill case has its own test.
        saw_zero_fill = False
        for cut in range(len(full) + 1):
            directory = tempfile.mkdtemp(prefix="cut%03d_" % cut, dir=harness.TMP_ROOT)
            self.addCleanup(shutil.rmtree, directory, True)
            wal = self.open_in(directory, max_file_size=4096)
            self.appended(wal, full)
            self.persist(wal)
            with open(self.log(directory), "r+b") as fh:
                fh.truncate(cut)
            wal = self.open_in(directory, max_file_size=4096)
            rc, got, _ = self.replay(wal, wal.start, -1)
            self.assert_rc(rc, 0, "replay after truncate(%d)" % cut)
            if got == full:
                continue
            if not full.startswith(got):
                if cut <= 1 and got and set(got) == {0}:
                    saw_zero_fill = True  # tracked by the zero-fill test
                    continue
                self.fail("truncate(%d) yielded bytes that are not a prefix "
                          "of the written stream" % cut)
            try:
                parsed = parse_frames(got)
            except ValueError as exc:
                self.fail("truncate(%d) yielded undecodable bytes: %s" % (cut, exc))
            kept = [i for i, end in enumerate(boundaries[1:]) if end <= cut]
            self.assertEqual(parsed, [parse_frames(full[boundaries[i]:boundaries[i + 1]])[0]
                                      for i in kept],
                             "truncate(%d) delivered frames from the wrong offset" % cut)
            wal.close()

    def test_truncate_to_zero_does_not_replay_zero_fill(self):
        """A log truncated to 0 bytes must not replay NUL padding as records.

        The preallocation mask: mwal_open ftruncates the log back up to
        max_file_size whenever it is shorter, so an externally truncated log
        is silently re-zeroed and, because nothing validates the data against
        the metadata, those zeros are served as if they were appended bytes.
        """
        directory = self.dir
        record = frame(OP_SET, b"alpha", b"1")
        wal = self.open_in(directory, max_file_size=4096)
        self.appended(wal, record)
        self.persist(wal)
        with open(self.log(directory), "r+b") as fh:
            fh.truncate(0)
        wal = self.open_in(directory, max_file_size=4096)
        rc, got, _ = self.replay(wal, wal.start, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, b"",
                         "a 0-byte log replayed %d bytes of NUL padding as "
                         "records" % len(got))

    def test_flushed_metadata_is_in_the_file(self):
        """After mwal_sync_meta the crash image must contain the new state."""
        wal = self.open(max_file_size=1 << 16)
        payload = b"durable-record" * 8
        self.appended(wal, payload)
        self.assert_rc(LIB.mwal_sync(wal.handle), 0, "sync")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0, "sync_meta")
        end = int.from_bytes(self.read(self.p("mwal.meta"))[8:16], "little")
        self.assertEqual(end, len(payload),
                         "meta file reports end=%d after %d synced bytes "
                         "(user-mode flush, never unmapped -> not committed)"
                         % (end, len(payload)))

    def test_recovery_then_append_is_contiguous(self):
        directory = self.dir
        wal = self.open_in(directory, max_file_size=1024)
        self.appended(wal, b"first|")
        self.persist(wal)
        wal = self.open_in(directory, max_file_size=1024)
        self.appended(wal, b"second|")
        self.persist(wal)
        wal = self.open_in(directory, max_file_size=1024)
        self.assertEqual(self.replay(wal)[1], b"first|second|",
                         "records duplicated or overwritten after recovery")

    def test_short_write_leaves_no_phantom_tail(self):
        """A partial ``write`` must not extend the replayable stream."""
        wal = self.open(max_file_size=64)
        self.appended(wal, b"complete-record|")
        end_before = wal.end
        meta = self.meta(wal)
        saved = meta.log_file_pos
        meta.log_file_pos = 63  # force a 1-byte remainder before the wrap
        try:
            rc = wal.append(b"oversized-pending-record")
        finally:
            meta.log_file_pos = saved
        wal2 = self.open_in(self.dir, max_file_size=64)
        rc2, got, _ = self.replay(wal2, 0, -1)
        self.assert_rc(rc2, 0, "replay")
        self.assertNotIn(b"oversized", got,
                         "bytes of a failed append became replayable")


# ===========================================================================
# 5. Encoding, mojibake, framing
# ===========================================================================


class TestEncoding(BugBase):
    def test_torture_utf8_round_trip(self):
        directory = self.dir
        wal = self.open_in(directory, max_file_size=1 << 20)
        records = [frame(OP_SET, b"k%02d" % i, text.encode("utf-8"), i)
                   for i, text in enumerate(TORTURE)]
        for record in records:
            self.appended(wal, record)
        self.persist(wal)

        wal = self.open_in(directory, max_file_size=1 << 20)
        rc, blob, _ = self.replay(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(blob, b"".join(records), "byte stream changed")
        parsed = parse_frames(blob)
        self.assertEqual(len(parsed), len(TORTURE), "frame count changed")
        for i, text in enumerate(TORTURE):
            self.assertEqual(parsed[i][2], text.encode("utf-8"),
                             "mojibake in payload %d %r" % (i, text))
            self.assertEqual(parsed[i][2].decode("utf-8"), text)

    def test_char_count_never_becomes_a_byte_offset(self):
        """The append advances ``log_end_offset`` by byte length, not character count."""
        for text in TORTURE:
            encoded = text.encode("utf-8")
            if len(encoded) == len(text):
                continue
            with self.subTest(text=text):
                wal = self.open(max_file_size=1 << 16)
                record = frame(OP_SET, b"k", encoded)
                before = wal.end
                self.appended(wal, record)
                self.assertEqual(wal.end - before, len(record),
                                 "append of %r advanced by %d, expected %d bytes"
                                 % (text, wal.end - before, len(record)))
                # The point of the test: the payload's byte length is not its
                # character count, and the WAL must have counted bytes.
                self.assertNotEqual(wal.end - before, len(text))
                wal.close()

    def test_invalid_utf8_is_preserved_verbatim(self):
        directory = self.dir
        wal = self.open_in(directory, max_file_size=1 << 16)
        records = [frame(OP_SET, b"bad%d" % i, frag, i)
                   for i, frag in enumerate(INVALID_UTF8)]
        for record in records:
            self.appended(wal, record)
        self.persist(wal)
        wal = self.open_in(directory, max_file_size=1 << 16)
        rc, blob, _ = self.replay(wal)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual([p[2] for p in parse_frames(blob)], INVALID_UTF8,
                         "invalid bytes were altered, dropped or rejected")

    def test_nul_and_separators_are_not_delimiters(self):
        value = b"a\x00b\n\tc\r\n\x00" + MAGIC + b"\x00\x00"
        wal = self.open(max_file_size=1 << 16)
        record = frame(OP_SET, b"k", value)
        self.appended(wal, record)
        rc, blob, _ = self.replay(wal, 0, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(parse_frames(blob)[0][2], value,
                         "NUL / separators / magic bytes inside the payload changed")

    def test_magic_bytes_inside_payload_do_not_desync_framing(self):
        payload = MAGIC * 8 + frame(OP_SET, b"nested", b"x") * 2
        wal = self.open(max_file_size=1 << 16)
        outer = frame(OP_SET, b"outer", payload)
        self.appended(wal, outer)
        rc, blob, _ = self.replay(wal, 0, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(blob, outer, "framing desynchronised by embedded magic")

    def test_frame_split_across_callback_chunks(self):
        """Ring wrap cuts the callback stream; frames must reassemble.

        The retained window is ``stream[stream_start:]`` where the start is
        aligned to the record appended at that boundary; whatever part of the
        first record was evicted, every *complete* frame in the window must
        still decode to a frame that exists in the input stream.
        """
        stream = b"".join(frame(OP_SET, b"k%02d" % i, bytes([i]) * 7, i)
                          for i in range(20))
        wal = self.open(max_file_size=256, ring_cache_size=13)
        self.appended(wal, stream)
        start = wal.start
        self.assertGreater(start, 0, "test needs a wrapped log")
        expected_tail = stream[len(stream) - (wal.end - start):]
        rc, blob, chunks = self.replay(wal, start, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(blob, expected_tail, "wrapped window mis-served")
        self.assertGreater(len(chunks), 1, "replay was not split by the wrap")
        known = {frame(OP_SET, b"k%02d" % i, bytes([i]) * 7, i)
                 for i in range(20)}
        pos = blob.find(MAGIC)
        self.assertGreaterEqual(pos, 0, "no frame start survived the wrap")
        for op, key, value, seq in parse_frames(blob[pos:]):
            self.assertIn(frame(op, key, value, seq), known,
                          "frame recovered from the wrap was never written")


# ===========================================================================
# 6. Boundaries and resource abuse
# ===========================================================================


class TestBoundaries(BugBase):
    def test_zero_byte_log(self):
        directory = self.dir
        wal = self.open_in(directory, max_file_size=4096)
        self.persist(wal)
        self.write(self.log(directory), b"")
        wal = self.open_in(directory, max_file_size=4096)
        rc, got, _ = self.replay(wal)
        self.assert_rc(rc, 0, "replay of an empty log")
        self.assertEqual(got, b"", "empty log replayed data")

    def test_single_byte_log(self):
        directory = self.dir
        wal = self.open_in(directory, max_file_size=4096)
        self.persist(wal)
        self.write(self.log(directory), b"\xff")
        wal = self.open_in(directory, max_file_size=4096)
        rc, got, _ = self.replay(wal)
        self.assert_rc(rc, 0, "replay of a 1-byte log")
        self.assertEqual(got, b"", "1-byte tail was replayed")

    def test_overflowing_length_header_is_opaque(self):
        evil = MAGIC + struct.pack("<BHIQ", OP_SET, 0, 0xFFFFFFFF, 1) + b"xy"
        wal = self.open(max_file_size=8192)
        self.appended(wal, evil)
        rc, got, _ = self.replay(wal, 0, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, evil, "opaque payload with a huge length changed")

    def test_multi_megabyte_multibyte_blob(self):
        blob = ("Привет你好\U0001F600" * 50000).encode("utf-8")
        self.assertGreater(len(blob), 1 << 20)
        wal = self.open(max_file_size=len(blob) * 3, ring_cache_size=4096)
        self.appended(wal, blob)
        rc, got, _ = self.replay(wal, 0, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, blob, "multi-MB blob corrupted")

    def test_exact_fill_and_wrap_boundaries(self):
        shutil.rmtree(self.dir, True)
        os.makedirs(self.dir)
        wal = self.open(max_file_size=64)
        sizes = (63, 1, 1, 64, 1)
        for size in sizes:
            self.appended(wal, b"x" * size)
            meta = self.meta(wal)
            self.assertLess(meta.log_file_pos, 64, "cursor not wrapped")
        self.assertEqual(wal.end, sum(sizes), "end offset after boundary appends")
        self.assertEqual(wal.start, wal.end - 64, "start offset after wrap")
        rc, got, _ = self.replay(wal, wal.start, -1)
        self.assert_rc(rc, 0, "replay")
        self.assertEqual(got, b"x" * 64, "wrapped window length")

    def test_impossible_ring_allocation_is_reported(self):
        opts = options(ring_cache_size=1 << 63)
        rc = LIB.mwal_open(os.fsencode(self.dir), ctypes.byref(opts),
                           ctypes.byref(c_void_p()))
        self.assertNotEqual(rc, 0, "1<<63 ring allocation returned %d" % rc)

    def test_append_failure_does_not_advance_offsets(self):
        """A failed ``write`` must leave the logical stream untouched.

        ``mwal_append`` advances ``log_file_pos`` as bytes arrive and only
        updates ``log_end_offset`` after a successful write.  A failure in the
        middle of a chunk therefore leaves a hole that the next append does
        not fill, while ``len``-based bookkeeping can still claim the bytes.

        NOTE: the obvious fault injection (setting the handle's ``fd`` to -1)
        is not safe here -- the MSVC CRT that mwal.c is compiled against calls
        its invalid-parameter handler and aborts the interpreter, so a test
        doing that takes the whole run down.  The failure is driven through a
        write that genuinely fails instead: an append larger than the file can
        accept at the wrap point is not possible, so a full disk is modelled
        by appending after the metadata claims a file size that cannot be
        satisfied.
        """
        wal = self.open(max_file_size=64)
        self.appended(wal, b"abc")
        before = (wal.start, wal.end, wal.cksm)
        meta = self.meta(wal)
        # Claims the file is already full: the next append writes into byte
        # 64 of a 64-byte file, which is a legal wrap, so instead ask for an
        # impossible length that no single write can satisfy.
        buf = ctypes.create_string_buffer(8)
        rc = LIB.mwal_append(wal.handle, ctypes.cast(buf, c_void_p),
                             ctypes.c_size_t(-1))
        self.assertLess(rc, 0,
                        "append with loglen == SIZE_MAX returned %d" % rc)
        self.assertEqual((wal.start, wal.end, wal.cksm), before,
                         "failed append changed the logical state")

    def test_getter_contract_after_failed_open(self):
        """A failed open never yields a handle; getters must not differ."""
        handle = c_void_p()
        opts = options(max_file_size=64)
        missing = os.path.join(self.dir, "absent")
        rc = LIB.mwal_open(os.fsencode(missing), ctypes.byref(opts),
                           ctypes.byref(handle))
        self.assertNotEqual(rc, 0, "open of a missing dir")
        self.assertFalse(handle.value, "failed open set *wal anyway")


# ===========================================================================
# Child process entry point (needed by TestCrashDurability)
# ===========================================================================


def _run_child(argv):
    lib_path, directory, sync_flag = argv[0], argv[1], argv[2]
    chunks = [c.encode("latin-1") for c in argv[3:]]
    lib = ctypes.CDLL(lib_path)
    opts = options(max_file_size=1 << 16)
    handle = c_void_p()
    lib.mwal_open.argtypes = [ctypes.c_char_p, ctypes.POINTER(MwalOptions),
                              ctypes.POINTER(c_void_p)]
    if lib.mwal_open(os.fsencode(directory), ctypes.byref(opts),
                     ctypes.byref(handle)) != 0:
        print("OPENFAIL")
        return 3
    for chunk in chunks:
        buf = ctypes.create_string_buffer(chunk, len(chunk))
        lib.mwal_append.argtypes = [c_void_p, c_void_p, ctypes.c_size_t]
        if lib.mwal_append(handle, ctypes.cast(buf, c_void_p), len(chunk)) != 0:
            print("APPENDFAIL")
            return 4
    if sync_flag == "1":
        lib.mwal_sync(handle)
        lib.mwal_sync_meta(handle)
        print("SYNCED %d" % len(chunks), flush=True)
    else:
        print("UNSYNCED %d" % len(chunks), flush=True)
    os._exit(0)  # no mwal_close, no destructors, no flushing


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == _CHILD_FLAG:
        sys.exit(_run_child(sys.argv[2:]))
    harness.LIB = None
    args = harness.parse_args([])
    lib = harness.build_and_load(False, args.compiler, False)
    harness.LIB = lib
    harness.bind(lib)
    # Force a fresh process-wide value so every test class rebinds it.
    import test_mwal_bugs as _self
    _self.LIB = lib
    suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=0,
                                     resultclass=harness.HumanResult).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
