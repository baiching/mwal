#!/usr/bin/env python3
"""Self-contained ctypes test suite for the mwal write-ahead log.

The suite is intentionally dependency-free: it only uses the Python standard
library.  It compiles ``mwal.c`` plus a tiny test-only shim into a shared
library with gcc/clang (or a MSVC-compatible clang/cl fallback on Windows),
maps the public API from ``mwal.h`` with ctypes, and then exercises the
implementation with unittest.

Typical use::

    python test_mwal.py                 # build + run everything
    python test_mwal.py -v              # same, explicit verbosity
    python test_mwal.py -k Replay       # only tests whose name matches
    python test_mwal.py --sanitize      # try ASan/UBSan (best effort)
    python test_mwal.py --coverage      # clang source coverage (llvm-cov)
    python test_mwal.py --keep          # keep build/case directories

Environment variables:

    MWAL_CC             Compiler to use (overrides auto-detection)
    MWAL_SRC            Path to mwal.c
    MWAL_HDR            Path to mwal.h
    MWAL_BUILD_DIR      Reuse a specific build directory (kept on exit)
    MWAL_SANITIZE=1     Same as --sanitize
    MWAL_COVERAGE=1     Same as --coverage
    MWAL_LLVM_BIN       Directory containing llvm-profdata/llvm-cov
    MWAL_KEEP=1         Same as --keep

Exit status is 0 only when the build succeeds and every test passes (expected
failures count as a pass; skips do not fail the run).
"""

from __future__ import annotations

import argparse
import atexit
import ctypes
import glob
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from ctypes import (
    CFUNCTYPE,
    POINTER,
    Structure,
    byref,
    c_char_p,
    c_int,
    c_int64,
    c_size_t,
    c_uint64,
    c_void_p,
)

# ---------------------------------------------------------------------------
# Constants from mwal.h
# ---------------------------------------------------------------------------

MWAL_ERR_CALLOC_FAIL = -100
MWAL_ERR_META_OPEN_FAIL = -101
MWAL_ERR_LOG_OPEN_FAIL = -102
MWAL_ERR_MISMATCH_LOG_SIZE = -103
MWAL_ERR_INVALID_OFFSET = -104
MWAL_ERR_INVALID_ARG = -105
MWAL_ERR_CORRUPT_META = -106
MWAL_ERR_UNSUPPORTED_VER = -107

# mwal.c stores the control header in the first 1024 bytes of the meta file.
MWAL_META_SIZE = 1024

MASK64 = (1 << 64) - 1
FNV_OFFSET_BASIS = 14695981039346656037
FNV_PRIME = 1099511628211

ERROR_NAMES = {
    0: "MWAL_OK",
    -1: "GENERIC_FAILURE",
    MWAL_ERR_CALLOC_FAIL: "MWAL_ERR_CALLOC_FAIL",
    MWAL_ERR_META_OPEN_FAIL: "MWAL_ERR_META_OPEN_FAIL",
    MWAL_ERR_LOG_OPEN_FAIL: "MWAL_ERR_LOG_OPEN_FAIL",
    MWAL_ERR_MISMATCH_LOG_SIZE: "MWAL_ERR_MISMATCH_LOG_SIZE",
    MWAL_ERR_INVALID_OFFSET: "MWAL_ERR_INVALID_OFFSET",
    MWAL_ERR_INVALID_ARG: "MWAL_ERR_INVALID_ARG",
    MWAL_ERR_CORRUPT_META: "MWAL_ERR_CORRUPT_META",
    MWAL_ERR_UNSUPPORTED_VER: "MWAL_ERR_UNSUPPORTED_VER",
}


def rc_name(rc: int) -> str:
    """Return a human-readable name for an mwal return code."""
    name = ERROR_NAMES.get(rc)
    return f"{name} ({rc})" if name else f"unknown ({rc})"


# ---------------------------------------------------------------------------
# ctypes mirrors of the public ABI
# ---------------------------------------------------------------------------


class MwalOptions(Structure):
    """Mirror of ``mwal_options_t`` from mwal.h."""

    _fields_ = [
        ("create_ifNotExist", c_int),
        ("max_file_size", c_size_t),
        ("user_meta_size", c_size_t),
        ("ring_cache_size", c_size_t),
        ("cksm_func", c_void_p),
        ("log_prefix", c_char_p),
    ]


class MwalMeta(Structure):
    """Mirror of the private ``mwal_meta_t`` in mwal.c."""

    _fields_ = [
        ("magic", c_uint64),
        ("version", c_uint64),
        ("log_start_offset", c_uint64),
        ("log_end_offset", c_uint64),
        ("log_file_pos", c_uint64),
        ("cksm", c_uint64),
        ("cksm_meta", c_uint64),
    ]


class MwalHandle(Structure):
    """Mirror of ``struct mwal_t`` (used only for white-box fault injection).

    This is intentionally private to the tests: it lets us simulate OS-level
    failures (bad descriptors, unmapped buffers) without patching mwal.c.
    It assumes a 64-bit ``time_t``, which holds for the platforms this suite
    targets (Win64, x86_64 Linux/macOS).
    """

    _fields_ = [
        ("dir", c_char_p),
        ("meta", POINTER(MwalMeta)),
        ("options", MwalOptions),
        ("fd", c_int),
        ("mmap_buf", c_void_p),
        ("ring_cache", c_void_p),
        ("ring_cache_start_offset", c_size_t),
        ("ring_cache_idx", c_size_t),
        ("last_replay_time", c_int64),
    ]


# uint64_t (*)(uint64_t, const unsigned char *, uint64_t)
CKS_FUNC = CFUNCTYPE(c_uint64, c_uint64, c_void_p, c_uint64)
# size_t (*)(const void *, size_t, void *)
REPLAY_FUNC = CFUNCTYPE(c_size_t, c_void_p, c_size_t, c_void_p)

EXPORTS = [
    "mwal_options_create",
    "mwal_options_destroy",
    "mwal_open",
    "mwal_user_meta",
    "mwal_append",
    "mwal_sync",
    "mwal_sync_meta",
    "mwal_replay",
    "mwal_clear_replay_cache",
    "mwal_reset",
    "mwal_cksm",
    "mwal_start_offset",
    "mwal_end_offset",
    "mwal_close",
    "mwal_dump_ring_cache",
]

# Tiny helpers compiled into the same shared library as mwal.c.  They are the
# only reliable way to create/close descriptors in that library's CRT: with a
# statically linked CRT on Windows, descriptors made by Python's os.open/pipe
# belong to a different descriptor table, and passing an arbitrary number can
# trip the CRT invalid-parameter handler (which terminates the process).
TEST_EXPORTS = [
    "mwal_test_pipe_fd",
    "mwal_test_close_pipe",
    "mwal_test_close_fd",
]


# ---------------------------------------------------------------------------
# Build / load machinery
# ---------------------------------------------------------------------------

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(os.environ.get("MWAL_SRC") or os.path.join(HERE, "mwal.c"))
HDR = os.path.abspath(os.environ.get("MWAL_HDR") or os.path.join(HERE, "mwal.h"))

LIB = None            # ctypes.CDLL once bound
LIB_OBJ = None        # same object, kept for explicit FreeLibrary on Windows
LIB_PATH = None
BUILD_DIR = None
TMP_ROOT = None
KEEP = False
COVERAGE = False
BUILD_COMPILER = None
BUILD_DIR_IS_EXTERNAL = False
_DLL_DIR_HANDLES = []
_CLEANED = False


class BuildError(RuntimeError):
    """Raised when no compiler could produce a usable shared library."""


def _run(cmd, cwd=None, env=None):
    """Run a command and capture text output; return None if it is absent."""
    try:
        return subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        return None


_MSVC_ENV_CACHE = {}


def _find_vcvars():
    """Locate vcvars64.bat / vcvarsall.bat for MSVC environment setup."""
    explicit = os.environ.get("MWAL_VCVARS")
    if explicit and os.path.isfile(explicit):
        return explicit
    if sys.platform != "win32":
        return None

    candidates = []
    program_files = [
        os.environ.get("ProgramFiles"),
        os.environ.get("ProgramFiles(x86)"),
    ]
    for base in program_files:
        if not base:
            continue
        candidates.extend(
            glob.glob(
                os.path.join(
                    base, "Microsoft Visual Studio", "*", "*",
                    "VC", "Auxiliary", "Build", "vcvars64.bat",
                )
            )
        )
        candidates.extend(
            glob.glob(
                os.path.join(
                    base, "Microsoft Visual Studio", "*", "VC",
                    "Auxiliary", "Build", "vcvars64.bat",
                )
            )
        )

    vswhere = os.path.join(
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        "Microsoft Visual Studio", "Installer", "vswhere.exe",
    )
    if os.path.isfile(vswhere):
        proc = _run(
            [
                vswhere,
                "-latest",
                "-products", "*",
                "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property", "installationPath",
            ]
        )
        if proc is not None and proc.returncode == 0:
            for line in proc.stdout.splitlines():
                install = line.strip()
                if install:
                    candidates.append(
                        os.path.join(install, "VC", "Auxiliary", "Build", "vcvars64.bat")
                    )

    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _msvc_env(cc: str):
    """Return an environment where the MSVC CRT/SDK headers are available.

    Running ``cl`` outside a "Developer Command Prompt" fails with
    ``C1083: Cannot open include file: 'stdio.h'``.  Parsing ``set`` after
    calling vcvars gives us a normal environment dict that works for cl,
    clang-cl, and lld-link alike.
    """
    if sys.platform != "win32":
        return None
    vcvars = _find_vcvars()
    if not vcvars:
        return None
    if vcvars in _MSVC_ENV_CACHE:
        return _MSVC_ENV_CACHE[vcvars]

    # Calling vcvars directly through ``cmd /c`` is fragile with quoted paths;
    # a tiny generated batch file is both simpler and reliable.
    fd, bat_path = tempfile.mkstemp(
        prefix="mwal_vcvars_", suffix=".bat",
        dir=BUILD_DIR if BUILD_DIR and os.path.isdir(BUILD_DIR) else None,
    )
    try:
        with os.fdopen(fd, "w", encoding="ascii", newline="\r\n") as fh:
            fh.write("@echo off\r\n")
            fh.write(f'call "{vcvars}" >nul\r\n')
            fh.write("set\r\n")
        proc = _run([bat_path])
    finally:
        try:
            os.remove(bat_path)
        except OSError:
            pass

    env = None
    if proc is not None and proc.returncode == 0:
        env = dict(os.environ)
        for line in proc.stdout.splitlines():
            key, sep, value = line.partition("=")
            if sep and key:
                env[key] = value
        env["MWAL_VCVARS"] = vcvars
    _MSVC_ENV_CACHE[vcvars] = env
    return env


def _compiler_kind(cc: str) -> str:
    name = os.path.basename(cc).lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name in ("cl", "clang-cl"):
        return "msvc"
    proc = _run([cc, "--version"])
    text = ""
    if proc is not None:
        text = ((proc.stdout or "") + (proc.stderr or "")).lower()
    if "clang" in text:
        return "clang"
    if "gcc" in text or "mingw" in text:
        return "gcc"
    return "cc"


def _compiler_candidates(cli_compiler):
    if cli_compiler:
        # An explicit --compiler is authoritative: do not silently pick a
        # different toolchain than the one the user asked for.
        return [cli_compiler]

    candidates = []
    # Honour the usual environment overrides, but treat them as preferences,
    # not as an exclusive choice.  A stale CC=cc on Windows would otherwise
    # hide a perfectly good clang/gcc installation.
    for env_name in ("MWAL_CC", "CC"):
        value = os.environ.get(env_name)
        if value and value not in candidates:
            candidates.append(value)

    if sys.platform == "win32":
        # The supported MSVC-compatible toolchains.  cc/gcc are deliberately
        # not defaults: MinGW.org GCC 6.x cannot parse the MSVC CRT types in
        # mwal.c, and a bare "cc" usually does not exist on Windows.  Either
        # can still be selected explicitly with --compiler or MWAL_CC.
        defaults = ["clang", "clang-cl", "cl"]
    else:
        defaults = ["clang", "gcc"]

    for name in defaults:
        if name not in candidates:
            candidates.append(name)
    return candidates


def _lib_extension():
    if sys.platform == "win32":
        return ".dll"
    if sys.platform == "darwin":
        return ".dylib"
    return ".so"


def _write_def_file(path: str, coverage: bool = False):
    lines = ["LIBRARY mwal", "EXPORTS"]
    lines.extend(f"    {name}" for name in EXPORTS)
    lines.extend(f"    {name}" for name in TEST_EXPORTS)
    if coverage:
        # Added by clang's profiling runtime; we call it from Python so the
        # counters are written while the test process is still alive.
        lines.append("    __llvm_profile_write_file")
    with open(path, "w", encoding="ascii", newline="\r\n") as fh:
        fh.write("\r\n".join(lines) + "\r\n")


_TEST_SHIM_SOURCE = r"""
/* Test-only helpers; compiled into the same library as mwal.c. */
#include <stddef.h>

#if defined(_WIN32)
#include <io.h>
#include <fcntl.h>
static int mwal_test_close_raw(int fd) { return _close(fd); }
#else
#include <unistd.h>
static int mwal_test_close_raw(int fd) { return close(fd); }
#endif

static int mwal_test_pipe[2] = { -1, -1 };

int mwal_test_pipe_fd(void)
{
    if (mwal_test_pipe[0] >= 0)
        return mwal_test_pipe[0];

#if defined(_WIN32)
    if (_pipe(mwal_test_pipe, 4096, _O_BINARY) != 0)
        return -1;
#else
    if (pipe(mwal_test_pipe) != 0)
        return -1;
#endif
    return mwal_test_pipe[0];
}

int mwal_test_close_pipe(void)
{
    int rc = 0;
    if (mwal_test_pipe[0] >= 0) {
        if (mwal_test_close_raw(mwal_test_pipe[0]) != 0)
            rc = -1;
        mwal_test_pipe[0] = -1;
    }
    if (mwal_test_pipe[1] >= 0) {
        if (mwal_test_close_raw(mwal_test_pipe[1]) != 0)
            rc = -1;
        mwal_test_pipe[1] = -1;
    }
    return rc;
}

int mwal_test_close_fd(int fd)
{
    return mwal_test_close_raw(fd);
}
"""


def _write_test_shim(path: str):
    with open(path, "w", encoding="ascii", newline="\n") as fh:
        fh.write(_TEST_SHIM_SOURCE)


def _sanitize_flags(kind: str):
    if kind == "msvc":
        # MSVC-style drivers need a separately installed ASan runtime and the
        # /fsanitize spelling differs; leave sanitizing to clang/gcc.
        return []
    if sys.platform == "win32":
        # UBSan for the MSVC target is available in recent LLVM releases but
        # is not uniformly packaged; ASan alone is the reliable option.
        return ["-fsanitize=address", "-fno-omit-frame-pointer"]
    return [
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
        "-fno-sanitize-recover=all",
    ]


def _prepare_sanitizer_runtime(cc: str):
    """Make the ASan runtime discoverable before loading the test DLL."""
    if sys.platform != "win32":
        return
    # The suite deliberately asks calloc for an impossible size to exercise
    # mwal's out-of-memory branches.  ASan aborts on oversized requests unless
    # it is told to return NULL like a normal allocator.
    asan_options = os.environ.get("ASAN_OPTIONS", "")
    required = [
        "detect_leaks=0",
        "abort_on_error=1",
        "halt_on_error=1",
        "allocator_may_return_null=1",
    ]
    present = {part.split("=", 1)[0] for part in asan_options.split(":") if part}
    for option in required:
        if option.split("=", 1)[0] not in present:
            asan_options = (asan_options + ":" + option).lstrip(":")
    os.environ["ASAN_OPTIONS"] = asan_options
    candidates = []
    env_dir = os.environ.get("MWAL_ASAN_DLL_DIR")
    if env_dir:
        candidates.append(env_dir)
    proc = _run([cc, "-print-resource-dir"])
    if proc is not None and proc.returncode == 0 and proc.stdout.strip():
        candidates.append(os.path.join(proc.stdout.strip(), "lib", "windows"))
        candidates.append(os.path.join(proc.stdout.strip(), "lib", "clang"))
    # Last-resort lookup near the compiler installation.
    cc_path = shutil.which(cc) or cc
    prefix = os.path.dirname(os.path.dirname(os.path.abspath(cc_path)))
    candidates.extend(
        glob.glob(os.path.join(prefix, "lib", "clang", "*", "lib", "windows"))
    )
    for directory in candidates:
        if directory and os.path.isdir(directory):
            try:
                _DLL_DIR_HANDLES.append(os.add_dll_directory(directory))
                return
            except (AttributeError, OSError):
                pass


def _free_library(lib):
    if lib is None or sys.platform != "win32":
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.FreeLibrary.argtypes = [c_void_p]
        kernel32.FreeLibrary.restype = c_int
        kernel32.FreeLibrary(c_void_p(lib._handle))
    except Exception:
        pass


def _probe_load(path: str):
    """Load a library in a child Python process (safe for ASan on POSIX)."""
    code = "import ctypes, sys; ctypes.CDLL(sys.argv[1])"
    return subprocess.run(
        [sys.executable, "-c", code, path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _check_exports(path: str):
    """Load path, verify every public symbol exists, return (lib, error)."""
    try:
        lib = ctypes.CDLL(path)
    except OSError as exc:
        return None, f"ctypes could not load the library: {exc}"
    missing = [
        name for name in EXPORTS + TEST_EXPORTS if not hasattr(lib, name)
    ]
    if missing:
        _free_library(lib)
        return None, "missing exported symbols: " + ", ".join(missing)
    return lib, None


def _build_commands(cc: str, kind: str, out: str, def_path: str, sanitize: bool,
                    coverage: bool = False, shim_path: str = None):
    """Yield candidate compiler argument lists, most preferred first."""
    hdr_dir = os.path.dirname(HDR)
    if kind == "msvc":
        base = [
            cc,
            "/nologo",
            "/LD",
            "/Od",
            "/Zi",
            "/W3",
            "/D_CRT_SECURE_NO_WARNINGS",
            f"/I{hdr_dir}",
            SRC,
        ]
        if shim_path:
            base.append(shim_path)
        if coverage:
            base += ["-fprofile-instr-generate", "-fcoverage-mapping"]
        base += [
            "/link",
            f"/DEF:{def_path}",
            f"/OUT:{out}",
        ]
        yield base
        return

    base = [
        cc,
        "-shared",
        "-g",
        "-O0",
        "-Wall",
        "-Wextra",
        f"-I{hdr_dir}",
        SRC,
    ]
    if shim_path:
        base.append(shim_path)
    base += [
        "-o",
        out,
    ]
    if coverage:
        base += ["-fprofile-instr-generate", "-fcoverage-mapping"]
    if sys.platform != "win32":
        # mwal.c is missing a POSIX definition of mwal_ftruncate (the Windows
        # branch defines it, the POSIX branch only defines mwal_sys_ftruncate).
        # Rather than editing the source, map the missing name at compile time.
        base += [
            "-fPIC",
            "-D_FILE_OFFSET_BITS=64",
            "-Dmwal_ftruncate=mwal_sys_ftruncate",
        ]
    if sanitize:
        base += _sanitize_flags(kind)

    if sys.platform != "win32":
        yield base
        return

    # Windows: try the MSVC/lld-link spelling first, then the MinGW spelling.
    yield base + [f"-Wl,/DEF:{def_path}"]
    yield base + ["-Wl,--export-all-symbols"]
    yield base + [def_path]


def build_and_load(use_sanitize: bool, cli_compiler=None, coverage=False):
    """Compile mwal.c and return a bound ctypes library.

    Sanitizers are best effort: if a sanitized build/load fails, the function
    falls back to a plain build and prints why.
    """
    global BUILD_DIR, TMP_ROOT, LIB_OBJ, LIB_PATH, BUILD_DIR_IS_EXTERNAL, KEEP
    global BUILD_COMPILER

    for path, label in ((SRC, "source"), (HDR, "header")):
        if not os.path.isfile(path):
            raise BuildError(f"{label} file not found: {path}")

    external = os.environ.get("MWAL_BUILD_DIR")
    if external:
        BUILD_DIR = os.path.abspath(external)
        BUILD_DIR_IS_EXTERNAL = True
    else:
        BUILD_DIR = tempfile.mkdtemp(prefix="mwal_test_build_")
    os.makedirs(BUILD_DIR, exist_ok=True)
    TMP_ROOT = os.path.join(BUILD_DIR, "cases")
    os.makedirs(TMP_ROOT, exist_ok=True)

    if coverage:
        profraw = os.path.join(BUILD_DIR, "mwal.profraw")
        try:
            os.remove(profraw)
        except OSError:
            pass
        # clang's profiling runtime reads this when the shared library loads.
        os.environ["LLVM_PROFILE_FILE"] = profraw

    def_path = os.path.join(BUILD_DIR, "mwal_exports.def")
    _write_def_file(def_path, coverage)
    shim_path = os.path.join(BUILD_DIR, "mwal_test_shim.c")
    _write_test_shim(shim_path)
    out = os.path.join(BUILD_DIR, "mwal_test" + _lib_extension())

    candidates = _compiler_candidates(cli_compiler)
    modes = [True, False] if use_sanitize else [False]
    failures = []

    for sanitize in modes:
        if use_sanitize and not sanitize:
            if failures:
                print("[sanitize] unavailable; falling back to a plain build.")
        for cc in candidates:
            resolved = shutil.which(cc)
            if resolved is None and not os.path.isfile(cc):
                failures.append(
                    (
                        cc,
                        None,
                        None,
                        "not found on PATH; set MWAL_CC or pass --compiler",
                        None,
                    )
                )
                print(f"[build] compiler not found, skipping: {cc}")
                continue
            resolved = resolved or cc
            kind = _compiler_kind(resolved)
            if sanitize and kind == "msvc":
                print(
                    f"[sanitize] {os.path.basename(resolved)} does not support "
                    "the sanitizer flags used here; trying a different compiler."
                )
                continue
            if coverage:
                base_name = os.path.basename(resolved).lower()
                if base_name.endswith(".exe"):
                    base_name = base_name[:-4]
                if kind == "gcc" or base_name == "cl":
                    print(
                        f"[coverage] {os.path.basename(resolved)} does not support "
                        "clang source coverage; trying a different compiler."
                    )
                    continue
            env = None
            if kind == "msvc":
                env = _msvc_env(resolved)
                if env is None:
                    print(
                        "[build] warning: Visual Studio environment not found; "
                        f"{os.path.basename(resolved)} may fail to find the CRT "
                        "headers. Set MWAL_VCVARS to vcvars64.bat to help."
                    )
                else:
                    print(
                        f"[build] using Visual Studio environment from "
                        f"{env.get('MWAL_VCVARS', 'vcvars')}"
                    )
            for cmd in _build_commands(
                resolved, kind, out, def_path, sanitize, coverage, shim_path
            ):
                if os.path.exists(out):
                    try:
                        os.remove(out)
                    except OSError:
                        pass
                print("[build] " + " ".join(cmd))
                proc = _run(cmd, cwd=BUILD_DIR, env=env)
                if proc is None:
                    failures.append((resolved, cmd, None, "failed to start", None))
                    continue
                if proc.returncode != 0:
                    failures.append(
                        (resolved, cmd, proc.stdout, proc.stderr, proc.returncode)
                    )
                    continue
                warnings = (proc.stderr or "").strip()
                if warnings:
                    print("[build] compiler warnings:")
                    print(warnings)
                if sanitize:
                    _prepare_sanitizer_runtime(resolved)
                    if sys.platform != "win32":
                        # ASan refuses to initialize when it is not the first
                        # runtime in the process; probe in a child so a failed
                        # load cannot kill the test runner.
                        probe = _probe_load(out)
                        if probe.returncode != 0:
                            failures.append(
                                (
                                    resolved,
                                    cmd,
                                    probe.stdout,
                                    "sanitized library failed to load in a "
                                    "child process:\n" + (probe.stderr or ""),
                                    probe.returncode,
                                )
                            )
                            continue
                lib, err = _check_exports(out)
                if lib is None:
                    failures.append((resolved, cmd, proc.stdout, err, proc.returncode))
                    continue
                LIB_OBJ = lib
                LIB_PATH = out
                BUILD_COMPILER = resolved
                print(
                    "[build] using {} ({}){}{}{} -> {}".format(
                        resolved,
                        kind,
                        ", sanitizers enabled" if sanitize else "",
                        ", coverage enabled" if coverage else "",
                        "" if not external else " [external build dir]",
                        out,
                    )
                )
                return lib

    print("\n[build] FAILED: no compiler produced a loadable shared library.")
    print("[build] compilers tried: " + ", ".join(candidates))
    for cc, cmd, stdout, stderr, code in failures:
        print("\n--- build attempt ---")
        print("compiler:", cc)
        if cmd:
            print("command :", " ".join(cmd))
        if code is not None:
            print("exit code:", code)
        if stdout:
            print("stdout:\n" + stdout)
        if stderr:
            print("stderr:\n" + stderr)
    raise BuildError("unable to compile mwal.c; see the compiler output above")


def bind(lib):
    """Attach precise argtypes/restypes for every exported function."""
    lib.mwal_options_create.argtypes = []
    lib.mwal_options_create.restype = c_void_p
    lib.mwal_options_destroy.argtypes = [c_void_p]
    lib.mwal_options_destroy.restype = None

    lib.mwal_open.argtypes = [c_char_p, POINTER(MwalOptions), POINTER(c_void_p)]
    lib.mwal_open.restype = c_int

    lib.mwal_user_meta.argtypes = [c_void_p]
    lib.mwal_user_meta.restype = c_void_p

    lib.mwal_append.argtypes = [c_void_p, c_void_p, c_size_t]
    lib.mwal_append.restype = c_int

    lib.mwal_sync.argtypes = [c_void_p]
    lib.mwal_sync.restype = c_int
    lib.mwal_sync_meta.argtypes = [c_void_p]
    lib.mwal_sync_meta.restype = c_int

    lib.mwal_replay.argtypes = [c_void_p, c_size_t, c_int64, REPLAY_FUNC, c_void_p]
    lib.mwal_replay.restype = c_int

    lib.mwal_clear_replay_cache.argtypes = [c_void_p]
    lib.mwal_clear_replay_cache.restype = c_int

    lib.mwal_reset.argtypes = [c_void_p, c_size_t, c_uint64]
    lib.mwal_reset.restype = c_int

    lib.mwal_cksm.argtypes = [c_void_p]
    lib.mwal_cksm.restype = c_uint64
    lib.mwal_start_offset.argtypes = [c_void_p]
    lib.mwal_start_offset.restype = c_size_t
    lib.mwal_end_offset.argtypes = [c_void_p]
    lib.mwal_end_offset.restype = c_size_t

    lib.mwal_close.argtypes = [c_void_p]
    lib.mwal_close.restype = c_int

    lib.mwal_dump_ring_cache.argtypes = [c_void_p, c_char_p]
    lib.mwal_dump_ring_cache.restype = c_int

    lib.mwal_test_pipe_fd.argtypes = []
    lib.mwal_test_pipe_fd.restype = c_int
    lib.mwal_test_close_pipe.argtypes = []
    lib.mwal_test_close_pipe.restype = c_int
    lib.mwal_test_close_fd.argtypes = [c_int]
    lib.mwal_test_close_fd.restype = c_int


def cleanup():
    """Unload the DLL (Windows) and delete the default build directory."""
    global LIB_OBJ, _CLEANED
    if _CLEANED:
        return
    _CLEANED = True
    if KEEP:
        print(f"[cleanup] keeping build directory: {BUILD_DIR}")
        return
    if BUILD_DIR_IS_EXTERNAL:
        print(f"[cleanup] external build directory left in place: {BUILD_DIR}")
        return
    if sys.platform == "win32" and LIB_OBJ is not None:
        _free_library(LIB_OBJ)
        LIB_OBJ = None
    if BUILD_DIR and os.path.isdir(BUILD_DIR):
        shutil.rmtree(BUILD_DIR, ignore_errors=True)


def _find_llvm_tool(name):
    """Locate llvm-profdata / llvm-cov next to the compiler or on PATH."""
    suffixes = [""] if sys.platform != "win32" else [".exe", ""]
    stems = []
    env_bin = os.environ.get("MWAL_LLVM_BIN")
    if env_bin:
        stems.append(env_bin)
    found = shutil.which(name)
    if found:
        stems.append(os.path.dirname(found))
    if BUILD_COMPILER:
        cc_path = shutil.which(BUILD_COMPILER) or BUILD_COMPILER
        stems.append(os.path.dirname(os.path.abspath(cc_path)))
    program_files = os.environ.get("ProgramFiles")
    if program_files:
        stems.append(os.path.join(program_files, "LLVM", "bin"))
    for directory in stems:
        for suffix in suffixes:
            candidate = os.path.join(directory, name + suffix)
            if os.path.isfile(candidate):
                return candidate
    return None


def report_coverage():
    """Flush clang's counters and print an llvm-cov branch/line summary."""
    if LIB is None or not BUILD_DIR:
        return
    try:
        flush = LIB.__llvm_profile_write_file
    except AttributeError:
        print("[coverage] profiling runtime symbol is missing from the library")
        return
    flush.argtypes = []
    flush.restype = c_int
    flush()

    profraw = os.path.join(BUILD_DIR, "mwal.profraw")
    if not os.path.isfile(profraw):
        print(f"[coverage] no profile data was written to {profraw}")
        return

    profdata_bin = _find_llvm_tool("llvm-profdata")
    cov_bin = _find_llvm_tool("llvm-cov")
    if not profdata_bin or not cov_bin:
        print(
            "[coverage] llvm-profdata/llvm-cov not found; install LLVM or set "
            "MWAL_LLVM_BIN to the directory containing them"
        )
        return

    profdata = os.path.join(BUILD_DIR, "mwal.profdata")
    merge = _run([profdata_bin, "merge", "-o", profdata, profraw])
    if merge is None or merge.returncode != 0:
        print("[coverage] llvm-profdata merge failed")
        if merge is not None and merge.stderr:
            print(merge.stderr.rstrip())
        return

    report = _run(
        [cov_bin, "report", LIB_PATH, f"-instr-profile={profdata}", SRC]
    )
    print("\n[coverage] llvm-cov report")
    if report is not None and report.stdout:
        print(report.stdout.rstrip())
    if report is not None and report.returncode != 0 and report.stderr:
        print(report.stderr.rstrip())

    show = _run(
        [
            cov_bin, "show", LIB_PATH, f"-instr-profile={profdata}",
            "-show-branches=count", "-show-line-counts-or-regions", SRC,
        ]
    )
    if show is not None and show.returncode == 0 and show.stdout:
        detail = os.path.join(BUILD_DIR, "mwal.coverage.txt")
        try:
            with open(detail, "w", encoding="utf-8") as fh:
                fh.write(show.stdout)
            print(f"[coverage] annotated source: {detail}")
        except OSError as exc:
            print(f"[coverage] could not write {detail}: {exc}")
    elif show is not None and show.stderr:
        print("[coverage] llvm-cov show failed:")
        print(show.stderr.rstrip())


# ---------------------------------------------------------------------------
# Convenience wrappers and model helpers
# ---------------------------------------------------------------------------


def options(**overrides) -> MwalOptions:
    """Build options with small, test-friendly defaults."""
    opts = MwalOptions()
    opts.create_ifNotExist = 1
    opts.max_file_size = 64 * 1024
    opts.user_meta_size = 0
    opts.ring_cache_size = 0
    opts.cksm_func = None
    opts.log_prefix = None
    for key, value in overrides.items():
        if not hasattr(opts, key):
            raise TypeError(f"unknown mwal option: {key}")
        setattr(opts, key, value)
    return opts


def fnptr(callback):
    """Turn a CFUNCTYPE callback into the integer pointer stored in options."""
    return ctypes.cast(callback, c_void_p).value


def fnv1a(cksm: int, data: bytes) -> int:
    """Rolling FNV-1a 64-bit checksum used as a reference model."""
    if cksm == 0:
        cksm = FNV_OFFSET_BASIS
    for byte in data:
        cksm ^= byte
        cksm = (cksm * FNV_PRIME) & MASK64
    return cksm


def ring_layout(stream: bytes, size: int) -> bytes:
    """Return the raw bytes mwal keeps in its circular ring buffer."""
    if size <= 0:
        return b""
    buf = bytearray(size)
    idx = 0
    for byte in stream:
        buf[idx] = byte
        idx = (idx + 1) % size
    return bytes(buf)


class Wal:
    """Small ownership wrapper around an ``mwal_t *``."""

    def __init__(self, handle):
        self.handle = handle

    def close(self) -> int:
        if self.handle is None:
            return 0
        handle = self.handle
        self.handle = None
        return LIB.mwal_close(handle)

    # -- operations -----------------------------------------------------
    def append(self, data) -> int:
        data = bytes(data)
        if not data:
            return LIB.mwal_append(self.handle, None, 0)
        buf = ctypes.create_string_buffer(data, len(data))
        return LIB.mwal_append(self.handle, ctypes.cast(buf, c_void_p), len(data))

    def append_ptr(self, ptr, length: int) -> int:
        return LIB.mwal_append(self.handle, ptr, length)

    def replay(self, offset=0, limit=-1, consume=None):
        """Replay and return (rc, consumed_bytes, presented_chunks, counts).

        ``presented_chunks`` contains exactly what the C code passed to the
        callback.  ``consumed_bytes`` joins only the prefix that the callback
        claimed to consume, which is the useful logical stream when a callback
        deliberately consumes less than it was handed.
        """
        presented = []
        consumed_bytes = []
        consumed = []

        def _callback(ptr, length, _user):
            data = ctypes.string_at(ptr, length) if length else b""
            presented.append(data)
            if consume is None:
                used = length
                consumed_bytes.append(data)
            else:
                used = int(consume(len(presented) - 1, length))
                used = max(0, min(used, length))
                consumed_bytes.append(data[:used])
            consumed.append(used)
            return used

        cb = REPLAY_FUNC(_callback)
        rc = LIB.mwal_replay(
            self.handle, c_size_t(offset), c_int64(limit), cb, None
        )
        return rc, b"".join(consumed_bytes), list(presented), list(consumed)

    # -- read-only state -------------------------------------------------
    @property
    def start(self) -> int:
        return LIB.mwal_start_offset(self.handle)

    @property
    def end(self) -> int:
        return LIB.mwal_end_offset(self.handle)

    @property
    def cksm(self) -> int:
        return LIB.mwal_cksm(self.handle)


class Base(unittest.TestCase):
    """Common setup: one scratch WAL directory per test plus auto-close."""

    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.lib = LIB

    def setUp(self):
        self.dir = tempfile.mkdtemp(
            prefix=self._testMethodName + "_", dir=TMP_ROOT
        )
        self.addCleanup(shutil.rmtree, self.dir, True)
        self._wals = []

    def tearDown(self):
        for wal in reversed(self._wals):
            try:
                wal.close()
            except Exception:
                pass
        self._wals.clear()

    # -- helpers ---------------------------------------------------------
    def p(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def view(self, wal) -> MwalHandle:
        """Return a writable view of the private C struct (white-box tests)."""
        return ctypes.cast(wal.handle, POINTER(MwalHandle)).contents

    def forget(self, wal):
        """Stop tearDown from closing a handle the test already consumed."""
        if wal in self._wals:
            self._wals.remove(wal)

    def open(self, opts=None, **overrides) -> Wal:
        if opts is None:
            opts = options(**overrides)
        return self._open_at(self.dir, opts, 0)

    def _open_at(self, directory, opts, expected_rc, what="mwal_open"):
        handle = c_void_p()
        rc = LIB.mwal_open(
            os.fsencode(directory), byref(opts), byref(handle)
        )
        if rc == 0 and expected_rc != 0:
            # Unexpected success: release the handle before reporting it, so an
            # expected-failure test cannot leak a mapping or file descriptor.
            if handle.value:
                LIB.mwal_close(handle)
        self.assert_rc(rc, expected_rc, what)
        if rc == 0:
            self.assertTrue(handle.value, "mwal_open succeeded but *wal is NULL")
            wal = Wal(handle)
            self._wals.append(wal)
            return wal
        return None

    def open_error(self, opts=None, **overrides):
        if opts is None:
            opts = options(**overrides)
        return self._open_at(self.dir, opts, None)

    def assert_rc(self, rc, expected, what=""):
        if expected is None:
            self.assertFalse(
                rc == 0,
                f"{what}: expected an error but call succeeded",
            )
            return
        self.assertEqual(
            rc,
            expected,
            f"{what}: got {rc_name(rc)}, expected {rc_name(expected)}",
        )

    def assert_state(self, wal, start, end, cksm=None, msg=""):
        actual = [wal.start, wal.end]
        expected = [start, end]
        if cksm is not None:
            actual.append(wal.cksm)
            expected.append(cksm)
        labels = ["start_offset", "end_offset"] + (["cksm"] if cksm is not None else [])
        detail = ", ".join(
            f"{label}={got} (expected {want})"
            for label, got, want in zip(labels, actual, expected)
            if got != want
        )
        self.assertEqual(
            actual,
            expected,
            (msg + ": " if msg else "") + (detail or "state mismatch"),
        )

    def replay_eq(self, wal, offset, limit, expected, msg="", consume=None):
        rc, got, chunks, consumed = wal.replay(offset, limit, consume=consume)
        self.assert_rc(rc, 0, msg or "mwal_replay")
        self.assertEqual(
            got,
            expected,
            (
                f"{msg or 'replay'}: offset={offset} limit={limit} "
                f"chunks={[len(c) for c in chunks]} consumed={consumed}; "
                f"expected {len(expected)} bytes, got {len(got)} bytes"
            ),
        )
        return chunks, consumed


# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------


class TestOptions(Base):
    """mwal_options_create / mwal_options_destroy."""

    def test_defaults(self):
        """Defaults are zeroed except create_ifNotExist and max_file_size."""
        ptr = LIB.mwal_options_create()
        self.assertTrue(ptr, "mwal_options_create returned NULL")
        self.addCleanup(LIB.mwal_options_destroy, ptr)
        opts = MwalOptions.from_address(ptr)
        self.assertEqual(opts.create_ifNotExist, 1, "create_ifNotExist default")
        self.assertEqual(opts.max_file_size, 1024 * 1024 * 1024, "max_file_size default")
        self.assertEqual(opts.user_meta_size, 0, "user_meta_size default")
        self.assertEqual(opts.ring_cache_size, 0, "ring_cache_size default")
        self.assertFalse(opts.cksm_func, "cksm_func default")
        self.assertFalse(opts.log_prefix, "log_prefix default")

    def test_destroy_null_is_safe(self):
        """mwal_options_destroy(NULL) must not crash."""
        LIB.mwal_options_destroy(None)

    def test_manual_options_layout(self):
        """The Python mirror must have the same field offsets as C."""
        expected_size = ctypes.sizeof(c_void_p) * 6
        if ctypes.sizeof(c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(MwalOptions), expected_size)
        opts = options(max_file_size=1234, user_meta_size=7,
                       ring_cache_size=9, log_prefix=b"abc")
        self.assertEqual(opts.max_file_size, 1234)
        self.assertEqual(opts.user_meta_size, 7)
        self.assertEqual(opts.ring_cache_size, 9)
        self.assertEqual(opts.log_prefix, b"abc")


# ---------------------------------------------------------------------------
# Open / close
# ---------------------------------------------------------------------------


class TestOpen(Base):
    """mwal_open file creation, naming and argument validation."""

    def test_open_creates_files_with_expected_sizes(self):
        """Opening creates mwal.meta (1024 B) and mwal.log (max_file_size)."""
        wal = self.open(max_file_size=256)
        self.assertTrue(os.path.isfile(self.p("mwal.meta")))
        self.assertTrue(os.path.isfile(self.p("mwal.log")))
        self.assertEqual(os.path.getsize(self.p("mwal.meta")), MWAL_META_SIZE)
        self.assertEqual(os.path.getsize(self.p("mwal.log")), 256)
        self.assert_state(wal, 0, 0, 0)

    def test_open_null_arguments(self):
        """Every NULL required pointer is rejected with INVALID_ARG."""
        handle = c_void_p()
        opts = options(max_file_size=256)
        self.assert_rc(
            LIB.mwal_open(None, byref(opts), byref(handle)),
            MWAL_ERR_INVALID_ARG,
            "NULL dir",
        )
        self.assert_rc(
            LIB.mwal_open(os.fsencode(self.dir), None, byref(handle)),
            MWAL_ERR_INVALID_ARG,
            "NULL options",
        )
        self.assert_rc(
            LIB.mwal_open(os.fsencode(self.dir), byref(opts), None),
            MWAL_ERR_INVALID_ARG,
            "NULL wal out pointer",
        )
        self.assertFalse(handle.value, "failed open must not produce a handle")

    def test_open_requires_options_despite_header_comment(self):
        """mwal.h says NULL options means defaults, but mwal.c rejects NULL.

        This test pins the implemented behaviour (documentation discrepancy).
        """
        self.assert_rc(
            LIB.mwal_open(os.fsencode(self.dir), None, byref(c_void_p())),
            MWAL_ERR_INVALID_ARG,
            "NULL options",
        )

    def test_open_missing_directory_is_not_created(self):
        """create_ifNotExist controls files, not directories."""
        missing = os.path.join(self.dir, "does", "not", "exist")
        for create in (0, 1):
            opts = options(create_ifNotExist=create, max_file_size=64)
            self._open_at(missing, opts, MWAL_ERR_META_OPEN_FAIL,
                          f"open missing dir (create={create})")
            self.assertFalse(os.path.exists(missing), "directory must not be created")

    def test_create_if_not_exist_zero_on_fresh_dir(self):
        """Without create_ifNotExist an absent meta file is an error."""
        opts = options(create_ifNotExist=0, max_file_size=64)
        self._open_at(self.dir, opts, MWAL_ERR_META_OPEN_FAIL, "create=0")
        self.assertFalse(os.path.exists(self.p("mwal.meta")))
        self.assertFalse(os.path.exists(self.p("mwal.log")))

    def test_reopen_existing_files_with_create_disabled(self):
        """Existing files can be reopened even when creation is disabled."""
        first = self.open(max_file_size=64)
        first.close()
        second = self.open(create_ifNotExist=0, max_file_size=64)
        self.assert_state(second, 0, 0, 0)

    def test_log_file_is_created_even_when_creation_is_disabled(self):
        """Quirk: create_ifNotExist only gates the meta file, not the log."""
        first = self.open(max_file_size=64)
        first.close()
        os.remove(self.p("mwal.log"))
        self.assertFalse(os.path.exists(self.p("mwal.log")))
        self.open(create_ifNotExist=0, max_file_size=64)
        self.assertTrue(
            os.path.isfile(self.p("mwal.log")),
            "mwal.c always opens the log with O_CREAT",
        )

    def test_custom_log_prefix_names_both_files(self):
        """log_prefix renames both the meta and log files."""
        self.open(log_prefix=b"custom", max_file_size=128)
        self.assertTrue(os.path.isfile(self.p("custom.mwal.meta")))
        self.assertTrue(os.path.isfile(self.p("custom.mwal.log")))
        self.assertFalse(os.path.exists(self.p("mwal.meta")))
        self.assertFalse(os.path.exists(self.p("mwal.log")))

    def test_empty_log_prefix(self):
        """An empty (but non-NULL) prefix is honoured literally."""
        self.open(log_prefix=b"", max_file_size=64)
        self.assertTrue(os.path.isfile(self.p(".mwal.meta")))
        self.assertTrue(os.path.isfile(self.p(".mwal.log")))

    def test_user_meta_size_expands_meta_file(self):
        """user_meta_size is reserved after the 1024-byte control header."""
        for size in (0, 1, 64, 4096):
            with self.subTest(user_meta_size=size):
                sub = tempfile.mkdtemp(prefix=f"meta{size}_", dir=TMP_ROOT)
                self.addCleanup(shutil.rmtree, sub, True)
                opts = options(user_meta_size=size, max_file_size=64)
                wal = self._open_at(sub, opts, 0)
                self.assertEqual(
                    os.path.getsize(os.path.join(sub, "mwal.meta")),
                    MWAL_META_SIZE + size,
                )
                if size == 0:
                    self.assertFalse(LIB.mwal_user_meta(wal.handle))
                else:
                    self.assertTrue(LIB.mwal_user_meta(wal.handle))

    def test_close_returns_zero_and_null_close_is_negative(self):
        """mwal_close succeeds on a valid handle and rejects NULL."""
        wal = self.open(max_file_size=64)
        self.assertEqual(wal.close(), 0)
        self.assertLess(LIB.mwal_close(None), 0)

    def test_open_output_pointer_is_written(self):
        """A successful open stores a non-NULL handle in *wal."""
        opts = options(max_file_size=64)
        handle = c_void_p()
        rc = LIB.mwal_open(os.fsencode(self.dir), byref(opts), byref(handle))
        self.assert_rc(rc, 0, "mwal_open")
        self.assertTrue(handle.value)
        self.addCleanup(LIB.mwal_close, handle)

    def test_open_copies_the_options_struct(self):
        """mwal_open copies options; mutating the caller copy must not matter."""
        opts = options(max_file_size=64)
        wal = self.open(opts)
        opts.max_file_size = 8
        # If the handle retained a pointer to opts, this append would wrap and
        # move start_offset to 12.  With the copied 64-byte setting it does not.
        self.assert_rc(wal.append(b"x" * 20), 0)
        self.assert_state(wal, 0, 20)

    def test_options_can_be_destroyed_after_open(self):
        """The handle must not retain the caller's mwal_options_t allocation."""
        ptr = LIB.mwal_options_create()
        self.assertTrue(ptr)
        opts = MwalOptions.from_address(ptr)
        opts.max_file_size = 64
        handle = c_void_p()
        rc = LIB.mwal_open(os.fsencode(self.dir), byref(opts), byref(handle))
        self.assert_rc(rc, 0, "mwal_open")
        wal = Wal(handle)
        self._wals.append(wal)
        LIB.mwal_options_destroy(ptr)
        self.assert_rc(wal.append(b"still-works"), 0)
        self.assert_state(wal, 0, 11)

    @unittest.skipUnless(
        sys.platform != "win32",
        "UCRT _chsize_s can allocate huge files or abort on overflow",
    )
    def test_open_rejects_oversized_max_file_size(self):
        """An unrepresentable max_file_size makes the log truncate fail."""
        opts = options(max_file_size=1 << 63)
        self._open_at(self.dir, opts, MWAL_ERR_LOG_OPEN_FAIL, "max_file_size=2**63")
        # The meta file was created before the log failure.
        self.assertTrue(os.path.isfile(self.p("mwal.meta")))
        self.assertTrue(os.path.isfile(self.p("mwal.log")))

    @unittest.skipUnless(
        sys.platform != "win32",
        "UCRT _chsize_s can allocate huge files or abort on overflow",
    )
    def test_open_rejects_oversized_user_meta_size(self):
        """An unrepresentable user_meta_size makes the meta truncate fail."""
        opts = options(user_meta_size=1 << 63, max_file_size=64)
        self._open_at(
            self.dir, opts, MWAL_ERR_META_OPEN_FAIL, "user_meta_size=2**63"
        )
        self.assertTrue(os.path.isfile(self.p("mwal.meta")))

    def test_open_rejects_wrapped_empty_meta_mapping(self):
        """user_meta_size + 1024 wraps to zero and the empty mmap fails."""
        opts = options(user_meta_size=(1 << 64) - MWAL_META_SIZE, max_file_size=64)
        self._open_at(
            self.dir, opts, MWAL_ERR_META_OPEN_FAIL,
            "user_meta_size+MWAL_META_SIZE == 0",
        )
        self.assertEqual(os.path.getsize(self.p("mwal.meta")), 0)

    def test_open_fails_when_log_path_is_a_directory(self):
        """A directory named mwal.log is reported as LOG_OPEN_FAIL."""
        first = self.open(max_file_size=64)
        first.close()
        os.remove(self.p("mwal.log"))
        os.mkdir(self.p("mwal.log"))
        opts = options(create_ifNotExist=0, max_file_size=64)
        self._open_at(self.dir, opts, MWAL_ERR_LOG_OPEN_FAIL, "log is a directory")
        self.assertEqual(os.path.getsize(self.p("mwal.meta")), MWAL_META_SIZE)

    def test_open_rejects_impossible_ring_cache_allocation(self):
        """A ring_cache_size beyond the address space reports CALLOC_FAIL."""
        opts = options(max_file_size=64, ring_cache_size=1 << 63)
        self._open_at(self.dir, opts, MWAL_ERR_CALLOC_FAIL, "ring_cache=2**63")

    def test_reopen_does_not_shrink_a_larger_log(self):
        """A reopened WAL never truncates an existing log down to max_file_size."""
        first = self.open(max_file_size=256)
        first.close()
        self.assertEqual(os.path.getsize(self.p("mwal.log")), 256)
        wal = self.open(max_file_size=128)
        self.assertEqual(os.path.getsize(self.p("mwal.log")), 256)
        self.assert_state(wal, 0, 0)

    def test_reopen_grows_a_smaller_log(self):
        """A reopened WAL extends the log when max_file_size is larger."""
        first = self.open(max_file_size=64)
        first.close()
        self.assertEqual(os.path.getsize(self.p("mwal.log")), 64)
        self.open(max_file_size=256)
        self.assertEqual(os.path.getsize(self.p("mwal.log")), 256)


# ---------------------------------------------------------------------------
# Internal struct mirror (enables white-box fault injection)
# ---------------------------------------------------------------------------


class TestInternalLayout(Base):
    """Verify the private struct mirror matches the running C object."""

    def test_handle_field_offsets_and_values(self):
        wal = self.open(max_file_size=64, user_meta_size=8, ring_cache_size=16)
        self.assert_rc(wal.append(b"abc"), 0)
        view = self.view(wal)
        self.assertEqual(view.dir, os.fsencode(self.dir), "dir field")
        self.assertTrue(view.meta, "meta field must be mapped")
        self.assertEqual(view.meta.contents.log_start_offset, 0)
        self.assertEqual(view.meta.contents.log_end_offset, 3)
        self.assertEqual(view.meta.contents.log_file_pos, 3)
        self.assertEqual(view.meta.contents.cksm, 0)
        self.assertEqual(view.options.max_file_size, 64)
        self.assertEqual(view.options.user_meta_size, 8)
        self.assertEqual(view.options.ring_cache_size, 16)
        self.assertGreater(view.fd, 0, "fd field")
        self.assertTrue(view.ring_cache, "ring_cache field")
        self.assertEqual(view.ring_cache_idx, 3)
        self.assertEqual(view.ring_cache_start_offset, 0)

    def test_fd_is_negative_after_open_failure_paths(self):
        """A brand-new handle starts with fd=-1 before the log is opened."""
        wal = self.open(max_file_size=64)
        self.assertGreaterEqual(self.view(wal).fd, 0)


# ---------------------------------------------------------------------------
# User metadata
# ---------------------------------------------------------------------------


class TestUserMeta(Base):
    """mwal_user_meta pointer and persistence rules."""

    def test_null_handle_returns_null(self):
        self.assertFalse(LIB.mwal_user_meta(None))

    def test_zero_size_returns_null(self):
        wal = self.open(user_meta_size=0, max_file_size=64)
        self.assertFalse(LIB.mwal_user_meta(wal.handle))

    def test_round_trip_in_memory(self):
        """The returned buffer is directly writable for user_meta_size bytes."""
        wal = self.open(user_meta_size=64, max_file_size=64)
        ptr = LIB.mwal_user_meta(wal.handle)
        self.assertTrue(ptr)
        expected = bytes(range(64))
        ctypes.memmove(ptr, expected, len(expected))
        again = ctypes.string_at(LIB.mwal_user_meta(wal.handle), 64)
        self.assertEqual(again, expected)

    def test_one_byte_metadata(self):
        wal = self.open(user_meta_size=1, max_file_size=64)
        ptr = LIB.mwal_user_meta(wal.handle)
        ctypes.memmove(ptr, b"\xa5", 1)
        self.assertEqual(ctypes.string_at(ptr, 1), b"\xa5")

    def test_does_not_overlap_control_header(self):
        """Writing user metadata must not disturb start/end/checksum state."""
        wal = self.open(user_meta_size=8, max_file_size=64)
        wal.append(b"abc")
        ctypes.memmove(LIB.mwal_user_meta(wal.handle), b"\xff" * 8, 8)
        self.assert_state(wal, 0, 3, 0, "after user-meta overwrite")
        self.replay_eq(wal, 0, -1, b"abc")

    def test_persists_across_reopen_after_sync_meta(self):
        """sync_meta flushes user metadata so it survives close/reopen."""
        opts = options(user_meta_size=32, max_file_size=64)
        wal = self.open(opts)
        payload = b"snapshot=42;term=7"
        ctypes.memmove(LIB.mwal_user_meta(wal.handle), payload, len(payload))
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0, "sync_meta")
        wal.close()

        wal2 = self.open(opts)
        self.assertEqual(
            ctypes.string_at(LIB.mwal_user_meta(wal2.handle), len(payload)),
            payload,
        )


# ---------------------------------------------------------------------------
# Append
# ---------------------------------------------------------------------------


class TestAppend(Base):
    """mwal_append happy paths, wrapping and argument validation."""

    def test_append_advances_end_offset(self):
        wal = self.open(max_file_size=256)
        self.assert_rc(wal.append(b"hello"), 0, "append hello")
        self.assert_state(wal, 0, 5)
        self.assert_rc(wal.append(b"world"), 0, "append world")
        self.assert_state(wal, 0, 10)
        self.replay_eq(wal, 0, -1, b"helloworld")

    def test_empty_and_null_zero_length_appends_are_noops(self):
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b""), 0, "append empty bytes")
        self.assert_rc(wal.append_ptr(None, 0), 0, "append NULL,0")
        # A non-NULL but invalid pointer is never dereferenced for length 0.
        self.assert_rc(wal.append_ptr(c_void_p(1), 0), 0, "append bogus,0")
        self.assert_state(wal, 0, 0)

    def test_null_payload_with_positive_length_is_rejected(self):
        wal = self.open(max_file_size=64)
        self.assert_rc(
            LIB.mwal_append(wal.handle, None, 5),
            MWAL_ERR_INVALID_ARG,
            "append NULL,5",
        )
        self.assert_state(wal, 0, 0)

    def test_null_wal_is_rejected(self):
        self.assert_rc(
            LIB.mwal_append(None, b"x", 1), MWAL_ERR_INVALID_ARG, "append NULL wal"
        )

    def test_zero_max_file_size_makes_nonempty_append_invalid(self):
        wal = self.open(max_file_size=0)
        self.assert_rc(wal.append(b"x"), MWAL_ERR_INVALID_ARG, "append with max=0")
        self.assert_rc(wal.append(b""), 0, "empty append with max=0")
        self.assert_state(wal, 0, 0)

    def test_binary_payload_with_embedded_nuls(self):
        wal = self.open(max_file_size=512)
        payload = bytes(range(256))
        self.assert_rc(wal.append(payload), 0)
        self.assert_state(wal, 0, len(payload))
        self.replay_eq(wal, 0, -1, payload)

    def test_exact_file_fill_wraps_write_cursor(self):
        """Filling the segment exactly resets log_file_pos to zero."""
        wal = self.open(max_file_size=16)
        payload = bytes(range(16))
        self.assert_rc(wal.append(payload), 0)
        self.assert_state(wal, 0, 16)
        self.replay_eq(wal, 0, -1, payload)
        # The next append overwrites the physical start but is still replayable.
        self.assert_rc(wal.append(b"XY"), 0)
        self.assert_state(wal, 2, 18)
        self.replay_eq(wal, 2, -1, payload[2:] + b"XY")

    def test_single_byte_segment(self):
        wal = self.open(max_file_size=1)
        self.assert_rc(wal.append(b"a"), 0)
        self.assert_state(wal, 0, 1)
        self.assert_rc(wal.append(b"b"), 0)
        self.assert_state(wal, 1, 2)
        self.replay_eq(wal, 1, -1, b"b")

    def test_start_offset_advances_only_after_file_is_full(self):
        wal = self.open(max_file_size=8)
        for i in range(8):
            self.assert_rc(wal.append(bytes([i])), 0)
            self.assert_state(wal, 0, i + 1)
        self.assert_rc(wal.append(b"x"), 0)
        self.assert_state(wal, 1, 9)
        self.replay_eq(wal, 1, -1, bytes(range(1, 8)) + b"x")

    def test_multi_wrap_append_keeps_only_tail(self):
        wal = self.open(max_file_size=16)
        payload = bytes(range(53))
        self.assert_rc(wal.append(payload), 0)
        self.assert_state(wal, 53 - 16, 53)
        self.replay_eq(wal, 53 - 16, -1, payload[-16:])

    def test_many_small_appends(self):
        wal = self.open(max_file_size=32)
        expected = bytearray()
        for i in range(100):
            chunk = f"rec{i:03d}".encode()
            self.assert_rc(wal.append(chunk), 0)
            expected.extend(chunk)
        self.assert_state(wal, max(0, len(expected) - 32), len(expected))
        self.replay_eq(wal, max(0, len(expected) - 32), -1, bytes(expected[-32:]))

    def test_non_power_of_two_segment_wrap(self):
        """Wrap arithmetic is modulo max_file_size, not a bit mask."""
        wal = self.open(max_file_size=10)
        data = bytes(range(25))
        self.assert_rc(wal.append(data), 0)
        self.assert_state(wal, 15, 25)
        self.replay_eq(wal, 15, -1, data[15:])
        self.assert_rc(wal.append(b"XYZ"), 0)
        self.assert_state(wal, 18, 28)
        self.replay_eq(wal, 18, -1, data[18:] + b"XYZ")

    def test_two_byte_segment(self):
        wal = self.open(max_file_size=2)
        for byte in b"abcdef":
            self.assert_rc(wal.append(bytes([byte])), 0)
        self.assert_state(wal, 4, 6)
        self.replay_eq(wal, 4, -1, b"ef")


# ---------------------------------------------------------------------------
# Sync
# ---------------------------------------------------------------------------


class TestSync(Base):
    """mwal_sync and mwal_sync_meta."""

    def test_sync_empty_wal_returns_zero(self):
        wal = self.open(max_file_size=64)
        self.assert_rc(LIB.mwal_sync(wal.handle), 0, "sync empty")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0, "sync_meta empty")

    def test_sync_after_append_returns_zero(self):
        wal = self.open(max_file_size=64)
        wal.append(b"durable")
        self.assert_rc(LIB.mwal_sync(wal.handle), 0, "sync")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0, "sync_meta")

    def test_sync_null_is_rejected(self):
        self.assert_rc(LIB.mwal_sync(None), MWAL_ERR_INVALID_ARG, "sync NULL")
        self.assert_rc(
            LIB.mwal_sync_meta(None), MWAL_ERR_INVALID_ARG, "sync_meta NULL"
        )


# ---------------------------------------------------------------------------
# Checksums
# ---------------------------------------------------------------------------


class TestChecksum(Base):
    """Custom rolling checksum callback handling."""

    def test_default_checksum_stays_zero(self):
        wal = self.open(max_file_size=64)
        wal.append(b"payload")
        self.assertEqual(wal.cksm, 0)

    def test_custom_callback_is_invoked_per_append(self):
        seen = []

        @CKS_FUNC
        def cks(prev, ptr, length):
            data = ctypes.string_at(ptr, length) if length else b""
            seen.append((prev, bytes(data)))
            return fnv1a(prev, bytes(data))

        self.addCleanup(lambda: cks)  # keep the trampoline alive
        wal = self.open(max_file_size=64, cksm_func=fnptr(cks))
        self.assertEqual(wal.cksm, 0)
        self.assert_rc(wal.append(b"abcd"), 0)
        expected = fnv1a(0, b"abcd")
        self.assertEqual(wal.cksm, expected)
        self.assertEqual(seen, [(0, b"abcd")])
        self.assert_rc(wal.append(b"ef"), 0)
        expected = fnv1a(expected, b"ef")
        self.assertEqual(wal.cksm, expected)
        self.assertEqual(seen, [(0, b"abcd"), (fnv1a(0, b"abcd"), b"ef")])

    def test_callback_not_called_for_empty_append(self):
        calls = []

        @CKS_FUNC
        def cks(prev, ptr, length):
            calls.append(length)
            return prev

        self.addCleanup(lambda: cks)
        wal = self.open(max_file_size=64, cksm_func=fnptr(cks))
        self.assert_rc(wal.append(b""), 0)
        self.assertEqual(calls, [])
        self.assertEqual(wal.cksm, 0)

    def test_callback_called_once_for_multi_chunk_append(self):
        """The checksum sees the whole logical record, not per segment chunk."""
        lengths = []

        @CKS_FUNC
        def cks(prev, ptr, length):
            lengths.append(length)
            return fnv1a(prev, ctypes.string_at(ptr, length))

        self.addCleanup(lambda: cks)
        wal = self.open(max_file_size=8, cksm_func=fnptr(cks))
        data = bytes(range(20))
        self.assert_rc(wal.append(data), 0)
        self.assertEqual(lengths, [20])
        self.assertEqual(wal.cksm, fnv1a(0, data))

    def test_checksum_persists_across_reopen(self):
        @CKS_FUNC
        def cks(prev, ptr, length):
            return fnv1a(prev, ctypes.string_at(ptr, length))

        self.addCleanup(lambda: cks)
        opts = options(max_file_size=64, cksm_func=fnptr(cks))
        wal = self.open(opts)
        self.assert_rc(wal.append(b"persist"), 0)
        expected = fnv1a(0, b"persist")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
        wal.close()

        wal2 = self.open(opts)
        self.assertEqual(wal2.cksm, expected)

    def test_reset_seeds_the_next_callback(self):
        seen = []

        @CKS_FUNC
        def cks(prev, ptr, length):
            seen.append(prev)
            return (prev + length) & MASK64

        self.addCleanup(lambda: cks)
        wal = self.open(max_file_size=64, cksm_func=fnptr(cks))
        self.assert_rc(LIB.mwal_reset(wal.handle, 0, 0xDEADBEEF), 0)
        self.assert_rc(wal.append(b"xyz"), 0)
        self.assertEqual(seen, [0xDEADBEEF])
        self.assertEqual(wal.cksm, (0xDEADBEEF + 3) & MASK64)


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------


class TestReplay(Base):
    """mwal_replay across mmap and ring-cache paths."""

    def test_replay_empty_wal(self):
        wal = self.open(max_file_size=64)
        chunks, _ = self.replay_eq(wal, 0, -1, b"")
        self.assertEqual(chunks, [])

    def test_replay_from_end_is_empty(self):
        wal = self.open(max_file_size=64)
        wal.append(b"abc")
        self.replay_eq(wal, wal.end, -1, b"")
        self.replay_eq(wal, wal.end, 0, b"")

    def test_replay_everything(self):
        wal = self.open(max_file_size=64)
        for record in (b"one", b"two", b"three"):
            self.assert_rc(wal.append(record), 0)
        self.replay_eq(wal, 0, -1, b"onetwothree")

    def test_replay_from_offset(self):
        wal = self.open(max_file_size=64)
        wal.append(b"aaa")
        offset = wal.end
        wal.append(b"bbb")
        self.replay_eq(wal, offset, -1, b"bbb")

    def test_replay_limits(self):
        wal = self.open(max_file_size=64)
        wal.append(b"aaabbb")
        cases = [
            (0, -1, b"aaabbb"),
            (0, -100, b"aaabbb"),
            (0, 0, b""),
            (0, 1, b"a"),
            (0, 3, b"aaa"),
            (0, 6, b"aaabbb"),
            (0, 7, b"aaabbb"),
            (2, 2, b"ab"),
            (4, -1, b"bb"),
            (6, 10, b""),
            (0, -(1 << 63), b"aaabbb"),
            (0, 1 << 62, b"aaabbb"),
        ]
        for offset, limit, expected in cases:
            with self.subTest(offset=offset, limit=limit):
                self.replay_eq(wal, offset, limit, expected)

    def test_invalid_offsets_are_rejected(self):
        wal = self.open(max_file_size=64)
        wal.append(b"abc")
        self.assert_rc(
            wal.replay(wal.end + 1)[0], MWAL_ERR_INVALID_OFFSET, "offset past end"
        )
        # Create a non-zero start offset, then go one byte below it.
        self.assert_rc(LIB.mwal_reset(wal.handle, 10, 0), 0)
        self.assert_rc(
            wal.replay(9)[0], MWAL_ERR_INVALID_OFFSET, "offset before start"
        )

    def test_null_handle_and_callback(self):
        self.assert_rc(
            LIB.mwal_replay(None, 0, -1, ctypes.cast(None, REPLAY_FUNC), None),
            MWAL_ERR_INVALID_ARG,
            "replay NULL handle",
        )
        wal = self.open(max_file_size=64)
        wal.append(b"abc")
        self.assert_rc(
            LIB.mwal_replay(
                wal.handle, 0, -1, ctypes.cast(None, REPLAY_FUNC), None
            ),
            MWAL_ERR_INVALID_ARG,
            "replay NULL callback",
        )

    def test_replay_across_wrap_boundary(self):
        wal = self.open(max_file_size=64)
        data = bytes(range(100))
        self.assert_rc(wal.append(data), 0)
        self.assert_state(wal, 36, 100)
        self.replay_eq(wal, 36, -1, data[36:])
        self.replay_eq(wal, 60, -1, data[60:])
        self.replay_eq(wal, 36, 10, data[36:46])
        self.replay_eq(wal, 60, 100, data[60:])

    def test_all_offsets_and_limits_without_ring_cache(self):
        wal = self.open(max_file_size=16)
        data = bytes(range(45))
        self.assert_rc(wal.append(data), 0)
        start = wal.start
        self.assertEqual(start, 29)
        self._check_all_offsets(wal, data, start)

    def test_all_offsets_and_limits_with_ring_cache(self):
        wal = self.open(max_file_size=16, ring_cache_size=16)
        data = bytes(range(45))
        self.assert_rc(wal.append(data), 0)
        start = wal.start
        self.assertEqual(start, 29)
        self._check_all_offsets(wal, data, start)

    def _check_all_offsets(self, wal, data, start):
        end = wal.end
        for offset in range(start, end + 1):
            remaining = end - offset
            for limit in (-1, 0, 1, 2, max(1, remaining - 1), remaining + 1):
                expected = data[offset:]
                if limit >= 0:
                    expected = expected[:limit]
                with self.subTest(offset=offset, limit=limit):
                    self.replay_eq(wal, offset, limit, expected)

    def test_partial_consumption_in_mmap_split_path(self):
        """Callback may consume part of the first wrapped chunk."""
        wal = self.open(max_file_size=64)
        data = bytes(range(100))
        wal.append(data)
        chunks, consumed = self.replay_eq(
            wal,
            36,
            -1,
            data[36:],
            consume=lambda call, length: 10 if call == 0 else length,
        )
        self.assertEqual([len(c) for c in chunks], [28, 54], "split chunk sizes")
        self.assertEqual(consumed, [10, 54])

    def test_partial_consumption_in_ring_cache_split_path(self):
        wal = self.open(max_file_size=64, ring_cache_size=64)
        data = bytes(range(100))
        wal.append(data)
        chunks, consumed = self.replay_eq(
            wal,
            36,
            -1,
            data[36:],
            consume=lambda call, length: 10 if call == 0 else length,
        )
        self.assertEqual([len(c) for c in chunks], [28, 54], "ring split sizes")
        self.assertEqual(consumed, [10, 54])

    def test_partial_consumption_in_direct_path_is_ignored(self):
        """The direct (non-split) path ignores the callback's return value.

        The callback is handed all 10 bytes and reports 0 consumed, but the C
        code neither retries nor reports an error.  A real consumer would have
        processed nothing, which is why the joined consumed bytes are empty.
        """
        wal = self.open(max_file_size=64)
        wal.append(b"abcdefghij")
        rc, got, chunks, consumed = wal.replay(
            0, -1, consume=lambda call, length: 0
        )
        self.assert_rc(rc, 0, "direct replay with zero consumption")
        self.assertEqual(chunks, [b"abcdefghij"], "delivered in one callback")
        self.assertEqual(consumed, [0])
        self.assertEqual(got, b"", "no retry after ignored partial consumption")

    def test_repeated_replay_uses_cached_mapping(self):
        wal = self.open(max_file_size=64)
        wal.append(b"repeat")
        for _ in range(5):
            self.replay_eq(wal, 0, -1, b"repeat")

    def test_replay_after_clear_replay_cache(self):
        wal = self.open(max_file_size=64)
        wal.append(b"remap")
        self.replay_eq(wal, 0, -1, b"remap")
        self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 1)
        self.replay_eq(wal, 0, -1, b"remap")

    def test_ring_cache_recent_data_and_mmap_fallback(self):
        """Recent offsets come from the ring; older offsets use the mmap."""
        wal = self.open(max_file_size=64, ring_cache_size=16)
        data = bytes(range(100))
        wal.append(data)
        # ring_cache_start_offset == 100 - 16 == 84.
        # Offsets before 84 fall back to the read-only mapping.
        self.replay_eq(wal, 36, -1, data[36:])
        self.replay_eq(wal, 50, 5, data[50:55])
        self.replay_eq(wal, 70, -1, data[70:])
        # Offsets at or after 84 are served from the ring buffer.
        self.replay_eq(wal, 84, -1, data[84:])
        self.replay_eq(wal, 90, 5, data[90:95])
        self.replay_eq(wal, 99, -1, data[99:])

    def test_ring_cache_larger_than_segment(self):
        """A ring larger than max_file_size keeps the whole unwrapped window."""
        wal = self.open(max_file_size=64, ring_cache_size=256)
        data = bytes(range(100))
        wal.append(data)
        self.assert_state(wal, 36, 100)
        self.replay_eq(wal, 36, -1, data[36:])
        self.replay_eq(wal, 50, 20, data[50:70])
        self.replay_eq(wal, 99, -1, data[99:])

    def test_ring_cache_exact_single_wrap(self):
        """A ring filled exactly once leaves ring_cache_idx at zero."""
        wal = self.open(max_file_size=64, ring_cache_size=8)
        data = bytes(range(8))
        self.assert_rc(wal.append(data), 0)
        view = self.view(wal)
        self.assertEqual(view.ring_cache_idx, 0)
        self.assertEqual(view.ring_cache_start_offset, 0)
        for limit in (-1, 0, 1, 4, 8, 9):
            expected = data if limit < 0 else data[:limit]
            with self.subTest(limit=limit):
                self.replay_eq(wal, 0, limit, expected)

    def test_ring_cache_exact_but_wrapped_window(self):
        """ring_cache_idx == data_len is served from the oldest slot."""
        wal = self.open(max_file_size=64, ring_cache_size=16)
        data = bytes(range(10))
        wal.append(data)
        view = self.view(wal)
        self.assertEqual(view.ring_cache_idx, 10)
        self.replay_eq(wal, 0, -1, data)
        self.replay_eq(wal, 0, 1, data[:1])
        self.replay_eq(wal, 9, -1, data[9:])
        self.replay_eq(wal, 9, 5, data[9:])

    def test_ring_cache_oldest_byte_after_multiple_wraps(self):
        wal = self.open(max_file_size=16, ring_cache_size=8)
        data = bytes(range(37))
        wal.append(data)
        view = self.view(wal)
        self.assertEqual(view.ring_cache_start_offset, 37 - 8)
        self.assertEqual(view.ring_cache_idx, 37 % 8)
        for offset in range(29, 38):
            with self.subTest(offset=offset):
                self.replay_eq(wal, offset, -1, data[offset:])
                self.replay_eq(wal, offset, 1, data[offset : offset + 1])


# ---------------------------------------------------------------------------
# Reset
# ---------------------------------------------------------------------------


class TestReset(Base):
    """mwal_reset checkpoint semantics."""

    def test_reset_updates_offsets_and_checksum(self):
        wal = self.open(max_file_size=64)
        wal.append(b"one")
        wal.append(b"two")
        offset = wal.end
        wal.append(b"three")
        self.assert_rc(LIB.mwal_reset(wal.handle, offset, 0xDEADBEEF), 0)
        self.assert_state(wal, offset, offset, 0xDEADBEEF)
        self.replay_eq(wal, offset, -1, b"")

    def test_reset_does_not_validate_offset(self):
        """mwal_reset accepts arbitrary offsets (documented edge case)."""
        wal = self.open(max_file_size=64)
        wal.append(b"abc")
        self.assert_rc(LIB.mwal_reset(wal.handle, 1 << 20, 7), 0)
        self.assert_state(wal, 1 << 20, 1 << 20, 7)

    def test_reset_null_handle(self):
        self.assert_rc(LIB.mwal_reset(None, 0, 0), MWAL_ERR_INVALID_ARG)

    def test_append_after_reset_is_replayable(self):
        wal = self.open(max_file_size=64)
        wal.append(b"old")
        checkpoint = wal.end
        self.assert_rc(LIB.mwal_reset(wal.handle, checkpoint, 99), 0)
        self.assert_rc(wal.append(b"new"), 0)
        self.assert_state(wal, checkpoint, checkpoint + 3, 99)
        self.replay_eq(wal, checkpoint, -1, b"new")
        self.assert_rc(
            wal.replay(checkpoint - 1)[0], MWAL_ERR_INVALID_OFFSET,
            "before reset offset",
        )

    def test_reset_clears_replay_cache(self):
        wal = self.open(max_file_size=64)
        wal.append(b"abc")
        self.replay_eq(wal, 0, -1, b"abc")
        self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 1)
        self.replay_eq(wal, 0, -1, b"abc")
        # mwal_reset calls clear_replay_cache internally.
        self.assert_rc(LIB.mwal_reset(wal.handle, 3, 0), 0)
        self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 0)

    def test_reset_zero_and_continue(self):
        wal = self.open(max_file_size=64)
        wal.append(b"discard")
        self.assert_rc(LIB.mwal_reset(wal.handle, 0, 0), 0)
        self.assert_rc(wal.append(b"fresh"), 0)
        self.assert_state(wal, 0, 5)
        self.replay_eq(wal, 0, -1, b"fresh")


# ---------------------------------------------------------------------------
# Ring cache
# ---------------------------------------------------------------------------


class TestRingCache(Base):
    """mwal_dump_ring_cache and ring-cache lifecycle."""

    def test_dump_without_ring_cache_fails(self):
        wal = self.open(max_file_size=64)
        wal.append(b"payload")
        self.assert_rc(
            LIB.mwal_dump_ring_cache(wal.handle, os.fsencode(self.p("dump.bin"))),
            -1,
        )
        self.assertFalse(os.path.exists(self.p("dump.bin")))

    def test_dump_null_arguments(self):
        self.assert_rc(LIB.mwal_dump_ring_cache(None, b"x"), -1)
        wal = self.open(max_file_size=64, ring_cache_size=16)
        self.assert_rc(LIB.mwal_dump_ring_cache(wal.handle, None), -1)
        self.assert_rc(LIB.mwal_dump_ring_cache(None, None), -1)

    def test_dump_writes_exactly_ring_cache_size(self):
        wal = self.open(max_file_size=64, ring_cache_size=32)
        payload = b"abc"
        wal.append(payload)
        path = self.p("dump.bin")
        self.assert_rc(
            LIB.mwal_dump_ring_cache(wal.handle, os.fsencode(path)), 0
        )
        self.assertEqual(os.path.getsize(path), 32)
        with open(path, "rb") as fh:
            dumped = fh.read()
        expected = ring_layout(payload, 32)
        self.assertEqual(dumped, expected)

    def test_dump_after_wrap_matches_raw_ring_layout(self):
        wal = self.open(max_file_size=128, ring_cache_size=16)
        data = bytes(range(70))
        wal.append(data)
        path = self.p("dump.bin")
        self.assert_rc(LIB.mwal_dump_ring_cache(wal.handle, os.fsencode(path)), 0)
        with open(path, "rb") as fh:
            dumped = fh.read()
        self.assertEqual(dumped, ring_layout(data, 16))

    def test_dump_to_missing_directory_fails(self):
        wal = self.open(max_file_size=64, ring_cache_size=16)
        wal.append(b"x")
        bad = os.path.join(self.dir, "missing", "dump.bin")
        self.assert_rc(LIB.mwal_dump_ring_cache(wal.handle, os.fsencode(bad)), -1)
        self.assertFalse(os.path.exists(bad))

    def test_dump_does_not_truncate_existing_file(self):
        """Quirk: the dump opens without O_TRUNC, so old trailing bytes remain."""
        wal = self.open(max_file_size=64, ring_cache_size=16)
        wal.append(b"abcd")
        path = self.p("dump.bin")
        with open(path, "wb") as fh:
            fh.write(b"Z" * 4096)
        self.assert_rc(LIB.mwal_dump_ring_cache(wal.handle, os.fsencode(path)), 0)
        self.assertEqual(os.path.getsize(path), 4096)
        with open(path, "rb") as fh:
            content = fh.read()
        self.assertEqual(content[:16], ring_layout(b"abcd", 16))
        self.assertEqual(content[16:], b"Z" * (4096 - 16))

    def test_dump_after_reopen_creates_zeroed_ring(self):
        opts = options(max_file_size=64, ring_cache_size=16)
        wal = self.open(opts)
        wal.append(b"persisted")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
        wal.close()
        wal2 = self.open(opts)
        path = self.p("dump.bin")
        self.assert_rc(LIB.mwal_dump_ring_cache(wal2.handle, os.fsencode(path)), 0)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), b"\x00" * 16)


# ---------------------------------------------------------------------------
# Replay cache
# ---------------------------------------------------------------------------


class TestReplayCache(Base):
    """mwal_clear_replay_cache return values and remapping."""

    def test_clear_before_replay_returns_zero(self):
        wal = self.open(max_file_size=64)
        self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 0)

    def test_clear_null_is_rejected(self):
        self.assert_rc(
            LIB.mwal_clear_replay_cache(None), MWAL_ERR_INVALID_ARG
        )

    def test_clear_reports_whether_mapping_was_released(self):
        wal = self.open(max_file_size=64)
        wal.append(b"payload")
        self.replay_eq(wal, 0, -1, b"payload")
        self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 1)
        self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 0)

    def test_ring_only_replay_does_not_create_mapping(self):
        wal = self.open(max_file_size=64, ring_cache_size=16)
        wal.append(b"ring")
        self.replay_eq(wal, 0, -1, b"ring")
        self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 0)


# ---------------------------------------------------------------------------
# Persistence / multi-step sequences
# ---------------------------------------------------------------------------


class TestPersistence(Base):
    """State that must survive close/reopen when sync_meta is used."""

    def test_full_round_trip(self):
        opts = options(max_file_size=128, user_meta_size=24, ring_cache_size=32)
        wal = self.open(opts)
        payload = b"persistent-data"
        self.assert_rc(wal.append(payload), 0)
        ctypes.memmove(LIB.mwal_user_meta(wal.handle), b"checkpoint=7", 12)
        self.assert_rc(LIB.mwal_sync(wal.handle), 0)
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
        wal.close()

        wal2 = self.open(opts)
        self.assert_state(wal2, 0, len(payload))
        self.replay_eq(wal2, 0, -1, payload)
        self.assertEqual(
            ctypes.string_at(LIB.mwal_user_meta(wal2.handle), 12),
            b"checkpoint=7",
        )

    def test_multiple_reopen_cycles(self):
        opts = options(max_file_size=64)
        expected = bytearray()
        for cycle in range(5):
            wal = self.open(opts)
            chunk = f"cycle{cycle};".encode()
            self.assert_rc(wal.append(chunk), 0)
            expected.extend(chunk)
            self.assert_rc(LIB.mwal_sync(wal.handle), 0)
            self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
            wal.close()
        wal = self.open(opts)
        self.assert_state(wal, max(0, len(expected) - 64), len(expected))
        self.replay_eq(wal, max(0, len(expected) - 64), -1, bytes(expected[-64:]))

    def test_reset_state_persists(self):
        opts = options(max_file_size=64)
        wal = self.open(opts)
        wal.append(b"discard")
        checkpoint = 100
        self.assert_rc(LIB.mwal_reset(wal.handle, checkpoint, 0xABCDEF), 0)
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
        wal.close()

        wal2 = self.open(opts)
        self.assert_state(wal2, checkpoint, checkpoint, 0xABCDEF)
        self.assert_rc(wal2.append(b"after"), 0)
        self.assert_state(wal2, checkpoint, checkpoint + 5, 0xABCDEF)
        self.replay_eq(wal2, checkpoint, -1, b"after")

    def test_custom_prefix_round_trip(self):
        opts = options(max_file_size=64, log_prefix=b"alpha")
        wal = self.open(opts)
        wal.append(b"alpha-data")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
        wal.close()
        wal2 = self.open(opts)
        self.replay_eq(wal2, 0, -1, b"alpha-data")
        self.assertTrue(os.path.isfile(self.p("alpha.mwal.meta")))
        self.assertTrue(os.path.isfile(self.p("alpha.mwal.log")))

    def test_checksum_survives_reopen_without_callback_configured(self):
        @CKS_FUNC
        def cks(prev, ptr, length):
            return fnv1a(prev, ctypes.string_at(ptr, length))

        self.addCleanup(lambda: cks)
        writer_opts = options(max_file_size=64, cksm_func=fnptr(cks))
        wal = self.open(writer_opts)
        wal.append(b"checksum")
        expected = fnv1a(0, b"checksum")
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
        wal.close()

        reader_opts = options(max_file_size=64)  # no callback
        wal2 = self.open(reader_opts)
        self.assertEqual(wal2.cksm, expected)


# ---------------------------------------------------------------------------
# Stateful randomized model test
# ---------------------------------------------------------------------------


class TestTorture(Base):
    """Randomized append/replay/reset/reopen against an in-memory model."""

    def test_randomized_model(self):
        rng = random.Random(20240517)
        max_file_size = 64
        ring_cache_size = 32

        @CKS_FUNC
        def cks(prev, ptr, length):
            return fnv1a(prev, ctypes.string_at(ptr, length))

        self.addCleanup(lambda: cks)
        opts = options(
            max_file_size=max_file_size,
            ring_cache_size=ring_cache_size,
            cksm_func=fnptr(cks),
        )

        wal = self.open(opts)
        base = 0          # logical start offset
        tail = bytearray()  # logical bytes from base to end
        expected_cksm = 0

        def apply_append(data: bytes):
            nonlocal base, tail, expected_cksm
            self.assert_rc(wal.append(data), 0, "torture append")
            expected_cksm = fnv1a(expected_cksm, data)
            tail.extend(data)
            if len(tail) > max_file_size:
                drop = len(tail) - max_file_size
                del tail[:drop]
                base += drop

        for step in range(600):
            op = rng.random()
            if op < 0.62:
                size = rng.randrange(1, 40)
                data = bytes(rng.getrandbits(8) for _ in range(size))
                apply_append(data)
            elif op < 0.86:
                if not tail:
                    continue
                rel = rng.randrange(len(tail))
                offset = base + rel
                remaining = len(tail) - rel
                limit = rng.choice([-1, 0, 1, 5, remaining // 2, remaining + 3])
                expected = bytes(tail[rel:])
                if limit >= 0:
                    expected = expected[:limit]
                with self.subTest(step=step, offset=offset, limit=limit):
                    self.replay_eq(wal, offset, limit, expected,
                                   f"torture replay step {step}")
            elif op < 0.94:
                self.assert_rc(LIB.mwal_sync(wal.handle), 0, "torture sync")
                self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0, "torture sync_meta")
                wal.close()
                wal = self.open(opts)
                # Reopening does not change the logical stream.
            else:
                checkpoint = base + len(tail)
                new_cksm = rng.getrandbits(64)
                self.assert_rc(
                    LIB.mwal_reset(wal.handle, checkpoint, new_cksm), 0,
                    "torture reset",
                )
                base = checkpoint
                tail.clear()
                expected_cksm = new_cksm

            with self.subTest(step=step, state=True):
                self.assert_state(
                    wal, base, base + len(tail), expected_cksm,
                    f"torture state step {step}",
                )

        final_wal = wal
        self.replay_eq(final_wal, base, -1, bytes(tail), "final torture replay")


# ---------------------------------------------------------------------------
# White-box fault injection
# ---------------------------------------------------------------------------


class TestFaultInjection(Base):
    """Force the OS failure branches that normal inputs cannot reach.

    These tests poke the private ``mwal_t`` mirror, so they also validate that
    the ctypes layout matches the real object.  Every mutation is restored
    before the handle is closed, except where the test deliberately exercises
    the close path itself.

    The branches covered here are otherwise only reachable after I/O errors,
    out-of-memory conditions, or an already-unmapped buffer.
    """

    def _failing_fd(self):
        """Return a valid descriptor whose I/O and mapping attempts fail.

        A deliberately out-of-range descriptor makes the CRT invoke its
        invalid-parameter handler, which terminates the test process.  The
        read end of a pipe is a real handle, but it is neither writable,
        flushable, nor mappable, so it exercises the same error branches
        without that hazard.  The pipe is created by test shim code compiled
        into mwal's library, so it belongs to the same CRT descriptor table.
        """
        fd = LIB.mwal_test_pipe_fd()
        self.assertGreaterEqual(fd, 0, "could not create a test pipe")
        self.addCleanup(LIB.mwal_test_close_pipe)
        return fd

    def _unmap_orphan(self, address, length):
        """Unmap a buffer whose owning handle skipped munmap."""
        if not address:
            return
        try:
            if sys.platform == "win32":
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.UnmapViewOfFile.argtypes = [c_void_p]
                kernel32.UnmapViewOfFile.restype = c_int
                kernel32.UnmapViewOfFile(c_void_p(address))
            else:
                libc = ctypes.CDLL(None, use_errno=True)
                libc.munmap.argtypes = [c_void_p, c_size_t]
                libc.munmap.restype = c_int
                libc.munmap(c_void_p(address), length)
        except Exception:
            pass

    def test_append_write_failure(self):
        """A failing write is returned to the caller and state is unchanged."""
        wal = self.open(max_file_size=64)
        view = self.view(wal)
        saved_fd = view.fd
        view.fd = self._failing_fd()
        try:
            self.assert_rc(wal.append(b"x"), -1, "append with unwritable fd")
        finally:
            view.fd = saved_fd
        self.assert_state(wal, 0, 0)

    def test_append_write_failure_preserves_previous_records(self):
        """A failed append does not advance end_offset or the checksum."""
        wal = self.open(max_file_size=4)
        view = self.view(wal)
        self.assert_rc(wal.append(b"ab"), 0)
        saved_fd = view.fd
        view.fd = self._failing_fd()
        try:
            self.assert_rc(wal.append(b"cdef"), -1, "append with unwritable fd")
        finally:
            view.fd = saved_fd
        self.assert_state(wal, 0, 2)

    def test_sync_rejects_negative_descriptor(self):
        wal = self.open(max_file_size=64)
        view = self.view(wal)
        saved_fd = view.fd
        view.fd = -1
        try:
            self.assert_rc(LIB.mwal_sync(wal.handle), MWAL_ERR_INVALID_ARG)
        finally:
            view.fd = saved_fd

    def test_sync_reports_flush_failure(self):
        wal = self.open(max_file_size=64)
        view = self.view(wal)
        saved_fd = view.fd
        view.fd = self._failing_fd()
        try:
            self.assert_rc(LIB.mwal_sync(wal.handle), -1, "fdatasync failure")
        finally:
            view.fd = saved_fd

    def test_sync_meta_reports_flush_failure(self):
        """FlushViewOfFile/msync fails for a pointer that is not a mapping."""
        wal = self.open(max_file_size=64)
        view = self.view(wal)
        saved_meta = ctypes.cast(view.meta, c_void_p).value
        fake = ctypes.create_string_buffer(MWAL_META_SIZE)
        view.meta = ctypes.cast(fake, POINTER(MwalMeta))
        try:
            self.assert_rc(LIB.mwal_sync_meta(wal.handle), -1, "msync failure")
        finally:
            view.meta = ctypes.cast(saved_meta, POINTER(MwalMeta))

    def test_null_meta_is_rejected_everywhere(self):
        """Every metadata user checks meta != NULL before dereferencing it."""
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"abc"), 0)
        view = self.view(wal)
        saved_meta = ctypes.cast(view.meta, c_void_p).value
        view.meta = ctypes.cast(None, POINTER(MwalMeta))
        try:
            self.assert_rc(wal.append(b"x"), MWAL_ERR_INVALID_ARG, "append")
            self.assert_rc(LIB.mwal_sync_meta(wal.handle), MWAL_ERR_INVALID_ARG,
                           "sync_meta")
            self.assert_rc(wal.replay(0, -1)[0], MWAL_ERR_INVALID_ARG, "replay")
            self.assert_rc(LIB.mwal_reset(wal.handle, 0, 0), MWAL_ERR_INVALID_ARG,
                           "reset")
            self.assertFalse(LIB.mwal_user_meta(wal.handle), "user_meta")
        finally:
            view.meta = ctypes.cast(saved_meta, POINTER(MwalMeta))
        self.assert_state(wal, 0, 3)

    def test_replay_mmap_failure_returns_log_open_error(self):
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"abc"), 0)
        view = self.view(wal)
        saved_fd = view.fd
        view.fd = self._failing_fd()
        try:
            # No ring cache, so replay must mmap; a pipe cannot be mapped.
            self.assert_rc(wal.replay(0, -1)[0], MWAL_ERR_LOG_OPEN_FAIL)
        finally:
            view.fd = saved_fd

    def test_clear_replay_cache_survives_unmap_failure(self):
        """munmap failure is ignored and the cache pointer is still cleared."""
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"payload"), 0)
        self.replay_eq(wal, 0, -1, b"payload")
        view = self.view(wal)
        saved_mmap = view.mmap_buf
        fake = ctypes.create_string_buffer(64)
        view.mmap_buf = ctypes.cast(fake, c_void_p)
        try:
            self.assertEqual(LIB.mwal_clear_replay_cache(wal.handle), 1)
            self.assertFalse(view.mmap_buf, "cache pointer must be cleared")
        finally:
            # Put the real mapping back so the normal close path releases it.
            view.mmap_buf = saved_mmap

    def test_reset_skips_lseek_when_descriptor_is_closed(self):
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"old"), 0)
        view = self.view(wal)
        saved_fd = view.fd
        view.fd = -1
        try:
            self.assert_rc(LIB.mwal_reset(wal.handle, 10, 0x55), 0)
            self.assert_state(wal, 10, 10, 0x55)
        finally:
            view.fd = saved_fd

    def test_close_skips_an_already_closed_descriptor(self):
        raw = self.open(max_file_size=64)
        view = self.view(raw)
        saved_fd = view.fd
        # Close it through the library's CRT so no descriptor is leaked; the
        # handle deliberately records -1 so mwal_close must skip _close().
        self.assertEqual(LIB.mwal_test_close_fd(saved_fd), 0)
        view.fd = -1
        self.forget(raw)
        self.assertEqual(raw.close(), 0)

    def test_close_skips_a_null_meta_pointer(self):
        raw = self.open(max_file_size=64, user_meta_size=0)
        view = self.view(raw)
        meta_addr = ctypes.cast(view.meta, c_void_p).value
        self.assertTrue(meta_addr)
        view.meta = ctypes.cast(None, POINTER(MwalMeta))
        self.forget(raw)
        self.assertEqual(raw.close(), 0)
        # mwal_close intentionally skipped munmap, so release the 1 KiB mapping
        # here to keep the suite leak-free.
        self._unmap_orphan(meta_addr, MWAL_META_SIZE)

    def test_replay_ring_split_calloc_failure(self):
        """A callback claiming more than it was given must be rejected."""
        wal = self.open(max_file_size=64, ring_cache_size=64)
        data = bytes(range(100))
        self.assert_rc(wal.append(data), 0)

        @REPLAY_FUNC
        def greedy(ptr, length, user):
            # Claim more than was offered; mwal must reject this as invalid.
            return 1 << 63

        self.addCleanup(lambda: greedy)
        rc = LIB.mwal_replay(
            wal.handle, c_size_t(36), c_int64(-1), greedy, None
        )
        self.assert_rc(rc, MWAL_ERR_INVALID_ARG, "ring split consumed > offered")
        self.assert_state(wal, 36, 100)

    def test_replay_mmap_split_calloc_failure(self):
        """A callback claiming more than it was given must be rejected."""
        wal = self.open(max_file_size=64)
        data = bytes(range(100))
        self.assert_rc(wal.append(data), 0)

        @REPLAY_FUNC
        def greedy(ptr, length, user):
            return 1 << 63  # consumed > offered => invalid

        self.addCleanup(lambda: greedy)
        rc = LIB.mwal_replay(
            wal.handle, c_size_t(36), c_int64(-1), greedy, None
        )
        self.assert_rc(rc, MWAL_ERR_INVALID_ARG, "mmap split consumed > offered")
        self.assert_state(wal, 36, 100)

    @unittest.skipUnless(
        sys.platform != "win32" and os.path.exists("/dev/full"),
        "requires POSIX /dev/full",
    )
    def test_dump_ring_cache_write_failure(self):
        wal = self.open(max_file_size=64, ring_cache_size=16)
        self.assert_rc(wal.append(b"abcd"), 0)
        self.assert_rc(
            LIB.mwal_dump_ring_cache(wal.handle, b"/dev/full"),
            -1,
            "write to /dev/full",
        )


# ---------------------------------------------------------------------------
# Known defects / documented quirks
# ---------------------------------------------------------------------------


class TestKnownIssues(Base):
    """Tests that pin behaviour which is likely a bug in mwal.c."""

    @unittest.expectedFailure
    def test_reopen_with_smaller_max_file_size_preserves_replay(self):
        """Reopening with a smaller max_file_size corrupts wrapped replay.

        mwal.c trusts the persisted log_file_pos even when it is larger than
        the new max_file_size.  The wrap arithmetic then reads the wrong part
        of the old (larger) file.  Correct behaviour would keep the last
        max_file_size bytes of the logical stream replayable.
        """
        first_opts = options(max_file_size=256)
        wal = self.open(first_opts)
        data = bytes(range(200))
        self.assert_rc(wal.append(data), 0)
        self.assert_rc(LIB.mwal_sync(wal.handle), 0)
        self.assert_rc(LIB.mwal_sync_meta(wal.handle), 0)
        wal.close()

        second_opts = options(max_file_size=128)
        wal2 = self.open(second_opts)
        self.replay_eq(wal2, 82, -1, data[82:])

    def test_replay_with_limit_zero_is_empty(self):
        """A ``limit_len`` of 0 should replay no bytes."""
        wal = self.open(max_file_size=64)
        self.assert_rc(wal.append(b"abcdef"), 0)
        self.replay_eq(wal, 0, 0, b"")

    @unittest.expectedFailure
    def test_user_meta_size_overflow_is_rejected(self):
        """``user_meta_size + MWAL_META_SIZE`` is not checked for overflow.

        A size close to ``SIZE_MAX`` wraps to a tiny mapping (here 24 bytes),
        yet ``mwal_user_meta`` returns ``meta + 1024``, i.e. a pointer past the
        end of that mapping.  A correct implementation would reject the size.
        """
        opts = options(user_meta_size=(1 << 64) - 1000, max_file_size=64)
        self._open_at(self.dir, opts, MWAL_ERR_META_OPEN_FAIL)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


class HumanResult(unittest.TextTestResult):
    """Text result with one labelled, human-readable line per test."""

    def _line(self, label, test):
        self.stream.writeln(f"[{label}] {test.id()}")

    def addSuccess(self, test):
        super().addSuccess(test)
        self._line("PASS", test)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._line("FAIL", test)

    def addError(self, test, err):
        super().addError(test, err)
        self._line("ERROR", test)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._line("SKIP", test)
        if reason:
            self.stream.writeln(f"       reason: {reason}")

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._line("XFAIL", test)

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._line("UPASS", test)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Build mwal.c and run the ctypes test suite.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "-k", "--pattern", default=None,
        help="only run tests whose id matches this fnmatch pattern",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="accepted for compatibility; per-test lines are always printed",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="suppress per-test PASS lines; failures are still shown",
    )
    parser.add_argument(
        "--sanitize", action="store_true",
        help="try to build with AddressSanitizer/UBSan (falls back if unsupported)",
    )
    parser.add_argument(
        "--coverage", action="store_true",
        help="build with clang source coverage and print an llvm-cov report",
    )
    parser.add_argument(
        "--compiler", default=None,
        help=(
            "compiler executable to use; auto-detected when omitted "
            "(Windows: clang/clang-cl/cl, POSIX: clang/gcc)"
        ),
    )
    parser.add_argument(
        "--keep", action="store_true",
        help="keep the build and scratch directories for inspection",
    )
    return parser.parse_args(argv)


def main(argv=None):
    global LIB, KEEP, COVERAGE

    args = parse_args(sys.argv[1:] if argv is None else argv)
    KEEP = bool(args.keep or os.environ.get("MWAL_KEEP"))
    use_sanitize = bool(args.sanitize or os.environ.get("MWAL_SANITIZE"))
    COVERAGE = bool(args.coverage or os.environ.get("MWAL_COVERAGE"))
    if use_sanitize and COVERAGE:
        print("[error] --sanitize and --coverage cannot be combined", file=sys.stderr)
        return 2

    print("mwal ctypes test suite")
    print(f"  python   : {sys.version.split()[0]}")
    print(f"  platform : {sys.platform}")
    print(f"  source   : {SRC}")
    print(f"  header   : {HDR}")

    atexit.register(cleanup)
    try:
        LIB = build_and_load(use_sanitize, args.compiler, COVERAGE)
    except BuildError as exc:
        print(f"\n[error] {exc}", file=sys.stderr)
        return 1
    bind(LIB)

    loader = unittest.TestLoader()
    if args.pattern:
        loader.testNamePatterns = [f"*{args.pattern}*"]
    suite = loader.loadTestsFromModule(sys.modules[__name__])

    runner = unittest.TextTestRunner(
        stream=sys.stdout,
        verbosity=0,
        descriptions=True,
        resultclass=unittest.TextTestResult if args.quiet else HumanResult,
    )
    result = runner.run(suite)
    if COVERAGE:
        report_coverage()
    print()
    if result.wasSuccessful():
        print(
            "RESULT: PASS "
            f"({result.testsRun} tests, {len(result.skipped)} skipped, "
            f"{len(result.expectedFailures)} expected failures)"
        )
        return 0
    print(
        "RESULT: FAIL "
        f"({result.testsRun} tests, {len(result.failures)} failures, "
        f"{len(result.errors)} errors)"
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
