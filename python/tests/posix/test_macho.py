"""Mach-O parsing and simulated signature checks using POSIX file operations."""

import os
import shutil
import struct
import subprocess
import time
from types import SimpleNamespace

import pytest

from hypershell._runtime import RuntimeValidationError, _macho_dependencies, validate_macho, verified_runtime
from hypershell._version import VERSION


@pytest.fixture
def macho_file(tmp_path):
    def write(kind=0xC, dependency=b"/usr/lib/libSystem.B.dylib"):
        name = dependency + b"\0"
        size = (24 + len(name) + 7) & ~7
        command = struct.pack("<6I", kind, size, 24, 0, 0, 0) + name
        data = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, size, 0, 0)
        path = tmp_path / "runtime-macho"
        path.write_bytes(data + command.ljust(size, b"\0"))
        return path
    return write


@pytest.mark.parametrize("kind", [0xC, 0xD, 0x80000018, 0x8000001F, 0x20, 0x80000023])
@pytest.mark.parametrize("dependency", ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/Test",
                                        "/opt/homebrew/lib/test.dylib", "@rpath/test.dylib",
                                        "@loader_path/test.dylib", "@executable_path/test.dylib"])
def test_macho_dylib_variants_keep_system_prefix_rule(macho_file, monkeypatch, kind, dependency):
    path = macho_file(kind, dependency.encode())
    calls = []
    def codesign(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(subprocess, "run", codesign)
    with path.open("rb") as source:
        assert _macho_dependencies(source.fileno()) == [dependency]
        if dependency.startswith(("/usr/lib/", "/System/Library/")):
            validate_macho(source.fileno(), path)
        else:
            with pytest.raises(RuntimeValidationError, match="non-system"):
                validate_macho(source.fileno(), path)
    assert calls == [(["/usr/bin/codesign", "--verify", "--strict", str(path)],
                      {"capture_output": True, "timeout": 5})]


@pytest.mark.parametrize("change", ["truncated", "magic", "architecture", "filetype", "oversized",
                                    "count", "zero_size", "unaligned", "overrun", "short_dylib",
                                    "name_header", "name_outside", "no_nul", "empty_name", "trailing"])
def test_malformed_macho_is_rejected(macho_file, change):
    path = macho_file()
    data = bytearray(path.read_bytes())
    edits = {"magic": (0, 0), "architecture": (4, 7), "filetype": (12, 6),
             "oversized": (20, 1_048_577), "count": (16, 2), "zero_size": (36, 0),
             "unaligned": (36, 9), "overrun": (36, len(data)), "short_dylib": (36, 16),
             "name_header": (40, 8), "name_outside": (40, len(data)), "trailing": (20, len(data) - 32 + 8)}
    if change in edits:
        offset, value = edits[change]
        struct.pack_into("<I", data, offset, value)
    elif change == "truncated":
        data = data[:-1]
    elif change == "no_nul":
        data[56:] = b"x" * (len(data) - 56)
    else:
        data[56] = 0
    if change == "trailing":
        data.extend(b"\0" * 8)
    path.write_bytes(data)
    with path.open("rb") as source, pytest.raises(RuntimeValidationError):
        _macho_dependencies(source.fileno())


def test_macho_signature_failure_is_still_rejected(macho_file, monkeypatch):
    path = macho_file()
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=1))
    with path.open("rb") as source, pytest.raises(RuntimeValidationError, match="signature"):
        validate_macho(source.fileno(), path)


@pytest.fixture
def signature_cache(macho_file, monkeypatch):
    import hypershell._runtime as validation
    path = macho_file().resolve()
    path.chmod(0o755)
    monkeypatch.setattr(validation.sys, "platform", "darwin")
    monkeypatch.setattr(validation.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(validation, "_signature_cache", None)
    calls = []
    monkeypatch.setattr(validation.subprocess, "run",
                        lambda *a, **kw: calls.append((a, kw)) or SimpleNamespace(returncode=0))
    def verify():
        with verified_runtime(path, VERSION, check_version=False):
            pass
    return validation, path, calls, verify


@pytest.mark.parametrize("change", ["none", "replace", "rewrite", "pid", "mode", "ancestor", "dependency"])
def test_signature_cache_keeps_file_and_path_checks(signature_cache, monkeypatch, change):
    validation, path, calls, verify = signature_cache
    verify()
    original = path.stat()
    if change == "replace":
        replacement = path.with_name("replacement")
        shutil.copyfile(path, replacement)
        replacement.chmod(0o755)
        replacement.replace(path)
    elif change == "rewrite":
        # Ensure the filesystem clock advances; the cache is keyed by ctime.
        time.sleep(0.01)
        path.write_bytes(path.read_bytes())  # Same size/mtime; ctime must invalidate.
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
    elif change == "pid":
        monkeypatch.setattr(validation.os, "getpid", lambda: -1)
    elif change == "mode":
        path.chmod(0o777)
    elif change == "ancestor":
        path.parent.chmod(0o777)
    elif change == "dependency":
        monkeypatch.setattr(validation, "_macho_dependencies", lambda fd: ["@rpath/unsafe"])
    try:
        if change in ("mode", "ancestor", "dependency"):
            with pytest.raises(RuntimeValidationError):
                verify()
        else:
            verify()
        assert len(calls) == (2 if change in ("replace", "rewrite", "pid") else 1)
    finally:
        path.parent.chmod(0o700)


@pytest.mark.parametrize("failure", ["signature", "timeout", "identity"])
def test_signature_failures_never_populate_cache(signature_cache, monkeypatch, failure):
    validation, path, calls, verify = signature_cache
    def fail(*args, **kwargs):
        calls.append((args, kwargs))
        assert kwargs["timeout"] == 5
        if failure == "timeout":
            raise subprocess.TimeoutExpired(args[0], 5)
        if failure == "identity":
            path.write_bytes(path.read_bytes() + b"changed")
        return SimpleNamespace(returncode=int(failure == "signature"))
    monkeypatch.setattr(validation.subprocess, "run", fail)
    for _ in range(2):
        with pytest.raises(RuntimeValidationError):
            verify()
        assert validation._signature_cache is None
    assert len(calls) == 2
