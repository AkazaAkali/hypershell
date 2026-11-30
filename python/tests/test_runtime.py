"""Runtime discovery, executable compatibility and pathname pinning."""

from __future__ import annotations

import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from hypershell._runtime import (
    RuntimeMissingError, RuntimePermissionError, RuntimeValidationError,
    _native_elf_machine, _trusted_mode, _macho_dependencies, validate_macho,
    expected_runtime_version, validate_elf, verified_runtime,
)
from hypershell._version import VERSION
from hypershell.client import bundled_runtime_path, runtime_path


@pytest.fixture(scope="module")
def native_runtime():
    configured = os.environ.get("HYPERSHELL_TEST_RUNTIME")
    path = Path(configured).resolve() if configured else runtime_path()
    if not path.is_file():
        pytest.skip("requires an installed runtime or HYPERSHELL_TEST_RUNTIME")
    return path


@pytest.fixture
def runtime_copy(tmp_path, native_runtime):
    destination = tmp_path / "hypershell"
    shutil.copyfile(native_runtime, destination)
    destination.chmod(0o755)
    return destination


@pytest.mark.parametrize("sdk,expected", [
    ("2.0.0a1", "2.0.0-alpha.1"), ("1.2.3b4", "1.2.3-beta.4"),
    ("1.2.3rc2", "1.2.3-rc.2"), ("1.2.3", "1.2.3"),
])
def test_sdk_and_rust_version_mapping(sdk, expected):
    assert expected_runtime_version(sdk) == expected


def test_version_probe_supports_high_descriptors(native_runtime):
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 1100:
        pytest.skip("requires at least 1100 file descriptors")
    command = '''
import os, sys
from pathlib import Path
descriptors = []
while not descriptors or descriptors[-1] < 1050:
    descriptors.append(os.open(os.devnull, os.O_RDONLY))
sys.path.insert(0, sys.argv[1])
import hypershell
from hypershell._runtime import verified_runtime
with verified_runtime(Path(sys.argv[2]), hypershell.__version__):
    pass
print(hypershell.__version__)
'''
    process = subprocess.run(
        [sys.executable, "-I", "-c", command, str(Path(__file__).resolve().parents[1]), str(native_runtime)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
    )
    assert process.returncode == 0, process.stderr.decode(errors="replace")
    assert process.stdout.strip() == VERSION.encode()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux executes a pinned /proc fd; macOS uses a validated private pathname")
def test_valid_runtime_and_atomic_path_replacement_keep_pinned_inode(runtime_copy):
    with verified_runtime(runtime_copy, VERSION) as fd:
        # Replace the pathname after all checks. Execution must still use the
        # validated inode, rather than the replacement dynamic executable.
        replacement = runtime_copy.with_name("replacement")
        shutil.copyfile("/usr/bin/true", replacement)
        replacement.chmod(0o755)
        os.replace(replacement, runtime_copy)
        output = subprocess.check_output([str(runtime_copy), "--version"],
                                         executable=f"/proc/self/fd/{fd}", pass_fds=(fd,))
    assert output == f"hypershell {expected_runtime_version(VERSION)}\n".encode()


@pytest.mark.parametrize("mode", [0o644, 0o666, 0o775, 0o777])
def test_unsafe_runtime_permissions_are_rejected(runtime_copy, mode):
    runtime_copy.chmod(mode)
    with pytest.raises(RuntimeValidationError, match="executable|writable") as caught:
        with verified_runtime(runtime_copy, VERSION):
            pytest.fail("unsafe runtime was accepted")
    assert str(runtime_copy) in str(caught.value)
    assert f"mode={mode:04o}" in str(caught.value)
    assert f"uid={runtime_copy.stat().st_uid}" in str(caught.value)


def test_runtime_and_ancestor_symlinks_are_rejected(runtime_copy):
    link = runtime_copy.with_name("runtime-link")
    link.symlink_to(runtime_copy)
    with pytest.raises(RuntimeValidationError, match="symbolic links are not allowed") as caught:
        with verified_runtime(link, VERSION):
            pass
    assert str(link) in str(caught.value)
    # The label describes the link itself. Linux links are always 0777, while
    # macOS applies the umask to them, so compare with the link's own lstat.
    assert f"mode={link.lstat().st_mode & 0o7777:04o}" in str(caught.value)
    assert f"uid={link.lstat().st_uid}" in str(caught.value)
    directory = runtime_copy.parent / "directory-link"
    directory.symlink_to(runtime_copy.parent, target_is_directory=True)
    with pytest.raises(RuntimeValidationError, match="symbolic links are not allowed") as caught:
        with verified_runtime(directory / runtime_copy.name, VERSION):
            pass
    assert f"component {directory} (mode=" in str(caught.value)
    assert f"uid={directory.lstat().st_uid}" in str(caught.value)


@pytest.mark.parametrize("mode", [0o775, 0o757])
def test_unsafe_parent_directory_is_rejected(runtime_copy, mode):
    original = runtime_copy.parent.stat().st_mode & 0o7777
    runtime_copy.parent.chmod(mode)
    try:
        with pytest.raises(RuntimeValidationError, match="ancestor.*writable") as caught:
            with verified_runtime(runtime_copy, VERSION):
                pass
        assert f"ancestor {runtime_copy.parent} (mode={mode:04o}, uid=" in str(caught.value)
        assert f"uid={runtime_copy.parent.stat().st_uid}" in str(caught.value)
        assert "mode & 0022 must be zero" in str(caught.value)
    finally:
        runtime_copy.parent.chmod(original)


def test_untrusted_owner_is_rejected():
    other_uid = next(uid for uid in (1, 2, 65534) if uid != os.geteuid())
    with pytest.raises(RuntimeValidationError, match="owned") as caught:
        _trusted_mode(SimpleNamespace(st_uid=other_uid, st_mode=0o100755), "runtime /untrusted/hypershell")
    assert f"runtime /untrusted/hypershell (mode=0755, uid={other_uid})" in str(caught.value)
    assert f"current uid {os.geteuid()}" in str(caught.value)


def test_runtime_non_directory_ancestor_reports_the_failing_component(runtime_copy):
    with pytest.raises(RuntimeValidationError, match="must be a directory") as caught:
        with verified_runtime(runtime_copy / "hypershell", VERSION):
            pass
    assert f"component {runtime_copy} (mode=0755, uid=" in str(caught.value)


@pytest.mark.parametrize("uid,mode,allowed", [(0, 0o1777, True), (501, 0o1777, False),
                                            (501, 0o1755, True), (501, 0o0710, True)])
def test_runtime_ancestor_trust_rules_are_unchanged(monkeypatch, uid, mode, allowed):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    info = SimpleNamespace(st_uid=uid, st_mode=0o040000 | mode)
    if allowed:
        _trusted_mode(info, "runtime ancestor /example", directory=True)
    else:
        with pytest.raises(RuntimeValidationError, match="writable"):
            _trusted_mode(info, "runtime ancestor /example", directory=True)


def test_system_runtime_requires_root_control(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 501)
    user = SimpleNamespace(st_uid=501, st_mode=0o100755)
    root = SimpleNamespace(st_uid=0, st_mode=0o100755)
    _trusted_mode(root, "runtime /usr/bin/hypershell", require_root=True)
    _trusted_mode(user, "runtime /home/alice/hypershell")
    with pytest.raises(RuntimePermissionError, match="owned by root"):
        _trusted_mode(user, "runtime /usr/bin/hypershell", require_root=True)
    with pytest.raises(RuntimePermissionError, match="owned by root"):
        _trusted_mode(user, "runtime ancestor /usr/bin", directory=True, require_root=True)
    root.st_mode = 0o041777
    with pytest.raises(RuntimePermissionError, match="writable"):
        _trusted_mode(root, "runtime ancestor /usr/bin", directory=True, require_root=True)


def test_runtime_missing_is_distinct_from_dangling_symlink(tmp_path):
    binary = tmp_path / "hypershell"
    with pytest.raises(RuntimeMissingError, match=str(binary)):
        with verified_runtime(binary, VERSION, check_version=False):
            pass
    binary.symlink_to(tmp_path / "absent")
    with pytest.raises(RuntimeValidationError, match="symbolic links") as error:
        with verified_runtime(binary, VERSION, check_version=False):
            pass
    assert not isinstance(error.value, RuntimeMissingError)


def test_dynamic_runtime_and_wrong_version_are_rejected(runtime_copy):
    with pytest.raises(RuntimeValidationError, match="version does not match"):
        with verified_runtime(runtime_copy, "9.9.9a0"):
            pass
    shutil.copyfile("/usr/bin/true", runtime_copy)
    with pytest.raises(RuntimeValidationError, match="native arm64 Mach-O" if sys.platform == "darwin" else "PT_INTERP"):
        with verified_runtime(runtime_copy, VERSION):
            pass


def test_fifo_runtime_does_not_block(runtime_copy):
    runtime_copy.unlink()
    os.mkfifo(runtime_copy)
    with pytest.raises(RuntimeValidationError, match="regular file"):
        with verified_runtime(runtime_copy, VERSION):
            pass


@pytest.mark.parametrize("change", ["truncated", "architecture", "table", "interpreter", "needed"])
@pytest.mark.skipif(sys.platform != "linux", reason="native ELF validation requires Linux")
def test_malformed_or_dynamic_elf_is_rejected(tmp_path, change):
    data = _elf_image(_native_elf_machine())
    if change == "truncated":
        data = data[:32]
    elif change == "architecture":
        struct.pack_into("<H", data, 18, 183 if _native_elf_machine() == 62 else 62)
    elif change == "table":
        struct.pack_into("<Q", data, 32, 1 << 62)
    elif change == "interpreter":
        struct.pack_into("<I", data, 120, 3)
    else:
        struct.pack_into("<q", data, 176, 1)
    path = tmp_path / "bad-elf"
    path.write_bytes(data)
    with path.open("rb") as file, pytest.raises(RuntimeValidationError):
        validate_elf(file.fileno())


def _elf_image(machine):
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, machine, 1, 0x1000,
                         64, 0, 0, 64, 56, 2, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 208, 208, 4096)
    extra = struct.pack("<IIQQQQQQ", 2, 4, 176, 0, 0, 32, 32, 8)
    return bytearray(header + load + extra + struct.pack("<qQqQ", 0, 0, 0, 0))


@pytest.mark.parametrize("host,native", [
    ("x86_64", 62), ("AMD64", 62), ("aarch64", 183), ("ARM64", 183),
])
def test_native_architecture_accepts_only_its_own_elf(tmp_path, monkeypatch, host, native):
    import hypershell._runtime as validation
    path = tmp_path / "architecture-elf"
    actual_size = struct.calcsize
    with monkeypatch.context() as patch:
        patch.setattr(validation.platform, "machine", lambda: host)
        patch.setattr(validation.sys, "platform", "linux")
        patch.setattr(validation.sys, "byteorder", "little")
        patch.setattr(validation.struct, "calcsize",
                      lambda fmt: 8 if fmt in ("P", "l") else actual_size(fmt))
        assert _native_elf_machine() == native
        path.write_bytes(_elf_image(native))
        with path.open("rb") as file:
            validate_elf(file.fileno())
        for foreign in ({62, 183, 243} - {native}):
            path.write_bytes(_elf_image(foreign))
            with path.open("rb") as file, pytest.raises(
                    RuntimeValidationError, match="native architecture"):
                validate_elf(file.fileno())


@pytest.mark.parametrize("host,system,byteorder,pointer_size,long_size", [
    ("i686", "linux", "little", 8, 8),
    ("armv7l", "linux", "little", 8, 8),
    ("riscv64", "linux", "little", 8, 8),
    ("aarch64_be", "linux", "little", 8, 8),
    ("", "linux", "little", 8, 8),
    ("x86_64", "darwin", "little", 8, 8),
    ("aarch64", "win32", "little", 8, 8),
    ("aarch64", "linux", "big", 8, 8),
    ("x86_64", "linux", "little", 4, 8),
    ("aarch64", "linux", "little", 8, 4),
])
def test_runtime_open_and_elf_validation_reject_unsupported_host(
        tmp_path, monkeypatch, host, system, byteorder, pointer_size, long_size):
    import hypershell._runtime as validation
    path = tmp_path / "native-elf"
    path.write_bytes(_elf_image(62))
    actual_size = struct.calcsize
    with path.open("rb") as file, monkeypatch.context() as patch:
        patch.setattr(validation.platform, "machine", lambda: host)
        patch.setattr(validation.sys, "platform", system)
        patch.setattr(validation.sys, "byteorder", byteorder)
        patch.setattr(validation.struct, "calcsize", lambda fmt:
                      {"P": pointer_size, "l": long_size}.get(fmt, actual_size(fmt)))
        for operation in (lambda: validation._open_runtime(path),
                          lambda: validate_elf(file.fileno())):
            with pytest.raises(RuntimeValidationError, match="little-endian LP64 Linux"):
                operation()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux no longer requires a bundled runtime")
def test_linux_import_is_lazy_without_a_runtime(tmp_path):
    source = Path(__file__).resolve().parents[1] / "hypershell"
    shutil.copytree(source, tmp_path / "hypershell", ignore=shutil.ignore_patterns("bin", "__pycache__"))
    command = '''
import platform, subprocess, sys
def no_spawn(*args, **kwargs):
    raise AssertionError("import or construction started the Runtime")
subprocess.Popen = no_spawn
platform.machine = lambda: "riscv64"
sys.path.insert(0, sys.argv[1])
from hypershell import Sandbox, Executor
Sandbox().close()
Executor().close()
'''
    process = subprocess.run(
        [sys.executable, "-I", "-c", command, str(tmp_path)],
        capture_output=True, timeout=5,
    )
    assert process.returncode == 0, process.stderr.decode(errors="replace")


def test_macos_missing_bundle_guides_wheel_reinstall_at_import(tmp_path):
    source = Path(__file__).resolve().parents[1] / "hypershell"
    shutil.copytree(source, tmp_path / "hypershell", ignore=shutil.ignore_patterns("bin", "__pycache__"))
    command = '''
import platform, subprocess, sys, traceback

sys.path.insert(0, sys.argv[1])
sys.platform = "darwin"
platform.machine = lambda: "arm64"
try:
    import hypershell
except Exception as error:
    assert isinstance(error, sys.modules["hypershell.errors"].RuntimeUnavailable)
    assert error.code == "runtime_missing"
    traceback.print_exc()
else:
    raise AssertionError("import unexpectedly succeeded without the bundled runtime")
'''
    process = subprocess.run([sys.executable, "-I", "-c", command, str(tmp_path)],
                             capture_output=True, text=True, timeout=5)
    assert process.returncode == 0, process.stderr
    wheel = f"hypershell_runtime-{VERSION}-py3-none-macosx_26_0_arm64.whl"
    assert "https://gitcode.com/openeuler/hypershell/releases" in process.stderr
    assert wheel in process.stderr
    assert f"python -m pip install --force-reinstall ./{wheel}" in process.stderr
    assert "stage_runtime.py" not in process.stderr
    assert ".tar.gz" not in process.stderr


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS still checks the bundle at import")
@pytest.mark.parametrize("failure", ["missing", "permissions", "dynamic", "version", "symlink"])
def test_macos_import_checks_bundle_and_never_uses_path(tmp_path, failure):
    source = bundled_runtime_path().parent.parent
    package = tmp_path / "hypershell"
    shutil.copytree(source, package, ignore=shutil.ignore_patterns("__pycache__"))
    binary = package / "bin/hypershell"
    if failure == "missing":
        binary.unlink()
    elif failure == "permissions":
        binary.chmod(0o777)
    elif failure == "dynamic":
        shutil.copyfile("/usr/bin/true", binary)
    elif failure == "version":
        (package / "_version.py").write_text('VERSION = "9.9.9a0"\n')
    else:
        binary.unlink()
        binary.symlink_to(bundled_runtime_path())
    command = "import sys; sys.path.insert(0, sys.argv[1]); import hypershell"
    process = subprocess.run([sys.executable, "-I", "-c", command, str(tmp_path)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
                             env={**os.environ, "PATH": str(bundled_runtime_path().parent)})
    assert process.returncode != 0
    assert b"RuntimeUnavailable" in process.stderr
    assert not process.stdout


def test_device_open_cannot_acquire_controlling_terminal(monkeypatch):
    import hypershell._runtime as validation
    actual_open = os.open
    observed = []

    def inspect_open(path, flags, *args, **kwargs):
        if path == "null":
            observed.append(flags)
        return actual_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(validation.os, "open", inspect_open)
    with pytest.raises(RuntimeValidationError, match="regular file"):
        with verified_runtime(Path("/dev/null"), VERSION):
            pass
    required = os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    assert observed and observed[-1] & required == required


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


@pytest.mark.skipif(sys.platform != "darwin", reason="differential check needs native otool")
def test_native_macho_dependencies_match_otool():
    path = bundled_runtime_path()
    output = subprocess.check_output(["/usr/bin/otool", "-L", str(path)], text=True)
    expected = [line.strip().split(" (", 1)[0] for line in output.splitlines()[1:]]
    with path.open("rb") as source:
        assert _macho_dependencies(source.fileno()) == expected


@pytest.mark.skipif(sys.platform != "darwin", reason="requires native signature verification")
def test_native_modified_code_still_fails_signature(runtime_copy):
    with verified_runtime(runtime_copy, VERSION):
        pass
    with runtime_copy.open("r+b") as file:
        file.seek(4096)
        byte = file.read(1)
        file.seek(4096)
        file.write(bytes([byte[0] ^ 1]))
    with pytest.raises(RuntimeValidationError, match="signature"):
        with verified_runtime(runtime_copy, VERSION):
            pass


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
