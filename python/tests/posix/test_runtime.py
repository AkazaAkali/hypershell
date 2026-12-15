"""POSIX runtime permissions, path validation and descriptor handling."""

import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from hypershell._runtime import (
    RuntimeMissingError, RuntimePermissionError, RuntimeValidationError, _trusted_mode, verified_runtime,
)
from hypershell._version import VERSION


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
        [sys.executable, "-I", "-c", command, str(Path(__file__).resolve().parents[2]), str(native_runtime)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
    )
    assert process.returncode == 0, process.stderr.decode(errors="replace")
    assert process.stdout.strip() == VERSION.encode()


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


def test_macos_missing_bundle_guides_wheel_reinstall_at_import(tmp_path):
    source = Path(__file__).resolve().parents[2] / "hypershell"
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
