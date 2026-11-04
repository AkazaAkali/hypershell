"""Packaging cannot accidentally accept a development or dynamic runtime."""

import hashlib
import json
import platform
from pathlib import Path
import runpy
import shutil
import sys
from types import ModuleType

import pytest

from hypershell.client import bundled_runtime_path
from hypershell._platform import TARGET


@pytest.fixture
def release_tree(tmp_path):
    source = Path(__file__).resolve().parents[1]
    package = tmp_path / "python"
    (package / "hypershell").mkdir(parents=True)
    (package / "tools").mkdir()
    for name in ("tools/_build_backend.py", "VERSION"):
        shutil.copyfile(source / name, package / name)
    for name in ("_runtime.py", "_version.py", "_platform.py"):
        shutil.copyfile(source / "hypershell" / name, package / "hypershell" / name)
    cargo = tmp_path / "Cargo.toml"
    cargo.write_text('[workspace.package]\nversion = "0.1.0"\n')
    backend = runpy.run_path(str(package / "tools/_build_backend.py"))
    release = tmp_path / "target" / backend["native_release_target"]() / "release/hypershell"
    release.parent.mkdir(parents=True)
    return package, release, cargo, backend["stage_release"]


def test_missing_release_fails_before_import_or_wheel_build(release_tree):
    _, _, _, stage = release_tree
    with pytest.raises(RuntimeError, match="cannot bundle native release"):
        stage()


@pytest.mark.parametrize("system,machine,target,tag", [
    ("linux", "x86_64", "x86_64-unknown-linux-musl", "linux_x86_64"),
    ("linux", "AMD64", "x86_64-unknown-linux-musl", "linux_x86_64"),
    ("linux", "aarch64", "aarch64-unknown-linux-musl", "linux_aarch64"),
    ("linux", "ARM64", "aarch64-unknown-linux-musl", "linux_aarch64"),
    ("darwin", "arm64", "aarch64-apple-darwin", "macosx_26_0_arm64"),
])
def test_native_packaging_target_and_tag(release_tree, monkeypatch, system, machine, target, tag):
    package, _, _, _ = release_tree
    monkeypatch.setattr(platform, "machine", lambda: machine)
    monkeypatch.setattr(sys, "platform", system)
    backend = runpy.run_path(str(package / "tools/_build_backend.py"))
    assert backend["native_release_target"]() == target
    assert backend["native_wheel_platform"]() == tag


def test_packaging_rejects_unknown_native_host(release_tree, monkeypatch):
    package, _, _, stage = release_tree
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    with pytest.raises(RuntimeError, match="native little-endian LP64"):
        stage()
    assert not (package / "hypershell/bin").exists()


def test_legacy_setup_rejects_unknown_abi_before_loading_build_commands(monkeypatch):
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    source = Path(__file__).resolve().parents[1] / "setup.py"
    with pytest.raises(RuntimeError, match="native little-endian LP64"):
        runpy.run_path(str(source), run_name="__main__")


def test_dynamic_release_and_non_release_override_are_rejected(release_tree):
    _, release, _, stage = release_tree
    shutil.copyfile("/usr/bin/true", release)
    release.chmod(0o755)
    with pytest.raises(RuntimeError, match="native arm64 Mach-O" if sys.platform == "darwin" else "PT_INTERP"):
        stage()


def test_non_release_override_is_rejected(release_tree):
    _, release, _, stage = release_tree
    with pytest.raises(RuntimeError, match="only the repository native release"):
        stage(release.parent / "different-runtime")


def test_version_drift_between_cargo_and_sdk_is_rejected(release_tree):
    _, _, cargo, stage = release_tree
    cargo.write_text('[workspace.package]\nversion = "0.2.0"\n')
    with pytest.raises(RuntimeError, match="Cargo runtime version"):
        stage()


def test_release_staging_and_self_contained_sdist_integrity(release_tree):
    package, release, cargo, stage = release_tree
    shutil.copyfile(bundled_runtime_path(), release)
    release.chmod(0o755)
    destination = stage()
    assert destination == package / "hypershell/bin/hypershell"
    assert destination.stat().st_mode & 0o777 == 0o755
    manifest = json.loads(destination.with_name("runtime-origin.json").read_text())
    assert manifest == {"target": release.parent.parent.name, "profile": "release",
                        "runtime_version": "0.1.0",
                        "sha256": hashlib.sha256(destination.read_bytes()).hexdigest()}
    # An sdist has neither Cargo sources nor target/. It must reuse exactly
    # its bundled, digested musl release rather than inspect PATH or compile.
    cargo.unlink()
    assert stage() == destination
    original = destination.read_bytes()
    manifest["sha256"] = "0" * 64
    destination.with_name("runtime-origin.json").write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError, match="digest differs"):
        stage()
    assert destination.read_bytes() == original


@pytest.mark.parametrize("field,value", [
    ("target", "foreign"), ("profile", "debug"),
    ("runtime_version", "0.2.0"),
])
def test_sdist_rejects_foreign_origin_before_replacing_bundle(release_tree, field, value):
    _, release, cargo, stage = release_tree
    shutil.copyfile(bundled_runtime_path(), release)
    release.chmod(0o755)
    destination = stage()
    original = destination.read_bytes()
    cargo.unlink()
    manifest_path = destination.with_name("runtime-origin.json")
    manifest = json.loads(manifest_path.read_text())
    if field == "target":
        arch = "aarch64" if release.parent.parent.name.startswith("x86_64-") else "x86_64"
        value = f"{arch}-unknown-linux-musl"
    manifest[field] = value
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(RuntimeError, match="origin does not match"):
        stage()
    assert destination.read_bytes() == original


@pytest.mark.skipif(sys.platform != "linux", reason="native ELF mutation requires Linux")
def test_foreign_elf_cannot_be_staged_as_native_release(release_tree):
    package, release, _, stage = release_tree
    binary = bytearray(bundled_runtime_path().read_bytes())
    foreign = 183 if int.from_bytes(binary[18:20], "little") == 62 else 62
    binary[18:20] = foreign.to_bytes(2, "little")
    release.write_bytes(binary)
    release.chmod(0o755)
    with pytest.raises(RuntimeError, match="native architecture"):
        stage()
    assert not (package / "hypershell/bin").exists()


@pytest.fixture
def legacy_commands(release_tree, monkeypatch):
    """Inspect legacy hooks without adding build dependencies to the SDK tests."""
    package, _, _, _ = release_tree
    shutil.copyfile(Path(__file__).resolve().parents[1] / "setup.py", package / "setup.py")
    setuptools = ModuleType("setuptools")
    setuptools.Distribution = object
    captured = {}
    setuptools.setup = lambda **kwargs: captured.update(kwargs)
    monkeypatch.setitem(sys.modules, "setuptools", setuptools)
    for name, base in [("setuptools.command.sdist", "sdist"),
                       ("wheel.bdist_wheel", "bdist_wheel")]:
        module = ModuleType(name)
        setattr(module, base, object)
        monkeypatch.setitem(sys.modules, name, module)
    runpy.run_path(str(package / "setup.py"), run_name="__main__")
    return captured["cmdclass"]


@pytest.mark.parametrize("command", ["bdist_wheel", "sdist"])
def test_legacy_release_commands_validate_before_building(release_tree, legacy_commands, command):
    _, release, _, _ = release_tree
    shutil.copyfile("/usr/bin/true", release)
    release.chmod(0o755)
    instance = legacy_commands[command]()
    instance.skip_build = False
    with pytest.raises(RuntimeError, match="native arm64 Mach-O" if sys.platform == "darwin" else "PT_INTERP"):
        instance.run()


def test_legacy_wheel_cannot_mislabel_or_reuse_unchecked_build(legacy_commands):
    wheel = legacy_commands["bdist_wheel"]()
    wheel.skip_build = True
    with pytest.raises(RuntimeError, match="unchecked --skip-build"):
        wheel.run()
    wheel.plat_name = "linux_riscv64"
    with pytest.raises(RuntimeError, match="platform must match"):
        wheel.finalize_options()
