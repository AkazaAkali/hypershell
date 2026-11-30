"""Packaging cannot accidentally accept a development or dynamic runtime."""

import hashlib
import json
import os
import platform
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
from types import ModuleType
import zipfile

import pytest

from hypershell.client import bundled_runtime_path, runtime_path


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


@pytest.fixture
def native_runtime():
    configured = os.environ.get("HYPERSHELL_TEST_RUNTIME")
    source = Path(configured) if configured else runtime_path()
    if not source.is_file() and not configured:
        source = bundled_runtime_path()
    if not source.is_file():
        pytest.skip("requires an installed runtime or HYPERSHELL_TEST_RUNTIME")
    return source.resolve()


@pytest.mark.parametrize("missing", ["binary", "ancestor"])
def test_missing_release_fails_before_import_or_wheel_build(release_tree, missing):
    _, release, _, stage = release_tree
    if missing == "ancestor":
        release.parent.rmdir()
    with pytest.raises(RuntimeError, match="cannot bundle native release") as caught:
        stage()
    assert str(release) in str(caught.value)
    assert f"cargo build --release --target {release.parent.parent.name}" in str(caught.value)


@pytest.mark.parametrize("failure,reason", [
    ("permissions", "writable"), ("ancestor", "writable"),
    ("symlink", "symbolic links"), ("dangling_symlink", "symbolic links"),
    ("dangling_ancestor", "symbolic links"), ("directory", "regular file"),
    ("version", "version does not match"), ("output", "simulated bundle write failure"),
])
def test_invalid_release_does_not_suggest_rebuilding(release_tree, native_runtime, monkeypatch, failure, reason):
    package, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
    release.chmod(0o755)
    if failure == "permissions":
        release.chmod(0o775)
    elif failure == "ancestor":
        release.parent.chmod(0o775)
    elif failure in ("symlink", "dangling_symlink"):
        release.unlink()
        release.symlink_to(native_runtime if failure == "symlink" else release.with_name("absent"))
    elif failure == "dangling_ancestor":
        release.unlink()
        release.parent.rmdir()
        release.parent.symlink_to(release.parent.with_name("absent"), target_is_directory=True)
    elif failure == "directory":
        release.unlink()
        release.mkdir()
    elif failure == "version":
        cargo.write_text('[workspace.package]\nversion = "9.9.9"\n')
        (package / "VERSION").write_text("9.9.9\n")
        (package / "hypershell/_version.py").write_text('VERSION = "9.9.9"\n')
    else:
        def fail_replace(*args):
            raise PermissionError("simulated bundle write failure")
        monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(RuntimeError, match=reason) as caught:
        stage()
    assert str(release) in str(caught.value)
    assert "cargo build" not in str(caught.value)
    assert "build cargo" not in str(caught.value)


def test_missing_sdist_runtime_does_not_suggest_cargo(release_tree, native_runtime):
    _, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
    release.chmod(0o755)
    destination = stage()
    cargo.unlink()
    destination.unlink()
    with pytest.raises(RuntimeError, match="cannot bundle native release") as caught:
        stage()
    assert str(destination) in str(caught.value)
    assert "cargo" not in str(caught.value)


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
    monkeypatch.setattr(sys, "platform", "darwin")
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


def test_release_staging_and_self_contained_sdist_integrity(release_tree, native_runtime):
    package, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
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
def test_sdist_rejects_foreign_origin_before_replacing_bundle(release_tree, native_runtime, field, value):
    _, release, cargo, stage = release_tree
    shutil.copyfile(native_runtime, release)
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
def test_foreign_elf_cannot_be_staged_as_native_release(release_tree, native_runtime):
    package, release, _, stage = release_tree
    binary = bytearray(native_runtime.read_bytes())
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
                       ("setuptools.command.bdist_wheel", "bdist_wheel")]:
        module = ModuleType(name)
        setattr(module, base, object)
        monkeypatch.setitem(sys.modules, name, module)
    runpy.run_path(str(package / "setup.py"), run_name="__main__")
    return captured["cmdclass"]


@pytest.mark.parametrize("command", ["bdist_wheel", "sdist"])
@pytest.mark.skipif(sys.platform != "darwin", reason="legacy native bundling is macOS only")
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


@pytest.mark.skipif(sys.platform != "linux", reason="Linux SDK does not bundle a Runtime")
def test_linux_sdk_build_ignores_stale_native_bundle_without_cargo(tmp_path):
    pytest.importorskip("build")
    source = Path(__file__).resolve().parents[1]
    package = tmp_path / "python"
    package.mkdir()
    for name in ("MANIFEST.in", "setup.py", "pyproject.toml", "LICENSE", "README.md", "VERSION"):
        shutil.copyfile(source / name, package / name)
    shutil.copytree(source / "hypershell", package / "hypershell", ignore=shutil.ignore_patterns("bin", "__pycache__"))
    shutil.copytree(source / "tools", package / "tools", ignore=shutil.ignore_patterns("__pycache__"))
    stale_paths = ("hypershell/bin/hypershell", "hypershell/bin/runtime-origin.json",
                   "THIRD_PARTY_NOTICES.txt", "RUST_LIBRARY_COPYRIGHT.html", "licenses/MUSL-COPYRIGHT")
    for name in (*stale_paths, "build/lib/hypershell/bin/hypershell"):
        file = package / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"old build artifact")
    manifest = package / "hypershell_runtime.egg-info/SOURCES.txt"
    manifest.parent.mkdir()
    manifest.write_text("\n".join(stale_paths) + "\n")
    out = tmp_path / "dist"
    env = dict(os.environ, PATH=str(tmp_path))
    build = [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(out)]
    subprocess.run([*build, str(package)], env=env, check=True)
    version = (package / "VERSION").read_text().strip()
    wheel = out / f"hypershell_runtime-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel) as archive:
        assert all(not name.endswith(stale_paths) for name in archive.namelist())
    with tarfile.open(out / f"hypershell_runtime-{version}.tar.gz") as archive:
        assert all(not name.endswith(stale_paths) for name in archive.getnames())
    # Building a wheel directly from a checkout also ignores stale build/lib.
    subprocess.run([*build, "--wheel", str(package)], env=env, check=True)
    runpy.run_path(str(source / "tools/verify_wheel.py"))["verify"](wheel)
