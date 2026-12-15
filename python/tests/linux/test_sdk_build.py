"""Linux release staging and SDK-only wheel builds."""

import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import zipfile

import pytest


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


def test_linux_sdk_build_ignores_stale_native_bundle_without_cargo(tmp_path):
    pytest.importorskip("build")
    source = Path(__file__).resolve().parents[2]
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
