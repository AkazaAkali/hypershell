"""Verify SDK-only wheels and macOS wheels with a bundled Runtime."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import runpy
import stat
import sys
import tempfile
import tomllib
import zipfile


def verify(path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    version = runpy.run_path(str(root / "hypershell/_version.py"))["VERSION"]
    backend = runpy.run_path(str(root / "tools/_build_backend.py"))
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["name"]
    distribution = project.replace("-", "_")
    sdk_name = f"{distribution}-{version}-py3-none-any.whl"
    bundle_runtime = path.name != sdk_name and backend["bundles_native_runtime"]()
    required_tag = "py3-none-" + (backend["native_wheel_platform"]() if bundle_runtime else "any")
    expected_name = f"{distribution}-{version}-{required_tag}.whl"
    if path.name != expected_name:
        raise RuntimeError(f"expected wheel {expected_name}, got {path.name}")
    with zipfile.ZipFile(path) as wheel:
        names = wheel.namelist()
        if len(names) != len(set(names)) or any(
            name.startswith("/") or "\\" in name or ".." in PurePosixPath(name).parts for name in names
        ):
            raise RuntimeError("wheel contains duplicate or unsafe member names")
        expected_modules = {p.relative_to(root).as_posix() for p in (root / "hypershell").rglob("*.py")}
        actual_modules = {name for name in names if name.startswith("hypershell/") and name.endswith(".py")}
        if actual_modules != expected_modules:
            raise RuntimeError("wheel Python modules differ from source; clean stale build output and rebuild")
        prefix = f"{distribution}-{version}.dist-info/"
        metadata = wheel.read(prefix + "WHEEL").decode()
        tags = [line.removeprefix("Tag: ") for line in metadata.splitlines() if line.startswith("Tag: ")]
        purelib = "false" if bundle_runtime else "true"
        if tags != [required_tag] or f"Root-Is-Purelib: {purelib}" not in metadata.splitlines():
            raise RuntimeError(f"wheel must declare tag {required_tag} and Root-Is-Purelib: {purelib}")
        license_names = [name for name in names if name in (prefix + "LICENSE", prefix + "licenses/LICENSE")]
        if len(license_names) != 1 or wheel.read(license_names[0]) != (root / "LICENSE").read_bytes():
            raise RuntimeError("wheel must contain the project Apache-2.0 LICENSE")
        package_metadata = wheel.read(prefix + "METADATA").decode()
        if f"Version: {version}" not in package_metadata.splitlines():
            raise RuntimeError("wheel package version differs from SDK")
        if bundle_runtime:
            verify_runtime(wheel, root, prefix, backend, version)
        else:
            metadata_files = {prefix + name for name in (
                "WHEEL", "METADATA", "RECORD", "top_level.txt", "LICENSE", "licenses/LICENSE",
            )}
            if set(names) - expected_modules - metadata_files:
                raise RuntimeError("SDK-only wheel contains unexpected non-Python payload")
    print(f"Verified {path}: {required_tag}")


def verify_runtime(wheel, root, prefix, backend, version):
    for notice in backend["NATIVE_NOTICES"]:
        name = prefix + "licenses/" + notice
        if name not in wheel.namelist() or not wheel.read(name) or wheel.read(name) != (root / notice).read_bytes():
            raise RuntimeError(f"wheel must contain matching third-party notices: {notice}")
    validator = runpy.run_path(str(root / "hypershell/_runtime.py"))
    expected = validator["expected_runtime_version"](version)
    filename = backend["runtime_filename"]()
    member = wheel.getinfo("hypershell/bin/" + filename)
    mode = member.external_attr >> 16
    if sys.platform != "win32" and (not stat.S_ISREG(mode) or not mode & 0o111 or mode & 0o022):
        raise RuntimeError("wheel runtime must be a regular executable without group/world write")
    runtime = wheel.read(member)
    origin = json.loads(wheel.read("hypershell/bin/runtime-origin.json"))
    if origin != {"target": backend["native_release_target"](), "profile": "release",
                  "runtime_version": expected, "sha256": hashlib.sha256(runtime).hexdigest()}:
        raise RuntimeError("wheel native release manifest/digest mismatch")
    with tempfile.TemporaryDirectory(prefix="hypershell-wheel-verify-") as directory:
        executable = Path(directory).resolve() / filename
        executable.write_bytes(runtime)
        executable.chmod(0o755)
        with validator["verified_runtime"](executable, version):
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheels", type=Path, nargs="+")
    args = parser.parse_args()
    for path in args.wheels:
        try:
            verify(path)
        except (OSError, KeyError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
            parser.error(f"{path}: {exc}")


if __name__ == "__main__":
    main()
