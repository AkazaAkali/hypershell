"""Fail closed unless each release wheel contains the verified static runtime."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import stat
import tempfile
import zipfile


def verify(path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    version = runpy.run_path(str(root / "hypershell/_version.py"))["VERSION"]
    validator = runpy.run_path(str(root / "hypershell/_runtime.py"))
    backend = runpy.run_path(str(root / "tools/_build_backend.py"))
    expected = validator["expected_runtime_version"](version)
    required_tag = "py3-none-" + backend["native_wheel_platform"]()
    target = backend["native_release_target"]()
    expected_name = f"hypershell-{version}-{required_tag}.whl"
    if path.name != expected_name:
        raise RuntimeError(f"expected platform wheel {expected_name}, got {path.name}")
    with zipfile.ZipFile(path) as wheel:
        names = wheel.namelist()
        if len(names) != len(set(names)) or any(
            name.startswith("/") or ".." in Path(name).parts for name in names
        ):
            raise RuntimeError("wheel contains duplicate or unsafe member names")
        expected_modules = {p.relative_to(root).as_posix() for p in (root / "hypershell").rglob("*.py")}
        actual_modules = {name for name in names if name.startswith("hypershell/") and name.endswith(".py")}
        if actual_modules != expected_modules:
            raise RuntimeError("wheel Python modules differ from source; clean stale build output and rebuild")
        prefix = f"hypershell-{version}.dist-info/"
        metadata = wheel.read(prefix + "WHEEL").decode()
        tags = [line.removeprefix("Tag: ") for line in metadata.splitlines() if line.startswith("Tag: ")]
        if tags != [required_tag] or "Root-Is-Purelib: false" not in metadata:
            raise RuntimeError("wheel must be platform-specific and independent of the Python ABI")
        license_names = [name for name in names if name in (prefix + "LICENSE", prefix + "licenses/LICENSE")]
        if len(license_names) != 1 or wheel.read(license_names[0]) != (root / "LICENSE").read_bytes():
            raise RuntimeError("wheel must contain the project Apache-2.0 LICENSE")
        for notice in ("THIRD_PARTY_NOTICES.txt", "RUST_LIBRARY_COPYRIGHT.html"):
            name = prefix + "licenses/" + notice
            if name not in names or not wheel.read(name) or wheel.read(name) != (root / notice).read_bytes():
                raise RuntimeError(f"wheel must contain matching third-party notices: {notice}")
        package_metadata = wheel.read(prefix + "METADATA").decode()
        if f"Version: {version}\n" not in package_metadata:
            raise RuntimeError("wheel package version differs from SDK")
        member = wheel.getinfo("hypershell/bin/hypershell")
        mode = member.external_attr >> 16
        if not stat.S_ISREG(mode) or not mode & 0o111 or mode & 0o022:
            raise RuntimeError("wheel runtime must be a regular executable without group/world write")
        runtime = wheel.read(member)
        origin = json.loads(wheel.read("hypershell/bin/runtime-origin.json"))
        if origin != {"target": target, "profile": "release",
                      "runtime_version": expected, "sha256": hashlib.sha256(runtime).hexdigest()}:
            raise RuntimeError("wheel native release manifest/digest mismatch")
        with tempfile.TemporaryDirectory(prefix="hypershell-wheel-verify-") as directory:
            executable = Path(directory).resolve() / "hypershell"
            executable.write_bytes(runtime)
            executable.chmod(0o755)
            with validator["verified_runtime"](executable, version):
                pass
    print(f"Verified {path}: {required_tag}, native release, {expected}")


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
