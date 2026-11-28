#!/usr/bin/env python3
"""Build and verify the selected Hypershell release packages."""

import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / "python"
ARCHES = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}


def release_version():
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        runtime = tomllib.load(manifest)["workspace"]["package"]["version"]
    sdk = (PYTHON / "VERSION").read_text(encoding="utf-8").strip()
    expected = runpy.run_path(str(PYTHON / "hypershell/_runtime.py"))["expected_runtime_version"]
    if runtime != expected(sdk):
        raise RuntimeError(f"version mismatch: Cargo Runtime is {runtime}, Python SDK is {sdk}")
    return runtime


def command(*args, env=None):
    subprocess.run(args, cwd=ROOT, env=env, check=True)


def build_runtime(target):
    host_info = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    host = next(line.split(": ", 1)[1] for line in host_info.splitlines() if line.startswith("host: "))
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=ROOT, text=True).strip()
    linker_dir = Path(sysroot) / "lib/rustlib" / host / "bin"
    env = {**os.environ, "PATH": str(linker_dir) + os.pathsep + os.environ.get("PATH", "")}
    target_dir = ROOT / "target"
    command("cargo", "build", "--locked", "--release", "--target", target,
            "--target-dir", target_dir, "--bin", "hypershell", env=env)
    return target_dir / target / "release/hypershell"


def build_wheel(output, no_isolation):
    with tempfile.TemporaryDirectory(prefix="wheel-", dir=output) as directory:
        wheels = Path(directory)
        flags = ["--no-isolation"] if no_isolation else []
        command(sys.executable, "-m", "build", "--wheel", *flags, "--outdir", wheels, PYTHON)
        (wheel,) = wheels.glob("*.whl")
        command(sys.executable, PYTHON / "tools/verify_wheel.py", wheel)
        wheel.replace(output / wheel.name)


def build_macos_archive(runtime, version, notices, output):
    report = subprocess.check_output(
        [runtime, "check", "--probe-only", "--json"], cwd=ROOT, text=True)
    if json.loads(report)["probe"]["details"].get("seatbelt") is not True:
        raise RuntimeError("native Seatbelt probe failed")

    name = f"hypershell-{version}-macos-arm64"
    with tarfile.open(output / f"{name}.tar.gz", "w:gz") as archive:
        for source in (runtime, ROOT / "LICENSE", *sorted(notices.iterdir())):
            archive.add(source, arcname=f"{name}/{source.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", choices=("rpm", "deb", "tar", "wheel"), nargs="+", required=True,
                        help="packages to build. DEB includes the optional Ubuntu AppArmor package")
    parser.add_argument("--arch", choices=ARCHES, help="Linux native-package architecture (default: host)")
    parser.add_argument("--output", type=Path, default=ROOT / "dist",
                        help="destination for verified release packages (default: repository dist/)")
    parser.add_argument("--no-isolation", action="store_true",
                        help="use already installed Python wheel build dependencies")
    args = parser.parse_args()
    native = [kind for kind in ("rpm", "deb") if kind in args.artifacts]
    macos = sys.platform == "darwin"
    macos_archive = "tar" in args.artifacts
    if native and sys.platform != "linux":
        parser.error("RPM and DEB builds require a Linux build host")
    if sys.platform != "linux" and not (macos and platform.machine() == "arm64"):
        parser.error("build on Linux or native arm64 macOS")
    if macos_archive and not macos:
        parser.error("the CLI tar archive requires native arm64 macOS")
    if args.arch and not native:
        parser.error("--arch applies to Linux native packages; the Linux SDK wheel is architecture-independent")
    arch = ARCHES.get(args.arch or platform.machine().lower())
    if native and arch is None:
        parser.error("select --arch x86_64 or --arch aarch64")

    try:
        version = release_version()
        output = args.output.resolve()
        output.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".release-", dir=output) as directory:
            work = Path(directory)
            packages = work / "packages"
            packages.mkdir()
            if native or macos_archive:
                target = "aarch64-apple-darwin" if macos_archive else f"{arch}-unknown-linux-musl"
                runtime = build_runtime(target)
                notices = work / "notices"
                stage = runpy.run_path(str(PYTHON / "tools/stage_notices.py"))["stage"]
                stage(PYTHON, notices)
                if macos_archive:
                    build_macos_archive(runtime, version, notices, packages)
                for kind in native:
                    command(sys.executable, ROOT / "packaging/build_native.py", "--format", kind,
                            "--runtime", runtime, "--notices", notices, "--output", packages,
                            "--version", version, "--arch", arch)
            if "wheel" in args.artifacts:
                if macos and not macos_archive:
                    build_runtime("aarch64-apple-darwin")
                build_wheel(packages, args.no_isolation)
            for package in sorted(packages.iterdir()):
                with package.open("rb") as artifact:
                    digest = hashlib.file_digest(artifact, "sha256").hexdigest()
                published = package.replace(output / package.name)
                print(f"{digest}  {published}")
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"build-release: {exc}\n")


if __name__ == "__main__":
    main()
