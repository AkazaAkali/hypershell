#!/usr/bin/env python3
"""Package one verified Linux Runtime without rebuilding or modifying its bytes."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import tempfile


PACKAGING = Path(__file__).resolve().parent
ROOT = PACKAGING.parent
NOTICE_NAMES = ("THIRD_PARTY_NOTICES.txt", "RUST_LIBRARY_COPYRIGHT.html")
ARCHITECTURES = {
    "x86_64": ("amd64", "x86_64", 62),
    "amd64": ("amd64", "x86_64", 62),
    "aarch64": ("arm64", "aarch64", 183),
    "arm64": ("arm64", "aarch64", 183),
}
RUNTIME_PATH = "usr/bin/hypershell"
PROFILE_NAME = "usr.bin.hypershell"
PROFILE_DIR = "usr/share/hypershell-apparmor"
HOMEPAGE = "https://gitcode.com/openeuler/hypershell"


def stage_file(source: Path, destination: Path, mode: int = 0o644) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def verify_runtime(path: Path, machine: int) -> None:
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError(f"expected a regular native Runtime: {path}")
    validation = runpy.run_path(str(ROOT / "python/hypershell/_runtime.py"))
    with path.open("rb") as runtime:
        try:
            validation["validate_elf"](runtime.fileno(), machine=machine)
        except validation["RuntimeValidationError"] as error:
            raise ValueError(f"{path}: {error}") from error


def archive_deb(stage: Path, staging: Path, package: str, version: str,
                arch: str, maintainer: str, fields: str, description: str) -> Path:
    metadata = stage / "DEBIAN"
    metadata.mkdir(exist_ok=True)
    (metadata / "control").write_text(
        f"Package: {package}\nVersion: {version}-1\nArchitecture: {arch}\n"
        f"Maintainer: {maintainer}\nHomepage: {HOMEPAGE}\nSection: utils\nPriority: optional\n"
        f"{fields}Description: {description}\n",
        encoding="utf-8",
    )
    output = staging / f"{package}_{version}-1_{arch}.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", stage, output],
                   check=True)
    return output


def build_debs(staging: Path, runtime: Path, notices: Path, version: str,
               arch: str, maintainer: str) -> list[Path]:
    stage = staging / "deb-runtime"
    stage_file(runtime, stage / RUNTIME_PATH, 0o755)
    documentation = stage / "usr/share/doc/hypershell"
    stage_file(ROOT / "LICENSE", documentation / "copyright")
    for notice in NOTICE_NAMES:
        stage_file(notices / notice, documentation / notice)
    base = archive_deb(stage, staging, "hypershell", version, arch, maintainer,
                       "Depends: python3 (>= 3.11)\nSuggests: strace\n",
                       "Hypershell sandbox runtime and command-line interface")
    unpacked = staging / "deb-verified"
    subprocess.run(["dpkg-deb", "--extract", base, unpacked], check=True)
    packaged = unpacked / RUNTIME_PATH
    if digest(packaged) != digest(runtime) or stat.S_IMODE(packaged.stat().st_mode) != 0o755:
        raise ValueError("DEB runtime payload differs from the staged release executable")

    stage = staging / "deb-apparmor"
    stage_file(ROOT / "LICENSE", stage / "usr/share/doc/hypershell-apparmor/copyright")
    stage_file(PACKAGING / "apparmor" / PROFILE_NAME, stage / PROFILE_DIR / PROFILE_NAME)
    profile_link = stage / "etc/apparmor.d" / PROFILE_NAME
    profile_link.parent.mkdir(parents=True)
    # The vendor file is package-owned and local overrides live under local/.
    # The visible directory entry disappears on package removal, even without purge.
    profile_link.symlink_to(f"../../{PROFILE_DIR}/{PROFILE_NAME}")
    for script in ("postinst", "prerm"):
        stage_file(PACKAGING / "deb" / f"apparmor.{script}", stage / "DEBIAN" / script, 0o755)
    profile = archive_deb(
        stage, staging, "hypershell-apparmor", version, "all", maintainer,
        f"Depends: hypershell (= {version}-1), apparmor (>= 4.0.0~)\n",
        "opt-in AppArmor user namespace policy for Hypershell on Ubuntu 24.04",
    )
    return [base, profile]


def build_rpm(staging: Path, runtime: Path, notices: Path, version: str,
              arch: str) -> list[Path]:
    top = staging / "rpmbuild"
    sources = top / "SOURCES"
    stage_file(runtime, sources / "hypershell", 0o755)
    stage_file(ROOT / "LICENSE", sources / "LICENSE")
    for notice in NOTICE_NAMES:
        stage_file(notices / notice, sources / notice)
    subprocess.run([
        "rpmbuild", "-bb", "--target", f"{arch}-linux",
        "--define", f"_topdir {top}", "--define", "_bindir /usr/bin",
        "--define", f"package_version {version}", PACKAGING / "rpm/hypershell.spec",
    ], check=True)
    package = top / "RPMS" / arch / f"hypershell-{version}-1.{arch}.rpm"
    subprocess.run(["rpm", "--checksig", "--nosignature", package], check=True)
    payload = subprocess.check_output([
        "rpm", "--query", "--package", "--queryformat",
        "[%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEMODES:octal}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\n]",
        package,
    ], text=True)
    for row in payload.splitlines():
        name, checksum, mode, owner, group = row.split("\t")
        if name == f"/{RUNTIME_PATH}":
            if (checksum == digest(runtime) and int(mode, 8) == (stat.S_IFREG | 0o755)
                    and owner == "root" and group == "root"):
                return [package]
            raise ValueError("RPM runtime payload differs from the staged release executable")
    raise ValueError("RPM does not contain the native Runtime")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", required=True, choices=("deb", "rpm"))
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--notices", type=Path, required=True,
                        help="directory containing both Rust Runtime notice files")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", required=True, help="the Cargo Runtime release version")
    parser.add_argument("--arch", required=True, choices=ARCHITECTURES)
    parser.add_argument("--maintainer", default="Hypershell contributors",
                        help="Maintainer field for DEB packages")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc)\.[0-9]+)?",
                        args.version):
        parser.error("the version must be MAJOR.MINOR.PATCH or include -alpha.N, -beta.N or -rc.N")
    if not args.maintainer.strip() or any(char in args.maintainer for char in "\r\n"):
        parser.error("maintainer must be a single nonempty line")
    version = args.version.replace("-", "~")
    deb_arch, rpm_arch, machine = ARCHITECTURES[args.arch]
    os.umask(0o022)
    try:
        verify_runtime(args.runtime, machine)
        for notice in NOTICE_NAMES:
            source = args.notices / notice
            if not source.is_file() or source.stat().st_size == 0:
                raise ValueError(f"missing or empty Runtime notice: {source}")
        args.output.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".hypershell-", dir=args.output.resolve()) as work:
            staging = Path(work)
            if args.format == "deb":
                packages = build_debs(staging, args.runtime, args.notices, version,
                                      deb_arch, args.maintainer)
            else:
                packages = build_rpm(staging, args.runtime, args.notices, version, rpm_arch)
            for package in packages:
                result = args.output / package.name
                package.replace(result)
                print(result)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
