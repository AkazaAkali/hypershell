"""Collect dependency and toolchain notices for the native runtime."""

import json
from pathlib import Path
import shutil
import subprocess
import sys


NAMES = ("THIRD_PARTY_NOTICES.txt", "RUST_LIBRARY_COPYRIGHT.html")


def stage(root: Path, output: Path | None = None) -> None:
    output = root if output is None else output
    if not (root.parent / "Cargo.toml").is_file():
        for name in NAMES:
            if not (root / name).is_file() or not (root / name).stat().st_size:
                raise RuntimeError(f"sdist is missing required notices: {name}")
        if output != root:
            output.mkdir(parents=True, exist_ok=True)
            for name in NAMES:
                shutil.copyfile(root / name, output / name)
        return
    command = ["cargo", "metadata", "--locked", "--format-version", "1"]
    if sys.platform == "win32":
        command.extend([
            "--manifest-path", "crates/hypershell-backend-windows/Cargo.toml",
            "--filter-platform", "x86_64-pc-windows-msvc",
        ])
    metadata = json.loads(subprocess.check_output(
        command,
        cwd=root.parent, encoding="utf-8"))
    sections = ["Third-party notices for Hypershell\n\n"
                "This inventory conservatively includes the selected Cargo dependencies, "
                "including build and target-specific dependencies. Their licenses do not "
                "change the license of Hypershell.\n"]
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if package["source"] is None:
            continue
        directory = Path(package["manifest_path"]).parent
        files = sorted(p for p in directory.iterdir() if p.is_file() and
                       p.name.lower().startswith(("license", "copying", "notice", "copyright")))
        if not files and sys.platform == "win32":
            supplemental = root / "licenses" / "windows" / f"{package['name']}-{package['version']}.txt"
            if supplemental.is_file():
                files = [supplemental]
        if not files:
            supplemental = root / "licenses" / "crates" / f"{package['name']}-{package['version']}.txt"
            if supplemental.is_file():
                files = [supplemental]
        if not package["license"] or not files:
            raise RuntimeError(f"missing dependency license/notice: {package['name']}")
        sections.append(f"\n{'=' * 72}\n{package['name']} {package['version']}\n"
                        f"Source: {package['source']}\nLicense: {package['license']}\n")
        for path in files:
            sections.append(f"\n--- {path.name} ---\n{path.read_text(encoding='utf-8')}\n")
    sections.append("\nMusl libc\nSource: https://git.musl-libc.org/cgit/musl/plain/COPYRIGHT\n"
                    + (root / "licenses/MUSL-COPYRIGHT").read_text() + "\n")
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], cwd=root.parent, text=True).strip())
    copyright_file = sysroot / "share/doc/rust/COPYRIGHT-library.html"
    if not copyright_file.is_file():
        raise RuntimeError("install rust-docs for the build toolchain: rustup component add rust-docs")
    version = subprocess.check_output(["rustc", "-Vv"], cwd=root.parent, text=True)
    sections.append("\nRust standard library and bundled components\n" + version +
                    "\nSee RUST_LIBRARY_COPYRIGHT.html for the toolchain's complete "
                    "library notices, including musl portions. This is a conservative "
                    "inventory, not a claim that every listed component is linked.\n")
    output.mkdir(parents=True, exist_ok=True)
    (output / NAMES[0]).write_text("".join(sections), encoding="utf-8")
    shutil.copyfile(copyright_file, output / NAMES[1])


if __name__ == "__main__":
    stage(Path(__file__).resolve().parents[1])
