"""Validate and stage the repository native release for SDK use."""

import argparse
from pathlib import Path
import runpy
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", action="store_true", help="build the native release first")
    parser.add_argument("--source", type=Path,
                        help="must be the repository target/<native-target>/release/hypershell")
    args = parser.parse_args()
    package = Path(__file__).resolve().parents[1]
    root = package.parent
    # This source loader does not import hypershell before the first bundle.
    backend = runpy.run_path(str(package / "tools/_build_backend.py"))
    try:
        target = backend["native_release_target"]()
    except RuntimeError as exc:
        parser.error(str(exc))
    if args.build and not (root / "Cargo.toml").is_file():
        parser.error("--build requires the repository Cargo sources, not an sdist")
    if args.build:
        subprocess.run(["cargo", "build", "--release", "--target", target],
                       cwd=root, check=True)
    try:
        destination = backend["stage_release"](args.source)
    except (OSError, RuntimeError) as exc:
        parser.error(str(exc))
    print(f"Staged verified native release {destination}")


if __name__ == "__main__":
    main()
