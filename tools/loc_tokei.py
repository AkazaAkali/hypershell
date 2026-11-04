#!/usr/bin/env python3
"""Save raw tokei 15.0.0 JSON over the LOC gate's complete source inventory.

Install separately (not a runtime dependency):
cargo install tokei --version 15.0.0 --locked --root target/loc-tools \
    --target x86_64-unknown-linux-musl
This is an independent cross-check; it never changes the cloc gate result.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from loc_gate import source_files


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tokei", type=Path, default=root / "target/loc-tools/bin/tokei")
    parser.add_argument("--output", type=Path, default=root / "target/loc-tokei.json")
    arguments = parser.parse_args()
    try:
        executable = str(arguments.tokei.resolve())
        version = subprocess.check_output([executable, "--version"], text=True).strip()
        if version.split()[:2] != ["tokei", "15.0.0"]:
            raise ValueError(f"unexpected tokei version: {version}")
        paths = source_files(root)
        raw = subprocess.check_output(
            [executable, "--no-ignore", "--hidden", "--output", "json", *map(str, paths)],
            cwd=root,
        )
        parsed = json.loads(raw)
        if parsed["Total"]["inaccurate"]:
            raise ValueError("tokei reported inaccurate accounting")
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_bytes(raw)
        print(f"{version}; {len(paths)} source files; Rust={parsed.get('Rust', {}).get('code', 0)}; all-source code={parsed['Total']['code']}")
        print(f"Raw JSON: {arguments.output}")
        return 0
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"tokei ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
