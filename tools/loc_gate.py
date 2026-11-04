#!/usr/bin/env python3
"""Reproducible LOC report; the budget limits Rust business code to 14,520 lines.

Only cloc counts code. The small Rust scanner partitions top-level test-only
modules for a conservative production-region upper bound; cfg(test)
helper fields/functions and nonstandard test-module guards remain production.
Identified tests are reported separately and excluded from the business-code gate.
No Rust path is excluded from the complete Rust total. git-ignored build output
and environments are excluded through git's source inventory, not path filters.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

CLOC_VERSION = "2.06"
CLOC_SHA256 = "ed9fbdd081a2ceb933ea490b3c1cfacc87d3898ae2650d0d6756439695a836c8"
CLOC_URL = "https://raw.githubusercontent.com/AlDanial/cloc/v2.06/cloc"
RUST_LIMIT = 14_520  # Conservative Rust production-region budget.
SOURCE_SUFFIXES = {".rs", ".py", ".c", ".h"}
TEST_MODULE = re.compile(
    r"#\s*\[\s*cfg\s*\(\s*(?:test\s*|all\s*\(\s*test\s*,[^\]]*\))"
    r"\)\s*\]\s*mod\s+\w+\s*\{"
)
CHARACTER = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\r\n])|[^\\'\r\n])'")
RAW_STRING = re.compile(r'(?:br|cr|r)(#*)"')


def rust_syntax(source: str) -> str:
    """Mask comments/literals while retaining positions and structural braces."""
    masked = list(source)
    offset = 0
    while offset < len(source):
        start = offset
        raw = RAW_STRING.match(source, offset)
        if source.startswith("//", offset):
            offset = source.find("\n", offset)
            if offset < 0:
                offset = len(source)
        elif source.startswith("/*", offset):
            offset += 2
            depth = 1
            while depth and offset < len(source):
                if source.startswith("/*", offset):
                    depth += 1
                    offset += 2
                elif source.startswith("*/", offset):
                    depth -= 1
                    offset += 2
                else:
                    offset += 1
            if depth:
                raise ValueError("unterminated Rust block comment")
        elif raw:
            terminator = '"' + raw.group(1)
            end = source.find(terminator, raw.end())
            if end < 0:
                raise ValueError("unterminated Rust raw string")
            offset = end + len(terminator)
        elif source[offset] == '"':
            offset += 1
            while offset < len(source) and source[offset] != '"':
                offset += 2 if source[offset] == "\\" else 1
            if offset >= len(source):
                raise ValueError("unterminated Rust string")
            offset += 1
        elif source[offset] == "'" and (character := CHARACTER.match(source, offset)):
            offset = character.end()
        else:
            offset += 1
            continue
        for index in range(start, offset):
            if masked[index] not in "\r\n":
                masked[index] = " "
    return "".join(masked)


def production_region(source: str) -> str:
    """Remove only syntactically delimited top-level cfg(test) modules.

    This is source accounting, not Rust cfg evaluation. Keeping other test-only
    helpers in the production count makes that count a conservative upper bound.
    Production items following a test module are retained.
    """
    syntax = rust_syntax(source)
    starts = {match.start(): match for match in TEST_MODULE.finditer(syntax)}
    output = list(source)
    depth = 0
    offset = 0
    while offset < len(syntax):
        if depth == 0 and offset in starts:
            start = offset
            opening = starts[offset].end() - 1
            offset = opening + 1
            nested = 1
            while nested and offset < len(syntax):
                nested += (syntax[offset] == "{") - (syntax[offset] == "}")
                offset += 1
            if nested:
                raise ValueError("unterminated Rust test module")
            for index in range(start, offset):
                if output[index] not in "\r\n":
                    output[index] = " "
            continue
        depth += (syntax[offset] == "{") - (syntax[offset] == "}")
        if depth < 0:
            raise ValueError("unbalanced Rust braces")
        offset += 1
    if depth:
        raise ValueError("unbalanced Rust braces")
    return "".join(output)


def source_files(root: Path) -> list[Path]:
    manifest = subprocess.check_output(
        ["git", "ls-files", "-c", "-o", "--exclude-standard", "-z"], cwd=root
    )
    paths = sorted({Path(item.decode("utf-8")) for item in manifest.split(b"\0") if item})
    sources = []
    for path in paths:
        if path.suffix not in SOURCE_SUFFIXES:
            continue
        if "\n" in str(path) or "\r" in str(path):
            raise ValueError(f"newlines in source paths are unsupported: {path!r}")
        full = root / path
        if full.is_symlink():
            raise ValueError(f"source symlinks are not supported: {path}")
        if full.is_file():
            sources.append(path)
    return sources


def cloc_tool(root: Path, supplied: Path | None) -> Path:
    path = supplied.resolve() if supplied else root / "target/loc-tools/cloc-2.06"
    if not path.exists():
        if supplied:
            raise ValueError(f"cloc does not exist: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(CLOC_URL, timeout=30) as response:
            data = response.read(2_000_001)
        if hashlib.sha256(data).hexdigest() != CLOC_SHA256:
            raise ValueError("downloaded cloc 2.06 SHA256 mismatch")
        path.write_bytes(data)
    if hashlib.sha256(path.read_bytes()).hexdigest() != CLOC_SHA256:
        raise ValueError(f"cloc 2.06 SHA256 mismatch: {path}")
    version = subprocess.check_output(["perl", str(path), "--version"], text=True).strip()
    if version != CLOC_VERSION:
        raise ValueError(f"unexpected cloc version: {version}")
    return path


def count_files(tool: Path, root: Path, paths: list[Path]) -> dict[str, int]:
    with tempfile.TemporaryDirectory(prefix="hypershell-loc-") as directory:
        manifest = Path(directory) / "sources.txt"
        manifest.write_text("".join(f"{root / path}\n" for path in paths), encoding="utf-8")
        raw = subprocess.check_output(
            ["perl", str(tool), "--quiet", "--json", "--by-file", "--skip-uniqueness", f"--list-file={manifest}"],
            text=True,
        )
    parsed = json.loads(raw)
    for path in paths:
        if str(root / path) not in parsed and (root / path).read_bytes().strip():
            raise ValueError(f"cloc omitted a nonempty source file: {path}")
    return {str(path): int(parsed.get(str(root / path), {}).get("code", 0)) for path in paths}


def category(path: Path) -> str:
    parts = path.parts
    if parts[:2] in (("crates", "hypershell-core"), ("crates", "hypershell")):
        name = "core" if parts[1] == "hypershell-core" else "bin"
        return name + (".integration_tests" if parts[2:3] == ("tests",) else ".production_region")
    if parts[:1] == ("tests",):
        return "root_tests"
    if parts[:2] == ("python", "hypershell"):
        return "sdk.production"
    if parts[:2] == ("python", "tests"):
        return "sdk.tests"
    if parts[:1] == ("tools",) or parts[:2] == ("python", "tools"):
        return "tools"
    return "other_sources"


def report(root: Path, tool: Path, scope: str = "production") -> dict:
    paths = source_files(root)
    full = count_files(tool, root, paths)
    partitions: dict[Path, str] = {}
    for path in paths:
        if path.suffix == ".rs" and category(path).endswith(".production_region"):
            source = (root / path).read_text(encoding="utf-8")
            region = production_region(source)
            if source != region:
                partitions[path] = region
    with tempfile.TemporaryDirectory(prefix="hypershell-loc-regions-") as directory:
        generated = Path(directory)
        for path, region in partitions.items():
            (generated / path).parent.mkdir(parents=True, exist_ok=True)
            (generated / path).write_text(region, encoding="utf-8")
        production = count_files(tool, generated, list(partitions)) if partitions else {}
    counts: dict[str, int] = {}
    files = []
    rust_total = rust_production = 0
    for path in paths:
        group = category(path)
        code = full[str(path)]
        retained = production.get(str(path), code)
        if not 0 <= retained <= code:
            raise ValueError(f"inconsistent source partition: {path}")
        counts[group] = counts.get(group, 0) + retained
        if path in partitions:
            tests = group.removesuffix("production_region") + "inline_tests"
            counts[tests] = counts.get(tests, 0) + code - retained
        if path.suffix == ".rs":
            rust_total += code
            if not (group.endswith(".integration_tests") or group in {"root_tests", "sdk.tests"}):
                rust_production += retained
        files.append({"path": path.as_posix(), "category": group, "code": code, "production_region": retained})
    return {
        "counter": {"name": "cloc", "version": CLOC_VERSION, "sha256": CLOC_SHA256},
        "scope": scope,
        "accounting": "git-visible .rs/.py/.c/.h; duplicate files count; no Rust path exclusions",
        "production_note": "Rust business-code gate excludes identified test directories and top-level test-only modules; conservative source-region upper bound, not rustc cfg expansion; full totals are diagnostic only",
        "categories": dict(sorted(counts.items())),
        "totals": {"rust_all": rust_total, "rust_production_region": rust_production, "rust_tests": rust_total - rust_production, "all_sources": sum(full.values())},
        "gate": {"scope": "production", "limit": RUST_LIMIT, "selected": rust_production, "passed": rust_production <= RUST_LIMIT},
        "files": files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--cloc", type=Path, help="existing, SHA256-verified cloc 2.06 Perl file; otherwise download pinned source")
    parser.add_argument("--scope", choices=("all", "production"), default="production", help="compatibility reporting label (default: production); complete totals are always reported and the gate always excludes tests")
    parser.add_argument("--json", action="store_true", help="emit complete machine-readable file/category report")
    parser.add_argument("--output", type=Path, help="also save the complete JSON report, including when the gate fails")
    arguments = parser.parse_args()
    try:
        root = arguments.root.resolve()
        result = report(root, cloc_tool(root, arguments.cloc), arguments.scope)
        if arguments.output:
            arguments.output.parent.mkdir(parents=True, exist_ok=True)
            arguments.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"LOC ERROR: {error}", file=sys.stderr)
        return 2
    if arguments.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"cloc {CLOC_VERSION}; scope={arguments.scope}; duplicate files count")
        for group, value in result["categories"].items():
            print(f"{group:30} {value:7}")
        for group, value in result["totals"].items():
            print(f"{group:30} {value:7}")
        gate = result["gate"]
        print(f"Rust business LOC {'PASS' if gate['passed'] else 'FAIL'}: {gate['selected']} <= {gate['limit']}; tests excluded")
        print(result["production_note"])
    return 0 if result["gate"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
