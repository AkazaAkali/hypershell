"""Accounting regressions; run: python3 -m unittest discover -s tools -p 'loc*_test.py'."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from loc_gate import RUST_LIMIT, category, cloc_tool, count_files, production_region, report, source_files


class SourcePartitions(unittest.TestCase):
    def test_production_after_test_module_is_retained(self):
        source = "#[cfg(test)]\nmod tests { fn example() {} }\nfn production() {}\n"
        region = production_region(source)
        self.assertNotIn("example", region)
        self.assertIn("fn production() {}", region)
        self.assertEqual(source.count("\n"), region.count("\n"))

    def test_cfg_test_helpers_are_counted_conservatively(self):
        source = "#[cfg(test)] fn helper() {}\n#[cfg(any(test, unix))] mod both {}"
        self.assertEqual(source, production_region(source))

    def test_unknown_or_mixed_cfg_modules_are_preserved(self):
        for guard in ('any(test, feature = "debug")', 'feature = "test"', 'all(unix, test)'):
            source = f"#[cfg({guard})] mod unknown {{ fn maybe_production() {{}} }}"
            with self.subTest(guard=guard):
                self.assertEqual(source, production_region(source))

    def test_test_only_all_guard_and_arbitrary_module_name(self):
        source = '#[cfg(all(test, target_arch = "x86_64"))]\nmod examples { fn x() {} }'
        self.assertFalse(production_region(source).strip())

    def test_literals_comments_and_lifetimes_do_not_change_brace_depth(self):
        source = '''fn production<'a>(x: &'a str) { let c = '}'; let s = "}"; }
/* outer { /* inner } */ } */
#[cfg(test)]
mod tests { let raw = br###" { } #[cfg(test)] mod fake {} "###; }
fn kept() { let s = r#"#[cfg(test)] mod fake {}"#; }
'''
        region = production_region(source)
        self.assertIn("production<'a>", region)
        self.assertNotIn("let raw", region)
        self.assertIn("fn kept()", region)
        self.assertIn('r#"#[cfg(test)] mod fake {}"#', region)

    def test_nested_test_modules_are_counted_conservatively(self):
        source = "mod parent { #[cfg(test)] mod tests { fn example() {} } }"
        self.assertEqual(source, production_region(source))

    def test_malformed_input_fails_instead_of_hiding_lines(self):
        for source in ('"unterminated', 'r###"unterminated', "/* nested /* */", "fn x() {", "}"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                production_region(source)

    def test_categories_keep_root_tests_and_tools_visible(self):
        self.assertEqual(category(Path("tests/isolation/test_escape.py")), "root_tests")
        self.assertEqual(category(Path("crates/hypershell-core/tests/shared.rs")), "core.integration_tests")
        self.assertEqual(category(Path("crates/hypershell-core/src/tests/production.rs")), "core.production_region")
        self.assertEqual(category(Path("python/hypershell/client.py")), "sdk.production")
        self.assertEqual(category(Path("tools/loc_gate.py")), "tools")


class GitInventory(unittest.TestCase):
    def test_counter_omissions_fail_instead_of_becoming_zero(self):
        with tempfile.TemporaryDirectory(prefix="hypershell-loc-test-") as directory:
            root = Path(directory)
            (root / "source.rs").write_text("fn production() {}\n")
            with patch("loc_gate.subprocess.check_output", return_value='{"SUM":{}}'):
                with self.assertRaisesRegex(ValueError, "omitted a nonempty source"):
                    count_files(Path("unused"), root, [Path("source.rs")])

    def test_moved_and_duplicate_sources_remain_in_strict_total(self):
        tool = cloc_tool(Path(__file__).resolve().parents[1], None)
        with tempfile.TemporaryDirectory(prefix="hypershell-loc-test-") as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for name in ("crates/hypershell-core/tests/example.rs", "tests/isolation/moved.rs", "tools/elsewhere.rs", "crates/hypershell-core/src/test_important.rs"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("fn same() {}\n", encoding="utf-8")
            (root / ".gitignore").write_text("target/\n", encoding="utf-8")
            (root / "target").mkdir()
            (root / "target/generated.rs").write_text("fn ignored_build_output() {}\n")
            self.assertEqual(len(source_files(root)), 4)
            result = report(root, tool, "all")
            self.assertEqual(result["totals"]["rust_all"], 4)
            self.assertEqual(result["totals"]["rust_production_region"], 2)
            self.assertEqual(result["totals"]["rust_tests"], 2)
            self.assertEqual(result["gate"]["scope"], "production")
            self.assertEqual(result["gate"]["selected"], 2)
            self.assertEqual(result["categories"]["root_tests"], 1)
            self.assertEqual(result["categories"]["tools"], 1)

    def test_large_test_suites_do_not_fail_default_or_complete_reporting(self):
        repository = Path(__file__).resolve().parents[1]
        tool = cloc_tool(repository, None)
        with tempfile.TemporaryDirectory(prefix="hypershell-loc-test-") as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "crates/hypershell-core/src/lib.rs"
            path.parent.mkdir(parents=True)
            path.write_text("fn production() {}\n#[cfg(test)]\nmod tests {\n" + "fn test() {}\n" * RUST_LIMIT + "}\n")
            for name in ("crates/hypershell-core/tests/integration.rs", "tests/isolation/escape.rs"):
                test_path = root / name
                test_path.parent.mkdir(parents=True, exist_ok=True)
                test_path.write_text("fn test() {}\n")
            command = [sys.executable, str(repository / "tools/loc_gate.py"), "--root", str(root), "--cloc", str(tool)]
            output = root / "target/report.json"
            completed = subprocess.run(command + ["--output", str(output)], capture_output=True, text=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(output.read_text())
            self.assertEqual(result["scope"], "production")
            self.assertEqual(result["gate"], {"scope": "production", "limit": RUST_LIMIT, "selected": 1, "passed": True})
            self.assertEqual(result["totals"]["rust_all"], RUST_LIMIT + 6)
            self.assertEqual(result["totals"]["rust_tests"], RUST_LIMIT + 5)
            complete = subprocess.run(command + ["--scope", "all", "--json"], capture_output=True, text=True)
            self.assertEqual(complete.returncode, 0, complete.stderr)
            complete_result = json.loads(complete.stdout)
            self.assertEqual(complete_result["scope"], "all")
            self.assertEqual(complete_result["gate"], result["gate"])
            self.assertEqual(complete_result["totals"], result["totals"])

    def test_business_budget_boundary_and_failure_report_in_both_scopes(self):
        repository = Path(__file__).resolve().parents[1]
        tool = cloc_tool(repository, None)
        with tempfile.TemporaryDirectory(prefix="hypershell-loc-test-") as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "crates/hypershell-core/src/lib.rs"
            path.parent.mkdir(parents=True)
            command = [sys.executable, str(repository / "tools/loc_gate.py"), "--root", str(root), "--cloc", str(tool)]
            output = root / "target/report.json"
            for lines in (RUST_LIMIT, RUST_LIMIT + 1):
                path.write_text("fn production() {}\n" * lines)
                for options in ([], ["--scope", "all"]):
                    with self.subTest(lines=lines, options=options):
                        completed = subprocess.run(command + options + ["--output", str(output)], capture_output=True, text=True)
                        self.assertEqual(completed.returncode, int(lines > RUST_LIMIT), completed.stderr)
                        result = json.loads(output.read_text())
                        self.assertEqual(result["gate"]["scope"], "production")
                        self.assertEqual(result["gate"]["selected"], lines)
                        self.assertEqual(result["gate"]["passed"], lines <= RUST_LIMIT)
                        self.assertEqual(result["totals"]["rust_tests"], 0)


if __name__ == "__main__":
    unittest.main()
