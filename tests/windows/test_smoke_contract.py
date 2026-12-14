from contextlib import redirect_stderr
import io
import sys
import unittest
from unittest.mock import patch

from smoke import launch_failure_passed, main


class WindowsPublicContractTests(unittest.TestCase):
    def test_required_glob_checks_cannot_be_skipped(self):
        args = ["smoke.py", "--runtime", sys.executable, "--powershell", sys.executable,
                "--require-deny-glob"]
        for profile in ([], ["--profile", "windows-legacy"]):
            diagnostic = io.StringIO()
            with (
                self.subTest(profile=profile),
                patch("sys.argv", args + profile),
                patch("sys.platform", "win32"),
                patch("smoke.platform.machine", return_value="AMD64"),
                patch("smoke.supports_deny_paths", return_value=False) as probe,
                patch("smoke.subprocess.run", side_effect=AssertionError("unexpected workload")),
                redirect_stderr(diagnostic),
            ):
                with self.assertRaises(SystemExit) as stopped:
                    main()
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn("UNVERIFIED", diagnostic.getvalue())
                self.assertEqual(probe.call_count, 0 if profile else 1)

    def test_process_launch_failure_is_platform_independent(self):
        self.assertTrue(launch_failure_passed(125, b"", b"CreateProcessW failed"))
        self.assertTrue(launch_failure_passed(125, b"", "Windows workload could not start"))
        self.assertFalse(launch_failure_passed(1, b"", b"valid diagnostic"))
        self.assertFalse(launch_failure_passed(125, b"workload output", b"valid diagnostic"))
        self.assertFalse(launch_failure_passed(125, b"", b" \r\n"))


if __name__ == "__main__":
    unittest.main()
