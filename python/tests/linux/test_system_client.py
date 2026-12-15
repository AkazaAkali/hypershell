"""Linux system runtime discovery and SDK error codes."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hypershell._runtime import (
    RuntimeMissingError, RuntimePermissionError, RuntimeValidationError, verified_runtime,
)
from hypershell.client import Client, EXPECTED_RUNTIME_VERSION, runtime_path
from hypershell.errors import RuntimeUnavailable


class SystemClientTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hypershell-system-client-")
        self.addCleanup(self.temp.cleanup)

    def test_missing_system_runtime_reports_install_hint_and_never_searches_path(self) -> None:
        executable = Path(self.temp.name) / "hypershell"
        executable.write_text("#!/bin/sh\nexit 1\n")
        executable.chmod(0o700)
        system_path = Path(self.temp.name) / "system" / "hypershell"
        system_path.parent.mkdir()
        self.assertEqual(runtime_path(), Path("/usr/bin/hypershell"))
        releases_url = "https://gitcode.com/openeuler/hypershell/releases"
        package_version = EXPECTED_RUNTIME_VERSION.replace("-", "~")
        deb = f"hypershell_{package_version}-1_arm64.deb"
        rpm = f"hypershell-{package_version}-1.aarch64.rpm"
        for release, package, command in (
            ({"ID": "ubuntu", "ID_LIKE": "debian"}, deb, f"sudo apt install ./{deb}"),
            ({"ID": "openeuler"}, rpm, f"sudo dnf install ./{rpm}"),
            ({"ID": "example", "ID_LIKE": "rhel fedora"}, rpm, f"sudo dnf install ./{rpm}"),
            ({}, None, None),
        ):
            with self.subTest(release=release), \
                    patch("hypershell.client.runtime_path", return_value=system_path), \
                    patch("hypershell.client.verified_runtime", wraps=verified_runtime) as verify, \
                    patch("hypershell.client.platform.freedesktop_os_release", return_value=release), \
                    patch("hypershell.client.platform.machine", return_value="aarch64"), \
                    patch.dict(os.environ, {"PATH": str(executable.parent)}):
                with self.assertRaises(RuntimeUnavailable) as error:
                    Client()
                verify.assert_called_once()
                self.assertEqual(verify.call_args.args[0], system_path)
                self.assertEqual(verify.call_args.kwargs, {"check_version": False, "require_root": True})
                message = str(error.exception)
                self.assertIn(str(system_path), message)
                self.assertIn(f"from the Hypershell releases at {releases_url}", message)
                self.assertIn("once it is published", message)
                if command is not None:
                    self.assertIn(f"Download `{package}`", message)
                    self.assertIn(f"then install it with `{command}`", message)
                else:
                    self.assertIn("For RPM- and DEB-based distributions", message)
                    self.assertIn("install it with your package manager", message)
                self.assertNotIn("sudo apt install hypershell", message)
                self.assertNotIn("sudo dnf install hypershell", message)
                cause = error.exception.__cause__
                self.assertIsInstance(cause, RuntimeMissingError)
                for detail in (message, str(cause)):
                    self.assertNotIn("stage_runtime.py", detail)
                    self.assertNotIn("platform wheel", detail)
                self.assertEqual(error.exception.code, "runtime_missing")
                self.assertEqual(error.exception.exit_code, 125)

    def test_invalid_system_runtime_ancestor_takes_priority_over_missing_binary(self) -> None:
        root = Path(self.temp.name).resolve()
        (root / "link").symlink_to(root, target_is_directory=True)
        (root / "file").touch()
        for component, reason in (("link", "symbolic links"), ("file", "must be a directory")):
            path = root / component / "missing" / "hypershell"
            with (
                self.subTest(component=component),
                patch("hypershell.client.runtime_path", return_value=path),
                patch("hypershell.client._linux_install_hint") as install_hint,
            ):
                with self.assertRaises(RuntimeUnavailable) as error:
                    Client()
                install_hint.assert_not_called()
                self.assertEqual(error.exception.code, "runtime_invalid")
                self.assertIn(reason, str(error.exception))
                self.assertIn(f"component {root / component} (mode=", str(error.exception))

    def test_system_runtime_permission_and_invalid_errors_do_not_suggest_installing(self) -> None:
        for failure, code in (
            (PermissionError("permission denied"), "runtime_permission"),
            (RuntimePermissionError("writable runtime ancestor"), "runtime_permission"),
            (RuntimeValidationError("wrong ELF architecture"), "runtime_invalid"),
            (FileNotFoundError("descriptor unavailable"), "runtime_invalid"),
        ):
            with self.subTest(failure=failure), \
                    patch("hypershell.client.verified_runtime", side_effect=failure), \
                    patch("hypershell.client.platform.freedesktop_os_release",
                          side_effect=AssertionError("not an installation problem")):
                with self.assertRaises(RuntimeUnavailable) as error:
                    Client()
                self.assertEqual(error.exception.code, code)
                self.assertIn(str(failure), str(error.exception))
