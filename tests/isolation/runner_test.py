"""Architecture and artifact failures must be rejected before native execution."""

from pathlib import Path
import ctypes
import hashlib
import os
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import run as collection


class AbiGuards(unittest.TestCase):
    def test_unknown_and_non_linux_hosts_are_rejected(self):
        for system, machine in [("Linux", "armv7l"), ("Linux", "riscv64"),
                                ("Darwin", "aarch64"), ("Windows", "x86_64")]:
            with self.subTest(system=system, machine=machine), \
                    patch.object(collection.platform, "system", return_value=system), \
                    patch.object(collection.platform, "machine", return_value=machine), \
                    self.assertRaisesRegex(RuntimeError, "native Linux"):
                collection.native_abi()

    def test_incompatible_actual_widths_and_endianness_are_rejected(self):
        size = ctypes.sizeof
        with patch.object(collection.platform, "system", return_value="Linux"), \
                patch.object(collection.platform, "machine", return_value="aarch64"):
            for kind in [ctypes.c_void_p, ctypes.c_long, ctypes.c_int]:
                with self.subTest(kind=kind), \
                        patch.object(ctypes, "sizeof", side_effect=lambda value: 3 if value is kind else size(value)), \
                        self.assertRaisesRegex(RuntimeError, "LP64"):
                    collection.native_abi()
            with patch.object(collection.sys, "byteorder", "big"), \
                    self.assertRaisesRegex(RuntimeError, "LP64"):
                collection.native_abi()

    def test_build_overrides_the_repository_or_environment_target(self):
        message = ('{"reason":"compiler-artifact","profile":{"test":true},'
                   '"target":{"name":"hypershell_backend_linux"},"executable":"/native/linux-test"}\n')
        with patch.object(collection.platform, "system", return_value="Linux"), \
                patch.object(collection.platform, "machine", return_value="aarch64"), \
                patch.dict(os.environ, {"CARGO_BUILD_TARGET": "x86_64-unknown-linux-musl"}), \
                patch.object(collection.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=message, stderr="")) as execute:
            self.assertEqual(collection.build_native(), Path("/native/linux-test"))
        command = execute.call_args.args[0]
        self.assertEqual(command[command.index("--target") + 1], "aarch64-unknown-linux-musl")

    def test_partial_or_wsl_checks_cannot_count_as_release_evidence(self):
        completed = [{"status": "PASS"}]
        probe = {"details": {"wsl2": False}}
        with patch.object(collection.platform, "release", return_value="6.18.1"):
            self.assertTrue(collection.release_ready(completed, None, probe))
            self.assertFalse(collection.release_ready(completed, ["P01"], probe))
            self.assertFalse(collection.release_ready([{"status": "SKIP"}], None, probe))
            self.assertFalse(collection.release_ready(completed, None, {"details": {}}))
        with patch.object(collection.platform, "release", return_value="6.18-microsoft-standard-WSL2"):
            self.assertFalse(collection.release_ready(completed, None, probe))

    def test_probe_requires_reported_per_view_capabilities_and_delegation(self):
        details = {"namespace_ok": True, "nnp_ok": True, "seccomp_ok": True,
                   "cgroup_writable": False, "namespaces": {"user": True, "mount": True}}
        with patch.object(collection.os, "geteuid", return_value=1000), \
                self.assertRaisesRegex(collection.CapabilitySkip, r"cgroup_writable.*namespace\.pid"):
            collection.sdk_ready({"details": details})


class NativeArtifacts(unittest.TestCase):
    def setUp(self):
        from hypershell.client import runtime_path
        self.directory = tempfile.TemporaryDirectory(prefix="hypershell-native-artifact-")
        self.addCleanup(self.directory.cleanup)
        self.binary = Path(self.directory.name) / "native-test"
        configured = os.environ.get("HYPERSHELL_TEST_RUNTIME")
        shutil.copyfile(configured or runtime_path(), self.binary)
        self.binary.chmod(0o755)

    def test_foreign_elf_rejected_without_listing_or_executing(self):
        from hypershell._runtime import RuntimeValidationError
        data = bytearray(self.binary.read_bytes())
        machine = int.from_bytes(data[18:20], "little")
        data[18:20] = (183 if machine == 62 else 62).to_bytes(2, "little")
        self.binary.write_bytes(data)
        with patch.object(collection.subprocess, "run") as execute, \
                self.assertRaisesRegex(RuntimeValidationError, "native architecture"):
            collection.run_native(self.binary, "controlled")
        execute.assert_not_called()

    def test_symlink_is_rejected_before_execution(self):
        from hypershell._runtime import RuntimeValidationError

        link = self.binary.with_name("link")
        link.symlink_to(self.binary)
        with patch.object(collection.subprocess, "run") as execute, self.assertRaisesRegex(RuntimeValidationError, "symbolic links"):
            collection.run_native(link, "controlled")
        execute.assert_not_called()

    def test_listing_and_exact_run_share_a_checked_descriptor(self):
        seen = []
        def execute(args, **options):
            fd, = options["pass_fds"]
            self.assertEqual(options["executable"], f"/proc/self/fd/{fd}")
            self.assertEqual(os.pread(fd, 4, 0), b"\x7fELF")
            seen.append(fd)
            return subprocess.CompletedProcess(args, 0, "controlled: test\n" if "--list" in args
                                               else "test result: ok. 1 passed; 0 failed\n", "")
        with patch.object(collection.subprocess, "run", side_effect=execute):
            evidence = collection.run_native(self.binary, "controlled")
        self.assertEqual(seen[0], seen[1])
        self.assertEqual(evidence["artifact_sha256"], hashlib.sha256(self.binary.read_bytes()).hexdigest())
        with self.assertRaises(OSError):
            os.fstat(seen[0])

    def test_mutation_after_listing_prevents_exact_run(self):
        def listing(args, **options):
            with self.binary.open("ab") as output:
                output.write(b"changed")
            return subprocess.CompletedProcess(args, 0, "controlled: test\n", "")
        with patch.object(collection.subprocess, "run", side_effect=listing) as execute, \
                self.assertRaisesRegex(AssertionError, "artifact changed"):
            collection.run_native(self.binary, "controlled")
        self.assertEqual(execute.call_count, 1)


if __name__ == "__main__":
    unittest.main()
