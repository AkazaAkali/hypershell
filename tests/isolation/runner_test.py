"""Architecture and artifact failures must be rejected before native execution."""

from pathlib import Path
import ast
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
    def test_untrusted_source_and_controller_tables_agree(self):
        # Read only the literal; never import or run the untrusted payload here.
        module = ast.parse(collection.PAYLOAD)
        table = next(node.value for node in module.body if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == "NATIVE_SYSCALLS"
                             for target in node.targets))
        values = ast.literal_eval(table)
        self.assertEqual(set(values), set(collection.NATIVE_ABIS))
        for machine, numbers in values.items():
            for name, number in numbers.items():
                self.assertEqual(number, collection.NATIVE_ABIS[machine]["syscalls"][name])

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
            for kind in [ctypes.c_void_p, ctypes.c_long, ctypes.c_int,
                         collection.Filter, collection.Program, collection.Iovec]:
                with self.subTest(kind=kind), \
                        patch.object(ctypes, "sizeof", side_effect=lambda value: 3 if value is kind else size(value)), \
                        self.assertRaisesRegex(RuntimeError, "LP64"):
                    collection.native_abi()
            with patch.object(collection.sys, "byteorder", "big"), \
                    self.assertRaisesRegex(RuntimeError, "LP64"):
                collection.native_abi()

    def test_build_overrides_the_repository_or_environment_target(self):
        message = ('{"reason":"compiler-artifact","profile":{"test":true},'
                   '"target":{"name":"hypershell_core"},"executable":"/native/core-test"}\n')
        with patch.object(collection.platform, "system", return_value="Linux"), \
                patch.object(collection.platform, "machine", return_value="aarch64"), \
                patch.dict(os.environ, {"CARGO_BUILD_TARGET": "x86_64-unknown-linux-musl"}), \
                patch.object(collection.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=message, stderr="")) as execute:
            self.assertEqual(collection.build_native(), Path("/native/core-test"))
        command = execute.call_args.args[0]
        self.assertEqual(command[command.index("--target") + 1], "aarch64-unknown-linux-musl")

    def test_outer_listener_uses_native_number_and_arch_guard(self):
        for machine, number, audit in [("x86_64", 317, 0xC000003E),
                                       ("aarch64", 277, 0xC00000B7)]:
            calls = []
            library = SimpleNamespace(prctl=lambda *args: 0,
                                      syscall=lambda *args: calls.append(args) or 42)
            with self.subTest(machine=machine), \
                    patch.object(collection.platform, "system", return_value="Linux"), \
                    patch.object(collection.platform, "machine", return_value=machine), \
                    patch.object(collection, "libc_functions", return_value=library), \
                    patch.object(collection.os, "set_inheritable"):
                self.assertEqual(collection.install_outer_listener(), 42)
            arguments = calls[0]
            self.assertIsInstance(arguments[0], ctypes.c_long)
            self.assertEqual(arguments[0].value, number)
            self.assertIsInstance(arguments[1], ctypes.c_uint)
            self.assertIsInstance(arguments[2], ctypes.c_uint)
            program = arguments[3]._obj
            self.assertEqual(program.length, 7)
            self.assertEqual(program.filters[0].k, 4)
            self.assertEqual(program.filters[1].k, audit)
            self.assertEqual(program.filters[2].k, 0x80000000)


class NativeArtifacts(unittest.TestCase):
    def setUp(self):
        from hypershell.client import bundled_runtime_path
        self.directory = tempfile.TemporaryDirectory(prefix="hypershell-native-artifact-")
        self.addCleanup(self.directory.cleanup)
        self.binary = Path(self.directory.name) / "native-test"
        shutil.copyfile(bundled_runtime_path(), self.binary)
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
        link = self.binary.with_name("link")
        link.symlink_to(self.binary)
        with patch.object(collection.subprocess, "run") as execute, self.assertRaises(OSError):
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
