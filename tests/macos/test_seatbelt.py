"""macOS acceptance tests for native Seatbelt and the v1 fail-closed boundary."""

import errno
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
RUNTIME = Path(os.environ.get(
    "HYPERSHELL_TEST_RUNTIME",
    ROOT / "target/aarch64-apple-darwin/release/hypershell",
)).resolve()
PROFILE = ROOT / "tests/macos/private-views.toml"


@unittest.skipUnless(sys.platform == "darwin", "requires native macOS Seatbelt")
class SeatbeltTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hypershell-seatbelt-test-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def cli(self, *args, env=None):
        return subprocess.run(
            [str(RUNTIME), *args],
            cwd=self.root,
            env=env,
            capture_output=True,
            timeout=10,
        )

    def test_explicit_job_limits_are_unsupported(self):
        for flag in ("--max-memory-bytes", "--max-cpu-percent", "--max-processes"):
            with self.subTest(flag=flag):
                result = self.cli("run", flag, "1", "--", "/usr/bin/touch", "unexpected")
                self.assertEqual(result.returncode, 126, result.stderr)
                self.assertFalse((self.root / "unexpected").exists())

    def profile(self):
        # Required controls and explicit field semantics are separate gates.
        # Use a valid declaration with no required-controls override to prove
        # the latter still refuses the unsupported private views.
        source = PROFILE.read_text().replace(
            'required_controls = ["identity", "filesystem", "isolation", "syscalls"]',
            "required_controls = []",
        )
        path = self.root / "policy.toml"
        path.write_text(source)
        return path, source

    def test_wall_time_and_job_timeout(self):
        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        source = source.replace("[execution]", "[execution]\nallow_child_processes = false")
        self.assertIn('wall_time = "5m"', source)
        profile = self.root / "wall-time.toml"
        for wall, options, seconds, expected in [
            ("unlimited", [], "1", 0),
            ("unlimited", ["--timeout-ms", "250"], "3", 124),
            ("250ms", [], "3", 124),
            ("250ms", ["--timeout-ms", "251"], "1", 126),
        ]:
            with self.subTest(wall=wall, options=options):
                profile.write_text(source.replace('wall_time = "5m"', f'wall_time = "{wall}"'))
                result = self.cli("run", "--profile", str(profile), *options,
                                  "--", "/bin/sleep", seconds)
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_native_network_allows_only_listed_localhost_tcp_ports(self):
        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        source = source.replace("[execution]", "[execution]\nallow_child_processes = false")
        policy = self.root / "localhost.toml"
        argv = ["run", "--profile", str(policy), "--", "/usr/bin/nc", "-nvz", "-w", "2"]

        with socket.socket() as allowed, socket.socket() as other, socket.socket(
            socket.AF_INET6
        ) as allowed_v6:
            for listener in (allowed, other):
                listener.bind(("127.0.0.1", 0))
                listener.listen()
            port = allowed.getsockname()[1]
            allowed_v6.bind(("::1", port))
            allowed_v6.listen()
            native = (
                "\n[backend.macos.seatbelt.network]\n"
                f"localhost_tcp_connect_ports = [{port}]\n"
            )
            policy.write_text(source)
            inherited = self.cli(*argv, "127.0.0.1", str(port))
            self.assertEqual(inherited.returncode, 0, inherited.stderr)
            policy.write_text(source + native)
            for host in ("127.0.0.1", "::1"):
                result = self.cli(*argv, host, str(port))
                self.assertEqual(result.returncode, 0, result.stderr)
            result = self.cli(*argv, "127.0.0.1", str(other.getsockname()[1]))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(b"Operation not permitted", result.stderr)

            offline = (
                '\n[network]\ningress_default = "deny"\ndns = "deny"\n'
                '[network.egress]\ndefault = "deny"\nallow = []\n'
                '[network.tls]\nmode = "passthrough"\n[network.http]\nrules = []\n'
            )
            policy.write_text(source + offline)
            blocked = self.cli(*argv, "127.0.0.1", str(port))
            self.assertEqual(blocked.returncode, 1, blocked.stderr)
            policy.write_text(source + offline + native)
            conflict = self.cli(*argv, "127.0.0.1", str(port))
            self.assertEqual(conflict.returncode, 126, conflict.stderr)
            self.assertIn(b"conflicts with", conflict.stderr)

    def test_native_probe_observes_read_denial_and_executable_success(self):
        helper = self.cli("__seatbelt_probe", env={})
        self.assertEqual(helper.returncode, 0, helper.stderr)
        self.assertEqual(helper.stdout, b"")
        self.assertEqual(
            helper.stderr, b"hypershell probe: hosts read denied with EPERM\n"
        )

        result = self.cli("check", "--probe-only", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["scope"], "probe_only")
        self.assertEqual(report["backend"], "macos.seatbelt")
        self.assertEqual(report["boundary"], "process")
        self.assertEqual(report["cleanup_scope"], "process_group")
        probe = report["probe"]
        self.assertEqual(probe["blockers"], [])
        self.assertTrue(probe["details"]["seatbelt"])
        self.assertEqual(probe["controls"]["isolation"], "partial")
        self.assertEqual(probe["controls"]["capabilities.linux"], "not_applicable")
        self.assertEqual(probe["controls"]["syscalls"], "unsupported")
        self.assertNotIn("seccomp_ok", probe["details"])

    def test_policy_validation_and_explanation_never_claim_installation(self):
        policy, _ = self.profile()
        checked = self.cli("policy", "check", str(policy), "--json")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        declaration = json.loads(checked.stdout)
        self.assertTrue(declaration["schema_valid"])
        self.assertIsNone(declaration["generation"])
        self.assertIsNone(declaration["policy_hash"])
        self.assertEqual(len(declaration["document_hash"]), 64)
        self.assertNotIn("probe", declaration)

        explained = self.cli(
            "policy", "explain", str(policy), "--workspace", str(self.root), "--json"
        )
        self.assertEqual(explained.returncode, 126, explained.stderr)
        report = json.loads(explained.stdout)
        self.assertEqual(report["document_hash"], declaration["document_hash"])
        self.assertIsNone(report["policy_hash"])
        self.assertFalse(report["enforcement_installed"])
        self.assertEqual(report["execution"], "unavailable")
        self.assertIn("private", report["preparation_error"])

    def test_unsupported_v1_never_runs_the_cli_payload(self):
        policy, _ = self.profile()
        result = self.cli(
            "run", "--profile", str(policy), "--workspace", str(self.root), "--",
            "/bin/sh", "-c", "printf unexpected > marker",
        )
        self.assertEqual(result.returncode, 126, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Seatbelt", result.stderr)
        self.assertIn(b"private", result.stderr)
        self.assertFalse((self.root / "marker").exists())

    def test_protocol_v3_registration_and_refusal_match_cli_document(self):
        from hypershell import HypershellError
        from hypershell.client import Client

        policy, source = self.profile()
        checked = self.cli("policy", "check", str(policy), "--json")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        digest = json.loads(checked.stdout)["document_hash"]
        marker = str(self.root / "marker")
        with Client(binary=RUNTIME) as client:
            self.assertEqual(client.handshake["proto"], 3)
            registered = client.request(
                "policy.register", source=source, workspace=str(self.root)
            )
            self.assertEqual(registered["type"], "policy_ok")
            self.assertEqual(registered["document_hash"], digest)
            with self.assertRaises(HypershellError) as caught:
                client.request(
                    "job.run",
                    instance_id=registered["instance_id"],
                    generation=registered["generation"],
                    argv=["/bin/sh", "-c", 'printf unexpected > "$1"', "sh", marker],
                )
            self.assertEqual(caught.exception.code, "policy_unsupported")
            self.assertEqual(caught.exception.exit_code, 126)
            self.assertEqual(client.request("job.list")["jobs"], [])
        self.assertFalse(Path(marker).exists())

    def test_exec_rules_apply_to_native_stdio_tasks(self):
        from hypershell import HypershellError
        from hypershell.client import Client
        from hypershell.result import Result

        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        source = source.replace("[execution]", "[execution]\nallow_child_processes = false")
        source = source.partition("\n[exec_rules]")[0] + (
            "\n[exec_rules]\ndefault = 'deny'\n"
            "allowlist = [['/bin/echo', 'one argument']]\n"
        )

        with Client(binary=RUNTIME) as client:
            registered = client.request(
                "policy.register", source=source, workspace=str(self.root)
            )
            policy = {
                "instance_id": registered["instance_id"],
                "generation": registered["generation"],
            }
            with self.assertRaises(HypershellError) as caught:
                client.request(
                    "job.run", **policy,
                    argv=["/bin/sh", "-c", "printf unexpected > marker"],
                )
            self.assertEqual(caught.exception.code, "command_permission_denied")
            self.assertEqual(caught.exception.exit_code, 126)
            self.assertNotIn("job_id", caught.exception.details)
            self.assertEqual(client.request("job.list")["jobs"], [])
            self.assertFalse((self.root / "marker").exists())

            started = client.request("job.run", **policy, argv=["/bin/echo", "one argument"])
            for _ in range(10):
                finished = client.request("job.wait", job_id=started["job_id"], timeout_ms=1000)
                if finished["type"] == "job.done":
                    break
            else:
                self.fail("allowed macOS command did not finish")
            result = Result.from_wire(finished)
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stdout, b"one argument\n")

    def test_no_fork_job_streams_both_pipes_before_exit(self):
        from unittest.mock import patch

        from hypershell import Sandbox
        from hypershell.client import Client

        source = (ROOT / "profiles/macos/tool-execution.toml").read_text()
        policy = self.root / "stream.toml"
        policy.write_text(source.replace("[execution]", "[execution]\nallow_child_processes = false"))
        # /bin/sh may emit a Seatbelt denial for /private/var/select/sh on stderr.
        # Run bash directly and use only builtins until the reader signals release.
        # Keep both ends open so the test can signal before bash enters read.
        fifo = self.root / "release"
        os.mkfifo(fifo)
        release = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, release)
        script = "printf out; printf err >&2; read -r signal < release && printf tail"
        argv = ["/bin/bash", "--noprofile", "--norc", "-c", script]
        seen = {"stdout": bytearray(), "stderr": bytearray()}
        with patch("hypershell.sandbox.Client", lambda: Client(binary=RUNTIME)):
            with Sandbox.from_file(policy, workspace=self.root) as sandbox:
                with sandbox.start(argv, timeout=5) as job:
                    for chunk in job.iter_output():
                        seen[chunk.stream].extend(chunk.data)
                        if seen["stdout"] == b"out" and seen["stderr"] == b"err":
                            os.write(release, b"go\n")
                    result = job.wait()
        self.assertTrue(result.ok, result.reason)
        self.assertEqual((result.stdout, result.stderr), (b"outtail", b"err"))
        self.assertEqual((seen["stdout"], seen["stderr"]), (result.stdout, result.stderr))

    def test_sandbox_refuses_unsupported_isolation_and_closes_cleanly(self):
        from unittest.mock import patch

        from hypershell import HypershellError, Sandbox
        from hypershell.client import Client

        policy, _ = self.profile()
        marker = self.root / "marker"
        with patch("hypershell.sandbox.Client", lambda: Client(binary=RUNTIME)):
            with Sandbox.from_file(policy, workspace=self.root) as sandbox:
                with self.assertRaises(HypershellError) as caught:
                    sandbox.run(
                        ["/bin/sh", "-c", 'printf unexpected > "$1"', "sh", str(marker)]
                    )
        self.assertEqual(caught.exception.code, "policy_unsupported")
        self.assertEqual(caught.exception.exit_code, 126)
        self.assertFalse(marker.exists())

    def helper(self, profile, argv, *, inherited=(), environment=None):
        # This entry installs the test SBPL in a separate disposable process.
        # Normal authoring/launch only goes through the v1 public policy path.
        read_fd, write_fd = os.pipe()
        try:
            keep = tuple(sorted({3, write_fd, *inherited}))

            def setup():
                os.dup2(write_fd, 3, inheritable=True)

            helper_environment = {
                "HYPERSHELL_TARGET_ENV_" + key: value
                for key, value in (environment or {}).items()
            }
            with subprocess.Popen(
                [str(RUNTIME), "__seatbelt_exec", profile, *argv],
                env=helper_environment,
                pass_fds=keep,
                preexec_fn=setup,
                start_new_session=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as process:
                os.close(write_fd)
                write_fd = None
                try:
                    stdout, stderr = process.communicate(timeout=5)
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
                frame = os.read(read_fd, 32)
                return process.returncode, stdout, stderr, frame
        finally:
            os.close(read_fd)
            if write_fd is not None:
                os.close(write_fd)

    def test_helper_reports_install_and_exec_failure_without_entering_target(self):
        marker = self.root / "must-not-exist"
        target = ["/bin/sh", "sh", "-c", 'printf unexpected > "$1"', "sh", str(marker)]
        cases = [
            ("(", target, errno.EPERM),
            ("(version 1)(allow default)(deny process-exec)", target, errno.EPERM),
            (
                "(version 1)(allow default)",
                [str(self.root / "missing-program"), "missing-program"],
                errno.ENOENT,
            ),
        ]
        for profile, argv, expected in cases:
            with self.subTest(profile=profile):
                code, stdout, stderr, frame = self.helper(profile, argv)
                self.assertEqual(code, 126, stderr)
                self.assertEqual(stdout, b"")
                self.assertEqual(frame, b"RE" + expected.to_bytes(4, sys.byteorder))
                self.assertFalse(marker.exists())

    def test_helper_confines_exact_file_read_and_closes_inherited_fd(self):
        fixture = self.root / 'sample " file'
        fixture.write_text("test-data")
        allowed = self.helper("(version 1)(allow default)", ["/bin/cat", "cat", str(fixture)])
        self.assertEqual((allowed[0], allowed[1], allowed[3]), (0, b"test-data", b"R"))
        profile = f"(version 1)(allow default)(deny file-read* (literal {json.dumps(str(fixture))}))"
        denied = self.helper(profile, ["/bin/cat", "cat", str(fixture)])
        self.assertNotEqual(denied[0], 0, denied[2])
        self.assertEqual(denied[1], b"")
        self.assertEqual(denied[3], b"R")

        with fixture.open("rb") as read_file:
            fd = fcntl.fcntl(read_file, fcntl.F_DUPFD_CLOEXEC, 10)
        try:
            closed = self.helper(
                "(version 1)(allow default)",
                ["/bin/cat", "cat", f"/dev/fd/{fd}"],
                inherited=(fd,),
            )
        finally:
            os.close(fd)
        self.assertNotEqual(closed[0], 0, closed[2])
        self.assertEqual(closed[1], b"")
        self.assertEqual(closed[3], b"R")
        self.assertEqual(fixture.read_text(), "test-data")

    def test_helper_passes_explicit_task_environment(self):
        status, stdout, stderr, frame = self.helper(
            "(version 1)(allow default)",
            ["/usr/bin/printenv", "printenv", "HYPERSHELL_TEST_VALUE"],
            environment={"HYPERSHELL_TEST_VALUE": "saved"},
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(stdout, b"saved\n")
        self.assertEqual(frame, b"R")

    def test_cli_argument_errors_use_shared_exit_code(self):
        for argv in [
            ["bogus"],
            ["run", "--bogus", "--", "/usr/bin/true"],
            ["run"],
            ["serve"],
            ["run", "--job-scratch", str(self.root), "--", "/usr/bin/true"],
        ]:
            with self.subTest(argv=argv):
                result = self.cli(*argv)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
