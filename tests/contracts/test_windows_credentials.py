"""Native MXC command jobs with a synthetic pipe resolver."""
from multiprocessing.connection import Listener
import os
from pathlib import Path
import secrets
import threading
import time
import unittest

from credential_cases import CredentialCases


@unittest.skipUnless(os.name == "nt", "Windows MXC only")
class CredentialJobs(CredentialCases, unittest.TestCase):
    @staticmethod
    def open_vault(root):
        endpoint = r"\\.\pipe\adv-" + secrets.token_hex(16)
        return endpoint, Listener(endpoint, family="AF_PIPE", authkey=None)

    @staticmethod
    def command():
        cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        return [str(cmd), "/d", "/c", "if defined API_TOKEN "
                "(echo %API_TOKEN%&echo %API_TOKEN% 1>&2&exit /b 17) else (exit /b 99)"]

    def test_unsupported_mxc_controls_never_consume_authorization(self):
        seen = self.respond(b'{"name":"API_TOKEN","value":"synthetic"}')
        for field, value in (("capability_drop", "ALL"), ("additional_deny", "fsync")):
            response = self.ask("job.run", **self.job, restrictions={field: [value]})
            self.assertEqual(response["code"], "credential_denied", field)
            self.assertEqual(len(seen), 0, field)

        source = (Path(__file__).resolve().parents[2] / "profiles/windows/tool-execution.toml")
        default = source.read_text("utf-8")
        # Keep each policy valid at registration so it reaches MXC admission.
        inherit = default.replace("clear_environment = true", "clear_environment = false")
        inherit = inherit.replace('inherit_environment = ["SystemRoot"]', "inherit_environment = []")
        for field, policy in (
            ("clear_environment", inherit),
            ("exec_paths", default.replace("[execution]", "[execution]\nexec_paths = []")),
            ("allow_child_processes", default.replace(
                "[execution]", "[execution]\nallow_child_processes = false")),
            ("process_model", default.replace(
                'process_model = "fresh"', 'process_model = "fork_cow"\n[execution.worker_pool]\n'
                'size = 1\nmax_jobs_per_worker = 1\nrecycle_after_job = true')),
        ):
            self.assertNotEqual(policy, default, field)
            registered = self.ask("policy.register", workspace=str(self.root), source=policy)
            self.assertEqual(registered["type"], "policy_ok", registered)
            job = dict(self.job, generation=registered["generation"])
            self.assertEqual(self.ask("job.run", **job)["code"], "credential_denied", field)
            self.assertEqual(len(seen), 0, field)

        started = self.ask("job.run", **self.job)
        self.assertEqual(started["type"], "job.started", started)
        self.assertEqual(len(seen), 1)
        self.assertEqual(self.wait(started["job_id"])["exit_code"], 17)

    def test_host_network_is_not_eligible_for_credentials(self):
        source = (Path(__file__).resolve().parents[2] / "profiles/windows/network-host.toml")
        policy = self.ask("policy.register", workspace=str(self.root), source=source.read_text("utf-8"))
        self.assertEqual(policy["type"], "policy_ok")
        job = dict(self.job, generation=policy["generation"])
        seen = self.respond(b"{}")
        self.assertEqual(self.ask("job.run", **job)["code"], "credential_denied")
        self.assertFalse(seen)
        self.assertEqual(self.ask("job.run", **self.job)["code"], "credential_denied")
        self.assertEqual(len(seen), 1)

    def test_timeout_releases_slot_while_old_server_stays_open(self):
        stalled = []

        def hold_connection():
            connection = self.server.accept()
            connection.recv_bytes(1024)
            stalled.append(connection)

        thread = threading.Thread(target=hold_connection, daemon=True)
        thread.start()
        try:
            start = time.monotonic()
            result = self.ask("job.run", **self.job)
            elapsed = time.monotonic() - start
            thread.join(timeout=1)
            self.assertEqual(len(stalled), 1)
            self.assertEqual(result["code"], "credential_denied")
            self.assertGreater(elapsed, 1.5)
            self.assertLess(elapsed, 3.5)
            # A different instance of the same pipe can serve the very next
            # lookup without closing the old server or restarting the CLI.
            seen = self.respond(b'{"name":"API_TOKEN","value":"synthetic"}')
            started = self.ask("job.run", **self.job)
            self.assertEqual(started["type"], "job.started", started)
            self.assertEqual(len(seen), 1)
            self.assertEqual(self.wait(started["job_id"])["exit_code"], 17)
        finally:
            for connection in stalled:
                connection.close()

    def test_mxc_invalid_cwd_does_not_consume_a_grant(self):
        seen = self.respond(b'{"name":"API_TOKEN","value":"synthetic"}')
        for name in ("bad.", "bad "):
            job = dict(self.job, cwd=str(self.root / name))
            # The compiler accepts the path. Only MXC rejects its spelling.
            ordinary = {k: v for k, v in job.items() if not k.startswith("credential_")}
            rejected = self.ask("job.run", **ordinary)
            self.assertEqual(rejected["code"], "policy_unsupported", rejected)
            self.assertIn("cwd requires a local Windows drive path", rejected["message"])
            self.assertEqual(self.ask("job.run", **job)["code"], "credential_denied")
            self.assertEqual(len(seen), 0)
        started = self.ask("job.run", **self.job)
        self.assertEqual(started["type"], "job.started", started)
        self.assertEqual(len(seen), 1)
        self.assertEqual(self.wait(started["job_id"])["exit_code"], 17)

    def test_byte_pipe_is_refused_before_sending_a_reference(self):
        import _winapi
        self.server.close()
        # PIPE_ACCESS_DUPLEX, byte type/read mode, synchronous server end.
        pipe = _winapi.CreateNamedPipe(self.endpoint, 3, 0, 1, 8192, 8192, 0, 0)
        self.addCleanup(_winapi.CloseHandle, pipe)
        received = []

        def serve():
            try:
                _winapi.ConnectNamedPipe(pipe)
                received.append(_winapi.ReadFile(pipe, 1024)[0])
            except BrokenPipeError:
                received.append(b"")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertEqual(self.ask("job.run", **self.job)["code"], "credential_denied")
        thread.join(timeout=3)
        self.assertEqual(received, [b""])


if __name__ == "__main__":
    unittest.main()
