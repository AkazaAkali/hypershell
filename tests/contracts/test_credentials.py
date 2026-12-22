"""Linux command jobs with a synthetic Unix socket resolver."""
from multiprocessing.connection import Listener
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

from credential_cases import CredentialCases


@unittest.skipUnless(sys.platform == "linux", "Linux only")
class CredentialJobs(CredentialCases, unittest.TestCase):
    def open_vault(self, root):
        # Host-only directory, outside the workspace and every job grant.
        private = tempfile.TemporaryDirectory(prefix="hs-vault-")
        self.addCleanup(private.cleanup)
        endpoint = str(Path(private.name).resolve() / "resolve.sock")
        server = Listener(endpoint, family="AF_UNIX", authkey=None)
        os.chmod(endpoint, 0o600)
        return endpoint, server

    @staticmethod
    def command():
        return ["/bin/sh", "-c", 'test -n "$API_TOKEN" || exit 99; '
                'printf %s "$API_TOKEN"; printf %s "$API_TOKEN" >&2; exit 17']

    def assert_granted(self, job, seen):
        started = self.ask("job.run", **job)
        self.assertEqual(started["type"], "job.started", started)
        self.assertEqual(len(seen), 1)
        self.assertEqual(self.wait(started["job_id"])["exit_code"], 17)

    def test_ordinary_job_cannot_connect_to_host_only_endpoint(self):
        # Give the ordinary job the exact path. Isolation must not depend
        # on keeping the address secret. The probe sends no request.
        probe = """import errno, socket, sys
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(1)
    status = client.connect_ex(sys.argv[1])
    sys.exit(0 if status in (errno.ENOENT, errno.EACCES, errno.EPERM) else 1)
"""
        ordinary = {k: v for k, v in self.job.items() if not k.startswith("credential_")}
        ordinary["argv"] = ["/usr/bin/python3", "-I", "-S", "-c", probe, self.endpoint]
        started = self.ask("job.run", **ordinary)
        self.assertEqual(started["type"], "job.started", started)
        self.assertEqual(self.wait(started["job_id"])["exit_code"], 0)
        seen = self.respond(b'{"name":"API_TOKEN","value":"synthetic"}')
        self.assert_granted(self.job, seen)

    def test_invalid_task_path_does_not_consume_a_grant(self):
        source = (Path(__file__).resolve().parents[2] / "profiles/default.toml").read_text("utf-8")
        seen = self.respond(b'{"name":"API_TOKEN","value":"synthetic"}')
        for line in ("", 'PATH = ""', 'PATH = "/bin:relative"'):
            policy = source.replace('PATH = "/usr/local/bin:/usr/bin:/bin"', line)
            self.assertNotEqual(policy, source)
            registered = self.ask("policy.register", workspace=str(self.root), source=policy)
            self.assertEqual(registered["type"], "policy_ok", registered)
            job = dict(self.job, generation=registered["generation"], argv=["sh", "-c", "exit 17"])
            self.assertEqual(self.ask("job.run", **job)["code"], "credential_denied", line)
            self.assertEqual(len(seen), 0)
        # An absolute executable is valid even when PATH is unusable.
        self.assert_granted(dict(self.job, generation=registered["generation"]), seen)
        self.assert_granted(dict(self.job, argv=["sh", "-c", "exit 17"]),
                            self.respond(b'{"name":"API_TOKEN","value":"synthetic"}'))

    def test_wall_time_is_checked_before_resolution(self):
        source = (Path(__file__).resolve().parents[2] / "profiles/default.toml").read_text("utf-8")
        limited = source.replace('wall_time = "5m"', 'wall_time = "1s"')
        self.assertNotEqual(limited, source)
        policy = self.ask("policy.register", workspace=str(self.root), source=limited)
        self.assertEqual(policy["type"], "policy_ok")
        job = dict(self.job, generation=policy["generation"])
        grant = b'{"name":"API_TOKEN","value":"synthetic"}'
        seen = self.respond(grant)
        self.assertEqual(self.ask("job.run", **job, timeout_ms=1001)["code"], "credential_denied")
        self.assertEqual(len(seen), 0)
        # The same listener must still be available at the inclusive boundary.
        self.assert_granted(dict(job, timeout_ms=1000), seen)
        self.assert_granted(dict(job, timeout_ms=999), self.respond(grant))
        self.assert_granted(job, self.respond(grant))

    def test_external_unlimited_wall_time_accepts_optional_timeout(self):
        source = (Path(__file__).resolve().parents[2] / "profiles/default.toml").read_text("utf-8")
        source = (source[:source.index("[resources]")] +
                  '[resources]\nmode="external"\nwall_time="unlimited"\nstdout_max="1MiB"\nstderr_max="1MiB"\n' +
                  source[source.index("[execution]"):])
        legacy = source.replace('wall_time="unlimited"', 'wall_time="0s"')
        rejected = self.ask("policy.register", workspace=str(self.root), source=legacy)
        self.assertEqual(rejected["code"], "policy_invalid")
        policy = self.ask("policy.register", workspace=str(self.root), source=source)
        self.assertEqual(policy["type"], "policy_ok")
        job = dict(self.job, generation=policy["generation"])
        grant = b'{"name":"API_TOKEN","value":"synthetic"}'
        self.assert_granted(job, self.respond(grant))
        self.assert_granted(dict(job, timeout_ms=1001), self.respond(grant))

    def test_rejects_accessible_socket_and_symlinks(self):
        path = Path(self.endpoint)
        os.chmod(path, 0o660)
        self.assertEqual(self.ask("job.run", **self.job)["code"], "credential_denied")
        os.chmod(path, 0o600)
        path.rename(path.with_name("other.sock"))
        path.symlink_to("other.sock")
        self.assertEqual(self.ask("job.run", **self.job)["code"], "credential_denied")

    def test_slow_trickle_has_one_deadline(self):
        import socket
        seen = []

        def trickle():
            with self.server.accept() as pipe:
                seen.append(pipe.recv_bytes(1024))
                payload = b'{"name":"API_TOKEN","value":"synthetic"}'
                with socket.fromfd(pipe.fileno(), socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                    try:
                        for part in (len(payload).to_bytes(4, "big"), payload[:10], payload[10:]):
                            time.sleep(0.9)
                            stream.sendall(part)
                    except BrokenPipeError:
                        pass

        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 4)
        start = time.monotonic()
        result = self.ask("job.run", **self.job)
        self.assertEqual(len(seen), 1)
        self.assertEqual(result["code"], "credential_denied")
        self.assertLess(time.monotonic() - start, 2.65)

    def test_exit_124_is_distinct_from_timeout(self):
        for script, reason in (("exit 124", "exited"), ("while :; do :; done", "timeout")):
            seen = self.respond(b'{"name":"API_TOKEN","value":"synthetic"}')
            job = dict(self.job, argv=["/bin/sh", "-c", script], timeout_ms=300)
            result = self.wait(self.ask("job.run", **job)["job_id"])
            self.assertEqual(len(seen), 1)
            self.assertEqual(result["exit_code"], 124)
            self.assertEqual(result["reason"]["kind"], reason)


if __name__ == "__main__":
    unittest.main()
