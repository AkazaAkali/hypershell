"""Black-box credential tests. Set HYPERSHELL_TEST_RUNTIME to a native CLI."""

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))
from hypershell.result import Result


class CredentialCases:
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hs-grant-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        endpoint, self.server = self.open_vault(self.root)
        self.endpoint = endpoint
        self.addCleanup(self.server.close)
        self.value = secrets.token_hex(24)
        self.reference = "sk-tool-" + secrets.token_hex(16)
        self.proc = subprocess.Popen(
            [os.environ["HYPERSHELL_TEST_RUNTIME"], "serve", "--stdio",
             "--credential-endpoint", endpoint],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=self.root,
        )
        self.addCleanup(self.stop)
        self.assertIn("credential_ref.v1", self.ask("hello", proto=3)["features"])
        policy = self.ask("policy.register", workspace=str(self.root))
        self.assertEqual(policy["type"], "policy_ok")
        self.job = dict(instance_id=policy["instance_id"], generation=policy["generation"],
                        cwd=str(self.root), argv=self.command(), credential_ref=self.reference,
                        credential_env="API_TOKEN")

    def stop(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            self.proc.stdout.close()

    def ask(self, method, **fields):
        request = json.dumps(dict(id=1, type=method, **fields)).encode()
        self.proc.stdin.write(len(request).to_bytes(4, "big") + request)
        self.proc.stdin.flush()
        size = int.from_bytes(self.proc.stdout.read(4), "big")
        self.assertTrue(0 < size <= 8388608)
        body = self.proc.stdout.read(size)
        self.assertFalse(self.value.encode() in body or self.reference.encode() in body)
        return json.loads(body)

    def respond(self, data):
        received = []

        def send():
            with self.server.accept() as pipe:
                received.append(json.loads(pipe.recv_bytes(1024)))
                pipe.send_bytes(data)

        thread = threading.Thread(target=send, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        return received

    def test_local_rejections_never_consume_authorization(self):
        # The first frame at the provider must be the final, admissible
        # request. Include an unpinned variable and case-insensitive conflict.
        seen = self.respond(b"{}")
        for changes in (dict(argv=["terraform", "destroy", "--help"]),
                        dict(env={"API_TOKEN": "conflict"}),
                        dict(env={"api_token": "conflict"}),
                        dict(credential_env="PATH"), dict(timeout_ms=0),
                        dict(max_cpu_percent=101), dict(max_processes=0), dict(max_memory_bytes=0),
                        dict(max_memory_bytes=1),
                        dict(argv=[""]), dict(argv=["/bin/sh", "\0"])):
            with self.subTest(changes=changes):
                self.assertEqual(self.ask("job.run", **dict(self.job, **changes))["type"], "error")
                self.assertFalse(seen)
        job = dict(self.job, env={"gh_token": "conflict"})
        del job["credential_env"]
        self.assertEqual(self.ask("job.run", **job)["type"], "error")
        self.assertFalse(seen)
        self.assertEqual(self.ask("job.run", **self.job)["code"], "credential_denied")
        self.assertEqual([x["reference"] for x in seen], [self.reference])

    def test_credential_env_contract(self):
        grant = b'{"name":"API_TOKEN","value":"synthetic"}'
        seen = self.respond(grant)
        refused = self.ask("job.run", **self.job, env={"TOOL_MODE": "verbose"})
        self.assertEqual(refused["code"], "invalid_request")
        self.assertEqual(len(seen), 0)
        for env in ({}, None):
            with self.subTest(env=env):
                if env is None:
                    seen = self.respond(grant)
                started = self.ask("job.run", **self.job, env=env)
                self.assertEqual(started["type"], "job.started", started)
                self.assertEqual(len(seen), 1)
                self.assertEqual(self.wait(started["job_id"])["exit_code"], 17)

    def test_unconfigured_controller_ignores_inherited_endpoint(self):
        self.stop()
        self.proc = subprocess.Popen(
            [os.environ["HYPERSHELL_TEST_RUNTIME"], "serve", "--stdio"],
            env=dict(os.environ, ADV_VAULT_ENDPOINT=self.endpoint), cwd=self.root,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        )
        self.assertNotIn("credential_ref.v1", self.ask("hello", proto=3)["features"])
        policy = self.ask("policy.register", workspace=str(self.root))
        job = dict(self.job, instance_id=policy["instance_id"], generation=policy["generation"])
        self.assertEqual(self.ask("job.run", **job)["code"], "credential_denied")
        del job["credential_ref"], job["credential_env"]
        job["env"] = {"API_TOKEN": "ordinary"}
        self.assertEqual(self.wait(self.ask("job.run", **job)["job_id"])["exit_code"], 17)

    def test_invalid_endpoint_fails_before_hello(self):
        flag = "--credential-endpoint"
        invalid = [[], [""], ["relative"], [self.endpoint, flag, self.endpoint]]
        if os.name == "nt":
            invalid.extend([[r"\\remote\pipe\adv-" + "0" * 32], [r"\\.\pipe\adv-" + "g" * 32]])
        else:
            invalid.extend([["/"], ["/dir/../vault.sock"], ["/dir/./vault.sock"], ["/dir/"]])
        for args in invalid:
            with self.subTest(args=args):
                result = subprocess.run(
                    [os.environ["HYPERSHELL_TEST_RUNTIME"], "serve", "--stdio", flag, *args],
                    input=b"", capture_output=True, timeout=10, cwd=self.root,
                )
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(flag.encode(), result.stderr.splitlines()[0])
                self.assertNotIn(self.endpoint.encode(), result.stderr)

    def test_unavailable_endpoint_is_refused(self):
        self.server.close()
        self.assertEqual(self.ask("job.run", **self.job)["code"], "credential_denied")

    def test_grant_must_match_destination_and_size(self):
        for data in (b'{"name":"GH_TOKEN","value":"synthetic"}',
                     b'{"name":"API_TOKEN","value":"synthetic"}'.ljust(8193),
                     b'{"name":"API_TOKEN","value":"synthetic"}'.ljust(9000)):
            seen = self.respond(data)
            self.assertEqual(self.ask("job.run", **self.job)["code"], "credential_denied")
            self.assertEqual(len(seen), 1)

    def test_explicit_invalid_or_unsupported_requests_are_refused(self):
        for changes in (dict(credential_ref=None), dict(credential_ref=""),
                        dict(credential_ref="f" * 32), dict(credential_ref="sk-tool-" + "A" * 32),
                        dict(stream_output=True), dict(stdin="YQ==")):
            reply = self.ask("job.run", **dict(self.job, **changes))
            self.assertEqual(reply["type"], "error")
        self.job.pop("credential_ref")
        self.assertEqual(self.ask("job.run", **self.job)["type"], "error")

    def test_resolve_once_and_hide_both_streams(self):
        seen = []

        def grant():
            with self.server.accept() as connection:
                seen.append(json.loads(connection.recv_bytes(1024)))
                connection.send_bytes(json.dumps(dict(name="API_TOKEN", value=self.value)).encode())

        resolver = threading.Thread(target=grant, daemon=True)
        resolver.start()
        started = self.ask("job.run", **self.job)
        self.assertEqual(started["type"], "job.started", started)
        resolver.join(timeout=3)
        encoded = json.dumps([str(self.root), self.command()], ensure_ascii=False, separators=(",", ":"))
        self.assertEqual(seen, [dict(version=1, reference=self.reference,
                                     launch_sha256=hashlib.sha256(encoded.encode()).hexdigest())])
        job = started["job_id"]
        self.assertEqual(self.ask("job.output", job_id=job)["code"], "credential_denied")
        result = self.wait(job)
        self.assertEqual(result["exit_code"], 17)
        self.assertEqual(result["reason"], {"kind": "exited", "code": 17})
        self.assertIsNone(result["execution"])
        self.assertIsNone(result["enforcement"]["details"])
        self.assertEqual((result["stdout"], result["stderr"]), ("", ""))
        self.assertEqual(self.ask("job.output", job_id=job)["type"], "error")
        # No resolver is listening for a second request.
        ordinary = {k: v for k, v in self.job.items() if not k.startswith("credential_")}
        ordinary.update(env={"API_TOKEN": "ordinary"})
        result = self.wait(self.ask("job.run", **ordinary)["job_id"])
        self.assertEqual(result["exit_code"], 17)
        for key in ("stdout", "stderr"):
            self.assertEqual(base64.b64decode(result[key]).strip(), b"ordinary")

    def wait(self, job):
        for _ in range(20):
            reply = self.ask("job.wait", job_id=job, timeout_ms=1000)
            if reply["type"] == "job.done":
                parsed = Result.from_wire(reply)
                self.assertTrue(parsed.reaped)
                self.assertEqual(parsed.exit_code, reply["result"]["exit_code"])
                return reply["result"]
            self.assertEqual(reply["type"], "job.pending")
        self.fail("job did not terminate")
