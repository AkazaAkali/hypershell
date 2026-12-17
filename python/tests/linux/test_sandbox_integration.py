"""SDK acceptance tests with an actual proto=3 Runtime.

Set HYPERSHELL_TEST_RUNTIME to a verified test binary. Set
HYPERSHELL_REQUIRE_SDK_CGROUP=1 in the ordinary-user acceptance environment.
"""

from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import threading
import time

import pytest

from hypershell import Sandbox
from hypershell import client as client_module
from hypershell.client import Client
from hypershell.errors import HypershellError


REPO = Path(__file__).resolve().parents[3]
SYSTEM_PYTHON = "/usr/bin/python3"
OFFLINE_NETWORK = """
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true

[network.egress]
default = "deny"
allow = []

[network.tls]
mode = "passthrough"

[network.http]
rules = []
"""


@pytest.fixture
def sdk_environment(tmp_path, monkeypatch):
    configured = os.environ.get("HYPERSHELL_TEST_RUNTIME")
    runtime = Path(configured).resolve() if configured else client_module.runtime_path()
    if not runtime.is_file():
        message = f"missing real SDK test runtime at {runtime}"
        if configured or os.environ.get("HYPERSHELL_REQUIRE_SDK_CGROUP"):
            pytest.fail(message)
        pytest.skip(message)
    for name in ("config", "managed-tmp"):
        (tmp_path / name).mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("TMPDIR", str(tmp_path / "managed-tmp"))
    def open_client():
        return Client(binary=runtime if configured else None)

    if configured:
        monkeypatch.setattr("hypershell.sandbox.Client", open_client)

    services = []
    original_popen = subprocess.Popen

    def spawn(args, *positional, **kwargs):
        process = original_popen(args, *positional, **kwargs)
        if args == [str(runtime), "serve", "--stdio"]:
            services.append(process)
        return process

    monkeypatch.setattr(client_module.subprocess, "Popen", spawn)
    yield {"root": tmp_path, "client": open_client}

    leaked = []
    for process in services:
        if process.poll() is None:
            leaked.append(process.pid)
            process.terminate()
            process.wait(timeout=5)
    assert not leaked, f"SDK did not wait for owned Runtime processes: {leaked}"
    assert list((tmp_path / "managed-tmp").iterdir()) == [], "SDK leaked managed scratch"


@pytest.fixture
def unprivileged_execution(sdk_environment):
    required = bool(os.environ.get("HYPERSHELL_REQUIRE_SDK_CGROUP"))
    if os.geteuid() == 0:
        if required:
            pytest.fail("ordinary-user acceptance requires a non-root UID")
        pytest.skip("ordinary-user execution requires a non-root UID")
    if not os.access(SYSTEM_PYTHON, os.X_OK):
        if required:
            pytest.fail("system payload interpreter /usr/bin/python3 is unavailable")
        pytest.skip("system payload interpreter /usr/bin/python3 is unavailable")
    with sdk_environment["client"]() as client:
        probe = client.handshake["probe"]
    probe = probe.get("details", probe)
    if not all(probe.get(key) is True for key in (
        "namespace_ok", "nnp_ok", "seccomp_ok", "cgroup_writable",
    )):
        if required:
            pytest.fail(f"required Linux mechanisms are unavailable: {probe}")
        pytest.skip(f"required Linux mechanisms are unavailable: {probe}")
    return sdk_environment


def assert_reaped(result):
    assert result.reaped
    assert result.cleanup_completed
    assert result.instance_id
    assert result.generation > 0
    assert len(result.document_hash) == len(result.policy_hash) == 64
    assert isinstance(result.stdout, bytes)
    assert isinstance(result.stderr, bytes)
    assert result.elapsed >= 0
    assert result.state_history[-1] == "reaped"


def test_schema_errors_are_structured_and_happen_before_launch(sdk_environment):
    root = sdk_environment["root"]
    profile = root / "invalid.toml"
    profile.write_text('version = 1\n[metadata]\nname = "incomplete"\n')
    marker = root / "marker"
    with Sandbox.from_file(profile, workspace=root) as sandbox:
        with pytest.raises(HypershellError) as failure:
            sandbox.run(["/bin/touch", str(marker)])
    assert failure.value.code == "policy_invalid"
    assert failure.value.exit_code == 126
    paths = {issue["path"] for issue in failure.value.details["issues"]}
    assert {"metadata.owner", "runtime", "resources"} <= paths
    assert failure.value.details["document_hash"] is None
    assert not marker.exists()


def test_required_deferred_control_is_rejected_after_registration(sdk_environment):
    root = sdk_environment["root"]
    source = (REPO / "profiles/python-code.toml").read_text().replace(
        'required_controls = ["identity"', 'required_controls = ["workspace", "identity"'
    )
    marker = root / "marker"
    with sdk_environment["client"]() as client:
        policy = client.request("policy.register", source=source, workspace=str(root))
        assert len(policy["document_hash"]) == 64
        assert policy["policy_hash"] is None
        reference = {key: policy[key] for key in ("instance_id", "generation")}
        with pytest.raises(HypershellError) as failure:
            client.request("job.run", argv=["/bin/touch", str(marker)], **reference)
        assert failure.value.code == "policy_unsupported"
        assert failure.value.details["document_hash"] == policy["document_hash"]
        assert failure.value.details["policy_hash"] is None
        assert client.request("job.list")["jobs"] == []
        client.request("policy.forget", **reference)
    assert not marker.exists()


def test_registration_reference_is_instance_scoped(sdk_environment):
    with sdk_environment["client"]() as client:
        policy = client.request("policy.register", profile="python-code")
        with pytest.raises(HypershellError, match="unknown") as error:
            client.request("job.run", argv=["/bin/true"], instance_id="Previous-service",
                           generation=policy["generation"])
        assert error.value.code == "unknown_policy"


def test_exact_argv_binary_streams_and_nonzero_exit_are_results(unprivileged_execution):
    with Sandbox(workspace=unprivileged_execution["root"]) as sandbox:
        result = sandbox.run([
            SYSTEM_PYTHON, "-I", "-c",
            "import os,sys; assert sys.argv[1:] == ['a b', '$HOME', '']; "
            "os.write(1, bytes([255, 0, 128])); os.write(2, bytes([0, 254, 129])); sys.exit(7)",
            "a b", "$HOME", "",
        ])
    assert result.stdout == b"\xff\x00\x80"
    assert result.stderr == b"\x00\xfe\x81"
    assert result.reason == {"kind": "exited", "code": 7}
    assert_reaped(result)


def test_binary_output_before_exit_and_replay_after_wait(unprivileged_execution):
    root = unprivileged_execution["root"]
    # The child cannot finish until the SDK has actually delivered both fragments.
    code = r"""
import os, pathlib, time
os.write(1, b'\x00\xff')
os.write(2, b'\xfe')
while not pathlib.Path('release').exists():
    time.sleep(0.01)
os.write(1, b'-tail')
"""
    received = {"stdout": bytearray(), "stderr": bytearray()}
    with Sandbox(workspace=root) as sandbox:
        with sandbox.start([SYSTEM_PYTHON, "-I", "-c", code], timeout=5) as job:
            for chunk in job.iter_output(max_bytes=2):
                received[chunk.stream].extend(chunk.data)
                if received["stdout"] == b"\x00\xff" and received["stderr"] == b"\xfe":
                    (root / "release").touch()
            result = job.wait()
            assert result.ok and result.stdout == received["stdout"] == b"\x00\xff-tail"
            assert result.stderr == received["stderr"] == b"\xfe"
            replay = job.read_output(stdout_offset=0, stderr_offset=0)
            assert replay.eof and replay.stdout == result.stdout and replay.stderr == result.stderr
            assert_reaped(result)
        assert sandbox._client.request("job.list")["jobs"] == []


def test_stdin_bytes_are_delivered_to_the_payload(unprivileged_execution):
    with Sandbox(workspace=unprivileged_execution["root"]) as sandbox:
        result = sandbox.run(["/bin/cat"], stdin=b"sdk-piped-payload")
        empty = sandbox.run(["/bin/cat"])
    assert result.stdout == b"sdk-piped-payload"
    assert result.reason == {"kind": "exited", "code": 0}
    assert empty.stdout == b""
    assert_reaped(result)


def test_identity_environment_and_same_path_workspace_on_real_runtime(unprivileged_execution, monkeypatch):
    root = unprivileged_execution["root"]
    monkeypatch.setenv("HYPERSHELL_SDK_SECRET", "must-not-reach-payload")
    with Sandbox(workspace=root) as sandbox:
        result = sandbox.run([
            SYSTEM_PYTHON, "-I", "-c",
            "import os,sys; from pathlib import Path; "
            "assert sys.stdin.buffer.read() == b''; "
            "assert 'HYPERSHELL_SDK_SECRET' not in os.environ; "
            "assert 'TMP' not in os.environ and 'TEMP' not in os.environ; "
            "assert os.environ['TASK_ID'] == 'build'; "
            "assert str(Path.cwd()) == sys.argv[1]; "
            "Path('sdk-output').touch(); Path(os.environ['TMPDIR'], 'scratch').touch()",
            str(root),
        ], cwd="${WORKSPACE}", env={"TASK_ID": "build"})
    assert result.exit_code == 0, result.stderr
    assert_reaped(result)
    output = root / "sdk-output"
    assert output.stat().st_uid == os.geteuid()
    assert output.stat().st_mode & 0o777 == 0o600


def test_custom_and_inherited_hostname_on_real_runtime(unprivileged_execution):
    root = unprivileged_execution["root"]
    source = (REPO / "profiles/python-code.toml").read_text()
    host = socket.gethostname()
    hostname = "hypershell-test" if host != "hypershell-test" else "hypershell-other"
    custom = root / "custom-hostname.toml"
    custom.write_text(source.replace('hostname_scope = "private"',
                                     f'hostname_scope = "private"\nhostname = "{hostname}"'))
    inherited = root / "inherited-views.toml"
    inherited.write_text(source.replace('process_view = "private"', 'process_view = "inherit"')
                         .replace('ipc_scope = "private"', 'ipc_scope = "inherit"')
                         .replace('hostname_scope = "private"', 'hostname_scope = "inherit"'))
    for profile, expected in [(custom, hostname), (inherited, host)]:
        with Sandbox.from_file(profile, workspace=root) as sandbox:
            result = sandbox.run([SYSTEM_PYTHON, "-I", "-c",
                                  "import socket; print(socket.gethostname())"])
        assert result.exit_code == 0, result.stderr
        assert result.stdout.decode().strip() == expected
        assert_reaped(result)
        assert socket.gethostname() == host


def test_builtin_policy_inherits_host_network(unprivileged_execution):
    root = unprivileged_execution["root"]
    code = r"""
import socket
import sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2) as client:
    client.sendall(b"sandbox loopback\n")
"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)
        port = listener.getsockname()[1]
        with Sandbox(workspace=root) as sandbox:
            result = sandbox.run([SYSTEM_PYTHON, "-I", "-c", code, str(port)], timeout=4)
        assert result.exit_code == 0, result.stderr
        assert_reaped(result)
        connection, _ = listener.accept()
        with connection, connection.makefile("rb") as request:
            connection.settimeout(2)
            assert request.readline() == b"sandbox loopback\n"
    details = result.enforcement["details"]
    assert details["network_mode"] == "host"
    assert details["namespace_views"]["network"] is False


def test_network_section_drives_offline_policy(unprivileged_execution):
    root = unprivileged_execution["root"]
    source = (REPO / "profiles/python-code.toml").read_text() + OFFLINE_NETWORK
    offline = root / "offline.toml"
    offline.write_text(source.replace('required_controls = ["identity"',
                                      'required_controls = ["network", "identity"'))
    with Sandbox.from_file(offline, workspace=root) as sandbox:
        result = sandbox.run([SYSTEM_PYTHON, "-I", "-c", "import socket; socket.socket()"])
    assert result.exit_code == 1
    assert b"PermissionError" in result.stderr
    assert_reaped(result)
    details = result.enforcement["details"]
    assert details["network_mode"] == "none"
    assert details["namespace_views"]["network"] is True

    allowlist = root / "allowlist.toml"
    allowlist.write_text(source.replace('[network.egress]\ndefault = "deny"',
                                       '[network.egress]\ndefault = "allowlist"'))
    marker = root / "unsupported-network-ran"
    with Sandbox.from_file(allowlist, workspace=root) as sandbox:
        with pytest.raises(HypershellError) as failure:
            sandbox.run(["/bin/touch", str(marker)])
    assert failure.value.code == "policy_unsupported"
    assert "network" in str(failure.value)
    assert not marker.exists()


def test_timeout_and_output_budget_are_job_inputs(unprivileged_execution):
    with Sandbox(workspace=unprivileged_execution["root"]) as sandbox:
        timed_out = sandbox.run(["/bin/sleep", "30"], timeout=0.08)
        limited = sandbox.run(
            [SYSTEM_PYTHON, "-I", "-c", "import os; os.write(1, b'x' * 65536)"],
            max_output_bytes=128,
        )
    assert timed_out.timed_out and timed_out.exit_code == 124
    assert limited.reason["kind"] == "output_limit"
    assert len(limited.stdout) + len(limited.stderr) <= 128
    assert_reaped(timed_out)
    assert_reaped(limited)


def test_job_narrowing_cannot_grant_a_new_write_path(unprivileged_execution):
    root = unprivileged_execution["root"]
    marker = root / "marker"
    with Sandbox(workspace=root) as sandbox:
        with pytest.raises(HypershellError) as failure:
            sandbox.run(["/bin/touch", str(marker)], filesystem={"read_write": ["/usr"]})
    assert failure.value.exit_code == 126
    assert not marker.exists()


def test_each_run_releases_job_and_policy_while_keeping_document_hash(unprivileged_execution):
    root = unprivileged_execution["root"]
    with Sandbox(workspace=root) as sandbox:
        first = sandbox.run(["/bin/true"])
        second = sandbox.run(["/bin/true"])
        assert sandbox._client.request("job.list")["jobs"] == []
    assert first.instance_id == second.instance_id
    assert first.generation < second.generation
    assert first.document_hash == second.document_hash
    assert first.policy_hash != second.policy_hash, "each job has its own authorized temporary directory"
    assert_reaped(first)
    assert_reaped(second)


def test_close_cancels_inflight_job_and_waits_for_service(unprivileged_execution):
    root = unprivileged_execution["root"]
    ready = root / "ready"
    sandbox = Sandbox(workspace=root)
    outcomes = []

    def run():
        try:
            outcomes.append(sandbox.run([
                SYSTEM_PYTHON, "-I", "-c",
                "import time; from pathlib import Path; Path('ready').touch(); time.sleep(30)",
            ]))
        except HypershellError as error:
            outcomes.append(error)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:
        deadline = time.monotonic() + 5
        while not ready.exists() and worker.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready.exists(), outcomes
        sandbox.close()
        worker.join(timeout=5)
        assert not worker.is_alive()
        assert len(outcomes) == 1
    finally:
        sandbox.close()
        worker.join(timeout=5)
