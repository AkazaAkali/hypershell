"""Executor against the native protocol v3 service and delegated Linux cgroups."""

import json
import os
from pathlib import Path

import pytest

from hypershell import Executor, HypershellError
from test_sandbox_integration import assert_reaped, sdk_environment, unprivileged_execution


def test_worker_applies_environment_stdin_identity_and_filesystem(unprivileged_execution, monkeypatch):
    root = unprivileged_execution["root"]
    monkeypatch.setenv("HYPERSHELL_WORKER_CONTROLLER_ONLY", "not-in-job")
    code = """
import ctypes, fcntl, json, os, pathlib, sys
assert sys.stdin.buffer.read() == b'\\xff\\x00\\x01'
assert os.environ['TASK_ID'] == 'worker'
assert os.environ['LD_PRELOAD'] == '/not-a-library-for-worker-init'
assert 'HYPERSHELL_WORKER_CONTROLLER_ONLY' not in os.environ
assert 'TMP' not in os.environ and 'TEMP' not in os.environ
libc = ctypes.CDLL(None)
assert libc.prctl(39, 0, 0, 0, 0) == 1  # PR_GET_NO_NEW_PRIVS
assert libc.prctl(23, 0, 0, 0, 0) == 0  # PR_CAPBSET_READ(CAP_CHOWN)
for fd in range(3, 128):
    try:
        fcntl.fcntl(fd, fcntl.F_GETFD)
    except OSError as error:
        assert error.errno == 9
    else:
        raise AssertionError(f'unexpected Worker descriptor {fd}')
pathlib.Path('worker-output').touch()
pathlib.Path(os.environ['TMPDIR'], 'worker-temp').touch()
print(json.dumps({
    'cwd': os.getcwd(), 'uid': os.getresuid(), 'gid': os.getresgid(),
    'pid': os.getpid(), 'parent_pid': os.getppid(), 'tmp': os.environ['TMPDIR'],
}))
"""
    with Executor(workspace=root) as executor:
        result = executor.run(
            code=code,
            env={"TASK_ID": "worker", "LD_PRELOAD": "/not-a-library-for-worker-init"},
            stdin=b"\xff\x00\x01",
        )
    assert result.ok, result.stderr
    assert result.stderr == b""
    assert_reaped(result)
    got = json.loads(result.stdout)
    assert got["cwd"] == str(root)
    assert got["uid"] == [os.getuid()] * 3
    assert got["gid"] == [os.getgid()] * 3
    assert got["pid"] != result.pid and got["parent_pid"] == 1
    assert not Path(got["tmp"]).exists()
    assert (root / "worker-output").stat().st_uid == os.getuid()
    assert (root / "worker-output").stat().st_mode & 0o777 == 0o600


def test_script_loading_and_call_loading_happen_inside_the_worker(unprivileged_execution):
    root = unprivileged_execution["root"]
    workspace = root / "workspace"
    workspace.mkdir()
    script = workspace / "script.py"
    script.write_text("from pathlib import Path\nPath('script-marker').touch()\nprint(__name__)\n")
    module = workspace / "worker_test_module.py"
    module.write_text(
        "import os\nfrom pathlib import Path\n"
        "Path('module-marker').write_text(os.environ['TASK_ID'])\n"
        "def combine(items):\n    print('callee output')\n    return {'items': items}\n"
    )
    ungranted_script = root / "host-only.py"
    ungranted_script.write_text("from pathlib import Path\nPath('host-only-marker').touch()\n")
    with Executor(workspace=workspace) as executor:
        script_result = executor.run(path=script)
        call_result = executor.call(
            "worker_test_module:combine",
            {"items": [1, True, None, "文本"]},
            env={"TASK_ID": "loaded inside Worker"},
        )
        denied = executor.run(path=ungranted_script, timeout=1)
    assert script_result.ok and script_result.stdout == b"__main__\n"
    assert call_result.ok and json.loads(call_result.stdout) == {"items": [1, True, None, "文本"]}
    assert call_result.stderr == b"callee output\n"
    assert (workspace / "script-marker").is_file()
    assert (workspace / "module-marker").read_text() == "loaded inside Worker"
    assert not (workspace / "host-only-marker").exists()
    assert not denied.execution_ok and b"FileNotFoundError" in denied.stderr
    for result in (script_result, call_result, denied):
        assert_reaped(result)


def test_independent_workers_do_not_inherit_previous_task_state(unprivileged_execution):
    root = unprivileged_execution["root"]
    with Executor(workspace=root) as executor:
        first = executor.submit(code=(
            "import os, pathlib; "
            "os.environ['PREVIOUS_JOB'] = 'old'; "
            "pathlib.Path(os.environ['TMPDIR'], 'marker').touch(); "
            "print(1)"
        ))
        second = executor.submit(code=(
            "import os, pathlib; "
            "assert 'PREVIOUS_JOB' not in os.environ; "
            "assert not pathlib.Path(os.environ['TMPDIR'], 'marker').exists(); "
            "print(2)"
        ))
        original, next_job = (future.result(timeout=10) for future in (first, second))
    assert original.ok and next_job.ok, (original.stderr, next_job.stderr)
    assert (original.stdout, next_job.stdout) == (b"1\n", b"2\n")
    assert original.pid != next_job.pid
    assert original.generation != next_job.generation
    assert original.document_hash == next_job.document_hash
    assert_reaped(original)
    assert_reaped(next_job)


def test_per_task_syscall_restriction_and_large_code_packet(unprivileged_execution):
    root = unprivileged_execution["root"]
    code = """
import errno, os
try:
    os.getpriority(os.PRIO_PROCESS, 0)
except OSError as error:
    assert error.errno == errno.EPERM
    print('denied')
else:
    print('allowed')
"""
    with Executor(workspace=root) as executor:
        allowed = executor.run(code=code)
        denied = executor.run(code=code + "#" + "x" * (256 * 1024),
                              additional_deny=["getpriority"])
    assert allowed.ok and allowed.stdout == b"allowed\n"
    assert denied.ok and denied.stdout == b"denied\n"
    assert allowed.policy_hash != denied.policy_hash
    assert_reaped(allowed)
    assert_reaped(denied)


def test_timeout_and_output_budget_clean_up_one_use_workers(unprivileged_execution):
    with Executor(workspace=unprivileged_execution["root"]) as executor:
        timed_out = executor.run(code="import time; time.sleep(30)", timeout=0.2)
        limited = executor.run(code="print('x' * 65536)", max_output_bytes=64)
    assert timed_out.timed_out and timed_out.exit_code == 124
    assert limited.reason["kind"] == "output_limit"
    assert len(limited.stdout) + len(limited.stderr) == 64
    assert_reaped(timed_out)
    assert_reaped(limited)


def test_streamed_workers_keep_independent_output_budgets(unprivileged_execution):
    streams = [bytearray(), bytearray()]
    with Executor(workspace=unprivileged_execution["root"], workers=2) as executor:
        jobs = [
            executor.submit(code=f"print({char!r} * 65536)", max_output_bytes=64,
                            on_output=lambda stream, data, output=output: output.extend(data))
            for char, output in zip(("a", "b"), streams)
        ]
        for job, output, char in zip(jobs, streams, (b"a", b"b")):
            result = job.result(timeout=10)
            assert result.reason["kind"] == "output_limit"
            assert output == result.stdout == char * 64
            assert_reaped(result)


def test_startup_denial_never_runs_worker_user_code(unprivileged_execution):
    root = unprivileged_execution["root"]
    with Executor(workspace=root) as executor:
        result = executor.run(
            code="from pathlib import Path; Path('unexpected-worker-execution').touch()",
            additional_deny=["execveat"],
        )
    assert result.exit_code == 126
    assert result.reason["kind"] == "setup_failed"
    assert result.reason["stage"] == "Exec"
    assert not (root / "unexpected-worker-execution").exists()
    assert_reaped(result)


def test_invalid_worker_requests_fail_without_preparing_a_job(unprivileged_execution):
    root = unprivileged_execution["root"]
    with unprivileged_execution["client"]() as client:
        registered = client.request("policy.register", profile="python-code", workspace=str(root))
        reference = {key: registered[key] for key in ("instance_id", "generation")}
        for fields in ({"path": "relative.py"}, {"call": "module:invalid!function"}):
            with pytest.raises(HypershellError) as failure:
                client.request("job.run", **reference, **fields)
            assert failure.value.exit_code == 126
            assert failure.value.details["policy_hash"] is None
        assert client.request("job.list")["jobs"] == []
        client.request("policy.forget", **reference)


@pytest.mark.parametrize("request_type", ["pool.ensure", "pool.drop"])
def test_native_service_rejects_deferred_pool_requests(sdk_environment, request_type):
    with sdk_environment["client"]() as client:
        with pytest.raises(HypershellError) as failure:
            client.request(request_type, profile="python-code")
        assert failure.value.code == "policy_unsupported"
