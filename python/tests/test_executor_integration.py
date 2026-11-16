"""Public Executor against the real installed Runtime and delegated cgroups."""

import asyncio
import json
import os
from pathlib import Path
import time

import pytest

from hypershell import Executor
from hypershell.errors import HypershellError
from test_sandbox_integration import assert_reaped, sdk_environment


@pytest.fixture
def executor_environment(sdk_environment):
    if not sdk_environment["probe"]["cgroup_writable"]:
        pytest.skip("Executor requires real delegated per-job cgroups")
    profile = sdk_environment["profile"]
    source = profile.read_text()
    source = source.replace("readonly = [", f"readonly = [{json.dumps(str(sdk_environment['root']))}, ")
    profile.write_text(source)
    return sdk_environment


def test_default_executor_runs_code_with_abi3_enforcement(executor_environment):
    with Executor(workers=2) as executor:
        result = executor.run(code="print('executor-ok')")
        assert result.stdout == b"executor-ok\n" and result.stderr == b""
        assert result.ok
        assert result.cgroup_stats is not None
        if result.enforcement.get("landlock_enabled"):
            assert result.enforcement["observed_abi"] >= 3
            assert result.enforcement["enforced_abi"] == 3
        else:
            assert result.enforcement["enforced_abi"] == 0
        assert_reaped(result)


def test_executor_default_policy_requires_actual_cgroup_delegation(sdk_environment):
    with Executor() as executor:
        if sdk_environment["probe"]["cgroup_writable"]:
            assert executor.run(code="").ok
        else:
            with pytest.raises(HypershellError) as caught:
                executor.run(code="print('must-not-run')")
            assert caught.value.exit_code == 126
            assert "cgroup" in str(caught.value)


def test_run_path_reads_program_only_after_confinement(executor_environment):
    root = executor_environment["root"]
    program = root / "program.py"
    program.write_text("import os\nprint(__name__)\nprint(os.getcwd())\n")
    with Executor(profile=executor_environment["profile"]) as executor:
        result = executor.run(path=program.name)
        assert result.ok, result.stderr
        lines = result.stdout.decode().splitlines()
        assert lines[0] == "__main__"
        scratch = Path(lines[1])
        assert scratch.parent == root / "automatic"
        assert not scratch.exists(), "finished job retained its scratch"
        assert_reaped(result)


def test_call_transmits_kwargs_and_json_result_without_pickle(executor_environment):
    module = executor_environment["root"] / "executor_payload.py"
    module.write_text(
        "def combine(value, extra):\n"
        "    print('callee-output')\n"
        "    return {'value': value, 'extra': extra, 'unicode': '中文'}\n"
    )
    with Executor(profile=executor_environment["profile"]) as executor:
        result = executor.call("executor_payload:combine", {"value": [1, True, None], "extra": {"a": 2}})
        assert result.ok, result.stderr
        assert json.loads(result.stdout) == {"value": [1, True, None], "extra": {"a": 2}, "unicode": "中文"}
        assert result.stderr == b"callee-output\n"
        assert_reaped(result)


def test_call_can_use_stdlib_without_workspace_import_permissions(executor_environment):
    with Executor() as executor:
        result = executor.call("json:loads", {"s": '{"value":[1,true,null]}'})
        assert result.ok, result.stderr
        assert json.loads(result.stdout) == {"value": [1, True, None]}


def test_sequential_jobs_use_fresh_clones_and_private_state(executor_environment, monkeypatch):
    monkeypatch.setenv("HYPERSHELL_EXECUTOR_SECRET", "sdk-only-secret")
    with Executor(profile=executor_environment["profile"], workers=1) as executor:
        first = executor.run(code=(
            "import os,sys\n"
            "assert sys.stdin.buffer.read() == b''\n"
            "assert 'HYPERSHELL_EXECUTOR_SECRET' not in os.environ\n"
            "os.environ['CLONE_STATE'] = 'previous-job'\n"
            "globals()['state'] = 'previous-job'\n"
            "open('marker', 'w').write('previous-job')\n"
            "print(os.getpid())\n"
        ))
        second = executor.run(code=(
            "import os\n"
            "assert 'state' not in globals()\n"
            "assert 'CLONE_STATE' not in os.environ\n"
            "assert not os.path.exists('marker')\n"
            "print(os.getpid())\n"
        ))
        assert first.ok and second.ok, (first.stderr, second.stderr)
        assert int(first.stdout) == first.pid
        assert int(second.stdout) == second.pid
        assert first.pid != second.pid
        assert first.generation != second.generation
        assert first.profile_hash != second.profile_hash
        assert_reaped(first)
        assert_reaped(second)
        assert executor._client.request("job.list")["jobs"] == []


def test_submit_jobs_overlap_in_separate_clones(executor_environment):
    with Executor(profile=executor_environment["profile"], workers=2) as executor:
        code = "import time,json,os; start=time.monotonic(); time.sleep(0.3); print(json.dumps([os.getpid(),start,time.monotonic()]))"
        first = executor.submit(code=code)
        second = executor.submit(code=code)
        results = [first.result(timeout=10), second.result(timeout=10)]
        assert all(result.ok for result in results), [result.stderr for result in results]
        (pid1, start1, end1), (pid2, start2, end2) = [json.loads(result.stdout) for result in results]
        assert pid1 != pid2
        assert max(start1, start2) < min(end1, end2), "submit serialized complete jobs"
        assert all(result.cgroup_stats is not None for result in results)


def test_sdk_process_never_forks_a_python_template(executor_environment):
    child_file = Path(f"/proc/self/task/{os.getpid()}/children")
    before = set(child_file.read_text().split())
    with Executor(profile=executor_environment["profile"], workers=3) as executor:
        client = executor._client
        service_pid = client._process.pid
        children = set(child_file.read_text().split())
        assert children - before == {str(service_pid)}
        ready = client.request("pool.ensure", profile="python-code", workers=3)
        template = ready["template_pid"]
        assert f"PPid:\t{service_pid}\n" in Path(f"/proc/{template}/status").read_text()
        assert len(ready["spare_pids"]) == 3
        for pid in ready["spare_pids"]:
            assert f"PPid:\t{template}\n" in Path(f"/proc/{pid}/status").read_text()
        result = executor.run(code="print('fresh')")
        assert result.ok
        assert set(child_file.read_text().split()) - before == {str(service_pid)}
    assert set(child_file.read_text().split()) == before


def test_timeout_output_limit_and_python_exception_are_normal_results(executor_environment):
    with Executor(profile=executor_environment["profile"]) as executor:
        timeout = executor.run(code="import time; time.sleep(30)", timeout=0.05)
        assert timeout.exit_code == 124 and timeout.timed_out
        assert_reaped(timeout)
        failure = executor.run(code="raise ValueError('payload-failure')")
        assert failure.exit_code != 0
        assert b"ValueError: payload-failure" in failure.stderr
        assert_reaped(failure)
        output = executor.run(code="import os; os.write(1,b'x'*2000000)")
        assert output.reason["kind"] == "output_limit"
        assert len(output.stdout) + len(output.stderr) <= output.max_output_bytes
        assert_reaped(output)


def test_runtime_installs_policy_before_user_code(executor_environment):
    code = (
        "import errno,os,socket\n"
        "for family in (socket.AF_INET,socket.AF_UNIX):\n"
        " try: socket.socket(family,socket.SOCK_STREAM)\n"
        " except OSError as error: assert error.errno in (errno.EACCES,errno.EPERM)\n"
        " else: raise AssertionError('network allowed')\n"
        # The mount namespace exposes only granted paths, so an ungranted host
        # file is absent (ENOENT); a granted-but-protected one is still EACCES.
        "try: open('/etc/shadow').read()\n"
        "except (PermissionError, FileNotFoundError): pass\n"
        "else: raise AssertionError('protected file readable')\n"
        "print('isolated')\n"
    )
    with Executor(profile=executor_environment["profile"]) as executor:
        result = executor.run(code=code)
        assert result.ok, result.stderr
        assert result.stdout == b"isolated\n"
        if result.enforcement.get("landlock_enabled"):
            assert result.enforcement["observed_abi"] >= 3
            assert result.enforcement["enforced_abi"] == 3
        else:
            assert result.enforcement["enforced_abi"] == 0
        assert result.enforcement["resource_limits_enforced"] is True
        assert_reaped(result)


def test_close_cancels_running_job_and_reaps_its_descendants(executor_environment):
    executor = Executor(profile=executor_environment["profile"], workers=1)
    executor.__enter__()
    future = executor.submit(code=(
        "import os,time\n"
        "child=os.fork()\n"
        "if child==0: time.sleep(30); os._exit(0)\n"
        "open('ready','w').write(str(os.getpid())+'\\n'+str(child)+'\\n')\n"
        "time.sleep(30)\n"
    ))
    pids = None
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            candidates = list((executor_environment["root"] / "automatic").glob("*/ready"))
            if candidates:
                lines = candidates[0].read_text().splitlines()
                if len(lines) == 2:
                    pids = [int(value) for value in lines]
                    break
            if future.done():
                pytest.fail(f"job ended before ready: {future.result()}")
            time.sleep(0.01)
        assert pids is not None
        started = time.monotonic()
        executor.close()
        assert time.monotonic() - started < 5
        assert future.done()
        assert isinstance(future.exception(), HypershellError)
        for pid in pids:
            assert not Path(f"/proc/{pid}").exists(), f"Executor leaked {pid}"
    finally:
        executor.close()


def test_async_run_uses_owned_runtime_and_standard_result(executor_environment):
    with Executor(profile=executor_environment["profile"]) as executor:
        result = asyncio.run(executor.run_async(code="print('async-ok')"))
        assert result.ok and result.stdout == b"async-ok\n"
        assert_reaped(result)


def test_clone_memory_limit_reports_actual_oom_and_cleanup(executor_environment):
    with Executor(profile=executor_environment["profile"], workers=1) as executor:
        result = executor.run(code="data = bytearray(192 * 1024 * 1024)", timeout=3)
        assert result.reason["kind"] == "oom", (result.reason, result.stderr)
        assert result.exit_code == 137
        assert result.cgroup_stats["memory_oom_kill"] > 0
        assert_reaped(result)


def test_clone_pids_limit_bounds_fork_pressure(executor_environment):
    code = (
        "import errno,os,time\n"
        "hit = False\n"
        "for _ in range(24):\n"
        " try: pid = os.fork()\n"
        " except OSError as error:\n"
        "  assert error.errno == errno.EAGAIN\n"
        "  hit = True; break\n"
        " if pid == 0: time.sleep(30); os._exit(0)\n"
        "assert hit, 'pids.max was not enforced'\n"
        "print('pids-bounded')\n"
    )
    with Executor(profile=executor_environment["profile"], workers=1) as executor:
        result = executor.run(code=code, timeout=3)
        assert result.ok, (result.reason, result.stderr)
        assert result.stdout == b"pids-bounded\n"
        assert result.cgroup_stats["pids_max"] > 0
        assert_reaped(result)
