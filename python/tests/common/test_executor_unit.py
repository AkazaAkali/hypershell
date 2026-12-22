"""Executor input and submission behavior without starting a service."""

import asyncio
import base64
from pathlib import Path

import pytest

from hypershell import Executor, HypershellError, Sandbox


@pytest.mark.parametrize("workers", [0, 33, False, 1.5, "2"])
def test_worker_count_type_and_range(workers):
    with pytest.raises((TypeError, ValueError)):
        Executor(workers=workers)


@pytest.fixture
def recorded_jobs(monkeypatch):
    def capture(self, fields, *, on_output=None, cancelled=None):
        assert on_output is None
        return fields

    monkeypatch.setattr(Sandbox, "_run_job", capture)


def test_exactly_one_worker_payload_is_required(recorded_jobs):
    executor = Executor()
    with pytest.raises(ValueError, match="exactly one"):
        executor.run()
    with pytest.raises(ValueError, match="exactly one"):
        executor.run(code="", path="/tmp/f.py")
    with pytest.raises(ValueError, match="qualified_name"):
        executor.call("bad:call:syntax", {})
    with pytest.raises(ValueError, match="finite"):
        executor.call("json:dumps", {"value": float("inf")})
    with pytest.raises(ValueError, match="NUL"):
        executor.run(code="print('bad\0')")
    assert executor.run(code="") == {"code": ""}
    executor.close()


def test_worker_fields_are_serialized_by_the_shared_sdk_rules(recorded_jobs, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    executor = Executor(workspace=tmp_path)
    result = executor.run(
        path=Path("payload.py"),
        cwd="${WORKSPACE}",
        env={"LABEL": "中文"},
        stdin=b"\xff\0\x01",
        timeout=0.002,
        max_output_bytes=128,
        additional_deny=["getpriority"],
    )
    assert result["path"] == str(tmp_path / "payload.py")
    assert result["cwd"] == "${WORKSPACE}"
    assert result["env"] == {"LABEL": "中文"}
    assert base64.b64decode(result["stdin"]) == b"\xff\0\x01"
    assert result["timeout_ms"] == 2
    assert result["max_output_bytes"] == 128
    assert result["restrictions"] == {"additional_deny": ["getpriority"]}
    executor.close()


def test_submit_copies_json_args_before_dispatch_and_async_uses_same_validation(recorded_jobs):
    executor = Executor(workers=2)
    original = {"values": [1]}
    future = executor.submit(fn="fixture:read", args=original)
    original["values"].append(2)
    assert future.result(timeout=2) == {"call": "fixture:read", "args": {"values": [1]}}
    assert asyncio.run(executor.run_async(code="pass")) == {"code": "pass"}
    executor.close()
    with pytest.raises(HypershellError, match="closed"):
        executor.submit(code="pass")


def test_sessions_remain_deferred_without_starting_a_service(monkeypatch):
    def no_process(*args, **kwargs):
        pytest.fail("session must not start a service")

    monkeypatch.setattr("hypershell.client.subprocess.Popen", no_process)
    executor = Executor()
    with pytest.raises(HypershellError) as failure:
        executor.session()
    assert failure.value.code == "policy_unsupported"
    assert failure.value.exit_code == 126
    executor.close()
    executor.close()


def test_executor_resource_limits(recorded_jobs):
    executor = Executor()
    try:
        for key in ("max_memory_bytes", "max_cpu_percent", "max_processes"):
            for value, error in [(True, TypeError), (1.0, TypeError), (0, ValueError)]:
                with pytest.raises(error):
                    executor.run(code="pass", **{key: value})
        limits = dict(max_memory_bytes=4096, max_cpu_percent=10, max_processes=4)
        assert executor.run(code="pass", **limits) == {"code": "pass", **limits}
    finally:
        executor.close()
