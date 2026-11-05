"""Pool SDK lifecycle, independent job identity, and JSON-only submissions."""

import asyncio
from concurrent.futures import Future
import copy
import math
import threading

import pytest

from hypershell import Executor, HypershellError
from hypershell import executor as executor_module
from hypershell.errors import CleanupError, ProtocolError
from test_sandbox_unit import HASH, wire_result


class FakeClient:
    instances = []
    pool_changes = {}

    def __init__(self):
        self.handshake = {"features": ["zygote", "pool.ensure", "pool.drop"]}
        self.calls = []
        self.closed = False
        self.close_count = 0
        self.generation = 0
        self.jobs = {}
        self.policies = set()
        self.max_active = 0
        self.wait_for_jobs = 0
        self.hold = False
        self.started = threading.Event()
        self.lock = threading.Lock()
        self.done_changes = {}
        self.failure = None
        self.response_changes = {}
        self.close_error = None
        type(self).instances.append(self)

    def request(self, kind, **fields):
        with self.lock:
            if self.closed:
                raise HypershellError("closed", code="client_closed")
            self.calls.append((kind, copy.deepcopy(fields)))
            if self.failure is not None and self.failure[0] == kind:
                raise self.failure[1]
            if kind == "pool.ensure":
                result = {"type": "pool.ready", "profile": fields["profile"],
                          "workers": fields["workers"], "template_pid": 100,
                          "spare_pids": list(range(101, 101 + fields["workers"]))}
                result.update(self.pool_changes)
            elif kind == "policy.register":
                self.generation += 1
                self.policies.add(self.generation)
                result = {"type": "policy_ok", "generation": self.generation,
                          "profile_hash": HASH}
            elif kind == "job.run":
                job_id = str(fields["generation"])
                self.jobs[job_id] = fields["generation"]
                self.max_active = max(self.max_active, len(self.jobs))
                self.started.set()
                result = {"type": "job.started", "job_id": job_id,
                          "generation": fields["generation"], "profile_hash": HASH}
            elif kind == "job.wait":
                if self.hold or self.max_active < self.wait_for_jobs:
                    result = {"type": "job.pending", "job_id": fields["job_id"], "state": "running"}
                else:
                    generation = self.jobs[fields["job_id"]]
                    done = wire_result(generation=generation, id=generation,
                                       **self.done_changes)
                    result = {"type": "job.done", "job_id": fields["job_id"], "result": done}
            elif kind == "job.forget":
                del self.jobs[fields["job_id"]]
                result = {"type": "job.forgotten", "job_id": fields["job_id"]}
            elif kind == "policy.forget":
                assert fields["generation"] not in self.jobs.values()
                self.policies.remove(fields["generation"])
                result = {"type": "policy.forgotten", "generation": fields["generation"]}
            else:
                raise AssertionError(kind)
            result.update(self.response_changes.get(kind, {}))
            return result

    def close(self):
        with self.lock:
            self.closed = True
            self.close_count += 1
            self.jobs.clear()
            self.policies.clear()
        if self.close_error:
            raise self.close_error


@pytest.fixture(autouse=True)
def fake_service(monkeypatch):
    FakeClient.instances.clear()
    FakeClient.pool_changes = {}
    monkeypatch.setattr(executor_module, "Client", FakeClient)
    yield
    for client in FakeClient.instances:
        assert client.closed, "tests must close their owned Runtime"


def test_lazy_construct_close_and_pool_context():
    executor = Executor()
    assert not FakeClient.instances
    executor.close()
    executor.close()
    with pytest.raises(HypershellError, match="closed"):
        executor.run(code="pass")
    with Executor(workers=3) as executor:
        client = FakeClient.instances[0]
        assert client.calls == [("pool.ensure", {"profile": "python-code", "workers": 3})]
    assert client.closed


@pytest.mark.parametrize("workers", [0, 33, True, 2.5, "2"])
def test_invalid_worker_bounds_do_not_create_service(workers):
    with pytest.raises((ValueError, TypeError)):
        Executor(workers=workers)
    assert not FakeClient.instances


@pytest.mark.parametrize("profile", ["", "bad\0name", 3, b"default", "\ud800"])
def test_invalid_profile_does_not_create_service(profile):
    with pytest.raises((ValueError, TypeError)):
        Executor(profile=profile)
    assert not FakeClient.instances


def test_run_preserves_policy_identity_and_releases_each_job():
    with Executor(profile="default") as executor:
        for number in range(1, 131):
            result = executor.run(code="print('a b; $HOME')", timeout=0.0011)
            assert result.generation == number
        client = FakeClient.instances[0]
        assert not client.jobs and not client.policies
        assert sum(kind == "pool.ensure" for kind, _ in client.calls) == 1
        run = next(fields for kind, fields in client.calls if kind == "job.run")
        assert run == {"generation": 1, "pool": "default", "code": "print('a b; $HOME')", "timeout_ms": 2}


def test_path_is_absolute_without_sdk_reading_the_program(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    profile = tmp_path / "custom.toml"
    source = 'schema=1\nname="custom"\n'
    profile.write_text(source)
    with Executor(profile=profile) as executor:
        executor.run(path="not-readable-yet.py")
        calls = FakeClient.instances[0].calls
    assert calls[0] == ("pool.ensure", {"profile": "python-code", "workers": 2})
    assert calls[1] == ("policy.register", {"source": source})
    assert calls[2][1]["path"] == str(tmp_path / "not-readable-yet.py")


def test_call_uses_module_reference_and_json_kwargs():
    arguments = {"value": [None, True, 3, 1.5, "中文"], "nested": {"x": 1}}
    with Executor() as executor:
        executor.call("my_module:Class.method", arguments)
        run = next(fields for kind, fields in FakeClient.instances[0].calls if kind == "job.run")
    assert run["call"] == "my_module:Class.method"
    assert run["args"] == arguments
    assert "code" not in run and "path" not in run


@pytest.mark.parametrize("fields", [{}, {"code": "pass", "path": "x.py"},
                                   {"code": b"pass"}, {"code": "\0"},
                                   {"code": "\ud800"}, {"path": ""},
                                   {"fn": "missing_colon", "args": {}},
                                   {"fn": "m:f:extra", "args": {}},
                                   {"fn": "m:bad-name", "args": {}},
                                   {"fn": "m:中文", "args": {}},
                                   {"fn": lambda: None, "args": {}},
                                   {"code": "pass", "args": {}}])
def test_invalid_payload_is_rejected_before_starting_runtime(fields):
    executor = Executor()
    with pytest.raises((ValueError, TypeError)):
        executor.submit(**fields)
    executor.close()
    assert not FakeClient.instances


@pytest.mark.parametrize("arguments", [None, [], {1: "converted-key"},
                                      {"x": math.inf}, {"x": math.nan},
                                      {"x": b"bytes"}, {"x": (1, 2)},
                                      {"x": lambda: None}, {"x": "\ud800"}])
def test_non_json_call_arguments_are_local_errors(arguments):
    executor = Executor()
    with pytest.raises((ValueError, TypeError)):
        executor.call("module:function", arguments)
    executor.close()
    assert not FakeClient.instances


def test_cyclic_args_are_rejected_without_pickling():
    arguments = {}
    arguments["self"] = arguments
    executor = Executor()
    with pytest.raises(ValueError, match="nesting"):
        executor.call("module:function", arguments)
    executor.close()


@pytest.mark.parametrize("timeout", [0, -1, True, "1", math.inf, math.nan])
def test_timeout_validation_precedes_any_ipc(timeout):
    executor = Executor()
    with pytest.raises((ValueError, TypeError)):
        executor.run(code="pass", timeout=timeout)
    executor.close()
    assert not FakeClient.instances


@pytest.mark.parametrize("changes", [{"workers": True}, {"workers": 3},
                                     {"profile": "other"}, {"template_pid": 0},
                                     {"spare_pids": [101, 101]}, {"spare_pids": [100, 101]},
                                     {"spare_pids": [101]}, {"spare_pids": [101, False]}])
def test_invalid_pool_acknowledgement_closes_service(changes):
    FakeClient.pool_changes = changes
    executor = Executor()
    with pytest.raises(ProtocolError):
        executor.__enter__()
    assert FakeClient.instances[0].closed


def test_missing_zygote_feature_closes_the_new_service(monkeypatch):
    original = FakeClient.__init__

    def initialize(client):
        original(client)
        client.handshake = {"features": ["exec"]}

    monkeypatch.setattr(FakeClient, "__init__", initialize)
    executor = Executor()
    with pytest.raises(ProtocolError, match="zygote"):
        executor.__enter__()
    assert FakeClient.instances[0].closed


@pytest.mark.parametrize("kind,changes", [("job.run", {"generation": 99}),
                                         ("job.wait", {"job_id": "other"}),
                                         ("job.forget", {"job_id": "other"}),
                                         ("policy.forget", {"generation": 99})])
def test_lost_or_mismatched_identity_closes_the_whole_owned_service(kind, changes):
    executor = Executor()
    executor.__enter__()
    client = FakeClient.instances[0]
    client.response_changes[kind] = changes
    with pytest.raises(ProtocolError):
        executor.run(code="pass")
    assert client.closed
    with pytest.raises(HypershellError):
        executor.run(code="pass")


def test_unconfirmed_clone_reaping_raises_cleanup_error():
    executor = Executor()
    executor.__enter__()
    client = FakeClient.instances[0]
    client.done_changes = {"reaped": False, "cleanup": {"scope": "process_tree", "completed": False}, "state_history": ["accepted", "running", "exited"]}
    with pytest.raises(CleanupError):
        executor.run(code="pass")
    assert client.closed


def test_submit_returns_futures_and_two_jobs_can_wait_concurrently():
    with Executor(workers=2) as executor:
        client = FakeClient.instances[0]
        client.wait_for_jobs = 2
        first = executor.submit(code="first")
        second = executor.submit(code="second")
        assert isinstance(first, Future) and isinstance(second, Future)
        results = [first.result(timeout=5), second.result(timeout=5)]
        assert {result.generation for result in results} == {1, 2}
        assert client.max_active == 2
        assert not client.jobs and not client.policies
        waits = [fields for kind, fields in client.calls if kind == "job.wait"]
        assert all(fields["timeout_ms"] <= 100 for fields in waits)


def test_queued_call_copies_json_args_at_submit_time():
    with Executor(workers=1) as executor:
        client = FakeClient.instances[0]
        client.hold = True
        first = executor.submit(code="blocking")
        assert client.started.wait(timeout=3)
        arguments = {"value": [1]}
        second = executor.submit(fn="module:function", args=arguments)
        arguments["value"].append(2)
        client.hold = False
        first.result(timeout=5)
        second.result(timeout=5)
        calls = [fields for kind, fields in client.calls if kind == "job.run"]
        assert calls[1]["args"] == {"value": [1]}


def test_close_cancels_queued_and_unblocks_running_futures():
    executor = Executor(workers=1)
    executor.__enter__()
    client = FakeClient.instances[0]
    client.hold = True
    first = executor.submit(code="blocking")
    assert client.started.wait(timeout=3)
    second = executor.submit(code="queued")
    second.add_done_callback(lambda _future: executor.close())
    executor.close()
    assert first.done() and isinstance(first.exception(), HypershellError)
    assert second.cancelled()
    assert client.closed
    with pytest.raises(HypershellError):
        executor.submit(code="after close")


def test_future_callback_can_close_executor_without_joining_its_own_thread():
    executor = Executor(workers=1)
    executor.__enter__()
    client = FakeClient.instances[0]
    client.hold = True
    future = executor.submit(code="pass")
    assert client.started.wait(timeout=3)
    finished = threading.Event()
    failures = []

    def callback(_future):
        try:
            executor.close()
        except BaseException as error:
            failures.append(error)
        finally:
            finished.set()

    future.add_done_callback(callback)
    client.hold = False
    assert future.result(timeout=5).ok
    assert finished.wait(timeout=3)
    assert failures == []
    executor.close()


def test_run_async_returns_the_same_result_contract():
    with Executor() as executor:
        result = asyncio.run(executor.run_async(code="pass"))
        assert result.ok and result.reaped


def test_cleanup_failure_stays_visible_on_repeated_close():
    executor = Executor()
    executor.__enter__()
    client = FakeClient.instances[0]
    client.close_error = CleanupError("cleanup unconfirmed")
    for _ in range(2):
        with pytest.raises(CleanupError, match="unconfirmed"):
            executor.close()


def test_executor_rejects_macos_with_clear_error(monkeypatch):
    # Simulate the real transport on macOS: the guard must fire only for the
    # real Client (not the mocked one), yielding a clear platform error rather
    # than an opaque handshake failure.
    monkeypatch.setattr(executor_module.sys, "platform", "darwin")
    monkeypatch.setattr(executor_module, "_RealClient", FakeClient)
    executor = Executor()
    with pytest.raises(HypershellError, match="not supported on macOS"):
        executor.__enter__()
    assert FakeClient.instances[0].closed
