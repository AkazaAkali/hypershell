"""SDK contracts without a kernel, runtime binary, or external service."""

from __future__ import annotations

import base64
import copy
import math
import sys
from pathlib import Path

import pytest

import hypershell.sandbox as sandbox_module
from hypershell import Executor, HypershellError, Result, Sandbox
from hypershell.errors import CleanupError, ProtocolError


HASH = "a" * 64
DOCUMENT_HASH = "b" * 64
INSTANCE_ID = "runtime-instance"


def wire_result(**changes):
    value = {
        "id": 1,
        "pid": 42,
        "generation": 1,
        "profile_hash": HASH,
        "reason": {"kind": "exited", "code": 0},
        "exit_code": 0,
        "stdout": "AEH/",
        "stderr": "/go=",
        "elapsed": {"secs": 1, "nanos": 250_000_000},
        "preparation_duration": {"secs": 0, "nanos": 5_000_000},
        "queue_duration": {"secs": 0, "nanos": 10_000_000},
        "max_output_bytes": 1_048_576,
        "reaped": True,
        "cleanup": {"scope": "process_tree", "completed": True},
        "state_history": ["accepted", "prepared", "running", "exited", "reaped"],
        "cgroup_stats": None,
        "enforcement": {"assessment": {"status": "Ready"}},
        "execution": {"installed": True},
    }
    value.update(changes)
    return value



def done_response(job_id, result):
    return {
        "type": "job.done",
        "job_id": job_id,
        "instance_id": INSTANCE_ID,
        "generation": result["generation"],
        "document_hash": DOCUMENT_HASH,
        "policy_hash": HASH,
        "result": result,
    }


def result_from_wire(job_id, result):
    return Result.from_wire(done_response(job_id, result))


class FakeClient:
    """Model registry identity/lifetime and retain every request for inspection."""

    instances = []

    def __init__(self):
        self.handshake = {"type": "hello_ok", "proto": 3, "probe": {}}
        self.calls = []
        self.closed = False
        self.close_count = 0
        self.generation = 0
        self.pending = False
        self.done = wire_result()
        self.failure = None
        self.live_policies = set()
        self.live_jobs = set()
        type(self).instances.append(self)

    def request(self, kind, **fields):
        assert not self.closed, "a closed service cannot receive requests"
        self.calls.append((kind, copy.deepcopy(fields)))
        if self.failure is not None and self.failure[0] == kind:
            raise self.failure[1]
        if kind == "policy.register":
            self.generation += 1
            self.live_policies.add(self.generation)
            return {"type": "policy_ok", "generation": self.generation, "instance_id": INSTANCE_ID,
                    "document_hash": DOCUMENT_HASH, "policy_hash": None}
        if kind == "job.run":
            assert fields["instance_id"] == INSTANCE_ID
            assert fields["generation"] in self.live_policies
            job_id = str(fields["generation"])
            self.live_jobs.add(job_id)
            return {"type": "job.started", "job_id": job_id,
                    "generation": self.generation, "instance_id": INSTANCE_ID,
                    "document_hash": DOCUMENT_HASH, "policy_hash": HASH,
                    "enforcement": {}}
        if kind == "job.wait":
            if self.pending:
                self.pending = False
                return {"type": "job.pending", "job_id": fields["job_id"],
                        "state": "running"}
            result = copy.deepcopy(self.done)
            result["generation"] = int(fields["job_id"])
            result["id"] = int(fields["job_id"])
            return done_response(fields["job_id"], result)
        if kind == "job.forget":
            self.live_jobs.remove(fields["job_id"])
            return {"type": "job.forgotten", "job_id": fields["job_id"]}
        if kind == "policy.forget":
            assert str(fields["generation"]) not in self.live_jobs, "forget jobs before their policy"
            self.live_policies.remove(fields["generation"])
            assert fields["instance_id"] == INSTANCE_ID
            return {"type": "policy.forgotten", "instance_id": INSTANCE_ID, "generation": fields["generation"]}
        raise AssertionError(f"unexpected request {kind}")

    def close(self):
        self.close_count += 1
        self.closed = True
        self.live_jobs.clear()
        self.live_policies.clear()


@pytest.fixture(autouse=True)
def fake_service(monkeypatch):
    FakeClient.instances.clear()
    monkeypatch.setattr(sandbox_module, "Client", FakeClient)
    yield
    for client in FakeClient.instances:
        assert client.closed, "tests must close every fake owned service"


def test_construct_and_close_without_starting_service():
    sandbox = Sandbox()
    assert not FakeClient.instances
    sandbox.close()
    sandbox.close()
    assert not FakeClient.instances
    with pytest.raises(HypershellError):
        sandbox.run(["/bin/true"])


def test_context_owns_one_service_and_preserves_argv():
    argv = ["/bin/echo", "a b", "--profile", "$(do-not-run)", ""]
    with Sandbox() as sandbox:
        assert sandbox is not None
        assert len(FakeClient.instances) == 1
        result = sandbox.run(argv, timeout=0.0011, max_output_bytes=128)
        client = FakeClient.instances[0]
        registration = next(fields for kind, fields in client.calls if kind == "policy.register")
        expected_profile = {
            "linux": "python-code", "darwin": "macos-tool-execution", "win32": "windows-tool-execution",
        }[sys.platform]
        assert registration == {"profile": expected_profile}
        run = next(fields for kind, fields in client.calls if kind == "job.run")
        assert run["argv"] == argv
        assert run["timeout_ms"] == 2
        assert run["max_output_bytes"] == 128
        assert result.stdout == b"\x00A\xff"
        assert not client.live_jobs and not client.live_policies
    assert client.closed


def test_bindings_and_job_input_are_sent_separately(tmp_path):
    with Sandbox(profile="agent-base", workspace=tmp_path, agent_root=tmp_path / "state") as sandbox:
        result = sandbox.run(
            ["/bin/true"],
            filesystem={"read_only": [], "deny": [tmp_path / "private"]},
            capability_drop=["CAP_BPF"],
            additional_deny=["ptrace"],
        )
        calls = FakeClient.instances[0].calls
    assert calls[0] == ("policy.register", {
        "profile": "agent-base", "workspace": str(tmp_path), "agent_root": str(tmp_path / "state"),
    })
    assert calls[1][1]["restrictions"] == {
        "filesystem": {"read_only": [], "deny": [str(tmp_path / "private")]},
        "capability_drop": ["CAP_BPF"], "additional_deny": ["ptrace"],
    }
    assert result.instance_id == INSTANCE_ID and result.document_hash == DOCUMENT_HASH
    assert result.policy_hash == HASH


def test_explicit_profile_file_is_sent_as_complete_source(tmp_path):
    profile = tmp_path / "custom.toml"
    source = (Path(__file__).resolve().parents[3] / "profiles/python-code.toml").read_bytes()
    profile.write_bytes(source)
    with Sandbox.from_file(profile, workspace=tmp_path) as sandbox:
        sandbox.run(["/bin/true"])
        registration = FakeClient.instances[0].calls[0][1]
    assert registration == {"source": source.decode("utf-8"), "workspace": str(tmp_path)}


@pytest.mark.parametrize("kwargs", [
    {"workspace": "relative"}, {"agent_root": ""}, {"profile": ""},
    {"fs_writable": []}, {"network": "none"}, {"project": "legacy"},
])
def test_invalid_bindings_and_removed_constructor_fields(kwargs):
    with pytest.raises((TypeError, ValueError)):
        Sandbox(**kwargs)
    assert not FakeClient.instances


def test_repeated_jobs_release_registry_slots_and_poll_pending():
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        client.pending = True
        for generation in range(1, 131):
            result = sandbox.run(["/bin/true"])
            assert result.generation == generation
            assert not client.live_jobs and not client.live_policies
        waits = [fields for kind, fields in client.calls if kind == "job.wait"]
        assert len(waits) == 131
        assert all(fields.get("timeout_ms", 1000) <= 1000 for fields in waits)


@pytest.mark.parametrize("argv", [[], [""], "/bin/true", b"/bin/true", [b"/bin/true"],
                                  ["/bin/true", "a\x00b"], ["/bin/true", "\ud800"]])
def test_bad_argv_is_rejected_before_any_ipc(argv):
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        with pytest.raises((ValueError, TypeError)):
            sandbox.run(argv)
        assert not client.calls
        assert not client.closed
        sandbox.run(["/bin/true"])


@pytest.mark.parametrize("timeout", [0, -1, True, math.inf, -math.inf, math.nan, "1"])
def test_bad_timeout_is_local_and_does_not_poison_service(timeout):
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        with pytest.raises((ValueError, TypeError)):
            sandbox.run(["/bin/true"], timeout=timeout)
        assert not client.calls and not client.closed


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, "10", 1_048_577])
def test_bad_output_limit_is_rejected_before_ipc(limit):
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        with pytest.raises((ValueError, TypeError)):
            sandbox.run(["/bin/true"], max_output_bytes=limit)
        assert not client.calls and not client.closed


def test_registration_rejection_leaves_service_reusable():
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        client.failure = ("policy.register", HypershellError(
            "invalid v1 declaration", code="policy_rejected", exit_code=126))
        with pytest.raises(HypershellError) as caught:
            sandbox.run(["/bin/true"])
        assert caught.value.code == "policy_rejected"
        assert caught.value.exit_code == 126
        assert not client.closed and not client.live_policies
        client.failure = None
        assert sandbox.run(["/bin/true"]).ok


@pytest.mark.parametrize("operation,field,value", [
    ("job.run", "generation", 999), ("job.run", "instance_id", "foreign"),
    ("job.run", "document_hash", "c" * 64), ("job.wait", "policy_hash", "c" * 64),
    ("job.wait", "job_id", "foreign"), ("job.forget", "job_id", "foreign"),
    ("policy.forget", "generation", 999), ("policy.forget", "instance_id", "foreign"),
])
def test_business_identity_checks_remain_after_transport_validation(operation, field, value):
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        original = client.request
        def corrupt(kind, **fields):
            response = original(kind, **fields)
            if kind == operation:
                response[field] = value
            return response
        client.request = corrupt
        with pytest.raises(ProtocolError):
            sandbox.run(["/bin/true"])
        assert client.closed


def test_forgotten_result_failure_closes_the_owned_service():
    sandbox = Sandbox()
    sandbox.__enter__()
    client = FakeClient.instances[0]
    client.failure = ("job.forget", HypershellError("cannot forget", code="job_not_reaped"))
    with pytest.raises(HypershellError):
        sandbox.run(["/bin/true"])
    assert client.closed


def test_unconfirmed_cleanup_is_never_returned_as_success():
    sandbox = Sandbox()
    sandbox.__enter__()
    client = FakeClient.instances[0]
    client.done = wire_result(reaped=False, cleanup={"scope": "process_tree", "completed": False}, state_history=["accepted", "prepared", "running", "exited"])
    with pytest.raises(CleanupError):
        sandbox.run(["/bin/true"])
    assert client.closed


def test_unconfirmed_result_survives_shutdown_failure_and_context_exit(monkeypatch):
    sandbox = Sandbox()
    sandbox.__enter__()
    client = FakeClient.instances[0]
    client.done = wire_result(reason={"kind": "exited", "code": 7}, exit_code=7,
        reaped=False, cleanup={"scope": "process_group", "completed": False},
        state_history=["accepted", "prepared", "running", "exited"])
    def failed_close():
        client.closed = True
        raise CleanupError("shutdown failed")
    monkeypatch.setattr(client, "close", failed_close)
    with pytest.raises(CleanupError) as caught:
        with sandbox:
            sandbox.run(["/bin/false"])
    result = caught.value.details["result"]
    assert result.exit_code == 7
    assert result.stdout == b"\x00A\xff" and result.stderr == b"\xfe\n"
    assert not result.cleanup_completed and not result.reaped and not result.ok
    assert any("shutdown failed" in note for note in caught.value.__notes__)


@pytest.mark.parametrize("reason,exit_code", [({"kind": "exited", "code": 7}, 7),
                                             ({"kind": "timeout"}, 124)])
def test_nonzero_workload_results_are_normal_results(reason, exit_code):
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        client.done = wire_result(reason=reason, exit_code=exit_code)
        result = sandbox.run(["/bin/false"])
        assert result.exit_code == result.returncode == exit_code
        assert result.timed_out is (reason["kind"] == "timeout")
        assert result.reason == reason
        assert result.reaped is True


def test_result_preserves_binary_and_resource_evidence():
    result = result_from_wire("opaque-job", wire_result())
    assert result.job_id == "opaque-job"
    assert result.stdout == b"\x00A\xff"
    assert result.stderr == b"\xfe\n"
    assert result.elapsed == 1.25
    assert result.preparation_duration == 0.005
    assert result.queue_duration == 0.01
    assert result.state_history[-1] == "reaped"
    assert result.enforcement == {"assessment": {"status": "Ready"}}
    assert result.execution == {"installed": True}
    assert result.generation == 1 and result.policy_hash == HASH


@pytest.mark.parametrize("changes", [{"stdout": [256]}, {"stderr": [-1]},
                                     {"stdout": [True]}, {"stdout": "not bytes"},
                                     *({"stdout": text} for text in ["AA=", "AA==\n", "AA==junk", "é"]),
                                     {"reaped": 1}, {"elapsed": {"secs": 0, "nanos": 1_000_000_000}}])
def test_malformed_result_fields_raise_protocol_error(changes):
    with pytest.raises(ProtocolError):
        result_from_wire("opaque-job", wire_result(**changes))


def test_executor_session_is_deferred():
    executor = Executor(profile="python-code", workers=2)
    with pytest.raises(HypershellError, match="deferred") as error:
        executor.session()
    assert error.value.code == "policy_unsupported"
    executor.close()
    assert not FakeClient.instances



def test_repeated_close_keeps_cleanup_failure_visible(monkeypatch):
    sandbox = Sandbox()
    sandbox.__enter__()
    client = FakeClient.instances[0]
    failure = CleanupError("forced shutdown could not confirm descendants")

    def cannot_confirm_cleanup():
        client.closed = True
        client.close_count += 1
        raise failure

    monkeypatch.setattr(client, "close", cannot_confirm_cleanup)
    for _ in range(2):
        with pytest.raises(CleanupError) as caught:
            sandbox.close()
        assert caught.value is failure
    assert client.close_count == 2


@pytest.mark.parametrize("scope", ["process_tree", "process_group"])
def test_cleanup_contract_does_not_depend_on_host_platform(scope):
    reaped = scope == "process_tree"
    result = result_from_wire("1", wire_result(reaped=reaped,
        state_history=["accepted", "prepared", "running", "exited"] + (["reaped"] if reaped else []),
        cleanup={"scope":scope,"completed":True}))
    assert result.cleanup_completed
    assert result.reaped == reaped


@pytest.mark.parametrize("cleanup", [None, {"scope":"unknown","completed":True},
    {"scope":"process_tree","completed":1}, {"scope":"process_group","completed":True},
    {"scope":"process_tree","completed":False}])
def test_invalid_cleanup_evidence_is_rejected(cleanup):
    with pytest.raises(ProtocolError):
        result_from_wire("1", wire_result(cleanup=cleanup))


def test_missing_cleanup_evidence_is_rejected():
    result = wire_result()
    del result["cleanup"]
    with pytest.raises(ProtocolError, match="missing result field: cleanup"):
        result_from_wire("1", result)


def test_run_forwards_cwd_and_env(tmp_path):
    with Sandbox() as sandbox:
        sandbox.run(["/bin/true"], cwd=str(tmp_path), env={"FOO": "bar"})
        run = next(fields for kind, fields in FakeClient.instances[0].calls
                   if kind == "job.run")
    assert run["cwd"] == str(tmp_path)
    assert run["env"] == {"FOO": "bar"}


def test_run_rejects_non_string_env():
    with Sandbox() as sandbox:
        with pytest.raises(TypeError):
            sandbox.run(["/bin/true"], env={"X": 1})


def test_ok_reflects_cleanup_completed_for_process_group():
    # macOS reports a process_group scope with reaped=False; ok must still be
    # true when cleanup completed, and false when cleanup did not complete.
    done = result_from_wire("1", wire_result(
        reaped=False,
        state_history=["accepted", "prepared", "running", "exited"],
        cleanup={"scope": "process_group", "completed": True}))
    assert done.cleanup_completed and not done.reaped
    assert done.ok
    failed = result_from_wire("1", wire_result(
        reaped=False,
        state_history=["accepted", "prepared", "running", "exited"],
        cleanup={"scope": "process_group", "completed": False}))
    assert not failed.ok


@pytest.mark.parametrize("fields", [
    {"cwd": 1}, {"cwd": "relative"}, {"cwd": b"/tmp"}, {"cwd": "/tmp/\0bad"}, {"cwd": "\ud800"},
    {"cwd": "${HOME}"}, {"cwd": "${WORKSPACE}foo"}, {"cwd": "${WORKSPACE}/../foo"},
    {"cwd": "/tmp/../foo"}, {"cwd": "/tmp//foo"}, {"cwd": "/tmp/${WORKSPACE}"},
    {"env": []}, {"env": {"X": 1}}, {"env": {1: "value"}},
    *({"env": {key: "value"}} for key in ("", "X=Y", "X\0", "\ud800")),
    *({"env": {"X": value}} for value in ("bad\0value", "\ud800")),
])
@pytest.mark.parametrize("started", [False, True])
def test_invalid_cwd_env_are_local_and_sandbox_remains_usable(fields, started, tmp_path):
    sandbox = Sandbox()
    try:
        if started:
            sandbox.__enter__()
        with pytest.raises((TypeError, ValueError)):
            sandbox.run(["/bin/true"], **fields)
        if started:
            client = FakeClient.instances[0]
            assert not client.calls and not client.closed
        else:
            assert not FakeClient.instances
        assert sandbox.run(["/bin/true"], cwd=str(tmp_path), env={"X": "valid"}).returncode == 0
        assert len(FakeClient.instances) == 1
    finally:
        sandbox.close()


def test_run_copies_environment_before_any_ipc():
    env = {"X": "original"}
    with Sandbox() as sandbox:
        client = FakeClient.instances[0]
        original = client.request

        def mutate_input(kind, **fields):
            if kind == "policy.register":
                env["X"] = "changed"
            return original(kind, **fields)

        client.request = mutate_input
        sandbox.run(["/bin/true"], env=env)
        run = next(fields for kind, fields in client.calls if kind == "job.run")
        assert run["env"] == {"X": "original"}



@pytest.mark.parametrize("fields", [
    {"filesystem": []}, {"filesystem": {"mounts": []}},
    {"filesystem": {"read_only": "bad"}}, {"filesystem": {"deny": ["relative"]}},
    {"capability_drop": "ALL"}, {"additional_deny": [1]}, {"additional_deny": ["bad\0name"]},
])
def test_invalid_job_restrictions_fail_before_ipc(fields):
    with pytest.raises((TypeError, ValueError)):
        Sandbox().run(["/bin/true"], **fields)
    assert not FakeClient.instances


def test_nested_result_policy_hash_must_match_envelope():
    response = done_response("1", wire_result(profile_hash="d" * 64))
    with pytest.raises(ProtocolError, match="does not match"):
        Result.from_wire(response)


@pytest.mark.parametrize("cwd", [
    "${WORKSPACE}", "${WORKSPACE}/project", "${AGENT_ROOT}/subdir", "${SANDBOX_TMP}",
])
def test_job_cwd_preserves_trusted_expression_for_rust_resolution(cwd):
    with Sandbox() as sandbox:
        sandbox.run(["/bin/true"], cwd=cwd)
        assert FakeClient.instances[0].calls[1][1]["cwd"] == cwd


@pytest.mark.parametrize("key, maximum", [
    ("max_memory_bytes", 2**64 - 1), ("max_cpu_percent", 100), ("max_processes", 2**32 - 2),
])
def test_resource_fields(key, maximum):
    from hypershell.sandbox import _job_fields

    assert key not in _job_fields()
    for value in (1, maximum):
        assert _job_fields(**{key: value})[key] == value
    for value in (False, True, 1.0, "1"):
        with pytest.raises(TypeError):
            _job_fields(**{key: value})
    for value in (-1, 0, maximum + 1):
        with pytest.raises(ValueError):
            _job_fields(**{key: value})
