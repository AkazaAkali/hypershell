"""Incremental binary output, compatibility, and per-job cleanup."""

import asyncio
import base64
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from hypershell import Executor, HypershellError, Job, OutputBatch, OutputChunk, ProtocolError, Result, Sandbox
from test_sandbox_unit import FakeClient


class StreamingClient(FakeClient):
    def __init__(self):
        super().__init__()
        self.handshake["features"] = ["job.output"]
        self.empty_poll = False
        self.corrupt = {}

    def request(self, kind, **fields):
        if kind not in {"job.output", "job.kill"}:
            return super().request(kind, **fields)
        job_id = fields["job_id"]
        assert not self.closed and job_id in self.live_jobs
        self.calls.append((kind, fields))
        if kind == "job.kill":
            return {"type": "job.killed", "job_id": job_id, **self.corrupt}
        out, err = fields["stdout_offset"], fields["stderr_offset"]
        stdout, stderr = (base64.b64decode(self.done[name]) for name in ("stdout", "stderr"))
        if out > len(stdout) or err > len(stderr):
            raise HypershellError("offset past stream", code="invalid_request")
        size = 0 if self.empty_poll else fields["max_bytes"]
        self.empty_poll = False
        page = stdout[out:out + size]
        errors = stderr[err:err + size - len(page)]
        out += len(page)
        err += len(errors)
        return {"type": "job.output", "job_id": job_id, "stdout_offset": out, "stderr_offset": err,
                "stdout": base64.b64encode(page).decode(), "stderr": base64.b64encode(errors).decode(),
                "eof": out == len(stdout) and err == len(stderr), **self.corrupt}


@pytest.fixture
def client(monkeypatch):
    runtime = StreamingClient()
    monkeypatch.setattr("hypershell.sandbox.Client", lambda: runtime)
    yield runtime
    assert runtime.closed


def test_old_runtime_keeps_original_path_and_rejects_stream_before_registration(client):
    client.handshake["features"] = []
    with Sandbox() as sandbox:
        with pytest.raises(HypershellError, match="job.output"):
            sandbox.start(["task"])
        with pytest.raises(HypershellError, match="job.output"):
            sandbox.run(["task"], on_output=print)
        assert not client.calls
        assert sandbox.run(["task"]).ok
        assert "stream_output" not in client.calls[1][1]
        assert all(kind != "job.output" for kind, _ in client.calls)


def test_poll_iterate_wait_replay_and_release(client):
    client.empty_poll = True
    client.pending = True
    with Sandbox() as sandbox:
        with sandbox.start(["task"], stdin=b"\xff", max_output_bytes=12) as job:
            assert isinstance(job, Job) and job.job_id == "1"
            assert client.calls[1][1]["stream_output"] is True
            assert client.calls[1][1]["stdin"] == "/w=="
            assert job.read_output() == OutputBatch(b"", b"", 0, 0, False)
            assert client.calls[-1] == ("job.output", {
                "job_id": "1", "stdout_offset": 0, "stderr_offset": 0, "timeout_ms": 0, "max_bytes": 65536,
            })
            assert job.read_output(timeout=0.0011, max_bytes=2) == OutputBatch(b"\x00A", b"", 2, 0, False)
            assert client.calls[-1][1]["timeout_ms"] == 2
            assert list(job.iter_output(max_bytes=2)) == [
                OutputChunk("stdout", b"\xff"), OutputChunk("stderr", b"\xfe"), OutputChunk("stderr", b"\n"),
            ]
            result = job.wait()
            assert job.wait() is result and result.stdout == b"\x00A\xff" and result.stderr == b"\xfe\n"
            assert job.read_output(timeout=1) == OutputBatch(b"", b"", 3, 2, True)
            assert job.read_output(stdout_offset=1, stderr_offset=1) == OutputBatch(b"A\xff", b"\n", 3, 2, True)
            assert client.live_jobs and client.live_policies
        job.close()
        assert not client.live_jobs and not client.live_policies
        assert all(kind != "job.kill" for kind, _ in client.calls)
        with pytest.raises(HypershellError, match="closed"):
            job.read_output()


def test_wait_before_first_read_preserves_both_cursors(client):
    client.pending = True
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        result = job.wait()
        waits = [args["timeout_ms"] for method, args in client.calls if method == "job.wait"]
        assert len(waits) == 2 and all(0 < timeout < 1000 for timeout in waits)
        batch = job.read_output()
        assert batch.eof and (batch.stdout, batch.stderr) == (result.stdout, result.stderr)


@pytest.mark.parametrize("code,status", [
    ("policy_rejected", 126), ("policy_unsupported", 126), ("invalid_request", 126),
    ("registry_full", 126), ("command_permission_denied", 126), ("execution_failed", 127),
])
def test_rejected_job_releases_only_its_registration(client, code, status):
    with Sandbox() as sandbox, sandbox.start(["first"]) as first:
        client.failure = ("job.run", HypershellError("refused", code=code, exit_code=status))
        with pytest.raises(HypershellError) as caught:
            sandbox.start(["second"])
        assert caught.value.code == code
        assert client.live_policies == {1} and client.live_jobs == {first.job_id}
        assert client.calls[-1][0] == "policy.forget"
        assert client.calls[-1][1]["generation"] == 2
        client.failure = None
        assert first.read_output().stdout == first.wait().stdout
        assert sandbox.run(["next"]).ok


@pytest.mark.parametrize("failure", [
    ProtocolError("lost reply"), HypershellError("uncertain", code="execution_failed"),
    HypershellError("unexpected job", code="policy_rejected", details={"job_id": "1"}),
])
def test_uncertain_submission_closes_without_forgetting_or_retrying(client, failure):
    with Sandbox() as sandbox:
        client.failure = ("job.run", failure)
        with pytest.raises(HypershellError):
            sandbox.start(["task"])
        assert client.closed
        assert [kind for kind, _ in client.calls] == ["policy.register", "job.run"]


def test_rejection_with_invalid_rollback_acknowledgement_closes_service(client, monkeypatch):
    request = client.request

    def corrupt(kind, **fields):
        reply = request(kind, **fields)
        if kind == "policy.forget":
            reply["generation"] += 1
        return reply

    monkeypatch.setattr(client, "request", corrupt)
    client.failure = ("job.run", HypershellError("refused", code="command_permission_denied"))
    with Sandbox() as sandbox:
        with pytest.raises(ProtocolError, match="policy.forget"):
            sandbox.start(["task"])
        assert client.closed


def test_ordinary_waits_stay_short_until_last_stream_is_cached(client):
    with Sandbox() as sandbox:
        with sandbox.start(["one"]) as one:
            with sandbox.start(["two"]) as two:
                two.wait()
            sandbox.run(["plain"])
            one.wait()
            sandbox.run(["replayable"])
        sandbox.run(["plain"])
        waits = [fields["timeout_ms"] for kind, fields in client.calls if kind == "job.wait"]
        assert len(waits) == 5
        assert all(0 < ms <= 50 for ms in waits[:3])
        assert waits[3:] == [1000, 1000]


def test_wait_queued_behind_stream_start_uses_short_budget(client, monkeypatch):
    # Force a waiter to run at the first unlock after the service starts the
    # stream. Even a release and immediate reacquire before registration fails.
    started = threading.Event()
    queued = threading.Event()
    sent = threading.Event()
    request = client.request
    client.pending = True

    class HandoffLock:
        def __init__(self):
            self.lock = threading.Lock()

        def __enter__(self):
            if not self.lock.acquire(blocking=False):
                queued.set()
                assert self.lock.acquire(timeout=5)

        def __exit__(self, *args):
            self.lock.release()
            if queued.is_set():
                assert sent.wait(5)

    def gated(kind, **fields):
        response = request(kind, **fields)
        if kind == "job.run":
            # job.started is available, but the SDK has not seen it yet.
            started.set()
            assert queued.wait(5)
        elif kind == "job.wait":
            sent.set()
        return response

    with Sandbox() as sandbox, ThreadPoolExecutor(1) as pool:
        with sandbox._start_job({"argv": ["plain"]}, stream_output=False) as plain:
            monkeypatch.setattr(sandbox, "_stream_lock", HandoffLock())
            monkeypatch.setattr(client, "request", gated)
            stream = pool.submit(sandbox.start, ["stream"])
            assert started.wait(5)
            assert plain.wait().ok
            with stream.result(timeout=5):
                waits = [fields["timeout_ms"] for kind, fields in client.calls if kind == "job.wait"]
                assert waits == [50, 50]


def test_completed_wait_does_not_queue_behind_another_wait(client, monkeypatch):
    decoding = threading.Event()
    other_wait = threading.Event()
    release = threading.Event()
    request = client.request
    decode = Result.from_wire

    with Sandbox() as sandbox, sandbox.start(["one"]) as one, sandbox.start(["two"]) as two:
        def gated(kind, **fields):
            if kind == "job.wait" and fields["job_id"] == two.job_id:
                other_wait.set()
                assert release.wait(5)
            return request(kind, **fields)

        def decode_first(response):
            if response["job_id"] == one.job_id:
                decoding.set()
                assert other_wait.wait(5)
            return decode(response)

        monkeypatch.setattr(client, "request", gated)
        monkeypatch.setattr(Result, "from_wire", staticmethod(decode_first))
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(one.wait)
            try:
                assert decoding.wait(5)
                second = pool.submit(two.wait)
                assert first.result(timeout=5).ok
            finally:
                release.set()
            assert second.result(timeout=5).ok


def test_switching_readers_does_not_skip_or_duplicate_buffered_stderr(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        chunks = job.iter_output()
        assert next(chunks) == OutputChunk("stdout", b"\0A\xff")
        assert job.read_output(max_bytes=1).stderr == b"\xfe"
        assert list(chunks) == [OutputChunk("stderr", b"\n")]
        assert job.wait().ok


def test_invalid_explicit_position_retains_job_and_cursors(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert job.read_output(max_bytes=1).stdout == b"\0"
        with pytest.raises(HypershellError) as error:
            job.read_output(stdout_offset=4)
        assert error.value.code == "invalid_request" and not client.closed
        assert job.read_output() == OutputBatch(b"A\xff", b"\xfe\n", 3, 2, True)
        assert job.wait().ok


@pytest.mark.parametrize("options", [
    {"max_bytes": 0}, {"max_bytes": 1_048_577}, {"max_bytes": True},
    {"stdout_offset": -1}, {"stderr_offset": 1.5}, {"stdout_offset": 1_048_576, "stderr_offset": 1},
    {"timeout": -1}, {"timeout": 1.001}, {"timeout": float("nan")}, {"timeout": True},
])
def test_bad_reads_are_local(client, options):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        with pytest.raises((ValueError, TypeError)):
            job.read_output(**options)
        assert client.calls[-1][0] == "job.run"
        assert job.wait().ok


@pytest.mark.parametrize("changes", [
    {"job_id": "foreign"}, {"stdout": "unencoded"}, {"stderr": "??=="}, {"stderr_offset": 1},
    {"stdout_offset": True}, {"eof": 1}, {"stderr": "AQID", "stderr_offset": 3},
])
def test_corrupt_pages_close_the_service_without_retry(client, changes):
    client.corrupt = changes
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        with pytest.raises(ProtocolError):
            job.read_output(max_bytes=5)
        assert client.closed
        assert [kind for kind, _ in client.calls] == ["policy.register", "job.run", "job.output"]


def test_job_output_cannot_exceed_cumulative_budget(client):
    with Sandbox() as sandbox, sandbox.start(["task"], max_output_bytes=4) as job:
        assert job.read_output(max_bytes=3).stdout == b"\x00A\xff"
        with pytest.raises(ProtocolError, match="budget"):
            job.read_output(max_bytes=3)


def test_job_done_must_match_confirmed_output_end(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert job.read_output().eof
        client.done["stderr"] = ""
        with pytest.raises(ProtocolError, match="lengths"):
            job.wait()


@pytest.mark.parametrize("stream,changed", [("stdout", b"XYZ"), ("stderr", b"XX")])
def test_final_result_rejects_same_length_different_bytes(client, stream, changed):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert list(job.iter_output(max_bytes=1))
        client.done[stream] = base64.b64encode(changed).decode()
        with pytest.raises(ProtocolError, match="bytes differ"):
            job.wait()
        assert client.closed


def test_overlap_is_checked_before_delivering_a_replay(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert job.read_output(stdout_offset=1, max_bytes=1).stdout == b"A"
        client.corrupt = {"stdout": base64.b64encode(b"\0B\xff").decode()}
        with pytest.raises(ProtocolError, match="bytes differ"):
            job.read_output(stdout_offset=0)
        assert client.closed


def test_sparse_read_verifies_bytes_even_after_rewinding(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert job.read_output(stdout_offset=2, max_bytes=1).stdout == b"\xff"
        assert job.read_output(stdout_offset=0, max_bytes=1).stdout == b"\0"
        client.done["stdout"] = base64.b64encode(b"\0A!").decode()
        with pytest.raises(ProtocolError, match="bytes differ"):
            job.wait()


def test_skipped_bytes_can_be_filled_by_replay_or_final_result(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert job.read_output(stdout_offset=2, stderr_offset=1).eof
        assert job.read_output(stdout_offset=0, max_bytes=2).stdout == b"\0A"
        result = job.wait()
        assert result.stdout == b"\0A\xff" and result.stderr == b"\xfe\n"
        assert job.read_output() == OutputBatch(b"\xff", b"", 3, 2, True)
        assert job.read_output(stderr_offset=1) == OutputBatch(b"", b"\n", 3, 2, True)


def test_empty_replay_before_known_end_is_a_protocol_error(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert job.read_output().eof
        client.empty_poll = True
        with pytest.raises(ProtocolError, match="no progress"):
            job.read_output(stderr_offset=0)
        assert client.closed


def test_rewinding_cannot_hide_a_combined_budget_violation(client):
    with Sandbox() as sandbox, sandbox.start(["task"], max_output_bytes=4) as job:
        assert job.read_output(max_bytes=3).stdout == b"\0A\xff"
        client.corrupt = {"stdout": "", "stdout_offset": 0, "stderr": "/go=",
                          "stderr_offset": 2, "eof": False}
        with pytest.raises(ProtocolError, match="budget"):
            job.read_output(stdout_offset=0)


@pytest.mark.parametrize("page_size", [1, 2, 3, 4, 5, 65_536])
def test_cached_reads_share_page_budget_and_never_send_requests(client, page_size):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        result = job.wait()
        calls = len(client.calls)
        first = job.read_output(timeout=1, max_bytes=page_size)
        assert len(first.stdout) + len(first.stderr) == min(page_size, 5)
        if page_size == 1:
            assert first == OutputBatch(b"\0", b"", 1, 0, False)
            assert job.read_output(max_bytes=1) == OutputBatch(b"", b"\xfe", 1, 1, False)
        elif page_size == 3:
            assert first == OutputBatch(b"\0A", b"\xfe", 2, 1, False)
        reset = job.read_output(stdout_offset=0, stderr_offset=0, max_bytes=page_size)
        assert reset == first
        with pytest.raises(HypershellError) as caught:
            job.read_output(stderr_offset=3)
        assert caught.value.code == "invalid_request" and caught.value.exit_code == 126
        output = {"stdout": bytearray(first.stdout), "stderr": bytearray(first.stderr)}
        for chunk in job.iter_output(max_bytes=page_size):
            output[chunk.stream].extend(chunk.data)
        assert output == {"stdout": result.stdout, "stderr": result.stderr}
        assert job.read_output() == OutputBatch(b"", b"", 3, 2, True)
        assert len(client.calls) == calls and not client.closed


def test_kill_and_early_close_cancel_once_and_allow_reuse(client):
    with Sandbox() as sandbox:
        with sandbox.start(["task"]) as job:
            job.kill()
            job.kill()
        assert [kind for kind, _ in client.calls][-4:] == [
            "job.kill", "job.wait", "job.forget", "policy.forget",
        ]
        assert sandbox.run(["next"]).ok


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_callback_limits_first_nonempty_page_only(client, stream):
    data = b"x" * (8192 + 65_536 + 1)
    client.done.update(stdout="", stderr="")
    client.done[stream] = base64.b64encode(data).decode()
    client.empty_poll = True
    chunks = []
    with Sandbox() as sandbox:
        result = sandbox.run(["task"], on_output=lambda name, part: chunks.append((name, part)))
    assert [fields["max_bytes"] for kind, fields in client.calls if kind == "job.output"] == [
        8192, 8192, 65_536, 65_536,
    ]
    assert [(name, len(part)) for name, part in chunks] == [
        (stream, 8192), (stream, 65_536), (stream, 1),
    ]
    assert b"".join(part for _, part in chunks) == getattr(result, stream) == data


def test_manual_iterator_preserves_first_page_size(client):
    with Sandbox() as sandbox, sandbox.start(["task"]) as job:
        assert list(job.iter_output())
    assert [fields["max_bytes"] for kind, fields in client.calls if kind == "job.output"] == [65_536]


def test_callback_failure_stops_only_its_job_and_releases_both_registrations(client):
    def abort(stream, data):
        assert stream == "stdout" and data == b"\0A\xff"
        raise RuntimeError("consumer stopped")

    with Sandbox() as sandbox:
        with pytest.raises(RuntimeError, match="consumer stopped"):
            sandbox.run(["task"], on_output=abort)
        assert [kind for kind, _ in client.calls][-4:] == [
            "job.kill", "job.wait", "job.forget", "policy.forget",
        ]
        assert not client.live_jobs and not client.live_policies and not client.closed
        assert sandbox.run(["next"]).ok


def test_sandbox_callback_is_outside_locks_and_gets_no_duplicate_final_data(client):
    client.empty_poll = True
    chunks = []
    with Sandbox() as sandbox:
        def receive(stream, data):
            assert (not sandbox._run_lock.locked() and not sandbox._state_lock.locked()
                    and not sandbox._stream_lock.locked())
            chunks.append((stream, data))
        result = sandbox.run(["task"], on_output=receive)
    assert chunks == [("stdout", result.stdout), ("stderr", result.stderr)]


@pytest.mark.parametrize("kind", ["run", "call", "submit", "run_async"])
def test_executor_delivers_output_without_serializing_callback(client, kind):
    chunks = []
    threads = set()

    def receive(stream, data):
        chunks.append((stream, data))
        threads.add(threading.get_ident())

    with Executor() as executor:
        if kind == "run":
            result = executor.run(code="", on_output=receive)
        elif kind == "call":
            result = executor.call("json:dumps", {"obj": True}, on_output=receive)
        elif kind == "submit":
            result = executor.submit(code="", on_output=receive).result(timeout=2)
        else:
            result = asyncio.run(executor.run_async(code="", on_output=receive))
        assert (threading.get_ident() in threads) == (kind in ("run", "call"))
        assert chunks == [("stdout", result.stdout), ("stderr", result.stderr)]
        assert client.calls[1][1]["stream_output"] is True
        assert "on_output" not in client.calls[1][1]
        assert not client.live_jobs and not client.live_policies


def test_async_cancel_waits_for_callback_and_cleanup_and_skips_queued_jobs(client):
    async def exercise(executor):
        entered = asyncio.Event()
        release = threading.Event()
        loop = asyncio.get_running_loop()
        received = []

        def callback(stream, data):
            received.append(stream)
            loop.call_soon_threadsafe(entered.set)
            assert release.wait(5)

        active = asyncio.create_task(executor.run_async(code="first", on_output=callback))
        try:
            await asyncio.wait_for(entered.wait(), timeout=5)
            queued = asyncio.create_task(executor.run_async(code="queued", on_output=callback))
            await asyncio.sleep(0)
            queued.cancel()
            with pytest.raises(asyncio.CancelledError):
                await queued
            active.cancel()
            await asyncio.sleep(0)
            active.cancel()
            await asyncio.sleep(0)
            assert not active.done()
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(active, timeout=5)
        assert received == ["stdout"]
        assert not client.live_jobs and not client.live_policies
        assert [kind for kind, _ in client.calls][-4:] == [
            "job.kill", "job.wait", "job.forget", "policy.forget",
        ]
        assert (await executor.run_async(code="next")).ok
        assert [fields["code"] for kind, fields in client.calls if kind == "job.run"] == ["first", "next"]

    with Executor(workers=1) as executor:
        asyncio.run(exercise(executor))


@pytest.mark.parametrize("stream", [True, False])
def test_async_cancel_interrupts_idle_poll(client, monkeypatch, stream):
    async def exercise(executor):
        loop = asyncio.get_running_loop()
        polling = asyncio.Event()
        release = threading.Event()
        request = client.request
        started = False

        def idle(kind, **fields):
            nonlocal started
            if not started and kind == ("job.output" if stream else "job.wait"):
                started = True
                assert 0 < fields["timeout_ms"] <= 50
                client.empty_poll = stream
                client.pending = not stream
                loop.call_soon_threadsafe(polling.set)
                assert release.wait(5)
            return request(kind, **fields)

        monkeypatch.setattr(client, "request", idle)
        task = asyncio.create_task(executor.run_async(code="silent", on_output=pytest.fail if stream else None))
        try:
            await asyncio.wait_for(polling.wait(), timeout=5)
            task.cancel()
            await asyncio.sleep(0)
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=5)
        assert [kind for kind, _ in client.calls][3:] == [
            "job.kill", "job.wait", "job.forget", "policy.forget",
        ]
        assert not client.live_jobs and not client.live_policies and not client.closed

    with Executor() as executor:
        asyncio.run(exercise(executor))


def test_invalid_callbacks_rejected_before_ipc(client):
    async def asynchronous(stream, data):
        pass

    with Sandbox() as sandbox:
        with pytest.raises(TypeError, match="on_output"):
            sandbox.run(["task"], on_output=1)
        with pytest.raises(TypeError, match="on_output"):
            Executor().submit(code="", on_output="print")
        with pytest.raises(TypeError, match="synchronous"):
            asyncio.run(Executor().run_async(code="", on_output=asynchronous))
        assert not client.calls


def test_generator_callbacks_rejected_before_ipc(client):
    def generator(stream, data):
        yield data

    class AsyncGenerator:
        async def __call__(self, stream, data):
            yield data

    with Sandbox() as sandbox, Executor() as executor:
        for callback in (generator, AsyncGenerator(), AsyncGenerator().__call__):
            with pytest.raises(TypeError, match="generator"):
                sandbox.run(["task"], on_output=callback)
            with pytest.raises(TypeError, match="generator"):
                executor.submit(code="", on_output=callback)
        assert not client.calls


def test_hidden_generator_or_coroutine_aborts_only_the_current_job(client):
    async def coroutine(stream, data):
        pass

    with Sandbox() as sandbox:
        with pytest.raises(TypeError, match="generator"):
            sandbox.run(["task"], on_output=lambda stream, data: (b for b in data))
        with pytest.raises(TypeError, match="coroutine"):
            sandbox.run(["task"], on_output=lambda stream, data: coroutine(stream, data))
        assert not client.live_jobs and not client.live_policies and not client.closed
        assert sandbox.run(["next"]).ok
