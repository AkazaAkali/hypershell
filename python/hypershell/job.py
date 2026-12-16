"""A job registered with one owned stdio service."""

import math
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass

from .client import MAX_WAIT_MS
from .errors import CleanupError, HypershellError, ProtocolError
from .result import MAX_OUTPUT_BYTES, STATES, Result, decode_output, digest, integer, policy_reference

# Bound the time an idle stream occupies the shared request/response pipe.
_STREAM_POLL_MS = 50


@dataclass(frozen=True)
class OutputBatch:
    """Raw output and the two next byte positions. A timed-out read is empty with eof=False."""

    stdout: bytes
    stderr: bytes
    stdout_offset: int
    stderr_offset: int
    eof: bool


@dataclass(frozen=True)
class OutputChunk:
    """A nonempty fragment of stdout or stderr, independent of line and text boundaries."""

    stream: str
    data: bytes


class _ObservedStream:
    """Keep each byte once until job.done, including reads at explicit offsets."""

    def __init__(self):
        self.data = bytearray()
        self.known = None

    def check(self, offset, chunk):
        overlap = min(len(self.data) - offset, len(chunk))
        if overlap <= 0:
            return
        if offset == 0 and chunk.startswith(self.data):
            return
        stop = offset + overlap
        previous = self.data[offset:stop]
        if previous == chunk[:overlap]:
            return
        if self.known is None or any(
                seen and old != new
                for seen, old, new in zip(self.known[offset:stop], previous, chunk)):
            raise ProtocolError("output bytes differ from a previous job.output response")

    def record(self, offset, chunk):
        self.check(offset, chunk)
        if offset > len(self.data):
            # Only a forward seek needs a mask to distinguish gaps from NUL bytes.
            if self.known is None:
                self.known = bytearray(b"\x01") * len(self.data)
            gap = bytes(offset - len(self.data))
            self.known.extend(gap)
            self.data.extend(gap)
        stop = offset + len(chunk)
        self.data[offset:stop] = chunk
        if self.known is not None:
            self.known[offset:stop] = b"\x01" * len(chunk)


def _result_page(result, out, err, max_bytes):
    """Match the runtime's split of a shared page, including one-byte reads."""
    available_out = len(result.stdout) - out
    available_err = len(result.stderr) - err
    if available_out < 0 or available_err < 0:
        raise HypershellError("output offset exceeds captured stream length",
                              code="invalid_request", exit_code=126)
    reserve_err = 1 if max_bytes == 1 and err < out else max_bytes // 2
    nout = min(available_out, max_bytes - min(available_err, reserve_err))
    nerr = min(available_err, max_bytes - nout)
    return OutputBatch(result.stdout[out:out + nout], result.stderr[err:err + nerr],
                       out + nout, err + nerr, nout == available_out and nerr == available_err)


def _byte_count(value, name, minimum=0):
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if not minimum <= value <= MAX_OUTPUT_BYTES:
        raise ValueError(f"{name} must be between {minimum} and {MAX_OUTPUT_BYTES}")
    return value


class Job:
    """Handle returned by Sandbox.start(). Use as a context manager or explicitly close it."""

    def __init__(self, sandbox, client, job_id, reference, policy_hash, budget):
        self._sandbox = sandbox
        self._client = client
        self._job_id = job_id
        self._reference = reference
        self._policy_hash = policy_hash
        self._budget = budget
        self._offsets = (0, 0)
        self._observed = None
        self._end = None
        self._result = None
        self._killed = False
        self._closed = False
        self._lock = threading.Lock()

    @property
    def job_id(self) -> str:
        return self._job_id

    def _ensure_open(self):
        if self._closed or self._client.closed:
            raise HypershellError("job is closed", code="job_closed")

    def _request(self, kind, **fields):
        response = self._client.request(kind, job_id=self.job_id, **fields)
        if response.get("job_id") != self.job_id:
            raise ProtocolError(f"{kind} job identity mismatch")
        return response

    def read_output(self, timeout=0, max_bytes=65_536, *,
                    stdout_offset=None, stderr_offset=None) -> OutputBatch:
        """Read from the current or specified byte positions, advancing both cursors.

        timeout is in seconds (0 to 1). max_bytes is shared by stdout and stderr.
        An empty poll does not imply EOF. Calling wait() leaves both cursors intact.
        """
        if type(timeout) not in (int, float):
            raise TypeError("timeout must be seconds as an int or float")
        if not 0 <= timeout <= MAX_WAIT_MS / 1000:
            raise ValueError("output timeout must be between 0 and 1 second")
        _byte_count(max_bytes, "max_bytes", 1)
        with self._lock:
            self._ensure_open()
            out = self._offsets[0] if stdout_offset is None else _byte_count(stdout_offset, "stdout_offset")
            err = self._offsets[1] if stderr_offset is None else _byte_count(stderr_offset, "stderr_offset")
            if out + err > self._budget:
                raise ValueError("output offsets exceed the combined job budget")
            seeking = stdout_offset is not None or stderr_offset is not None
            batch = self._read(out, err, max_bytes, math.ceil(timeout * 1000), seeking=seeking)
            self._offsets = (batch.stdout_offset, batch.stderr_offset)
            return batch

    def _read(self, out, err, max_bytes, timeout_ms, *, seeking=False):
        """Fetch while holding the job lock. The caller advances only delivered cursors."""
        if self._result is not None:
            return _result_page(self._result, out, err, max_bytes)
        with self._sandbox._transaction(allow_invalid_offset=seeking):
            response = self._request("job.output", stdout_offset=out, stderr_offset=err,
                                     max_bytes=max_bytes, timeout_ms=timeout_ms)
            stdout = decode_output(response, "stdout", max_bytes)
            stderr = decode_output(response, "stderr", max_bytes)
            next_out = integer(response.get("stdout_offset"), "stdout_offset")
            next_err = integer(response.get("stderr_offset"), "stderr_offset")
            if next_out != out + len(stdout) or next_err != err + len(stderr):
                raise ProtocolError("job.output byte offsets do not match the data")
            if self._observed is None:
                self._observed = (_ObservedStream(), _ObservedStream())
            seen_out, seen_err = self._observed
            high_out, high_err = len(seen_out.data), len(seen_err.data)
            if (len(stdout) + len(stderr) > max_bytes
                    or max(high_out, next_out) + max(high_err, next_err) > self._budget):
                raise ProtocolError("job.output exceeds the requested output budget")
            eof = response.get("eof")
            if type(eof) is not bool:
                raise ProtocolError("invalid job.output eof")
            if self._end is not None and (
                    next_out > self._end[0] or next_err > self._end[1]
                    or eof != ((next_out, next_err) == self._end)):
                raise ProtocolError("job.output contradicts previously confirmed EOF")
            if not stdout and not stderr and (out < high_out or err < high_err):
                raise ProtocolError("job.output made no progress despite known unread bytes")
            if eof:
                if next_out < high_out or next_err < high_err:
                    raise ProtocolError("job.output EOF precedes previously observed output")
                self._end = (next_out, next_err)
            seen_out.record(out, stdout)
            seen_err.record(err, stderr)
            return OutputBatch(stdout, stderr, next_out, next_err, eof)

    def iter_output(self, *, max_bytes=65_536) -> Iterator[OutputChunk]:
        """Yield binary fragments until EOF. Only order within each stream is defined."""
        _byte_count(max_bytes, "max_bytes", 1)
        return self._iter_output(max_bytes=max_bytes)

    def _iter_output(self, *, max_bytes=65_536, first_max_bytes=None, cancelled=None):
        while cancelled is None or not cancelled.is_set():
            with self._lock:
                self._ensure_open()
                out, err = self._offsets
                # Empty polls keep the smaller callback page until either stream advances.
                size = first_max_bytes if first_max_bytes and not (out or err) else max_bytes
                batch = self._read(out, err, size, timeout_ms=_STREAM_POLL_MS)
                self._offsets = (batch.stdout_offset, err)
            if batch.stdout:
                yield OutputChunk("stdout", batch.stdout)
            if batch.stderr:
                # The user may switch to read_output() while this iterator is
                # paused. Preserve unread stderr and discard a stale page.
                with self._lock:
                    self._ensure_open()
                    if self._offsets != (batch.stdout_offset, err):
                        continue
                    self._offsets = (batch.stdout_offset, batch.stderr_offset)
                yield OutputChunk("stderr", batch.stderr)
            if batch.eof:
                return
            if not batch.stdout and not batch.stderr:
                time.sleep(0)

    def _poll(self, *, cancellable=False):
        # Every job shares the same sequential transport. A long wait on any
        # one of them would also stall other jobs' output and cancellation.
        with self._sandbox._state_lock:
            short_wait = cancellable or bool(self._sandbox._streaming_jobs)
        done = self._request("job.wait", timeout_ms=_STREAM_POLL_MS if short_wait else MAX_WAIT_MS)
        if done.get("type") == "job.pending":
            if not isinstance(done.get("state"), str) or done["state"] not in STATES:
                raise ProtocolError("invalid job.pending state")
            return
        if done.get("type") != "job.done":
            raise ProtocolError("expected job.done or job.pending")
        if (policy_reference(done) != self._reference
                or digest(done.get("policy_hash"), "policy_hash") != self._policy_hash):
            raise ProtocolError("job.done policy identity mismatch")
        result = Result.from_wire(done)
        if not result.cleanup_completed:
            raise CleanupError("Runtime could not confirm cleanup", details={"result": result})
        end = (len(result.stdout), len(result.stderr))
        if sum(end) > self._budget:
            raise ProtocolError("job.done exceeds the requested output budget")
        if self._end is not None and self._end != end:
            raise ProtocolError("job.done lengths do not match job.output")
        if self._observed is not None:
            for seen, data in zip(self._observed, (result.stdout, result.stderr)):
                if len(seen.data) > len(data):
                    raise ProtocolError("job.done lengths do not match job.output")
                seen.check(0, data)
            self._observed = None
        self._end = end
        self._result = result
        # All subsequent reads are local, including seeks and replay.
        with self._sandbox._state_lock:
            self._sandbox._streaming_jobs.discard(self.job_id)

    def wait(self) -> Result:
        """Wait for the full result and confirm cleanup. Output remains readable until close."""
        return self._wait()

    def _wait(self, cancelled=None):
        while cancelled is None or not cancelled.is_set():
            with self._lock:
                self._ensure_open()
                if self._result is None:
                    with self._sandbox._transaction():
                        self._poll(cancellable=cancelled is not None)
                if self._result is not None:
                    return self._result
            # Allow another thread to kill or close this job between bounded waits.
            time.sleep(0)

    def _kill(self):
        if not self._killed and self._result is None:
            self._request("job.kill")
            self._killed = True

    def kill(self) -> None:
        """Request cancellation. Use wait() for the result and cleanup evidence."""
        with self._lock:
            self._ensure_open()
            with self._sandbox._transaction():
                self._kill()

    def close(self) -> None:
        """Cancel any unfinished job, confirm cleanup, then release the job and policy."""
        with self._lock:
            if self._closed or self._client.closed:
                return
            self._closed = True
            with self._sandbox._transaction():
                self._kill()
                while self._result is None:
                    self._poll()
                    if self._result is None:
                        time.sleep(0)
                self._request("job.forget")
                self._sandbox._forget_policy(self._client, self._reference)

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
