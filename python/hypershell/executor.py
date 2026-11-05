"""One owned Rust Runtime and a clean, one-use Python clone pool."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import sys
import threading
import time

from .client import Client
from .errors import CleanupError, HypershellError, ProtocolError
from .result import STATES, Result, integer, profile_hash
from .sandbox import _text, _timeout_ms

# The real transport, captured so tests that monkeypatch ``Client`` (and thus
# never spawn a runtime) are not mistaken for a real macOS client below.
_RealClient = Client


def _arguments(value):
    """Copy a finite JSON object before queued callers can mutate it."""
    if type(value) is not dict:
        raise TypeError("args must be a JSON object")

    def check(item, depth=0):
        if depth > 64:
            raise ValueError("args exceeds the JSON nesting limit")
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str:
                    raise TypeError("JSON object keys must be strings")
                check(child, depth + 1)
        elif type(item) is list:
            for child in item:
                check(child, depth + 1)
        elif type(item) is float:
            if not math.isfinite(item):
                raise ValueError("JSON numbers must be finite")
        elif type(item) not in (str, int, bool, type(None)):
            raise TypeError("args supports only JSON values")

    check(value)
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("args must be finite UTF-8 JSON") from error


def _payload(*, code=None, path=None, fn=None, args=None):
    if sum(value is not None for value in (code, path, fn)) != 1:
        raise ValueError("select exactly one of code, path or fn")
    if fn is not None:
        fn = _text(fn, "fn")
        parts = fn.split(":")
        if len(parts) != 2 or any(not part or not all(piece.isascii() and piece.isidentifier() for piece in part.split(".")) for part in parts):
            raise ValueError("fn must be a module:qualified_name string")
        return {"call": fn, "args": _arguments(args)}
    if args is not None:
        raise ValueError("args is only supported with fn")
    if code is not None:
        return {"code": _text(code, "code")}
    path = _text(os.fspath(path), "path")
    if not path:
        raise ValueError("path must be nonempty")
    # The clone's cwd is its private scratch; resolve against the caller's cwd.
    return {"path": str(Path(path).absolute())}


class Executor:
    """Run code in fresh constrained clones, without forking the SDK process.

    ``submit`` returns concurrent.futures.Future; arguments and results use the
    shared JSON protocol. Python callable objects and pickle are unsupported.
    """

    def __init__(self, *, profile="python-code", workers=2):
        self.profile = _text(os.fspath(profile), "profile")
        if not self.profile:
            raise ValueError("profile must be nonempty")
        if type(workers) is not int:
            raise TypeError("workers must be an integer")
        if not 1 <= workers <= 32:
            raise ValueError("workers must be between 1 and 32")
        self.workers = workers
        self._profile = profile
        selected = Path(self.profile)
        self._explicit = isinstance(profile, os.PathLike) or selected.is_absolute() or selected.suffix == ".toml" or "/" in self.profile or "\\" in self.profile
        self._pool_key = "python-code" if self._explicit else self.profile
        self._client = None
        self._pool_ready = False
        self._closed = False
        self._state_lock = threading.Lock()
        self._initialization_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(workers)
        self._threads = None
        self._thread_prefix = f"hypershell-executor-{id(self):x}"
        self._closing = threading.local()

    def _ensure_open(self):
        if self._closed:
            raise HypershellError("Executor is closed", code="executor_closed")

    def _registration(self):
        if self._explicit:
            try:
                return {"source": Path(self.profile).read_text(encoding="utf-8")}
            except (OSError, UnicodeError) as error:
                raise HypershellError(f"cannot read profile {self.profile}: {error}", code="profile_io") from error
        return {"profile": self.profile}

    def _get_client(self):
        with self._initialization_lock:
            with self._state_lock:
                self._ensure_open()
                if self._pool_ready:
                    return self._client
            client = Client()
            with self._state_lock:
                if self._closed:
                    client.close()
                    self._ensure_open()
                self._client = client
            try:
                if sys.platform == "darwin" and isinstance(client, _RealClient):
                    # Executor relies on the Linux zygote/pool runtime. Fail
                    # clearly instead of surfacing a missing-feature handshake
                    # error to macOS users who should use Sandbox.
                    raise HypershellError(
                        "Executor is not supported on macOS; use Sandbox instead",
                        code="unsupported_platform",
                    )
                if "zygote" not in client.handshake.get("features", []):
                    raise ProtocolError("runtime handshake is missing the zygote feature")
                ready = client.request("pool.ensure", profile=self._pool_key, workers=self.workers)
                pids = ready.get("spare_pids")
                pid = integer(ready.get("template_pid"), "template_pid", 1, (1 << 32) - 1)
                if ready.get("type") != "pool.ready" or ready.get("profile") != self._pool_key or integer(ready.get("workers"), "workers", 1, 32) != self.workers:
                    raise ProtocolError("invalid pool.ensure acknowledgement")
                if not isinstance(pids, list) or len(pids) != self.workers:
                    raise ProtocolError("invalid pool spare identities")
                for spare in pids:
                    integer(spare, "spare_pid", 1, (1 << 32) - 1)
                if len(set(pids)) != len(pids) or pid in pids:
                    raise ProtocolError("pool contains duplicate process identities")
                with self._state_lock:
                    self._ensure_open()
                    self._pool_ready = True
                return client
            except BaseException:
                self._close(wait=False)
                raise

    def __enter__(self):
        self._get_client()
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False

    def run(self, *, code=None, path=None, timeout=None):
        return self._run(_payload(code=code, path=path), _timeout_ms(timeout))

    def call(self, fn, args, *, timeout=None):
        return self._run(_payload(fn=fn, args=args), _timeout_ms(timeout))

    def submit(self, *, code=None, path=None, fn=None, args=None, timeout=None):
        payload = _payload(code=code, path=path, fn=fn, args=args)
        timeout_ms = _timeout_ms(timeout)
        with self._state_lock:
            self._ensure_open()
            if self._threads is None:
                self._threads = ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix=self._thread_prefix)
            return self._threads.submit(self._run, payload, timeout_ms)

    async def run_async(self, **kwargs):
        return await asyncio.to_thread(self.run, **kwargs)

    def session(self):
        raise NotImplementedError("Executor.session is not implemented")

    def _run(self, payload, timeout_ms):
        registration = self._registration()
        with self._slots:
            client = self._get_client()
            try:
                policy = client.request("policy.register", **registration)
                if policy.get("type") != "policy_ok":
                    raise ProtocolError("expected policy_ok")
                generation = integer(policy.get("generation"), "generation", 1)
                expected_hash = profile_hash(policy.get("profile_hash"))
                fields = dict(generation=generation, pool=self._pool_key, **payload)
                if timeout_ms is not None:
                    fields["timeout_ms"] = timeout_ms
                started = client.request("job.run", **fields)
                job_id = started.get("job_id")
                if started.get("type") != "job.started" or not isinstance(job_id, str) or not job_id:
                    raise ProtocolError("expected job.started with an opaque job_id")
                if integer(started.get("generation"), "generation", 1) != generation or profile_hash(started.get("profile_hash")) != expected_hash:
                    raise ProtocolError("job.started policy identity mismatch")
                while True:
                    done = client.request("job.wait", job_id=job_id, timeout_ms=100)
                    if done.get("job_id") != job_id:
                        raise ProtocolError("job.wait job identity mismatch")
                    if done.get("type") != "job.pending":
                        break
                    if not isinstance(done.get("state"), str) or done["state"] not in STATES:
                        raise ProtocolError("invalid job.pending state")
                    time.sleep(0)
                if done.get("type") != "job.done":
                    raise ProtocolError("expected job.done or job.pending")
                result = Result.from_wire(job_id, done.get("result"))
                if result.generation != generation or result.profile_hash != expected_hash:
                    raise ProtocolError("job.done policy identity mismatch")
                if not result.reaped:
                    raise CleanupError("Runtime could not confirm clone cleanup", details={"result": result})
                forgotten = client.request("job.forget", job_id=job_id)
                if forgotten.get("type") != "job.forgotten" or forgotten.get("job_id") != job_id:
                    raise ProtocolError("invalid job.forget acknowledgement")
                forgotten = client.request("policy.forget", generation=generation)
                if forgotten.get("type") != "policy.forgotten" or integer(forgotten.get("generation"), "generation", 1) != generation:
                    raise ProtocolError("invalid policy.forget acknowledgement")
                return result
            except BaseException as failure:
                # A missing acknowledgement can hide a started job. Closing the
                # owned Runtime cancels all jobs and confirms its cleanup once.
                try:
                    self._close(wait=False)
                except HypershellError as cleanup:
                    raise cleanup from failure
                raise

    def _close(self, *, wait):
        # Cancelling a queued Future invokes its callbacks synchronously. A
        # callback may close this same owner while shutdown holds its lock.
        if getattr(self._closing, "active", False):
            return
        self._closing.active = True
        try:
            self._finish_close(wait=wait)
        finally:
            self._closing.active = False

    def _finish_close(self, *, wait):
        with self._state_lock:
            self._closed = True
            client, threads = self._client, self._threads
        if threads is not None:
            threads.shutdown(wait=False, cancel_futures=True)
        try:
            if client is not None:
                client.close()
        finally:
            if threads is not None and wait:
                threads.shutdown(wait=True)

    def close(self):
        # Future callbacks run in worker threads and may also close their owner.
        self._close(wait=not threading.current_thread().name.startswith(self._thread_prefix))
