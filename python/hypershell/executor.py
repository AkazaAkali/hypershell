"""One-use Linux Python workers controlled by the same Runtime as Sandbox."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import threading

from ._platform import DEFAULT_PROFILE
from .errors import HypershellError
from .sandbox import Sandbox, _job_fields, _text, _validate_callback


def _arguments(value):
    """Copy JSON kwargs before a queued submission can observe caller changes."""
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
        target = _text(fn, "fn")
        parts = target.split(":")
        if len(parts) != 2 or any(
            not all(piece.isascii() and piece.isidentifier() for piece in part.split("."))
            for part in parts
        ):
            raise ValueError("fn must be a module:qualified_name string")
        return {"call": target, "args": _arguments(args)}
    if args is not None:
        raise ValueError("args is only supported with fn")
    if code is not None:
        return {"code": _text(code, "code")}
    script = _text(os.fspath(path), "path")
    if not script:
        raise ValueError("path must be nonempty")
    return {"path": os.path.abspath(script)}


class Executor:
    """Run Python inputs in independently prepared one-use workers."""

    def __init__(self, *, profile=DEFAULT_PROFILE, workspace=None, agent_root=None, workers=2):
        if type(workers) is not int:
            raise TypeError("workers must be an integer")
        if not 1 <= workers <= 32:
            raise ValueError("workers must be between 1 and 32")
        self._sandbox = Sandbox(profile=profile, workspace=workspace, agent_root=agent_root)
        self.profile = profile
        self.workers = workers
        self._threads = None
        self._thread_prefix = f"hypershell-executor-{id(self):x}"
        self._lock = threading.Lock()
        self._closed = False
        self._closing = threading.local()

    @classmethod
    def from_file(cls, path, *, workspace=None, agent_root=None, workers=2):
        """Select one complete v1 TOML policy file."""
        executor = cls(workers=workers)
        executor._sandbox = Sandbox.from_file(path, workspace=workspace, agent_root=agent_root)
        executor.profile = os.fspath(path)
        return executor

    def __enter__(self):
        self._sandbox.__enter__()
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False

    def run(self, *, code=None, path=None, on_output=None, **options):
        fields = _payload(code=code, path=path)
        return self._sandbox._run_job({**fields, **_job_fields(**options)}, on_output=on_output)

    def call(self, fn, args, *, on_output=None, **options):
        fields = _payload(fn=fn, args=args)
        return self._sandbox._run_job({**fields, **_job_fields(**options)}, on_output=on_output)

    def submit(self, *, code=None, path=None, fn=None, args=None, on_output=None, **options):
        return self._submit(None, code=code, path=path, fn=fn, args=args, on_output=on_output, **options)

    def _submit(self, cancelled, /, *, code=None, path=None, fn=None, args=None, on_output=None, **options):
        _validate_callback(on_output)
        fields = {**_payload(code=code, path=path, fn=fn, args=args), **_job_fields(**options)}
        with self._lock:
            if self._closed:
                raise HypershellError("Executor is closed", code="executor_closed")
            if self._threads is None:
                self._threads = ThreadPoolExecutor(
                    max_workers=self.workers, thread_name_prefix=self._thread_prefix
                )
            return self._threads.submit(self._sandbox._run_job, fields, on_output=on_output,
                                        cancelled=cancelled)

    async def run_async(self, **options):
        cancelled = threading.Event()
        worker = self._submit(cancelled, **options)
        result = asyncio.wrap_future(worker)
        try:
            # Keep the worker's completion observable after asyncio cancellation.
            return await asyncio.shield(result)
        except asyncio.CancelledError:
            cancelled.set()
            if not worker.cancel():
                # Repeated cancel() calls must not detach a worker during cleanup.
                while not result.done():
                    try:
                        await asyncio.shield(result)
                    except asyncio.CancelledError:
                        continue
                result.result()  # Surface failures, especially unconfirmed cleanup.
            raise

    def session(self):
        raise HypershellError(
            "Worker sessions are deferred", code="policy_unsupported", exit_code=126
        )

    def close(self):
        # Future callbacks may run synchronously during shutdown.
        if getattr(self._closing, "active", False):
            return
        self._closing.active = True
        try:
            with self._lock:
                self._closed = True
                threads = self._threads
            if threads is not None:
                threads.shutdown(wait=False, cancel_futures=True)
            try:
                self._sandbox.close()
            finally:
                if threads is not None and not threading.current_thread().name.startswith(self._thread_prefix):
                    threads.shutdown(wait=True)
        finally:
            self._closing.active = False
