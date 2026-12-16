"""Bounded, sequential proto=3 transport to an owned Rust stdio service."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import platform
import selectors
import queue
import struct
import subprocess
import sys
import threading
import time
from typing import Any

from .errors import CleanupError, HypershellError, ProtocolError, RuntimeUnavailable
from ._platform import native_identity
from ._runtime import (
    RuntimeMissingError, RuntimePermissionError, RuntimeValidationError,
    expected_runtime_version, verified_runtime,
)
from ._version import VERSION

PROTOCOL_VERSION = 3
MAX_FRAME_BYTES = 8_388_608
MAX_WAIT_MS = 1000
STDERR_TAIL_BYTES = 65_536
MAX_REQUEST_ID = (1 << 64) - 1
EXPECTED_RUNTIME_VERSION = expected_runtime_version(VERSION)
_RELEASES_URL = "https://gitcode.com/openeuler/hypershell/releases"
_RESPONSE_TYPES = {
    "hello": {"hello_ok"},
    "policy.register": {"policy_ok"},
    "policy.forget": {"policy.forgotten"},
    "job.run": {"job.started"},
    "job.output": {"job.output"},
    "job.wait": {"job.pending", "job.done"},
    "job.kill": {"job.killed"},
    "job.list": {"job.list"},
    "job.inspect": {"job.info"},
    "job.forget": {"job.forgotten"},
    "pool.ensure": {"pool.ready"},
    "pool.drop": {"pool.dropped"},
}
# Older proto=3 services can still run jobs without incremental output.
REQUIRED_FEATURES = frozenset({"exec"} | (
    _RESPONSE_TYPES.keys() - {"hello", "pool.ensure", "pool.drop", "job.output"}
))


def bundled_runtime_path() -> Path:
    """Return the location of the runtime in a bundled SDK distribution."""
    return Path(__file__).resolve().parent / "bin" / ("hypershell.exe" if sys.platform == "win32" else "hypershell")


def runtime_path() -> Path:
    """Return the fixed runtime path for this platform."""
    return Path("/usr/bin/hypershell") if sys.platform == "linux" else bundled_runtime_path()


def _linux_install_hint() -> str:
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        release = {}
    distribution = {release.get("ID", "").lower(), *release.get("ID_LIKE", "").lower().split()}
    linux_arch = platform.machine().lower()
    package_version = EXPECTED_RUNTIME_VERSION.replace("-", "~")
    if distribution & {"ubuntu", "debian"}:
        arch = "arm64" if linux_arch in {"aarch64", "arm64"} else "amd64"
        artifact = f"hypershell_{package_version}-1_{arch}.deb"
        package_manager = "apt"
    elif distribution & {"openeuler", "rhel", "fedora", "centos"}:
        arch = "aarch64" if linux_arch in {"aarch64", "arm64"} else "x86_64"
        artifact = f"hypershell-{package_version}-1.{arch}.rpm"
        package_manager = "dnf"
    else:
        return (f"For RPM- and DEB-based distributions, download the matching package from the Hypershell "
                f"releases at {_RELEASES_URL} once it is published, then install it with your package manager.")
    return (f"Download `{artifact}` from the Hypershell releases at {_RELEASES_URL} once it is published, "
            f"then install it with `sudo {package_manager} install ./{artifact}` from the download directory.")


def macos_install_hint() -> str:
    _, wheel_platform = native_identity()
    wheel = f"hypershell_runtime-{VERSION}-py3-none-{wheel_platform}.whl"
    return (f"Download `{wheel}` from the Hypershell releases at {_RELEASES_URL} once it is published, "
            f"then run `python -m pip install --force-reinstall ./{wheel}` in your SDK environment "
            "from the download directory.")


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-JSON numeric constant {value}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def _abort_startup(process: subprocess.Popen[bytes], timeout: float) -> None:
    """Reap a service which has not received hello or started any workload."""
    errors = []
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError as exc:
                errors.append(str(exc))
    try:
        process.kill()
    except ProcessLookupError:
        pass
    except OSError as exc:
        errors.append(str(exc))
    try:
        process.wait(timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        errors.append(str(exc))
    if errors:
        raise CleanupError("cannot confirm failed runtime startup cleanup: " + "; ".join(errors))


class Client:
    """Own one service process and serialize requests on its private pipes.

    Responses are never retried: a failed ``job.run`` may already have started.
    ``close`` may run from another thread to cancel a request awaiting a reply.
    """

    def __init__(
        self,
        binary: Path | None = None,
        *,
        request_timeout: float = 10.0,
        shutdown_timeout: float = 5.0,
    ) -> None:
        for name, value in (("request_timeout", request_timeout),
                            ("shutdown_timeout", shutdown_timeout)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a finite positive number")
        self._request_timeout = float(request_timeout)
        self._shutdown_timeout = float(shutdown_timeout)
        self._requests = threading.Lock()
        self._lifecycle = threading.Lock()
        self._closed = threading.Event()
        self._close_done = threading.Event()
        self._close_error: CleanupError | None = None
        self._next_id = 1
        self._stderr_lock = threading.Lock()
        self._stderr_tail = bytearray()
        self._stderr_stop = threading.Event()
        self._stderr_error: OSError | ValueError | None = None
        self.handshake: dict[str, Any] = {}

        use_system_runtime = binary is None and sys.platform == "linux"
        path = runtime_path() if binary is None else Path(binary)
        if not path.is_absolute():
            raise RuntimeUnavailable("runtime path must be absolute; PATH lookup is disabled")
        process = None
        try:
            with verified_runtime(path, VERSION, check_version=False, require_root=use_system_runtime) as runtime_fd:
                launch = {
                    "env": {**os.environ, "HYPERSHELL_WINDOWS_PYTHON": sys._base_executable},
                } if sys.platform == "win32" else {
                    "executable": str(path) if sys.platform == "darwin" else f"/proc/self/fd/{runtime_fd}",
                    "pass_fds": (runtime_fd,),
                }
                process = subprocess.Popen(
                    [str(path), "serve", "--stdio"],
                    **launch,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    close_fds=True,
                )
        except BaseException as exc:
            if process is not None:
                try:
                    _abort_startup(process, self._shutdown_timeout)
                except CleanupError as cleanup:
                    raise cleanup from exc
            if isinstance(exc, (OSError, RuntimeValidationError)):
                if use_system_runtime:
                    if isinstance(exc, RuntimeMissingError):
                        raise RuntimeUnavailable(
                            f"Hypershell runtime {EXPECTED_RUNTIME_VERSION} is missing at {path}. {_linux_install_hint()}"
                        ) from exc
                    permission_failure = (isinstance(exc, (PermissionError, RuntimePermissionError))
                                          or isinstance(exc.__cause__, PermissionError))
                    code = "runtime_permission" if permission_failure else "runtime_invalid"
                    raise RuntimeUnavailable(f"cannot start verified runtime {path}: {exc}", code=code) from exc
                message = f"cannot start verified runtime {path}: {exc}"
                if binary is None and sys.platform == "darwin" and isinstance(exc, RuntimeMissingError):
                    message += f". {macos_install_hint()}"
                raise RuntimeUnavailable(message) from exc
            raise
        self._process = process
        assert self._process.stdin is not None
        assert self._process.stdout is not None
        assert self._process.stderr is not None
        self._input_fd = self._process.stdin.fileno()
        self._output_fd = self._process.stdout.fileno()
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr, name="hypershell-stderr", daemon=True
        )
        try:
            self._stderr_thread.start()
            if sys.platform != "win32":
                os.set_blocking(self._input_fd, False)
                os.set_blocking(self._output_fd, False)
            # The serving process supplies the version; no separate --version exec.
            hello = self.request("hello", proto=PROTOCOL_VERSION)
            if type(hello.get("proto")) is not int or hello["proto"] != PROTOCOL_VERSION:
                raise ProtocolError(f"runtime did not accept proto={PROTOCOL_VERSION}")
            if hello.get("version") != EXPECTED_RUNTIME_VERSION:
                raise ProtocolError(
                    "runtime version does not match this SDK: "
                    f"expected {EXPECTED_RUNTIME_VERSION!r}, got {hello.get('version')!r}"
                )
            features = hello.get("features")
            if not isinstance(features, list) or not all(
                isinstance(item, str) for item in features
            ) or not REQUIRED_FEATURES.issubset(features):
                raise ProtocolError("runtime handshake is missing required features")
            if not isinstance(hello.get("probe"), dict):
                raise ProtocolError("runtime handshake has no probe report")
            self.handshake = hello
        except BaseException:
            self._close_preserving_error()
            raise

    @property
    def stderr_tail(self) -> bytes:
        """Bounded runtime diagnostics, kept separately from framed stdout."""
        with self._stderr_lock:
            return bytes(self._stderr_tail)

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    def _drain_stderr(self) -> None:
        assert self._process.stderr is not None
        try:
            if sys.platform == "win32":
                with self._lifecycle:
                    if self._stderr_stop.is_set():
                        return
                    fd = os.dup(self._process.stderr.fileno())
                try:
                    while not self._stderr_stop.is_set() and (chunk := os.read(fd, 16_384)):
                        with self._stderr_lock:
                            self._stderr_tail.extend(chunk)
                            del self._stderr_tail[:-STDERR_TAIL_BYTES]
                finally:
                    os.close(fd)
                return
            with selectors.DefaultSelector() as selector:
                with self._lifecycle:
                    if self._stderr_stop.is_set():
                        return
                    fd = self._process.stderr.fileno()
                    os.set_blocking(fd, False)
                    selector.register(fd, selectors.EVENT_READ)
                while not self._stderr_stop.is_set():
                    if not selector.select(0.05):
                        continue
                    try:
                        with self._lifecycle:
                            if self._stderr_stop.is_set():
                                break
                            chunk = os.read(fd, 16_384)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not chunk:
                        break
                    with self._stderr_lock:
                        self._stderr_tail.extend(chunk)
                        del self._stderr_tail[:-STDERR_TAIL_BYTES]
        except (OSError, ValueError) as exc:
            # close() may close this pipe after its bounded join.
            if not self._stderr_stop.is_set():
                self._stderr_error = exc

    def _ensure_open(self) -> None:
        if self.closed:
            raise HypershellError("runtime client is closed", code="client_closed")

    def _ready(self, fd: int, *, writing: bool, deadline: float) -> None:
        with selectors.DefaultSelector() as selector:
            with self._lifecycle:
                self._ensure_open()
                selector.register(fd, selectors.EVENT_WRITE if writing else selectors.EVENT_READ)
            while True:
                self._ensure_open()
                if self._stderr_error is not None:
                    raise ProtocolError(f"runtime stderr drain failed: {self._stderr_error}",
                                        details={"stderr_tail": self.stderr_tail})
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ProtocolError("runtime request timed out; request was not retried")
                try:
                    if selector.select(min(remaining, 0.05)):
                        return
                except InterruptedError:
                    continue

    def _windows_pipe(self, fd: int, deadline: float, operation):
        result = queue.Queue(maxsize=1)
        with self._lifecycle:
            self._ensure_open()
            owned = os.dup(fd)

        def work() -> None:
            try:
                value = operation(owned)
            except Exception as error:
                value = error
            finally:
                os.close(owned)
            result.put_nowait(value)

        try:
            threading.Thread(target=work, daemon=True, name="hypershell-pipe").start()
        except BaseException:
            os.close(owned)
            raise
        while True:
            self._ensure_open()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProtocolError("runtime request timed out; request was not retried")
            try:
                value = result.get(timeout=min(remaining, 0.05))
            except queue.Empty:
                continue
            if isinstance(value, Exception):
                raise value
            return value

    def _read_exact(self, length: int, deadline: float) -> bytes:
        if sys.platform == "win32":
            def read(fd):
                data = bytearray()
                while len(data) < length:
                    chunk = os.read(fd, min(length - len(data), 65_536))
                    if not chunk:
                        raise ProtocolError("runtime closed its response pipe before a complete frame")
                    data.extend(chunk)
                return bytes(data)
            return self._windows_pipe(self._output_fd, deadline, read)
        result = bytearray()
        while len(result) < length:
            self._ready(self._output_fd, writing=False, deadline=deadline)
            try:
                with self._lifecycle:
                    self._ensure_open()
                    chunk = os.read(self._output_fd, min(length - len(result), 65_536))
            except (BlockingIOError, InterruptedError):
                continue
            if not chunk:
                raise ProtocolError("runtime closed its response pipe before a complete frame")
            result.extend(chunk)
        return bytes(result)

    def _write_frame(self, body: bytes, deadline: float) -> None:
        frame = memoryview(struct.pack(">I", len(body)) + body)
        if sys.platform == "win32":
            def write(fd):
                remaining = frame
                while remaining:
                    size = os.write(fd, remaining[:65_536])
                    if size <= 0:
                        raise ProtocolError("runtime request pipe made no progress")
                    remaining = remaining[size:]
            self._windows_pipe(self._input_fd, deadline, write)
            return
        while frame:
            self._ready(self._input_fd, writing=True, deadline=deadline)
            try:
                with self._lifecycle:
                    self._ensure_open()
                    size = os.write(self._input_fd, frame[:65_536])
            except (BlockingIOError, InterruptedError):
                continue
            if size <= 0:
                raise ProtocolError("runtime request pipe made no progress")
            frame = frame[size:]

    def _read_response(self, request_id: int, deadline: float) -> dict[str, Any]:
        length = struct.unpack(">I", self._read_exact(4, deadline))[0]
        if not 1 <= length <= MAX_FRAME_BYTES:
            raise ProtocolError(f"runtime response frame has invalid length {length}")
        try:
            response = json.loads(
                self._read_exact(length, deadline).decode("utf-8"),
                parse_constant=_reject_constant,
                object_pairs_hook=_unique_object,
            )
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise ProtocolError("runtime response is not valid UTF-8 JSON") from exc
        if not isinstance(response, dict):
            raise ProtocolError("runtime response must be a JSON object")
        if type(response.get("id")) is not int or response["id"] != request_id:
            raise ProtocolError("runtime response id does not match the request")
        if not isinstance(response.get("type"), str) or not response["type"]:
            raise ProtocolError("runtime response has no valid message type")
        if response["type"] == "error":
            if not isinstance(response.get("code"), str) or not response["code"] \
                    or not isinstance(response.get("message"), str) \
                    or type(response.get("exit_code")) is not int \
                    or not 1 <= response["exit_code"] <= 255:
                raise ProtocolError("runtime returned a malformed error response")
        return response

    def request(self, kind: str, **fields: Any) -> dict[str, Any]:
        """Send once, validate the correlated response, and retain remote errors."""
        if not isinstance(kind, str) or not kind or "id" in fields or "type" in fields:
            raise ValueError("request requires a message type and no reserved id/type fields")
        with self._requests:
            self._ensure_open()
            if self._next_id > MAX_REQUEST_ID:
                self._close_preserving_error()
                raise ProtocolError("request id space is exhausted")
            request_id = self._next_id
            # Encode fully before writing, so invalid local input leaves framing intact.
            try:
                body = json.dumps(
                    {"id": request_id, "type": kind, **fields},
                    ensure_ascii=False, allow_nan=False, separators=(",", ":"),
                ).encode("utf-8")
            except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
                raise ValueError("request is not valid UTF-8 JSON") from exc
            if not 1 <= len(body) <= MAX_FRAME_BYTES:
                raise ValueError("request exceeds the 8 MiB frame limit")
            self._next_id += 1
            deadline = time.monotonic() + self._request_timeout
            try:
                self._write_frame(body, deadline)
                response = self._read_response(request_id, deadline)
                if response["type"] != "error" and kind in _RESPONSE_TYPES \
                        and response["type"] not in _RESPONSE_TYPES[kind]:
                    raise ProtocolError(f"unexpected runtime response to {kind!r}")
            except (ProtocolError, OSError, ValueError) as exc:
                self._close_preserving_error()
                if isinstance(exc, ProtocolError):
                    raise
                raise ProtocolError(
                    f"runtime transport failed; request was not retried: {exc}",
                    details={"stderr_tail": self.stderr_tail},
                ) from exc
            except BaseException:
                self._close_preserving_error()
                raise
            if response["type"] == "error":
                if response["code"] in {
                    "unauthorized", "invalid_frame", "hello_required", "unsupported_version"
                }:
                    self._close_preserving_error()
                raise HypershellError(
                    response["message"], code=response["code"],
                    exit_code=response["exit_code"], details=response,
                )
            return response

    def _close_preserving_error(self) -> None:
        original = sys.exception()
        try:
            self.close()
        except CleanupError as cleanup:
            # The original failure stays primary; callers can inspect close() again.
            if original is not None:
                original.add_note(str(cleanup))

    def _terminate_and_reap(self) -> None:
        if sys.platform == "win32" and self._process.poll() is None:
            self._close_error = CleanupError(
                "runtime required forced termination; workload cleanup is not confirmed",
                details={"stderr_tail": self.stderr_tail},
            )
        if self._process.poll() is None:
            try:
                self._process.terminate()
            except ProcessLookupError:
                pass
        try:
            self._process.wait(timeout=self._shutdown_timeout)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait(timeout=2)
            self._close_error = CleanupError(
                "runtime required SIGKILL; workload cleanup is not confirmed",
                details={"stderr_tail": self.stderr_tail},
            )

    def close(self) -> None:
        """EOF and reap the owned service, escalating with bounded waits.

        A forced SIGKILL is reported as cleanup failure: it cannot establish that
        the Rust runtime finished reclaiming workload descendants and resources.
        """
        with self._lifecycle:
            owner = not self._closed.is_set()
            if owner:
                self._closed.set()
        if not owner:
            # A close from another thread has bounded waits, too.
            if not self._close_done.wait(2 * self._shutdown_timeout + 3):
                raise CleanupError("concurrent runtime shutdown did not finish")
            if self._close_error is not None:
                raise self._close_error
            return
        interrupted: BaseException | None = None
        try:
            assert self._process.stdin is not None
            try:
                self._process.stdin.close()
            except OSError:
                pass
            try:
                deadline = time.monotonic() + self._shutdown_timeout
                # EOF wakes the existing reader without Popen's timed-wait sleep.
                # It is not proof of exit: still reap within the same deadline.
                if self._stderr_thread.ident is not None:
                    try:
                        self._stderr_thread.join(timeout=self._shutdown_timeout)
                    except BaseException as exc:
                        interrupted = exc
                self._process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                self._terminate_and_reap()
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._close_error = CleanupError(f"cannot confirm runtime shutdown: {exc}")
        except BaseException as exc:
            interrupted = exc
            try:
                self._terminate_and_reap()
            except (OSError, subprocess.TimeoutExpired) as cleanup:
                self._close_error = CleanupError(f"cannot confirm runtime shutdown: {cleanup}")
        finally:
            self._stderr_stop.set()
            if self._stderr_thread.ident is not None:
                try:
                    self._stderr_thread.join(timeout=0.25)
                except BaseException as exc:
                    if interrupted is None:
                        interrupted = exc
            with self._lifecycle:
                for stream in (self._process.stdin, self._process.stdout, self._process.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
            if self._process.returncode not in (0, 130, 143) \
                    and self._close_error is None:
                self._close_error = CleanupError(
                    f"runtime exited during shutdown with status {self._process.returncode}",
                    details={"stderr_tail": self.stderr_tail},
                )
            if self._stderr_error is not None and self._close_error is None:
                self._close_error = CleanupError(
                    f"runtime stderr drain failed: {self._stderr_error}",
                    details={"stderr_tail": self.stderr_tail},
                )
            self._close_done.set()
        if interrupted is not None:
            if self._close_error is not None:
                interrupted.add_note(str(self._close_error))
            raise interrupted
        if self._close_error is not None:
            raise self._close_error

    def __enter__(self) -> Client:
        self._ensure_open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if exc_type is None:
            self.close()
        else:
            self._close_preserving_error()
