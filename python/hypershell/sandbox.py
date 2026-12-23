"""One owned Runtime process per Sandbox, with policy compiled by Rust."""

import base64
import inspect
import math
import os
import ntpath
import sys
import threading
from contextlib import contextmanager, nullcontext
from pathlib import Path

from .client import Client
from ._platform import DEFAULT_PROFILE
from .errors import CleanupError, HypershellError, ProtocolError
from .job import Job
from .result import MAX_OUTPUT_BYTES, U64_MAX, Result, digest, integer, policy_reference


def _submission_rejected(error):
    # Client validates and encodes the entire request before writing any bytes.
    # Transport failures after writing are reported as ProtocolError.
    if isinstance(error, ValueError):
        return True
    if isinstance(error.details, dict) and "job_id" in error.details:
        return False
    return error.code in {
        "invalid_request", "policy_invalid", "policy_rejected", "policy_unsupported",
        "command_permission_denied", "registry_full",
    } or (error.code == "execution_failed" and error.exit_code in (126, 127))


def _text(value, name):
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if "\0" in value:
        raise ValueError(f"{name} cannot contain NUL")
    try:
        value.encode("utf-8", "strict")
    except UnicodeError as error:
        raise ValueError(f"{name} must be UTF-8") from error
    return value


def _absolute_path(value, name):
    text = _text(os.fspath(value), name)
    if not Path(text).is_absolute():
        raise ValueError(f"{name} must be an absolute path")
    return text


def _working_directory(value):
    text = _text(os.fspath(value), "cwd")
    path = text
    if text.startswith("${"):
        variable, separator, suffix = text.partition("/")
        if variable not in ("${WORKSPACE}", "${AGENT_ROOT}", "${SANDBOX_TMP}"):
            raise ValueError("cwd contains an unknown or malformed policy path variable")
        path = separator + suffix
    elif sys.platform == "win32":
        drive, tail = ntpath.splitdrive(text)
        if len(drive) != 2 or drive[0].lower() not in "abcdefghijklmnopqrstuvwxyz" or drive[1] != ":":
            raise ValueError("cwd must be an absolute local Windows path")
        path = tail.replace("\\", "/")
        if not path.startswith("/"):
            raise ValueError("cwd must be an absolute local Windows path")
    elif not text.startswith("/"):
        raise ValueError("cwd must be an absolute path or an approved policy path expression")
    if path not in ("", "/") and (
        "${" in path or any(part in ("", ".", "..") for part in path[1:].split("/"))
    ):
        raise ValueError("cwd must use a normalized path")
    return text


def _names(value, name):
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{name} must be a list of names")
    return [_text(item, name) for item in value]


def _filesystem_restrictions(value):
    if not isinstance(value, dict):
        raise TypeError("filesystem must be a dict")
    checked = {}
    for key, paths in value.items():
        # add_read_only/add_read_write add grants the calling Agent approved;
        # the Runtime applies them after narrowing and before denies.
        if key not in ("read_only", "read_write", "deny", "add_read_only", "add_read_write"):
            raise ValueError("filesystem accepts only read_only, read_write, deny, "
                             "add_read_only and add_read_write")
        if not isinstance(paths, (list, tuple)):
            raise TypeError(f"filesystem.{key} must be a list of paths")
        checked[key] = [_absolute_path(path, f"filesystem.{key}") for path in paths]
    return checked


def _positive(value, name):
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if not 1 <= value <= U64_MAX:
        raise ValueError(f"{name} must be between 1 and {U64_MAX}")
    return value


def _timeout_ms(value):
    if value is None:
        return None
    if type(value) not in (int, float):
        raise TypeError("timeout must be seconds as an int or float")
    try:
        if not math.isfinite(value) or value <= 0:
            raise ValueError("timeout must be finite and positive")
        return _positive(math.ceil(value * 1000), "timeout milliseconds")
    except OverflowError as error:
        raise ValueError("timeout exceeds protocol range") from error


def _job_fields(*, cwd=None, env=None, timeout=None, max_output_bytes=None,
                max_memory_bytes=None, max_cpu_percent=None, max_processes=None,
                filesystem=None, capability_drop=None, additional_deny=None, stdin=None):
    timeout_ms = _timeout_ms(timeout)
    if max_output_bytes is not None:
        _positive(max_output_bytes, "max_output_bytes")
        if max_output_bytes > MAX_OUTPUT_BYTES:
            raise ValueError("IPC max_output_bytes cannot exceed 1048576")
    fields = {}
    if cwd is not None:
        fields["cwd"] = _working_directory(cwd)
    if env is not None:
        if not isinstance(env, dict):
            raise TypeError("env must be a dict of strings")
        checked = {}
        for key, value in env.items():
            name = _text(key, "env key")
            if not name or "=" in name:
                raise ValueError("env keys must be non-empty and NUL/= free")
            checked[name] = _text(value, "env value")
        fields["env"] = checked
    restrictions = {}
    if filesystem is not None:
        restrictions["filesystem"] = _filesystem_restrictions(filesystem)
    for name, value in (("capability_drop", capability_drop), ("additional_deny", additional_deny)):
        if value is not None:
            restrictions[name] = _names(value, name)
    if restrictions:
        fields["restrictions"] = restrictions
    if timeout_ms is not None:
        fields["timeout_ms"] = timeout_ms
    for name, value, ceiling in (
        ("max_memory_bytes", max_memory_bytes, U64_MAX),
        ("max_cpu_percent", max_cpu_percent, 100),
        ("max_processes", max_processes, 2**32 - 2),
    ):
        if value is not None:
            if _positive(value, name) > ceiling:
                raise ValueError(f"{name} cannot exceed {ceiling}")
            fields[name] = value
    if max_output_bytes is not None:
        fields["max_output_bytes"] = max_output_bytes
    if stdin is not None:
        if not isinstance(stdin, (bytes, bytearray, memoryview)):
            raise TypeError("stdin must be binary data")
        data = bytes(stdin)
        if len(data) > 1_048_576:
            raise ValueError("IPC stdin cannot exceed 1048576 bytes")
        fields["stdin"] = base64.b64encode(data).decode("ascii")
    return fields


def _command_fields(argv, **options):
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ValueError("argv must be a nonempty list of strings")
    argv = [_text(value, "argv element") for value in argv]
    if not argv[0]:
        raise ValueError("argv[0] must be nonempty")
    return {"argv": argv, **_job_fields(**options)}


def _validate_callback(on_output):
    if on_output is None:
        return
    if not callable(on_output) or any(
            inspect.iscoroutinefunction(fn) or inspect.isgeneratorfunction(fn)
            or inspect.isasyncgenfunction(fn) for fn in (on_output, on_output.__call__)):
        raise TypeError("on_output must be a synchronous, non-generator callable")


class Sandbox:
    """Run commands under one explicitly selected trusted policy."""

    def __init__(self, *, profile=DEFAULT_PROFILE, workspace=None, agent_root=None):
        self._profile = _text(profile, "profile registry name")
        if not self._profile:
            raise ValueError("profile registry name must be nonempty")
        self._source_path = None
        self._bindings = {}
        for name, value in (("workspace", workspace), ("agent_root", agent_root)):
            if value is not None:
                self._bindings[name] = _absolute_path(value, name)
        self._client = None
        self._closed = False
        self._state_lock = threading.Lock()
        self._run_lock = threading.Lock()
        # Serialize stream starts with job.wait. Always acquire before _state_lock.
        self._stream_lock = threading.Lock()
        self._streaming_jobs = set()

    @classmethod
    def from_file(cls, path, *, workspace=None, agent_root=None):
        """Use a caller-selected, complete v1 TOML document."""
        selected = _text(os.fspath(path), "policy path")
        if not selected:
            raise ValueError("policy path must be nonempty")
        sandbox = cls(workspace=workspace, agent_root=agent_root)
        sandbox._source_path = Path(selected).absolute()
        return sandbox

    def _get_client(self):
        with self._state_lock:
            if self._closed:
                raise HypershellError("Sandbox is closed", code="sandbox_closed")
            if self._client is None:
                self._client = Client()
            return self._client

    def __enter__(self):
        self._get_client()
        return self

    def __exit__(self, exc_type, exc, traceback):
        if not (isinstance(exc, CleanupError) and isinstance(exc.details, dict)
                and isinstance(exc.details.get("result"), Result)):
            self.close()
        else:
            try:
                self.close()
            except HypershellError as cleanup:
                exc.add_note(str(cleanup))
        return False

    def _registration(self):
        if self._source_path is None:
            return {"profile": self._profile, **self._bindings}
        try:
            source = self._source_path.read_bytes().decode("utf-8")
        except (OSError, UnicodeError) as error:
            raise HypershellError(
                f"cannot read policy {self._source_path}: {error}", code="profile_io"
            ) from error
        return {"source": source, **self._bindings}

    def start(self, argv, **options) -> Job:
        """Start a command with incremental output. Close the returned Job after use."""
        return self._start_job(_command_fields(argv, **options), stream_output=True)

    def run(self, argv, *, cwd=None, env=None, timeout=None, max_output_bytes=None,
            max_memory_bytes=None, max_cpu_percent=None, max_processes=None,
            filesystem=None, capability_drop=None, additional_deny=None, stdin=None,
            on_output=None):
        """Wait for a command, optionally calling on_output(stream, data) as bytes arrive."""
        fields = _command_fields(
            argv, cwd=cwd, env=env, timeout=timeout, max_output_bytes=max_output_bytes,
            max_memory_bytes=max_memory_bytes, max_cpu_percent=max_cpu_percent, max_processes=max_processes,
            filesystem=filesystem, capability_drop=capability_drop,
            additional_deny=additional_deny, stdin=stdin,
        )
        if on_output is not None:
            # User callbacks must not run under a sandbox or transport lock.
            return self._run_job(fields, on_output=on_output)
        with self._run_lock:
            return self._run_job(fields)

    def _run_job(self, fields, *, on_output=None, cancelled=None):
        _validate_callback(on_output)
        if cancelled is not None and cancelled.is_set():
            return
        with self._start_job(fields, stream_output=on_output is not None) as job:
            if on_output is not None:
                for chunk in job._iter_output(first_max_bytes=8192, cancelled=cancelled):
                    if cancelled is not None and cancelled.is_set():
                        return
                    # A synchronous wrapper can hide an async or generator function.
                    returned = on_output(chunk.stream, chunk.data)
                    if inspect.iscoroutine(returned):
                        returned.close()
                        raise TypeError("on_output must not return a coroutine")
                    if inspect.isgenerator(returned) or inspect.isasyncgen(returned):
                        raise TypeError("on_output must not return a generator")
            return job._wait(cancelled)

    def _start_job(self, fields, *, stream_output):
        if stream_output:
            if "job.output" not in self._get_client().handshake.get("features", ()):
                raise HypershellError("runtime does not support job.output",
                                      code="policy_unsupported", exit_code=126)
            fields = {**fields, "stream_output": True}
        registration = self._registration()
        client = self._get_client()
        with self._transaction():
            reference = None
            submitted = False
            try:
                policy = client.request("policy.register", **registration)
                reference = policy_reference(policy)
                instance_id, generation, _ = reference
                if "policy_hash" not in policy or policy["policy_hash"] is not None:
                    raise ProtocolError("policy_ok must report a null policy_hash before job preparation")

                # Publish the stream before any waiter can choose a long timeout.
                with self._stream_lock if stream_output else nullcontext():
                    started = client.request("job.run", instance_id=instance_id, generation=generation, **fields)
                    # After job.started, a malformed reply requires closing the service.
                    submitted = True
                    job_id = started.get("job_id")
                    if not isinstance(job_id, str) or not job_id:
                        raise ProtocolError("expected an opaque job_id")
                    if policy_reference(started) != reference:
                        raise ProtocolError("job.started policy identity mismatch")
                    expected_hash = digest(started.get("policy_hash"), "policy_hash")
                    if stream_output:
                        with self._state_lock:
                            self._streaming_jobs.add(job_id)
            except (HypershellError, ValueError) as error:
                if submitted or not _submission_rejected(error):
                    raise
                if reference is not None:
                    self._forget_policy(client, reference)
                # Raise outside the recovery boundary only after confirmed rollback.
                rejected = error
            else:
                return Job(self, client, job_id, reference, expected_hash,
                           fields.get("max_output_bytes", MAX_OUTPUT_BYTES))
        raise rejected

    @staticmethod
    def _forget_policy(client, reference):
        instance_id, generation, _ = reference
        forgotten = client.request("policy.forget", instance_id=instance_id, generation=generation)
        if (forgotten.get("instance_id") != instance_id
                or integer(forgotten.get("generation"), "generation", 1) != generation):
            raise ProtocolError("invalid policy.forget acknowledgement")

    @contextmanager
    def _transaction(self, *, allow_invalid_offset=False):
        """Recover from uncertain IPC or invalid replies, never from user callbacks."""
        try:
            yield
        except BaseException as failure:
            # An explicit seek past the captured stream is rejected without
            # changing the job or the client's current byte positions.
            if (allow_invalid_offset and isinstance(failure, HypershellError)
                    and failure.code == "invalid_request"):
                raise
            # A lost acknowledgement can leave an unknown submitted job.
            # Closing the owned service is the fail-closed recovery path;
            # never retry job.run or delete server-reported filesystem paths.
            try:
                self.close()
            except HypershellError as cleanup:
                if (isinstance(failure, CleanupError) and isinstance(failure.details, dict)
                        and isinstance(failure.details.get("result"), Result)):
                    failure.add_note(str(cleanup))
                else:
                    raise cleanup from failure
            raise

    def close(self):
        with self._state_lock:
            self._closed = True
            client = self._client
        if client is not None:
            client.close()
