"""One owned Runtime process per Sandbox, with policy compiled by Rust."""

import json
import math
import os
import threading
from pathlib import Path

from .client import Client, MAX_WAIT_MS
from .errors import CleanupError, HypershellError, ProtocolError
from .result import MAX_OUTPUT_BYTES, STATES, U64_MAX, Result, integer, profile_hash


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


def _paths(value, name):
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise TypeError(f"{name} must be a list of paths")
    return [_text(os.fspath(path), name) for path in value]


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


class Sandbox:
    def __init__(self, *, profile=None, fs_readonly=None, fs_writable=None,
                 network="none", max_memory=None, max_processes=None,
                 clean_env=True, unix="deny"):
        if profile is not None:
            _text(os.fspath(profile), "profile")
        if network not in ("none", "host", "restricted"):
            raise ValueError("network must be none, host or restricted")
        if unix not in ("deny", "host"):
            raise ValueError("unix must be deny or host")
        if type(clean_env) is not bool:
            raise TypeError("clean_env must be a bool")
        readonly, writable = _paths(fs_readonly, "fs_readonly"), _paths(fs_writable, "fs_writable")
        if max_memory is not None:
            if isinstance(max_memory, str):
                _text(max_memory, "max_memory")
            else:
                _positive(max_memory, "max_memory")
        if max_processes is not None:
            _positive(max_processes, "max_processes")
        # JSON strings with raw Unicode are valid TOML basic strings. In
        # particular, do not emit JSON UTF-16 surrogate-pair escapes for paths.
        encode = lambda value: json.dumps(value, ensure_ascii=False)
        lines = ["schema = 1"]
        if readonly is not None or writable is not None:
            lines.append("[fs]")
            if readonly is not None:
                lines.append(f"readonly = {encode(readonly)}")
            if writable is not None:
                lines.append(f"writable = {encode(writable)}")
        lines += ["[net]", f"mode = {encode(network)}", "[unix]", f"mode = {encode(unix)}",
                  "[process]", f"clean_env = {str(clean_env).lower()}"]
        if max_memory is not None or max_processes is not None:
            lines.append("[limits]")
            if max_memory is not None:
                lines.append(f"max_memory = {encode(max_memory)}")
            if max_processes is not None:
                lines.append(f"max_processes = {max_processes}")
        self._project = "\n".join(lines) + "\n"
        self._profile = profile
        self._client = None
        self._closed = False
        self._state_lock = threading.Lock()
        self._run_lock = threading.Lock()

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
        if self._profile is None:
            return {"project": self._project}
        selected = os.fspath(self._profile)
        path = Path(selected)
        explicit = isinstance(self._profile, os.PathLike) or path.is_absolute() or path.suffix == ".toml" or "/" in selected or "\\" in selected
        if explicit:
            try:
                fields = {"source": path.read_text(encoding="utf-8")}
            except (OSError, UnicodeError) as error:
                raise HypershellError(f"cannot read profile {selected}: {error}", code="profile_io") from error
        else:
            fields = {"profile": selected}
        return dict(fields, project=self._project)

    def run(self, argv, *, cwd=None, env=None, timeout=None, max_output_bytes=None):
        if not isinstance(argv, (list, tuple)) or not argv:
            raise ValueError("argv must be a nonempty list of strings")
        argv = [_text(value, "argv element") for value in argv]
        if not argv[0]:
            raise ValueError("argv[0] must be nonempty")
        timeout_ms = _timeout_ms(timeout)
        if max_output_bytes is not None:
            _positive(max_output_bytes, "max_output_bytes")
            if max_output_bytes > MAX_OUTPUT_BYTES:
                raise ValueError("IPC max_output_bytes cannot exceed 1048576")
        fields = dict(argv=argv)
        if cwd is not None:
            fields["cwd"] = _text(os.fspath(cwd), "cwd")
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
        if timeout_ms is not None:
            fields["timeout_ms"] = timeout_ms
        if max_output_bytes is not None:
            fields["max_output_bytes"] = max_output_bytes
        with self._run_lock:
            try:
                registration = self._registration()
                client = self._get_client()
                policy = client.request("policy.register", **registration)
                generation = integer(policy.get("generation"), "generation", 1)
                expected_hash = profile_hash(policy.get("profile_hash"))
                started = client.request("job.run", generation=generation, **fields)
                job_id = started.get("job_id")
                if not isinstance(job_id, str) or not job_id:
                    raise ProtocolError("expected an opaque job_id")
                if integer(started.get("generation"), "generation", 1) != generation or profile_hash(started.get("profile_hash")) != expected_hash:
                    raise ProtocolError("job.started policy identity mismatch")
                while True:
                    done = client.request("job.wait", job_id=job_id, timeout_ms=MAX_WAIT_MS)
                    if done.get("job_id") != job_id:
                        raise ProtocolError("job.wait job identity mismatch")
                    if done.get("type") != "job.pending":
                        break
                    if not isinstance(done.get("state"), str) or done["state"] not in STATES:
                        raise ProtocolError("invalid job.pending state")
                result = Result.from_wire(job_id, done.get("result"))
                if result.generation != generation or result.profile_hash != expected_hash:
                    raise ProtocolError("job.done policy identity mismatch")
                if not result.cleanup_completed:
                    raise CleanupError("Runtime could not confirm cleanup", details={"result": result})
                forgotten = client.request("job.forget", job_id=job_id)
                if forgotten.get("job_id") != job_id:
                    raise ProtocolError("invalid job.forget acknowledgement")
                forgotten = client.request("policy.forget", generation=generation)
                if integer(forgotten.get("generation"), "generation", 1) != generation:
                    raise ProtocolError("invalid policy.forget acknowledgement")
                return result
            except BaseException as failure:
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
