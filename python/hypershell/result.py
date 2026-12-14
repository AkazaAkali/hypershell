"""Binary results returned by the shared Rust Runtime."""

import base64
import binascii
import sys
from dataclasses import dataclass
from typing import Any

from .errors import ProtocolError

MAX_OUTPUT_BYTES = 1_048_576
U64_MAX = (1 << 64) - 1
STATES = frozenset(("accepted", "prepared", "running", "exited", "timed_out",
                    "cpu_limit", "oom", "output_limit", "killed", "revoked",
                    "setup_failed", "runtime_error", "denied", "reaped"))
REASONS = frozenset(("exited", "signaled", "timeout", "cpu_limit", "oom",
                     "output_limit", "killed", "revoked", "setup_failed",
                     "runtime_error", "denied"))


def exit_status(value: Any, name: str) -> int:
    if sys.platform == "win32":
        # Windows DWORD exit statuses can arrive in signed or unsigned form.
        return integer(value, name, minimum=-(1 << 31), maximum=(1 << 32) - 1)
    return integer(value, name, maximum=255)


def integer(value: Any, name: str, minimum: int = 0, maximum: int = U64_MAX) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ProtocolError(f"invalid result {name}")
    return value


def digest(value: Any, name: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ProtocolError(f"invalid policy {name}")
    return value


def policy_reference(value: dict[str, Any]) -> tuple[str, int, str]:
    instance_id = value.get("instance_id")
    if not isinstance(instance_id, str) or not instance_id:
        raise ProtocolError("expected an opaque instance_id")
    return (
        instance_id,
        integer(value.get("generation"), "generation", 1),
        digest(value.get("document_hash"), "document_hash"),
    )


def duration(value: Any, name: str) -> float:
    if not isinstance(value, dict):
        raise ProtocolError(f"invalid result {name}")
    return integer(value.get("secs"), name) + integer(value.get("nanos"), name, maximum=999_999_999) / 1e9


@dataclass(frozen=True)
class Result:
    job_id: str
    id: int
    pid: int | None
    instance_id: str
    generation: int
    document_hash: str
    policy_hash: str
    exit_code: int
    reason: dict[str, Any]
    stdout: bytes
    stderr: bytes
    elapsed: float
    preparation_duration: float
    queue_duration: float
    max_output_bytes: int
    reaped: bool
    state_history: tuple[str, ...]
    cgroup_stats: dict[str, Any] | None
    enforcement: dict[str, Any]
    execution: Any
    cleanup: dict[str, Any]
    # Grants the job's filesystem additions added ({"mode", "path"} dicts), or None.
    expansion: tuple[dict[str, str], ...] | None = None

    @property
    def cleanup_completed(self) -> bool:
        return self.cleanup["completed"]

    @property
    def execution_ok(self) -> bool:
        return self.exit_code == 0

    @property
    def returncode(self) -> int:
        return self.exit_code

    @property
    def timed_out(self) -> bool:
        return self.reason["kind"] == "timeout"

    @property
    def ok(self) -> bool:
        # Success requires exit 0 and confirmed cleanup for the reported scope.
        # On macOS cleanup is a process group, so ``reaped`` (full tree) is
        # always false; ``cleanup_completed`` is the correct evidence there.
        return self.exit_code == 0 and self.cleanup_completed

    @classmethod
    def from_wire(cls, envelope: dict[str, Any]) -> "Result":
        if not isinstance(envelope, dict):
            raise ProtocolError("invalid job.done envelope")
        job_id, data = envelope.get("job_id"), envelope.get("result")
        if not isinstance(job_id, str) or not job_id or not isinstance(data, dict):
            raise ProtocolError("invalid job.done result")
        instance_id, generation, document_hash = policy_reference(envelope)
        policy_hash = digest(envelope.get("policy_hash"), "policy_hash")
        expansion = envelope.get("expansion")
        if expansion is not None:
            if not isinstance(expansion, list) or not all(
                    isinstance(entry, dict) and set(entry) == {"mode", "path"}
                    and entry["mode"] in ("read_only", "read_write")
                    and isinstance(entry["path"], str) for entry in expansion):
                raise ProtocolError("invalid job.done expansion")
            expansion = tuple(dict(entry) for entry in expansion)
        try:
            streams = []
            for name in ("stdout", "stderr"):
                values = data[name]
                if not isinstance(values, str) or len(values) > 4 * ((MAX_OUTPUT_BYTES + 2) // 3):
                    raise ProtocolError(f"invalid result {name}")
                try:
                    streams.append(base64.b64decode(values, validate=True))
                except (ValueError, binascii.Error) as error:
                    raise ProtocolError(f"invalid result {name} base64") from error
            budget = integer(data["max_output_bytes"], "max_output_bytes", 1, MAX_OUTPUT_BYTES)
            if sum(map(len, streams)) > budget:
                raise ProtocolError("result exceeds combined output budget")
            reason = data["reason"]
            if not isinstance(reason, dict) or not isinstance(reason.get("kind"), str) or reason["kind"] not in REASONS:
                raise ProtocolError("invalid result reason")
            if reason["kind"] == "exited":
                exit_status(reason.get("code"), "reason.code")
            elif reason["kind"] == "signaled":
                integer(reason.get("signal"), "reason.signal", 1, 127)
            elif reason["kind"] == "setup_failed":
                integer(reason.get("errno"), "reason.errno", 1, (1 << 31) - 1)
                if not isinstance(reason.get("stage"), str):
                    raise ProtocolError("invalid setup stage")
            elif reason["kind"] in ("runtime_error", "denied"):
                field = "message" if reason["kind"] == "runtime_error" else "mechanism"
                if not isinstance(reason.get(field), str):
                    raise ProtocolError(f"invalid reason {field}")
            history = data["state_history"]
            if not isinstance(history, list) or not history or any(not isinstance(state, str) or state not in STATES for state in history):
                raise ProtocolError("invalid result state_history")
            reaped = data["reaped"]
            if type(reaped) is not bool or reaped != (history[-1] == "reaped"):
                raise ProtocolError("inconsistent result reaped state")
            if not isinstance(data["enforcement"], dict) or not (data["cgroup_stats"] is None or isinstance(data["cgroup_stats"], dict)):
                raise ProtocolError("invalid result enforcement/cgroup_stats")
            cleanup = data["cleanup"]
            if (not isinstance(cleanup, dict) or set(cleanup) != {"scope", "completed"}
                    or cleanup["scope"] not in ("process_tree", "process_group")
                    or type(cleanup["completed"]) is not bool):
                raise ProtocolError("invalid result cleanup")
            if reaped != (cleanup["completed"] and cleanup["scope"] == "process_tree"):
                raise ProtocolError("inconsistent result cleanup/reaped")
            pid = data["pid"]
            if pid is not None:
                integer(pid, "pid", 1, (1 << 32) - 1)
            if (integer(data["generation"], "generation", 1) != generation
                    or digest(data["profile_hash"], "policy_hash") != policy_hash):
                raise ProtocolError("job.done result does not match its policy reference")
            return cls(job_id=job_id, id=integer(data["id"], "id", 1), pid=pid,
                       instance_id=instance_id, generation=generation,
                       document_hash=document_hash, policy_hash=policy_hash,
                       exit_code=exit_status(data["exit_code"], "exit_code"),
                       reason=dict(reason), stdout=streams[0], stderr=streams[1],
                       elapsed=duration(data["elapsed"], "elapsed"),
                       preparation_duration=duration(data["preparation_duration"], "preparation_duration"),
                       queue_duration=duration(data["queue_duration"], "queue_duration"),
                       max_output_bytes=budget, reaped=reaped, state_history=tuple(history),
                       cgroup_stats=data["cgroup_stats"], enforcement=data["enforcement"],
                       execution=data["execution"], cleanup=cleanup, expansion=expansion)
        except KeyError as error:
            raise ProtocolError(f"missing result field: {error.args[0]}") from error
