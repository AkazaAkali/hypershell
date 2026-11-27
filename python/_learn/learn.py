"""Private, unconfined strace collector embedded by ``hypershell learn``.

The helper runs in a fresh isolated interpreter. It never installs a profile or
imports the SDK. Collected permissions are comments, including when the resulting
draft is explicitly loaded: only the existing python-code baseline is active.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time


MAX_TRACE = 16 * 1024 * 1024
MAX_OUTPUT = 1024 * 1024
MAX_PATH = 4096
MAX_ENTRIES = 4096
# The draft copies the Linux python-code profile and its private /dev layout.
MANAGED_DEV_ENTRIES = {"console", "core", "fd", "ptmx", "pts", "shm", "stderr", "stdin", "stdout"}
CALLS = {"open", "openat", "openat2", "creat", "connect", "bind"}
OPEN_FLAGS = {
    "O_RDONLY", "O_WRONLY", "O_RDWR", "O_PATH", "O_CLOEXEC", "O_CREAT",
    "O_EXCL", "O_NOCTTY", "O_TRUNC", "O_APPEND", "O_NONBLOCK", "O_NDELAY",
    "O_DSYNC", "O_ASYNC", "O_DIRECT", "O_LARGEFILE", "O_DIRECTORY",
    "O_NOFOLLOW", "O_NOATIME", "O_SYNC", "O_RSYNC", "O_TMPFILE",
}
WARNING = (
    "WARNING: LEARNING RUN IS UNCONFINED; trusted commands only. "
    "The draft requires manual review and is never activated automatically."
)
_LIBC = ctypes.CDLL(None, use_errno=True)
_PRCTL = _LIBC.prctl
_PRCTL.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                   ctypes.c_ulong, ctypes.c_ulong]
_PRCTL.restype = ctypes.c_int


class LearnError(Exception):
    """Collection is incomplete; no draft may be published."""


def decode_c_string(value):
    """Decode strace's byte escapes, rejecting truncation and invalid UTF-8."""
    if len(value) > MAX_PATH * 4:
        raise LearnError("trace string exceeds path limit")
    if value.startswith('"'):
        if not value.endswith('"') or len(value) < 2:
            raise LearnError("truncated trace string")
        value = value[1:-1]
    result = bytearray()
    index = 0
    escapes = {"n": 10, "r": 13, "t": 9, "b": 8, "f": 12,
               "v": 11, "a": 7, "\\": 92, '"': 34}
    while index < len(value):
        char = value[index]
        if char != "\\":
            result.extend(char.encode("utf-8", errors="strict"))
            index += 1
            continue
        index += 1
        if index >= len(value):
            raise LearnError("invalid trace escape")
        char = value[index]
        if char == "x":
            pair = value[index + 1:index + 3]
            if len(pair) != 2 or not re.fullmatch(r"[0-9a-fA-F]{2}", pair):
                raise LearnError("invalid trace hex escape")
            result.append(int(pair, 16))
            index += 3
        elif char in "01234567":
            match = re.match(r"[0-7]{1,3}", value[index:])
            number = int(match.group(), 8)
            if number > 255:
                raise LearnError("invalid trace octal escape")
            result.append(number)
            index += len(match.group())
        elif char in escapes:
            result.append(escapes[char])
            index += 1
        else:
            raise LearnError("unknown trace escape")
    try:
        decoded = result.decode("utf-8", errors="strict")
    except UnicodeError as error:
        raise LearnError("trace path is not UTF-8") from error
    if len(result) > MAX_PATH or "\0" in decoded:
        raise LearnError("trace path exceeds limit or contains NUL")
    return decoded


def split_arguments(value):
    """Split top-level syscall arguments without splitting paths or structs."""
    parts, start, stack = [], 0, []
    quoted = escaped = False
    for index, char in enumerate(value):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "({[<":
            stack.append(char)
        elif char in ")}]>":
            # -yy socket descriptors contain TCP:[source->destination]. The
            # arrow is data inside square brackets, not the closing FD angle.
            if char == ">" and stack and stack[-1] == "[":
                continue
            if not stack or stack.pop() != {
                    ")": "(", "}": "{", "]": "[", ">": "<"}[char]:
                raise LearnError("malformed trace arguments")
        elif char == "," and not stack:
            parts.append(value[start:index].strip())
            start = index + 1
    if quoted or stack:
        raise LearnError("truncated trace arguments")
    parts.append(value[start:].strip())
    return parts


def network_observation(operation, arguments):
    if len(arguments) != 3:
        raise LearnError("unknown successful network record")
    address = arguments[1]
    if "..." in address:
        raise LearnError("truncated network address")
    family_match = re.search(r"\bsa_family=(AF_[A-Z0-9_]+)", address)
    if not family_match:
        raise LearnError("missing successful network family")
    family = family_match.group(1)
    result = {"operation": operation, "family": family}
    if family == "AF_UNIX":
        match = re.search(r'sun_path=(@?)("(?:[^"\\]|\\.)*")', address)
        if match:
            result["path"] = ("@" if match.group(1) else "") + decode_c_string(match.group(2))
        elif "sun_path=" in address:
            raise LearnError("truncated Unix endpoint")
        else:
            result["path"] = "(unnamed)"
    elif family in {"AF_INET", "AF_INET6"}:
        port = re.search(r"\bsin6?_port=htons\(([0-9]+)\)", address)
        pattern = (r'inet_addr\(("(?:[^"\\]|\\.)*")\)' if family == "AF_INET"
                   else r'inet_pton\(AF_INET6,\s*("(?:[^"\\]|\\.)*")')
        host = re.search(pattern, address)
        if not port or not host or int(port.group(1)) > 65535:
            raise LearnError("unknown successful IP endpoint")
        result.update(address=decode_c_string(host.group(1)), port=int(port.group(1)))
    else:
        raise LearnError("unsupported successful network family")
    return result


def parse_trace(text):
    """Return exact successful FD paths and network observations, never grants."""
    if len(text.encode("utf-8")) > MAX_TRACE:
        raise LearnError("trace exceeds limit")
    readonly, writable, network = set(), set(), set()
    devices, other_device_paths = set(), set()
    pending, failures, calls = {}, 0, 0
    for line in text.splitlines():
        # -f normally prefixes a decimal PID; accept the bracket form as well.
        match = re.match(r"^(?:\[pid\s+([0-9]+)\]\s+|([0-9]+)\s+)?(.*)$", line)
        pid, record = match.group(1) or match.group(2) or "main", match.group(3)
        resumed = re.match(r"^<\.\.\. ([a-z0-9_]+) resumed>(.*)$", record)
        if resumed:
            if pid not in pending or pending[pid][0] != resumed.group(1):
                raise LearnError("unmatched resumed syscall")
            _, prefix = pending.pop(pid)
            record = prefix + resumed.group(2)
        if record.endswith("<unfinished ...>"):
            operation = record.split("(", 1)[0]
            if operation not in CALLS or pid in pending:
                raise LearnError("unknown unfinished syscall")
            pending[pid] = (operation, record[:-len("<unfinished ...>")])
            if len(pending) > MAX_ENTRIES:
                raise LearnError("too many unfinished trace records")
            continue
        operation = record.split("(", 1)[0]
        if operation not in CALLS:
            # Successful strace with signal reporting disabled has no other
            # records. Explicit exit/signal records indicate incomplete input.
            if record.strip():
                raise LearnError("unexpected or incomplete trace record")
            continue
        call = re.fullmatch(r"([a-z0-9_]+)\((.*)\)\s+=\s+(.+)", record)
        if not call:
            raise LearnError("malformed selected syscall")
        arguments, returned = call.group(2), call.group(3)
        if re.match(r"^-1\s+[A-Z][A-Z0-9_]+\b", returned):
            failures += 1
            continue
        if returned.startswith("?"):
            raise LearnError("interrupted trace syscall")
        calls += 1
        args = split_arguments(arguments)
        if operation in {"connect", "bind"}:
            if returned != "0":
                raise LearnError("unknown successful network result")
            network.add(json.dumps(network_observation(operation, args), ensure_ascii=True, sort_keys=True))
        else:
            fd = re.fullmatch(r"[0-9]+<(.+)>", returned)
            if not fd:
                raise LearnError("successful open lacks a resolved FD path")
            annotation = fd.group(1)
            device = re.fullmatch(r"(.*)<(?:char|block) [0-9]+:[0-9]+>", annotation)
            if device:
                annotation = device.group(1)
            # With -xx literal filename angles are hex escapes. Other raw
            # nested annotations are not supported filesystem observations.
            if "<" in annotation or ">" in annotation:
                raise LearnError("unknown successful FD annotation")
            path = decode_c_string(annotation)
            if not path.startswith("/") or path.endswith(" (deleted)"):
                raise LearnError("open FD has no stable absolute path")
            expected_count = {"open": (2, 3), "openat": (3, 4), "openat2": (4,), "creat": (2,)}[operation]
            if len(args) not in expected_count:
                raise LearnError("unknown successful open arguments")
            if operation == "creat":
                is_write = True
            else:
                flags = args[1] if operation == "open" else args[2]
                if operation == "openat2":
                    found = re.search(r"\bflags=([^,}]+)", flags)
                    if not found:
                        raise LearnError("missing openat2 flags")
                    flags = found.group(1)
                tokens = flags.split("|")
                if not tokens or not set(tokens) <= OPEN_FLAGS:
                    raise LearnError("unknown successful open flags")
                if not any(token in {"O_RDONLY", "O_WRONLY", "O_RDWR", "O_PATH"} for token in tokens):
                    raise LearnError("missing open access mode")
                is_write = bool(set(tokens) & {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_TMPFILE"})
            dev_entry = path[5:].partition("/")[0] if path.startswith("/dev/") else ""
            if device and dev_entry and dev_entry not in MANAGED_DEV_ENTRIES:
                devices.add(path)
            elif device or dev_entry or path == "/dev":
                other_device_paths.add(path)
            else:
                (writable if is_write else readonly).add(path)
        if len(readonly | writable | devices | other_device_paths) + len(network) > MAX_ENTRIES:
            raise LearnError("too many observed entries")
    if pending:
        raise LearnError("unfinished trace at end of collection")
    return {"readonly": sorted(readonly - writable - other_device_paths),
            "writable": sorted(writable - other_device_paths),
            "devices": sorted(devices), "other_device_paths": sorted(other_device_paths - devices),
            "network": [json.loads(item) for item in sorted(network)],
            "successful_calls": calls, "failed_calls": failures}


def render_draft(observations, baseline):
    lines = [
        "# WARNING: DRAFT; manual review required. Learning ran UNCONFINED with a trusted command.",
        "# Never automatically enabled. Every observed permission below is a COMMENT.",
        "# The complete policy below copies the python-code baseline.",
        "# Trace/command completed successfully; observations are neither minimal nor complete.",
        "# Only successful open/openat/openat2/creat/connect/bind calls were collected.",
        "# Missing: mmap/stat/access/exec/path mutations, failed attempts, and unexecuted branches.",
        "# FD paths are observations subject to races; device, ioctl and directory rights need review.",
        "# Review exact paths and merge with baseline; never widen to ancestors automatically.",
        baseline.replace('name = "python-code"', 'name = "learned-draft"', 1).rstrip(), "",
        "# Successful calls: {}. Failed calls (not grants): {}.".format(
            observations["successful_calls"], observations["failed_calls"]),
        "# Suggested filesystem observations (all inactive; preserve baseline when reviewing):",
        "# [filesystem]",
    ]
    for kind, field in (("readonly", "read_only"), ("writable", "read_write"), ("devices", "devices_allow")):
        lines.append("# " + field + " = [")
        lines.extend("#   " + json.dumps(path, ensure_ascii=True) + "," for path in observations[kind])
        lines.append("# ]")
    if observations["other_device_paths"]:
        lines.extend(["", "# Other device-path observations without authorization suggestions:"])
        lines.extend("#   " + json.dumps(path, ensure_ascii=True)
                     for path in observations["other_device_paths"])
    lines.extend(["", "# Network observations leave the baseline isolation and rules unchanged.",
                  "# Successful endpoint observations only; no host/network rule is inferred:"])
    lines.extend("# " + json.dumps(item, ensure_ascii=True, sort_keys=True)
                 for item in observations["network"])
    return "\n".join(lines) + "\n"


class ReservedOutput:
    """Pin the destination directory and exclusively reserve a 0600 new file."""

    def __init__(self, path):
        path = Path(path)
        if not path.is_absolute() or path.name in {"", ".", ".."}:
            raise LearnError("output must be an absolute new file")
        self.directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        self.name, self.fd, self.published = path.name, None, False
        try:
            self.fd = os.open(self.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o600, dir_fd=self.directory)
            os.fchmod(self.fd, 0o600)
        except BaseException:
            self.close()
            raise

    def verify_identity(self):
        try:
            current = os.stat(self.name, dir_fd=self.directory, follow_symlinks=False)
        except FileNotFoundError as error:
            raise LearnError("output reservation was removed") from error
        original = os.fstat(self.fd)
        if (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
            raise LearnError("output reservation was replaced")

    def publish(self, text, stopped=None):
        self.verify_identity()
        if stopped and stopped[0]:
            raise InterruptedError(stopped[0])
        data = text.encode("utf-8")
        with os.fdopen(os.dup(self.fd), "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        self.verify_identity()
        if stopped and stopped[0]:
            raise InterruptedError(stopped[0])
        self.published = True

    def close(self):
        try:
            if self.fd is not None and not self.published:
                try:
                    current = os.stat(self.name, dir_fd=self.directory, follow_symlinks=False)
                    original = os.fstat(self.fd)
                    if (current.st_dev, current.st_ino) == (original.st_dev, original.st_ino):
                        os.unlink(self.name, dir_fd=self.directory)
                except FileNotFoundError:
                    pass
        finally:
            try:
                if self.fd is not None:
                    os.close(self.fd)
                    self.fd = None
            finally:
                os.close(self.directory)


def enable_subreaper():
    # This fresh exec'd helper owns no children other than this one collection.
    # Thus waitpid(-1) below cannot consume unrelated application children.
    if _PRCTL(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot enable collection subreaper")


def tracer_parent_death(expected_parent):
    """Fixed pre-exec setup used only by this fresh, single-threaded helper."""
    def prepare():
        # A user SIGKILL cannot run cleanup. Kill the tracer on helper death;
        # strace's mandatory EXITKILL then terminates every traced process.
        if _PRCTL(1, signal.SIGKILL, 0, 0, 0) != 0:  # PR_SET_PDEATHSIG
            os._exit(125)
        if os.getppid() != expected_parent:
            os._exit(125)
    return prepare


def direct_children():
    try:
        return [int(value) for value in Path("/proc/self/task/{}/children".format(os.getpid())).read_text().split()]
    except FileNotFoundError as error:
        raise LearnError("procfs child inventory unavailable") from error


def _kill_owned_child(pid):
    """Signal one process that was just listed as a direct child.

    pidfd pins the process, so a recycled PID cannot receive the signal.
    Interpreters built without ``os.pidfd_open`` recheck ``/proc`` and then
    signal the numeric PID. That check-to-signal window can observe a reused
    PID; it is weaker than pidfd and matches the runtime's documented fallback.
    """
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        try:
            fd = os.pidfd_open(pid, 0)
        except ProcessLookupError:
            return
        try:
            if pid in direct_children():
                signal.pidfd_send_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            os.close(fd)
        return
    if pid in direct_children():
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def cleanup(process):
    if process.poll() is None:
        # The tracer is the session leader and --kill-on-exit also kills tracees
        # that escaped the process group with setsid().
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + 3
    while True:
        process.poll()
        for pid in direct_children():
            _kill_owned_child(pid)
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                break
        if time.monotonic() >= deadline:
            raise LearnError("owned collection processes did not exit")
        time.sleep(0.01)


def collect(command, timeout, stopped):
    enable_subreaper()
    with tempfile.TemporaryDirectory(prefix="hypershell-learn-") as temporary:
        directory = Path(temporary)
        os.chmod(directory, 0o700)
        fifo, trace = directory / "events.pipe", directory / "events.trace"
        os.mkfifo(fifo, 0o600)
        # A private FIFO enforces the trace byte ceiling before bytes reach the
        # trace file, with no trace descriptor inherited by the user command.
        read_fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        keep_fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        process = None
        captured = {"stdout": bytearray(), "stderr": bytearray()}
        total_output = total_trace = 0
        try:
            with selectors.DefaultSelector() as selector, trace.open("xb") as sink:
                os.chmod(trace, 0o600)
                process = subprocess.Popen(
                    ["/usr/bin/strace", "-f", "--kill-on-exit", "-qq", "-yy", "-xx", "-s", "4096",
                     "-e", "trace=" + ",".join(sorted(CALLS)), "-e", "signal=none",
                     "-o", str(fifo), "--", *command],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True, close_fds=True,
                    preexec_fn=tracer_parent_death(os.getpid()),
                )
                selector.register(read_fd, selectors.EVENT_READ, "trace")
                for name in ("stdout", "stderr"):
                    stream = getattr(process, name)
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ, name)
                deadline = time.monotonic() + timeout
                while selector.get_map():
                    if stopped[0]:
                        raise InterruptedError(stopped[0])
                    if time.monotonic() >= deadline:
                        raise TimeoutError("learning deadline expired")
                    if process.poll() is not None and keep_fd is not None:
                        os.close(keep_fd)
                        keep_fd = None
                    for key, _ in selector.select(0.05):
                        data = os.read(key.fd, 65536)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        if key.data == "trace":
                            total_trace += len(data)
                            if total_trace > MAX_TRACE:
                                raise LearnError("trace exceeds 16 MiB limit")
                            sink.write(data)
                        else:
                            total_output += len(data)
                            if total_output > MAX_OUTPUT:
                                raise LearnError("command output exceeds 1 MiB limit")
                            captured[key.data].extend(data)
                result = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            # Reap before parsing/publishing, including descendants adopted from
            # tracees. A cleanup failure also prevents a completed draft.
            cleanup(process)
            text = trace.read_text(encoding="utf-8", errors="strict")
            return result, text, captured
        finally:
            if process is not None:
                cleanup(process)
                process.stdout.close()
                process.stderr.close()
            os.close(read_fd)
            if keep_fd is not None:
                os.close(keep_fd)


def parse_args(arguments):
    parser = argparse.ArgumentParser(description="Collect an unconfined, manually reviewed policy draft")
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    result = parser.parse_args(arguments)
    if result.command[:1] == ["--"]:
        result.command = result.command[1:]
    if not result.command or not 1 <= result.timeout <= 300:
        parser.error("provide a command after -- and a timeout between 1 and 300 seconds")
    if not Path(result.output).is_absolute():
        parser.error("--output must be an absolute path")
    return result


def collect_draft(args, reserved, stopped):
    executable = shutil.which(args.command[0])
    if executable is None:
        exists = os.path.exists(args.command[0]) if "/" in args.command[0] else False
        print("hypershell learn: command is not executable" if exists else "hypershell learn: command not found", file=sys.stderr)
        return 126 if exists else 127
    result, trace, captured = collect([executable, *args.command[1:]], args.timeout, stopped)
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name).buffer
        stream.write(captured[name])
        stream.flush()
    if any(line.startswith((b"strace:", b"/usr/bin/strace:"))
           for line in captured["stderr"].splitlines()):
        raise LearnError("tracer reported an infrastructure failure")
    if result != 0:
        print("hypershell learn: command failed; no draft written", file=sys.stderr)
        return result if 0 < result <= 255 else 128 - result
    observations = parse_trace(trace)
    reserved.publish(render_draft(observations, args.baseline), stopped)
    if stopped[0]:
        reserved.published = False
        raise InterruptedError(stopped[0])
    print("hypershell learn: inactive draft written; manual review required", file=sys.stderr)
    return 0


def main(arguments=None):
    args = parse_args(sys.argv[1:] if arguments is None else arguments)
    print(WARNING, file=sys.stderr, flush=True)
    reserved = None
    stopped = [0]
    previous = {}
    status = 125
    try:
        # This must happen before checking/running the command: an existing
        # destination never executes even a command with side effects.
        reserved = ReservedOutput(args.output)
        for number in (signal.SIGINT, signal.SIGTERM):
            previous[number] = signal.signal(number, lambda value, _frame: stopped.__setitem__(0, value))
        status = collect_draft(args, reserved, stopped)
    except InterruptedError:
        print("hypershell learn: interrupted; no draft written", file=sys.stderr)
        status = 128 + (stopped[0] or signal.SIGINT)
    except TimeoutError:
        print("hypershell learn: timed out; no draft written", file=sys.stderr)
        status = 124
    except (LearnError, OSError, UnicodeError, subprocess.SubprocessError) as error:
        # The message never prints argv, environment values or trace contents.
        reason = str(error) if isinstance(error, LearnError) else type(error).__name__
        print("hypershell learn: collection failed ({}); no draft written".format(reason), file=sys.stderr)
        status = 125
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
        if reserved is not None:
            try:
                reserved.close()
            except OSError:
                print("hypershell learn: output cleanup failed; reservation may remain", file=sys.stderr)
                status = 125
    return status


if __name__ == "__main__":
    sys.exit(main())
