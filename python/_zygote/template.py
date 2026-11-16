"""Trusted, fixed-purpose CPython template for the private control protocol.

The Rust runtime embeds this file and starts it with ``python3 -I -S -u -c``.
The template accepts only fixed control commands. One-use spares receive a
sealed JSON job and descriptors; user code runs only after confinement and a
separate go signal, with the private control channel already closed.
"""

import array
import contextlib
import errno
import fcntl
import gc
import importlib
import io
import json
import os
import random
import runpy
import signal
import socket
import stat
import sys
import tempfile
import traceback
import warnings


def _open_fds():
    result = []
    for name in os.listdir("/proc/self/fd"):
        descriptor = int(name)
        try:
            os.fstat(descriptor)
        except OSError:
            continue  # The directory FD used by listdir has already closed.
        result.append(descriptor)
    return sorted(result)


# Only descriptors created by this trusted import can qualify for the libffi
# exception. An inherited file must not become trusted merely by being mapped.
_FDS_BEFORE_CTYPES = set(_open_fds())
import ctypes
_CTYPES_FDS = {fd: os.fstat(fd) for fd in _open_fds() if fd not in _FDS_BEFORE_CTYPES}
del _FDS_BEFORE_CTYPES


SCHEMA = 1
CONFINEMENT_SCHEMA = 2
MAX_LINE = 4096
PR_SET_PDEATHSIG = 1
MAX_SPARES = 32
MAX_BPF_INSTRUCTIONS = 4096
MAX_JOB_BYTES = 65536
MAX_CONFINEMENT_FDS = 253  # Linux SCM_MAX_FD, including job configuration and stdio.
_SPARES = set()
# Keep the inherited wrappers alive: replacing them after dup2 must not let an
# old wrapper's destructor close the new job's standard descriptor.
_TEMPLATE_STREAMS = (sys.stdin, sys.stdout, sys.stderr,
                     sys.__stdin__, sys.__stdout__, sys.__stderr__)
EXPECTED_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
}
_LIBC = ctypes.CDLL(None, use_errno=True)
_PRCTL = _LIBC.prctl
_PRCTL.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                   ctypes.c_ulong, ctypes.c_ulong]
_PRCTL.restype = ctypes.c_int
_SYSCALL = _LIBC.syscall
_SYSCALL.argtypes = [ctypes.c_long]  # Fixed argument of libc's variadic syscall.
_SYSCALL.restype = ctypes.c_long
_CONFINEMENT_SYSCALLS = {
    # Native Linux UAPI: landlock_restrict_self, setsid, kill.
    "x86_64": (446, 112, 62),
    "aarch64": (446, 157, 129),
}
_NAMESPACE_SYSCALLS = {
    # pivot_root and capset differ; the new mount API numbers are shared.
    "x86_64": (155, 126),
    "aarch64": (41, 91),
}
_UNSHARE = _LIBC.unshare
_UNSHARE.argtypes = [ctypes.c_int]
_UNSHARE.restype = ctypes.c_int
_MOUNT = _LIBC.mount
_MOUNT.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                   ctypes.c_ulong, ctypes.c_void_p]
_MOUNT.restype = ctypes.c_int
_UMOUNT = _LIBC.umount2
_UMOUNT.argtypes = [ctypes.c_char_p, ctypes.c_int]
_UMOUNT.restype = ctypes.c_int
_FORK_FLAGS = {"before": False, "parent": False, "child": False}


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]


class _SockFprog(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort),
                ("filter", ctypes.POINTER(_SockFilter))]


class _MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64),
                ("resolve", ctypes.c_uint64)]


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int32)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32),
                ("inheritable", ctypes.c_uint32)]


class TemplateError(Exception):
    """A bounded, non-sensitive protocol failure."""


def _confinement_syscalls():
    numbers = _CONFINEMENT_SYSCALLS.get(os.uname().machine)
    if sys.platform != "linux" or numbers is None:
        raise TemplateError("unsupported_architecture")
    # Both supported native ABIs are little-endian LP64. Verify the actual
    # ctypes structures passed to the kernel, not only the uname label.
    if (sys.byteorder != "little" or ctypes.sizeof(ctypes.c_void_p) != 8
            or ctypes.sizeof(ctypes.c_long) != 8 or ctypes.sizeof(ctypes.c_ulong) != 8
            or ctypes.sizeof(ctypes.c_int) != 4 or ctypes.sizeof(ctypes.c_uint) != 4
            or ctypes.sizeof(_SockFilter) != 8 or _SockFilter.k.offset != 4
            or ctypes.sizeof(_SockFprog) != 16 or _SockFprog.filter.offset != 8
            or ctypes.sizeof(_MountAttr) != 32 or ctypes.sizeof(_OpenHow) != 24
            or ctypes.sizeof(_CapHeader) != 8 or ctypes.sizeof(_CapData) != 12):
        raise TemplateError("unsupported_abi")
    return numbers


def _before_fork():
    _FORK_FLAGS["before"] = True


def _after_parent():
    _FORK_FLAGS["parent"] = True


def _after_child():
    _FORK_FLAGS["child"] = True


os.register_at_fork(before=_before_fork, after_in_parent=_after_parent,
                    after_in_child=_after_child)


def thread_count():
    """Read kernel task count, including native threads unknown to Python."""
    with open("/proc/self/status", encoding="ascii") as status:
        for line in status:
            if line.startswith("Threads:"):
                count = int(line.split(":", 1)[1].strip())
                if count > 0:
                    return count
                break
    raise TemplateError("thread_count_unavailable")


def _mapped_files():
    # libffi static trampolines keep a read-only FD to an already-mapped
    # library (CPython 3.14 initializes this during import ctypes).
    identities = set()
    with open("/proc/self/maps", encoding="utf-8", errors="surrogateescape") as maps:
        for line in maps:
            fields = line.split(None, 5)
            if len(fields) == 6 and "x" in fields[1] and int(fields[4]):
                major, minor = (int(part, 16) for part in fields[3].split(":"))
                identities.add((os.makedev(major, minor), int(fields[4])))
    return identities


def _runtime_library_fd(descriptor, mapped):
    try:
        info = os.fstat(descriptor)
        flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
    except OSError:
        return False
    original = _CTYPES_FDS.get(descriptor)
    identity = (info.st_dev, info.st_ino)
    return (original is not None
            and identity == (original.st_dev, original.st_ino)
            and stat.S_ISREG(info.st_mode)
            and (flags & os.O_ACCMODE) == os.O_RDONLY
            and identity in mapped)


def _unexpected_fds(allowed):
    mapped = _mapped_files()
    return [descriptor for descriptor in _open_fds()
            if descriptor not in allowed
            and not _runtime_library_fd(descriptor, mapped)]


def validate_startup():
    _confinement_syscalls()
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.no_user_site):
        raise TemplateError("interpreter_not_isolated")
    if dict(os.environ) != EXPECTED_ENVIRONMENT:
        raise TemplateError("unexpected_environment")
    if os.getcwd() != "/":
        raise TemplateError("unexpected_cwd")
    if not sys.path or any(not path or not os.path.isabs(path) or path == "/"
                           for path in sys.path):
        raise TemplateError("unsafe_import_path")
    if (not {0, 1, 2}.issubset(_open_fds()) or len(_open_fds()) > 8
            or _unexpected_fds({0, 1, 2})):
        raise TemplateError("unexpected_descriptors")
    if thread_count() != 1:
        raise TemplateError("template_multithreaded")
    warnings.filterwarnings("error", category=DeprecationWarning)
    gc.collect()
    gc.freeze()
    gc.disable()
    if gc.get_freeze_count() <= 0:
        raise TemplateError("gc_not_frozen")


def _send(payload):
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    if len(data) > MAX_LINE:
        raise TemplateError("response_too_large")
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise TemplateError("duplicate_field")
        result[key] = value
    return result


def read_command(stream):
    line = stream.readline(MAX_LINE + 1)
    if len(line) > MAX_LINE:
        raise TemplateError("line_too_large")
    if not line.endswith(b"\n"):
        raise TemplateError("incomplete_line")
    try:
        command = json.loads(line, object_pairs_hook=_unique_object)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise TemplateError("invalid_json") from error
    if (type(command) is not dict
            or type(command.get("schema")) is not int or command["schema"] != SCHEMA
            or type(command.get("op")) is not str
            or command["op"] not in {"fork_probe", "shutdown", "spare", "reap"}):
        raise TemplateError("invalid_command")
    if command["op"] == "reap":
        if (set(command) != {"schema", "op", "pid"}
                or type(command["pid"]) is not int
                or not 0 < command["pid"] < 2**31):
            raise TemplateError("invalid_command")
    elif set(command) != {"schema", "op"}:
        raise TemplateError("invalid_command")
    return command


def _set_parent_death_signal(expected_parent):
    # Linux clears this attribute on fork. Reapply it before child diagnostics,
    # then close the race where the parent died before prctl completed.
    if _PRCTL(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
        raise TemplateError("parent_death_signal_failed")
    if os.getppid() != expected_parent:
        raise TemplateError("parent_changed")


def _child_probe(write_fd, expected_parent, parent_random_state):
    exit_code = 125
    try:
        _set_parent_death_signal(expected_parent)
        for descriptor in (0, 1, 2):
            os.close(descriptor)
        data = {
            "pid": os.getpid(),
            "parent_pid": os.getppid(),
            "threads": thread_count(),
            "frozen_objects": gc.get_freeze_count(),
            "at_fork_before": _FORK_FLAGS["before"],
            "at_fork_child": _FORK_FLAGS["child"],
            "random_reseeded": random.getstate() != parent_random_state,
        }
        if (data["threads"] != 1 or data["frozen_objects"] <= 0
                or not data["at_fork_before"] or not data["at_fork_child"]
                or not data["random_reseeded"] or _unexpected_fds({write_fd})):
            raise TemplateError("child_hygiene_failed")
        encoded = json.dumps(data, separators=(",", ":")).encode("ascii") + b"\n"
        if len(encoded) > MAX_LINE:
            raise TemplateError("child_response_too_large")
        if os.write(write_fd, encoded) != len(encoded):
            raise TemplateError("child_response_incomplete")
        exit_code = 0
    except BaseException:
        pass
    finally:
        os._exit(exit_code)


def fork_probe():
    if thread_count() != 1:
        raise TemplateError("template_multithreaded")
    if gc.isenabled() or gc.get_freeze_count() <= 0:
        raise TemplateError("gc_not_frozen")
    _FORK_FLAGS.update(before=False, parent=False, child=False)
    parent_pid = os.getpid()
    parent_random_state = random.getstate()
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    child_pid = None
    try:
        # os.fork invokes CPython's registered hooks, unlike a libc syscall.
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            child_pid = os.fork()
        if child_pid == 0:
            os.close(read_fd)
            _child_probe(write_fd, parent_pid, parent_random_state)
            os._exit(125)
        os.close(write_fd)
        write_fd = -1
        with os.fdopen(read_fd, "rb", closefd=True) as child_output:
            read_fd = -1
            line = child_output.readline(MAX_LINE + 1)
            trailing = child_output.read(1)
        waited_pid, status = os.waitpid(child_pid, 0)
        child_pid = None
        if (waited_pid <= 0 or not os.WIFEXITED(status)
                or os.WEXITSTATUS(status) != 0 or len(line) > MAX_LINE
                or not line.endswith(b"\n") or trailing):
            raise TemplateError("child_probe_failed")
        data = json.loads(line)
        if (data.get("pid") != waited_pid or data.get("parent_pid") != parent_pid
                or not _FORK_FLAGS["before"] or not _FORK_FLAGS["parent"]):
            raise TemplateError("fork_hooks_failed")
        return {"schema": SCHEMA, "type": "forked", **data,
                "at_fork_parent": _FORK_FLAGS["parent"], "exit_code": 0,
                "reaped": True}
    finally:
        for descriptor in (read_fd, write_fd):
            if descriptor >= 0:
                os.close(descriptor)
        if child_pid is not None and child_pid > 0:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(child_pid, 0)


def _receive_confinement(channel):
    descriptors = []
    try:
        packet, controls, flags, _ = channel.recvmsg(
            MAX_LINE + 1, socket.CMSG_SPACE(MAX_CONFINEMENT_FDS * array.array("i").itemsize),
            socket.MSG_CMSG_CLOEXEC,
        )
        invalid_control = False
        for level, kind, contents in controls:
            if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                invalid_control = True
                continue
            values = array.array("i")
            complete = len(contents) - len(contents) % values.itemsize
            values.frombytes(contents[:complete])
            descriptors.extend(values)
            invalid_control |= complete != len(contents)
        if (invalid_control or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or not packet or len(packet) > MAX_LINE
                or len(controls) != 1):
            raise TemplateError("invalid_confinement_packet")
        try:
            command = json.loads(packet, object_pairs_hook=_unique_object)
        except (ValueError, UnicodeError, RecursionError) as error:
            raise TemplateError("invalid_confinement_json") from error
        if (type(command) is not dict
                or set(command) != {"schema", "op", "id", "seccomp_instructions",
                                    "landlock", "namespace_fds"}
                or type(command["schema"]) is not int or command["schema"] != CONFINEMENT_SCHEMA
                or command["op"] not in {"confine_probe", "run"}
                or type(command["id"]) is not int or not 0 <= command["id"] < 2**64
                or type(command["seccomp_instructions"]) is not int
                or not 1 <= command["seccomp_instructions"] <= MAX_BPF_INSTRUCTIONS
                or type(command["landlock"]) is not bool
                or type(command["namespace_fds"]) is not int
                or not 1 <= command["namespace_fds"] <= MAX_CONFINEMENT_FDS - 7):
            raise TemplateError("invalid_confinement_command")
        # Fixed prefix: sealed namespace plan, sealed BPF, optional ruleset,
        # then the namespace plan's pinned source descriptors. A run appends
        # sealed job configuration and stdin/stdout/stderr.
        prefix = 2 + int(command["landlock"]) + command["namespace_fds"]
        expected_fds = prefix + (4 if command["op"] == "run" else 0)
        if len(descriptors) != expected_fds:
            raise TemplateError("invalid_confinement_packet")
        # SCM_RIGHTS can fill 0/1/2, which the waiting spare closed. Normalize
        # every capability before any installation or stdio duplication.
        for index, descriptor in enumerate(descriptors):
            if descriptor < 3:
                descriptors[index] = fcntl.fcntl(descriptor, fcntl.F_DUPFD_CLOEXEC, 3)
                os.close(descriptor)
        bpf_fd = descriptors[1]
        required_seals = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                          | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        if fcntl.fcntl(bpf_fd, fcntl.F_GET_SEALS) & required_seals != required_seals:
            raise TemplateError("unsealed_bpf")
        expected_size = command["seccomp_instructions"] * ctypes.sizeof(_SockFilter)
        if os.fstat(bpf_fd).st_size != expected_size:
            raise TemplateError("invalid_bpf_size")
        program = os.pread(bpf_fd, expected_size + 1, 0)
        if len(program) != expected_size:
            raise TemplateError("invalid_bpf_size")
        command["namespace"] = _read_namespace(descriptors[0], required_seals,
                                                command["namespace_fds"])
        command["prefix_fds"] = prefix
        if command["op"] == "run":
            command["payload"] = _read_job(descriptors[prefix], required_seals)
        return command, program, descriptors
    except BaseException:
        for descriptor in descriptors:
            os.close(descriptor)
        raise


def _json_constant(_value):
    raise TemplateError("nonfinite_json")


def _valid_text(value, *, nul=False):
    if type(value) is not str or (not nul and "\0" in value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def _namespace_path(value):
    return (_valid_text(value) and value.startswith("/") and value != "/"
            and len(value.encode("utf-8")) < 4096
            and all(part not in ("", ".", "..") for part in value[1:].split("/")))


def _read_namespace(descriptor, required_seals, fd_count):
    if fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) & required_seals != required_seals:
        raise TemplateError("unsealed_namespace")
    size = os.fstat(descriptor).st_size
    if not 0 < size <= MAX_JOB_BYTES:
        raise TemplateError("invalid_namespace_size")
    data = os.pread(descriptor, size + 1, 0)
    if len(data) != size:
        raise TemplateError("invalid_namespace_size")
    try:
        plan = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_json_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise TemplateError("invalid_namespace_json") from error
    if (type(plan) is not dict
            or set(plan) != {"schema", "uid", "gid", "mounts", "aliases"}
            or type(plan["schema"]) is not int or plan["schema"] != 1
            or any(type(plan[key]) is not int or not 0 <= plan[key] < 2**32 - 1
                   for key in ("uid", "gid"))
            or type(plan["mounts"]) is not list or len(plan["mounts"]) + 1 != fd_count
            or type(plan["aliases"]) is not list or len(plan["aliases"]) > 4):
        raise TemplateError("invalid_namespace")
    paths = set()
    previous_depth = 0
    for mount in plan["mounts"]:
        if (type(mount) is not dict
                or set(mount) != {"path", "writable", "directory", "device"}
                or not _namespace_path(mount["path"])
                or any(type(mount[key]) is not bool for key in ("writable", "directory", "device"))
                or mount["path"] in paths
                or mount["path"].count("/") < previous_depth
                or (mount["device"] and (mount["directory"]
                    or mount["path"] not in ("/dev/null", "/dev/tty")))):
            raise TemplateError("invalid_namespace_mount")
        paths.add(mount["path"])
        previous_depth = mount["path"].count("/")
    aliases = set()
    for alias in plan["aliases"]:
        if (type(alias) is not dict or set(alias) != {"path", "target"}
                or alias["path"] not in ("/bin", "/sbin", "/lib", "/lib64")
                or alias["path"] in paths or alias["path"] in aliases
                or not _namespace_path(alias["target"])):
            raise TemplateError("invalid_namespace_alias")
        aliases.add(alias["path"])
    return plan


def _namespace_syscall(number, *arguments):
    result = _SYSCALL(ctypes.c_long(number), *arguments)
    if result < 0:
        raise TemplateError("namespace_setup_failed")
    return result


def _write_id_map(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        if os.write(descriptor, value) != len(value):
            raise TemplateError("namespace_id_map_failed")
    finally:
        os.close(descriptor)


def _namespace_target(root, path):
    # RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS: a concurrent replacement
    # within an ancestor grant cannot redirect a nested mount destination.
    how = _OpenHow(os.O_PATH | os.O_CLOEXEC, 0, 0x08 | 0x04 | 0x02)
    return _namespace_syscall(437, ctypes.c_int(root),
        ctypes.c_char_p(path[1:].encode("utf-8")), ctypes.byref(how),
        ctypes.c_size_t(ctypes.sizeof(how)))


def _namespace_attributes(descriptor, attributes, flags=0x1000):
    # flags stays AT_EMPTY_PATH for the scaffold. Directory grants also pass
    # AT_RECURSIVE (0x8000) so submounts receive the same tightened attributes.
    value = _MountAttr(attributes, 0, 0, 0)
    _namespace_syscall(442, ctypes.c_int(descriptor), ctypes.c_char_p(b""),
                       ctypes.c_uint(flags), ctypes.byref(value),
                       ctypes.c_size_t(ctypes.sizeof(value)))


def _namespace_move(source, target):
    _namespace_syscall(429, ctypes.c_int(source), ctypes.c_char_p(b""),
                       ctypes.c_int(target), ctypes.c_char_p(b""),
                       ctypes.c_uint(0x04 | 0x40))


def _install_namespace(plan, descriptors):
    """Install the same mandatory mount view as the native exec child.

    The template is single-threaded, so Python may allocate during this trusted
    setup phase. Every error exits this disposable spare before any user code.
    """
    if (len(descriptors) != len(plan["mounts"]) + 1
            or plan["uid"] != os.getuid() or plan["gid"] != os.getgid()):
        raise TemplateError("invalid_namespace_identity")
    staging = os.fstat(descriptors[0])
    if (not stat.S_ISDIR(staging.st_mode) or staging.st_uid != os.geteuid()
            or stat.S_IMODE(staging.st_mode) != 0o700
            or not fcntl.fcntl(descriptors[0], fcntl.F_GETFL) & os.O_PATH):
        raise TemplateError("invalid_namespace_staging")
    for descriptor, mount in zip(descriptors[1:], plan["mounts"]):
        info = os.fstat(descriptor)
        if not fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_PATH:
            raise TemplateError("invalid_namespace_descriptor")
        if mount["directory"]:
            valid = stat.S_ISDIR(info.st_mode) and not mount["device"]
        elif mount["device"]:
            expected = (1, 3) if mount["path"] == "/dev/null" else (5, 0)
            valid = (stat.S_ISCHR(info.st_mode)
                     and (os.major(info.st_rdev), os.minor(info.st_rdev)) == expected)
        else:
            valid = stat.S_ISREG(info.st_mode)
        if not valid:
            raise TemplateError("invalid_namespace_descriptor")
    pivot_root, capset = _NAMESPACE_SYSCALLS[os.uname().machine]
    if _UNSHARE(0x10000000 | 0x00020000) != 0:  # CLONE_NEWUSER | CLONE_NEWNS
        raise TemplateError("namespace_unshare_failed")
    _write_id_map("/proc/self/setgroups", b"deny\n")
    _write_id_map("/proc/self/uid_map", f'{plan["uid"]} {plan["uid"]} 1\n'.encode("ascii"))
    _write_id_map("/proc/self/gid_map", f'{plan["gid"]} {plan["gid"]} 1\n'.encode("ascii"))
    if _MOUNT(None, b"/", None, (1 << 18) | (1 << 14), None) != 0:  # PRIVATE | REC
        raise TemplateError("namespace_propagation_failed")
    # Clone after privatizing this namespace so the clones cannot retain host
    # shared-mount propagation relationships. The source must belong to the
    # current mount namespace: reopen it and check the pinned inode identity.
    clones = []
    for descriptor, mount in zip(descriptors[1:], plan["mounts"]):
        flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
        if mount["directory"]:
            flags |= os.O_DIRECTORY
        reopened = os.open(mount["path"], flags)
        try:
            current = os.fstat(reopened)
            pinned = os.fstat(descriptor)
            if current.st_dev != pinned.st_dev or current.st_ino != pinned.st_ino:
                raise TemplateError("invalid_namespace_descriptor")
            # Directory grants use AT_RECURSIVE. File and device grants do not.
            # Rust preparation already rejected pseudo-filesystem submounts.
            clone_flags = 1 | os.O_CLOEXEC | 0x1000
            if mount["directory"]:
                clone_flags |= 0x8000
            clones.append(_namespace_syscall(
                428, ctypes.c_int(reopened), ctypes.c_char_p(b""),
                ctypes.c_uint(clone_flags)))
        finally:
            os.close(reopened)
    context = root = -1
    try:
        context = _namespace_syscall(430, ctypes.c_char_p(b"tmpfs"), ctypes.c_uint(1))
        _namespace_syscall(431, ctypes.c_int(context), ctypes.c_uint(1),
                           ctypes.c_char_p(b"mode"), ctypes.c_char_p(b"0755"), ctypes.c_int(0))
        _namespace_syscall(431, ctypes.c_int(context), ctypes.c_uint(6),
                           ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_int(0))
        root = _namespace_syscall(432, ctypes.c_int(context), ctypes.c_uint(1), ctypes.c_uint(6))
        os.close(context)
        context = -1
        # All creation happens in the fresh tmpfs before a host grant is
        # attached. In particular nested grants never mkdir in host directories.
        directories = set()
        for mount in plan["mounts"]:
            parts = mount["path"][1:].split("/")
            limit = len(parts) if mount["directory"] else len(parts) - 1
            directories.update("/".join(parts[:index]) for index in range(1, limit + 1))
        for path in sorted(directories, key=lambda value: (value.count("/"), value)):
            os.mkdir(path, mode=0o755, dir_fd=root)
        for mount in plan["mounts"]:
            if not mount["directory"]:
                placeholder = os.open(mount["path"][1:],
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600, dir_fd=root)
                os.close(placeholder)
        for alias in plan["aliases"]:
            os.symlink(alias["target"], alias["path"][1:], dir_fd=root)
        # descriptors[0] was opened before unshare and is not a valid
        # move_mount target afterwards. Reopen the same inode by its path.
        # Attach the scaffold before the grants: kernel 6.8 returns EINVAL
        # for move_mount onto a file that is still inside a detached fsmount.
        staging_path = os.readlink(f"/proc/self/fd/{descriptors[0]}")
        attached = os.open(staging_path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            attached_info = os.fstat(attached)
            if (attached_info.st_dev != staging.st_dev
                    or attached_info.st_ino != staging.st_ino):
                raise TemplateError("invalid_namespace_staging")
            _namespace_move(root, attached)
            for clone, mount in zip(clones, plan["mounts"]):
                target = -1
                try:
                    # Directory clones already contain screened submounts.
                    # Attributes only add restrictions, so a host-writable
                    # submount under a writable grant stays writable.
                    attributes = 2 | (0 if mount["device"] else 4) | (0 if mount["writable"] else 1)
                    attribute_flags = 0x1000 | (0x8000 if mount["directory"] else 0)
                    _namespace_attributes(clone, attributes, attribute_flags)
                    target = _namespace_target(root, mount["path"])
                    _namespace_move(clone, target)
                finally:
                    for descriptor in (target, clone):
                        if descriptor >= 0:
                            os.close(descriptor)
            # Seal only the scaffold tmpfs. Explicit writable mounts keep the
            # attributes applied above.
            _namespace_attributes(root, 1 | 2 | 4)
            # fsmount's root FD identifies the new mount after attachment.
            # Enter it directly so a staging-path rename cannot redirect cwd.
            os.fchdir(root)
            # Stacking the old root at "." avoids reserving a pathname that
            # could collide with a legitimate grant, such as /old.
            _namespace_syscall(pivot_root, ctypes.c_char_p(b"."), ctypes.c_char_p(b"."))
            if _UMOUNT(b".", 2) != 0:  # MNT_DETACH
                raise TemplateError("namespace_detach_failed")
            os.chdir("/")
        finally:
            os.close(attached)
        if _PRCTL(28, 15, 0, 0, 0) != 0:  # Lock NOROOT and NO_SETUID_FIXUP.
            raise TemplateError("namespace_securebits_failed")
        if _PRCTL(47, 4, 0, 0, 0) != 0:  # Clear ambient capabilities.
            raise TemplateError("namespace_capabilities_failed")
        for capability in range(64):
            if _PRCTL(24, capability, 0, 0, 0) != 0 and ctypes.get_errno() != errno.EINVAL:
                raise TemplateError("namespace_capabilities_failed")
        header = _CapHeader(0x20080522, 0)
        capabilities = (_CapData * 2)()
        _namespace_syscall(capset, ctypes.byref(header), ctypes.byref(capabilities))
    finally:
        for descriptor in (root, context):
            if descriptor >= 0:
                os.close(descriptor)
    return True


def _read_job(descriptor, required_seals):
    if fcntl.fcntl(descriptor, fcntl.F_GET_SEALS) & required_seals != required_seals:
        raise TemplateError("unsealed_job")
    size = os.fstat(descriptor).st_size
    if not 0 < size <= MAX_JOB_BYTES:
        raise TemplateError("invalid_job_size")
    data = os.pread(descriptor, size + 1, 0)
    if len(data) != size:
        raise TemplateError("invalid_job_size")
    try:
        payload = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                             parse_constant=_json_constant)
        # This also catches finite-looking numbers such as 1e999, which the
        # decoder converts to infinity, and invalid Unicode in nested args.
        json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, UnicodeError, RecursionError) as error:
        raise TemplateError("invalid_job_json") from error
    fields = {"cwd", "env", "job"}
    if (type(payload) is not dict
            or (set(payload) != fields and set(payload) != fields | {"workspace"})
            or not _valid_text(payload["cwd"]) or not os.path.isabs(payload["cwd"])
            or type(payload["env"]) is not dict or type(payload["job"]) is not dict):
        raise TemplateError("invalid_job")
    if ("workspace" in payload and (not _valid_text(payload["workspace"])
            or not os.path.isabs(payload["workspace"]))):
        raise TemplateError("invalid_job_workspace")
    for key, value in payload["env"].items():
        if (not _valid_text(key) or not key or "=" in key
                or not _valid_text(value)):
            raise TemplateError("invalid_job_environment")
    job = payload["job"]
    kind = job.get("kind")
    if kind == "code" and set(job) == {"kind", "code"} and _valid_text(job["code"], nul=True):
        return payload
    if (kind == "path" and set(job) == {"kind", "path"}
            and _valid_text(job["path"]) and os.path.isabs(job["path"])):
        return payload
    if (kind == "call" and set(job) == {"kind", "function", "args"}
            and _valid_text(job["function"]) and type(job["args"]) is dict):
        pieces = job["function"].split(":")
        if (len(pieces) == 2 and all(piece and all(part.isidentifier()
                for part in piece.split(".")) for piece in pieces)):
            return payload
    raise TemplateError("invalid_job")


def _prepare_job(payload, descriptors, prefix):
    for descriptor in descriptors[:prefix + 1]:
        os.close(descriptor)
    for target, descriptor in enumerate(descriptors[prefix + 1:]):
        os.dup2(descriptor, target, inheritable=True)
    for descriptor in descriptors[prefix + 1:]:
        os.close(descriptor)
    descriptors.clear()
    sys.stdin = sys.__stdin__ = io.open(0, "r", encoding="utf-8",
                                       errors="surrogateescape", closefd=False)
    sys.stdout = sys.__stdout__ = io.TextIOWrapper(
        io.FileIO(1, "wb", closefd=False), encoding="utf-8",
        errors="surrogateescape", write_through=True)
    sys.stderr = sys.__stderr__ = io.TextIOWrapper(
        io.FileIO(2, "wb", closefd=False), encoding="utf-8",
        errors="surrogateescape", write_through=True)
    os.environ.clear()
    os.environ.update(payload["env"])
    os.chdir(payload["cwd"])
    tempfile.tempdir = None
    sys.path.insert(0, payload["cwd"])
    if "workspace" in payload:
        sys.path.insert(0, payload["workspace"])
    if payload["job"]["kind"] == "path":
        sys.path.insert(0, os.path.dirname(payload["job"]["path"]))


def _execute_job(job):
    try:
        if job["kind"] == "code":
            namespace = {"__name__": "__main__", "__builtins__": __builtins__}
            exec(compile(job["code"], "<hypershell>", "exec"), namespace)
        elif job["kind"] == "path":
            sys.argv = [job["path"]]
            runpy.run_path(job["path"], run_name="__main__")
        else:
            with contextlib.redirect_stdout(sys.stderr):
                module_name, qualified_name = job["function"].split(":")
                function = importlib.import_module(module_name)
                for part in qualified_name.split("."):
                    function = getattr(function, part)
                result = function(**job["args"])
            encoded = json.dumps(result, separators=(",", ":"),
                                 ensure_ascii=True, allow_nan=False) + "\n"
            sys.stdout.write(encoded)
        sys.stdout.flush()
        sys.stderr.flush()
        return 0
    except SystemExit as error:
        if error.code is None:
            return 0
        if isinstance(error.code, int):
            return error.code & 255
        print(error.code, file=sys.stderr)
        return 1
    except BaseException:
        traceback.print_exc(file=sys.stderr)
        return 1


def _install_confinement(ruleset_fd, program):
    restrict_self, _, _ = _confinement_syscalls()
    filters = (_SockFilter * (len(program) // ctypes.sizeof(_SockFilter))).from_buffer_copy(program)
    description = _SockFprog(len(filters), filters)
    if _PRCTL(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise TemplateError("no_new_privs_failed")
    if (ruleset_fd is not None
            and _SYSCALL(ctypes.c_long(restrict_self), ctypes.c_int(ruleset_fd), ctypes.c_uint(0)) != 0):
        raise TemplateError("landlock_restrict_failed")
    if _PRCTL(22, 2, ctypes.addressof(description), 0, 0) != 0:  # SECCOMP_MODE_FILTER
        raise TemplateError("seccomp_install_failed")


def _fixed_confinement_diagnostic(expected_parent, *, namespace_installed, landlock):
    _, setsid, kill = _confinement_syscalls()
    filesystem_denied = False
    try:
        descriptor = os.open("/etc/shadow", os.O_RDONLY | os.O_CLOEXEC)
    except OSError as error:
        filesystem_denied = error.errno in (errno.EACCES, errno.EPERM, errno.ENOENT)
    else:
        os.close(descriptor)
    ctypes.set_errno(0)
    seccomp_denied = (_SYSCALL(ctypes.c_long(setsid)) == -1
                      and ctypes.get_errno() == errno.EPERM)  # setsid
    ctypes.set_errno(0)
    template_protected = (_SYSCALL(ctypes.c_long(kill), ctypes.c_int(expected_parent),
                                   ctypes.c_int(0)) == -1
                          and ctypes.get_errno() == errno.EPERM)  # kill
    result = {"no_new_privs": _PRCTL(39, 0, 0, 0, 0) == 1,
              "namespace": namespace_installed,
              "landlock": landlock, "seccomp": _PRCTL(21, 0, 0, 0, 0) == 2,
              "filesystem_denied": filesystem_denied, "seccomp_denied": seccomp_denied,
              "template_protected": template_protected}
    if not result["namespace"] or not result["no_new_privs"] or not result["seccomp"]:
        raise TemplateError("confinement_diagnostic_failed")
    return result


def _child_spare(channel, expected_parent):
    exit_code = 125
    descriptors = []
    try:
        _set_parent_death_signal(expected_parent)
        mapped = _mapped_files()
        for descriptor in _open_fds():
            if (descriptor != channel.fileno()
                    and not _runtime_library_fd(descriptor, mapped)):
                os.close(descriptor)
        if (thread_count() != 1 or gc.isenabled() or gc.get_freeze_count() <= 0
                or _unexpected_fds({channel.fileno()})):
            raise TemplateError("child_hygiene_failed")
        child_pid = os.getpid()
        if channel.send(b"R") != 1:
            raise TemplateError("spare_readiness_failed")
        command, program, descriptors = _receive_confinement(channel)
        if command["op"] == "run":
            os.setpgid(0, 0)
            channel.settimeout(3)
        namespace_start = 2 + int(command["landlock"])
        namespace_installed = _install_namespace(
            command["namespace"], descriptors[namespace_start:command["prefix_fds"]])
        _set_parent_death_signal(expected_parent)
        ruleset_fd = descriptors[2] if command["landlock"] else None
        _install_confinement(ruleset_fd, program)
        if command["op"] == "run":
            _prepare_job(command["payload"], descriptors, command["prefix_fds"])
            if channel.send(b"C") != 1:
                raise TemplateError("job_readiness_failed")
            go, controls, flags, _ = channel.recvmsg(2, 0)
            if (go != b"G" or controls
                    or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)):
                raise TemplateError("invalid_job_go")
            channel.close()
            exit_code = _execute_job(command["payload"]["job"])
            os._exit(exit_code)
        for descriptor in descriptors:
            os.close(descriptor)
        descriptors.clear()
        diagnostic = _fixed_confinement_diagnostic(expected_parent,
            namespace_installed=namespace_installed, landlock=command["landlock"])
        response = json.dumps({"schema": SCHEMA, "type": "confined", "id": command["id"],
                               "pid": child_pid, **diagnostic}, separators=(",", ":")).encode("ascii")
        if len(response) > MAX_LINE or channel.send(response) != len(response):
            raise TemplateError("confinement_response_failed")
        exit_code = 0
    except BaseException:
        # This is the process boundary: any protocol or confinement error has
        # one observable result, exit 125, with no success marker or job code.
        exit_code = 125
    finally:
        # _exit closes every remaining descriptor, even if a filter prevents
        # explicit close or exception cleanup. Spares are never reused.
        os._exit(exit_code)


def spare():
    if thread_count() != 1:
        raise TemplateError("template_multithreaded")
    if gc.isenabled() or gc.get_freeze_count() <= 0:
        raise TemplateError("gc_not_frozen")
    if len(_SPARES) >= MAX_SPARES:
        raise TemplateError("spare_limit")
    parent_channel, child_channel = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    child_pid = None
    try:
        parent_pid = os.getpid()
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            child_pid = os.fork()
        if child_pid == 0:
            _child_spare(child_channel, parent_pid)
            os._exit(125)
        _SPARES.add(child_pid)
        child_channel.close()
        return {"schema": SCHEMA, "type": "spare", "pid": child_pid,
                "parent_pid": parent_pid}, parent_channel
    except BaseException:
        parent_channel.close()
        child_channel.close()
        raise


def _send_spare():
    response, channel = spare()
    try:
        _send(response)
        output = socket.socket(fileno=1)
        try:
            rights = array.array("i", [channel.fileno()])
            if output.sendmsg([b"F"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)]) != 1:
                raise TemplateError("spare_descriptor_failed")
        finally:
            output.detach()  # stdout remains owned by the template protocol.
    finally:
        channel.close()


def reap(child_pid):
    if child_pid not in _SPARES:
        raise TemplateError("unknown_spare")
    waited_pid, status = os.waitpid(child_pid, 0)
    if waited_pid != child_pid:
        raise TemplateError("spare_wait_failed")
    _SPARES.remove(child_pid)
    return {"schema": SCHEMA, "type": "reaped", "pid": child_pid,
            "exit_code": os.waitstatus_to_exitcode(status)}


def _cleanup_spares():
    for child_pid in tuple(_SPARES):
        try:
            os.kill(child_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        reap(child_pid)


def main():
    try:
        validate_startup()
        _send({"schema": SCHEMA, "type": "ready", "pid": os.getpid(),
               "ppid": os.getppid(), "threads": thread_count(),
               "isolated": bool(sys.flags.isolated), "no_site": bool(sys.flags.no_site),
               "no_user_site": bool(sys.flags.no_user_site),
               "frozen_objects": gc.get_freeze_count(), "cwd": os.getcwd(),
               "environment_keys": sorted(os.environ), "sys_path": sys.path,
               "open_fds": _open_fds()})
        while True:
            command = read_command(sys.stdin.buffer)
            operation = command["op"]
            if operation == "shutdown":
                _cleanup_spares()
                _send({"schema": SCHEMA, "type": "bye"})
                return 0
            if operation == "spare":
                _send_spare()
            elif operation == "reap":
                _send(reap(command["pid"]))
            else:
                _send(fork_probe())
    except BaseException as error:
        # Exceptions may contain environment/path data; return only fixed codes.
        code = str(error) if isinstance(error, TemplateError) else "template_failed"
        try:
            _send({"schema": SCHEMA, "type": "error", "code": code})
        except BaseException:
            pass
        return 125
    finally:
        _cleanup_spares()


if __name__ == "__main__":
    sys.exit(main())
