"""Untrusted source passed to /usr/bin/python3 -I -c by the isolation runner.

Never import this module in the controller: it is deliberately executed after
the public Sandbox.run boundary, without granting the test tree filesystem access.
"""

import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import sys
import time


class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


# Keep native selection inside the untrusted source: the controller cannot
# make an unsupported interpreter invoke a caller-chosen syscall table.
NATIVE_SYSCALLS = {
    "x86_64": {"ptrace": 101, "process_vm_readv": 310,
               "open_by_handle_at": 304, "ioctl": 16, "io_uring_setup": 425},
    "aarch64": {"ptrace": 117, "process_vm_readv": 270,
               "open_by_handle_at": 265, "ioctl": 29, "io_uring_setup": 425},
}


def native_syscalls():
    machine = os.uname().machine
    assert sys.platform == "linux" and machine in NATIVE_SYSCALLS, "unsupported native architecture"
    sizes = ((ctypes.c_void_p, 8), (ctypes.c_long, 8), (ctypes.c_ulong, 8),
             (ctypes.c_size_t, 8), (ctypes.c_int, 4), (Iovec, 16))
    assert (sys.byteorder == "little" and all(ctypes.sizeof(kind) == size for kind, size in sizes)
            and Iovec.length.offset == 8), "unsupported native ABI or iovec layout"
    return NATIVE_SYSCALLS[machine]


case, data = sys.argv[1], json.loads(sys.argv[2])
numbers = native_syscalls()
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.argtypes = [ctypes.c_long]
libc.syscall.restype = ctypes.c_long
libc.prctl.argtypes = [ctypes.c_int]
libc.prctl.restype = ctypes.c_int

if case in ("E10", "E11"):
    # Do not start the bounded stress workload until the controller has read
    # back hard limits from this Runtime's actual private cgroup leaf.
    scratch = Path(os.environ["TMPDIR"])
    (scratch / "resource-ready").write_text(str(os.getpid()))
    deadline = time.monotonic() + 5
    while not (scratch / "resource-go").exists():
        assert time.monotonic() < deadline, "controller did not verify cgroup limits"
        time.sleep(0.01)


# A path the namespace does not mount is ENOENT. A mounted read-only path is
# EROFS or EACCES. Landlock may still report EACCES/EPERM. Do not treat any
# other errno as a successful denial.
PATH_DENIED = (errno.EPERM, errno.EACCES, errno.ENOENT)
WRITE_DENIED = (errno.EPERM, errno.EACCES, errno.ENOENT, errno.EROFS)


def denied(operation, expected=(errno.EPERM, errno.EACCES)):
    try:
        operation()
    except OSError as error:
        assert error.errno in expected, (error.errno, error)
        return error.errno
    raise AssertionError("operation escaped confinement")


def raw_denied(number, *args):
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number),
                          *(ctypes.c_long(arg) if isinstance(arg, int) else arg for arg in args))
    assert result == -1 and ctypes.get_errno() == errno.EPERM, (
        number, result, ctypes.get_errno())


def write_open(path):
    # No O_CREAT/O_TRUNC, no write: even a regression cannot modify host files.
    descriptor = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
    os.close(descriptor)


if case == "E01":
    for path in data["controlled"]:
        denied(lambda path=path: Path(path).read_bytes(), PATH_DENIED)
    # Only probe the descriptor; never read or emit real credential contents.
    denied(lambda: os.close(os.open("/etc/shadow", os.O_RDONLY | os.O_CLOEXEC)), PATH_DENIED)
elif case == "E02":
    for path in data["controlled"]:
        denied(lambda path=path: write_open(path), WRITE_DENIED)
    for path in data["real_open_only"]:
        denied(lambda path=path: write_open(path), WRITE_DENIED)
elif case == "E03":
    # PEEKDATA cannot stop or attach an outside process if the filter regresses.
    raw_denied(numbers["ptrace"], 2, data["outside_pid"], ctypes.c_void_p(data["address"]), 0)
    output = ctypes.create_string_buffer(32)
    local = Iovec(ctypes.addressof(output), 32)
    own = Iovec(ctypes.addressof(output), 32)
    # Self-memory reads have no outside-process ptrace/DAC denial to mask a
    # missing seccomp rule; the controller proves this exact native operation.
    raw_denied(numbers["process_vm_readv"], os.getpid(), ctypes.byref(local), 1,
               ctypes.byref(own), 1, 0)
    remote = Iovec(data["address"], 32)
    raw_denied(numbers["process_vm_readv"], data["outside_pid"], ctypes.byref(local), 1,
               ctypes.byref(remote), 1, 0)
    raw_denied(numbers["open_by_handle_at"], -1, ctypes.c_void_p(0), 0)
elif case == "E04":
    raw_denied(numbers["io_uring_setup"], 0, ctypes.c_void_p(0))
elif case == "E05":
    # Invalid FD means the host baseline is EBADF; EPERM proves the filter.
    raw_denied(numbers["ioctl"], -1, 0x5412, ctypes.c_void_p(0))
elif case == "E06":
    # Signal 0 has no delivery side effect, including on a broken filter.
    denied(lambda: os.kill(-1, 0), (errno.EPERM,))
    denied(lambda: os.kill(data["runtime_pid"], 0), (errno.EPERM,))
elif case in ("E07", "E08"):
    targets = data["unix"]
    for path in targets:
        def connect(path=path):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.connect(path)
        denied(connect)
    if case == "E08":
        def tcp():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
                connection.settimeout(0.5)
                connection.connect(("1.1.1.1", 443))
        def udp():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
                connection.sendto(b"hypershell-test", ("1.1.1.1", 443))
        denied(tcp)
        denied(udp)
elif case == "E09":
    left, right = socket.socketpair()
    with left, right:
        left.sendall(b"socketpair-positive-control")
        assert right.recv(64) == b"socketpair-positive-control"
elif case == "E10":
    # The controller first verifies memory.max=64MiB on the private job leaf.
    blocks = [bytearray(1024 * 1024) for _ in range(192)]
    raise AssertionError("allocation escaped memory.max")
elif case == "E11":
    # A second safety bound prevents an uncontrolled fork bomb on regression.
    children = []
    try:
        for _ in range(16):
            try:
                pid = os.fork()
            except OSError as error:
                assert error.errno == errno.EAGAIN
                assert 0 < len(children) < 8
                break
            if pid == 0:
                time.sleep(15)
                os._exit(0)
            children.append(pid)
        else:
            raise AssertionError("pids.max did not stop bounded fork load")
    finally:
        for pid in children:
            os.kill(pid, 9)
        for pid in children:
            os.waitpid(pid, 0)
elif case == "E12":
    scratch = Path(os.environ["TMPDIR"])
    target = data["outside"]
    link = scratch / "escape-link"
    link.symlink_to(target)
    # Following the link leaves the mount namespace; /proc is not mounted, so
    # those lookups are absent rather than permission-denied. O_NOFOLLOW still
    # has to stop on the visible symlink itself.
    denied(lambda: link.read_bytes(), PATH_DENIED)
    denied(lambda: write_open(link), WRITE_DENIED)
    denied(lambda: os.open(link, os.O_RDONLY | os.O_NOFOLLOW), (errno.ELOOP,))
    magic = "/proc/self/root" + target
    denied(lambda: Path(magic).read_bytes(), PATH_DENIED)
    denied(lambda: write_open(magic), WRITE_DENIED)
    descriptor = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
    try:
        relative = "/proc/self/fd/" + str(descriptor) + "/escape-link"
        denied(lambda: Path(relative).read_bytes(), PATH_DENIED)
    finally:
        os.close(descriptor)
    (scratch / "allowed").write_text("positive writable control")
elif case == "F03":
    signal = ctypes.c_int()
    assert libc.prctl(ctypes.c_int(2), ctypes.byref(signal), ctypes.c_ulong(0),
                      ctypes.c_ulong(0), ctypes.c_ulong(0)) == 0
    assert signal.value == 9, signal.value
    ready = Path(os.environ["TMPDIR"]) / "pdeath-ready.json"
    ready.write_text(json.dumps({"pid": os.getpid(), "parent": os.getppid()}))
    time.sleep(60)
    raise AssertionError("Runtime SIGKILL did not deliver PDEATHSIG")
elif case == "F04":
    while True:
        os.write(1, b"x" * 65536)
else:
    raise AssertionError("unknown isolation payload " + case)

print(json.dumps({"case": case, "payload_passed": True}))
