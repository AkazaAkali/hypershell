"""One-use spare transport and fail-closed confinement protocol checks."""

import array
import ctypes
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Python Zygote execution requires Linux')

from test_zygote_template import ENVIRONMENT, SOURCE, run_helper


def _message(channel):
    packet = bytearray()
    while not packet.endswith(b"\n"):
        chunk = channel.recv(1)
        assert chunk, bytes(packet)
        packet.extend(chunk)
        assert len(packet) <= 4096
    return json.loads(packet)


def _command(process, channel, operation, **fields):
    process.stdin.write(json.dumps({"schema": 1, "op": operation, **fields}).encode() + b"\n")
    process.stdin.flush()
    return _message(channel)


@pytest.fixture
def spare_template(request):
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    parent.settimeout(10)
    process = subprocess.Popen(
        [sys.executable, "-I", "-S", "-u", "-c", getattr(request, "param", SOURCE)],
        stdin=subprocess.PIPE, stdout=child, stderr=subprocess.PIPE,
        cwd="/", env=ENVIRONMENT, start_new_session=True,
    )
    child.close()
    try:
        assert _message(parent)["type"] == "ready"
        yield process, parent
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=10)
        parent.close()


def _spare(process, channel):
    reply = _command(process, channel, "spare")
    assert reply["type"] == "spare" and reply["parent_pid"] == process.pid
    packet, controls, flags, _ = channel.recvmsg(1, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
    assert packet == b"F" and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
    assert len(controls) == 1
    level, kind, contents = controls[0]
    assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
    descriptors = array.array("i")
    descriptors.frombytes(contents)
    assert len(descriptors) == 1
    job = socket.socket(fileno=descriptors[0])
    job.settimeout(10)
    assert not os.get_inheritable(job.fileno())
    assert job.recv(4096) == b"R"
    return reply["pid"], job


def _bpf(program=struct.pack("HBBI", 6, 0, 0, 0x7FFF0000), *, sealed=True):
    descriptor = os.memfd_create("hypershell-test-bpf", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    os.write(descriptor, program)
    if sealed:
        fcntl.fcntl(descriptor, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    return descriptor


def _request():
    return {"schema": 1, "op": "confine_probe", "id": 7, "seccomp_instructions": 1}


def _packet(job, request, descriptors):
    encoded = request if isinstance(request, bytes) else json.dumps(request).encode()
    controls = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors))] if descriptors else []
    assert job.sendmsg([encoded], controls) == len(encoded)


def _failed_child(process, channel, pid, job):
    # EOF with no marker proves a failed install cannot reach the diagnostic.
    assert job.recv(4097) == b""
    assert _command(process, channel, "reap", pid=pid) == {
        "schema": 1, "type": "reaped", "pid": pid, "exit_code": 125,
    }
    assert not Path(f"/proc/{pid}").exists()


def test_spares_are_distinct_one_use_and_reaped(spare_template):
    process, channel = spare_template
    runtime_fds = {int(name) for name in os.listdir(f"/proc/{process.pid}/fd") if int(name) > 2}
    pids = []
    for _ in range(2):
        pid, job = _spare(process, channel)
        assert pid != process.pid and pid not in pids
        deadline = time.monotonic() + 5
        while len(list(Path(f"/proc/{pid}/fd").iterdir())) != 1 + len(runtime_fds) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert Path(f"/proc/{pid}/status").read_text().split("Threads:")[1].splitlines()[0].strip() == "1"
        live = {int(name) for name in os.listdir(f"/proc/{pid}/fd")}
        assert runtime_fds.issubset(live) and len(live - runtime_fds) == 1
        job.close()
        assert _command(process, channel, "reap", pid=pid)["exit_code"] == 125
        assert not Path(f"/proc/{pid}").exists()
        pids.append(pid)
    assert _command(process, channel, "shutdown")["type"] == "bye"
    process.communicate(timeout=10)
    assert process.returncode == 0


def test_shutdown_kills_and_reaps_waiting_spares(spare_template):
    process, channel = spare_template
    held = [_spare(process, channel) for _ in range(2)]
    try:
        assert _command(process, channel, "shutdown")["type"] == "bye"
        process.communicate(timeout=10)
        assert process.returncode == 0
        assert all(not Path(f"/proc/{pid}").exists() for pid, _ in held)
        assert all(job.recv(4096) == b"" for _, job in held)
    finally:
        for _, job in held:
            job.close()


def test_reap_rejects_pid_not_owned_by_template(spare_template):
    process, channel = spare_template
    pid, job = _spare(process, channel)
    try:
        reply = _command(process, channel, "reap", pid=os.getpid())
        assert reply == {"schema": 1, "type": "error", "code": "unknown_spare"}
        process.communicate(timeout=10)
        assert process.returncode == 125
        assert not Path(f"/proc/{pid}").exists()
    finally:
        job.close()


@pytest.mark.parametrize("fields", [
    {"pid": True}, {"pid": 0}, {"pid": -1}, {"pid": 2**31},
    {"pid": "1"}, {"pid": 1, "code": "ignored"}, {},
])
def test_reap_requires_strict_bounded_pid(spare_template, fields):
    process, channel = spare_template
    reply = _command(process, channel, "reap", **fields)
    assert reply == {"schema": 1, "type": "error", "code": "invalid_command"}
    process.communicate(timeout=10)
    assert process.returncode == 125


@pytest.mark.parametrize("packet", [
    b'{"schema":1,"op":"confine_probe","id":1,"id":2,"seccomp_instructions":1}',
    b'{"schema":true,"op":"confine_probe","id":1,"seccomp_instructions":1}',
    b'{"schema":1,"op":"confine_probe","id":true,"seccomp_instructions":1}',
    b'{"schema":1,"op":"confine_probe","id":18446744073709551616,"seccomp_instructions":1}',
    b'{"schema":1,"op":"confine_probe","id":-1,"seccomp_instructions":1}',
    b'{"schema":1,"op":"confine_probe","id":1,"seccomp_instructions":0}',
    b'{"schema":1,"op":"confine_probe","id":1,"seccomp_instructions":4097}',
    b'{"schema":1,"op":"confine_probe","id":1,"seccomp_instructions":true}',
    b'{"schema":1,"op":"exec","id":1,"seccomp_instructions":1}',
    b'{"schema":1,"op":"confine_probe","id":1,"seccomp_instructions":1,"code":"print(1)"}',
    b'null', b'[]', b'\xff', b'[' * 2000, b'x' * 4097,
])
def test_malformed_confinement_exits_125_without_marker(spare_template, packet):
    process, channel = spare_template
    pid, job = _spare(process, channel)
    ruleset = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    bpf = _bpf()
    try:
        _packet(job, packet, [ruleset, bpf])
        _failed_child(process, channel, pid, job)
    finally:
        job.close()
        os.close(ruleset)
        os.close(bpf)


@pytest.mark.parametrize("count", [0, 1, 3, 20])
def test_confinement_requires_exactly_two_fds(spare_template, count):
    process, channel = spare_template
    pid, job = _spare(process, channel)
    descriptor = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    try:
        _packet(job, _request(), [descriptor] * count)
        _failed_child(process, channel, pid, job)
    finally:
        job.close()
        os.close(descriptor)


@pytest.mark.parametrize("program,sealed", [
    (b"", True), (b"x" * 7, True), (b"x" * 9, True), (b"x" * 8, False),
])
def test_bpf_requires_exact_length_and_all_seals(spare_template, program, sealed):
    process, channel = spare_template
    pid, job = _spare(process, channel)
    ruleset = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    bpf = _bpf(program, sealed=sealed)
    try:
        _packet(job, _request(), [ruleset, bpf])
        _failed_child(process, channel, pid, job)
    finally:
        job.close()
        os.close(ruleset)
        os.close(bpf)


def test_invalid_landlock_fd_exits_125_without_marker(spare_template):
    process, channel = spare_template
    pid, job = _spare(process, channel)
    ruleset = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    bpf = _bpf()
    try:
        _packet(job, _request(), [ruleset, bpf])
        _failed_child(process, channel, pid, job)
    finally:
        job.close()
        os.close(ruleset)
        os.close(bpf)


def test_invalid_bpf_install_exits_125_without_marker(spare_template):
    process, channel = spare_template
    if os.uname().machine not in ("x86_64", "aarch64"):
        pytest.fail("native confinement requires x86_64 or AArch64")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    handled_read_file = ctypes.c_uint64(1 << 2)
    ruleset = libc.syscall(ctypes.c_long(444), ctypes.byref(handled_read_file),
                           ctypes.c_size_t(8), ctypes.c_uint(0))
    if ruleset < 0:
        if os.environ.get("HYPERSHELL_REQUIRE_ZYGOTE_CONFINEMENT"):
            pytest.fail(f"required Landlock create_ruleset failed: errno={ctypes.get_errno()}")
        pytest.skip(f"Landlock create_ruleset unavailable: errno={ctypes.get_errno()}")
    pid, job = _spare(process, channel)
    bpf = _bpf(struct.pack("HBBI", 0xFFFF, 0, 0, 0))
    try:
        _packet(job, _request(), [ruleset, bpf])
        _failed_child(process, channel, pid, job)
    finally:
        job.close()
        os.close(ruleset)
        os.close(bpf)


def test_spare_checks_kernel_threads_before_fork():
    stdout, stderr = run_helper(
        "import threading\n"
        "t['validate_startup']()\n"
        "started = threading.Event(); stop = threading.Event()\n"
        "def worker():\n    started.set(); stop.wait()\n"
        "thread = threading.Thread(target=worker); thread.start(); started.wait()\n"
        "t['spare'].__globals__['os'].fork = lambda: (_ for _ in ()).throw(AssertionError('fork ran'))\n"
        "try:\n    t['spare']()\n"
        "except t['TemplateError'] as error:\n    assert str(error) == 'template_multithreaded'\n"
        "else:\n    raise AssertionError('threaded spare accepted')\n"
        "finally:\n    stop.set(); thread.join()\n"
    )
    assert stdout == stderr == b""


def test_spare_limit_is_checked_before_fork():
    stdout, stderr = run_helper(
        "t['validate_startup']()\n"
        "t['spare'].__globals__['MAX_SPARES'] = 0\n"
        "t['spare'].__globals__['os'].fork = lambda: (_ for _ in ()).throw(AssertionError('fork ran'))\n"
        "try:\n    t['spare']()\n"
        "except t['TemplateError'] as error:\n    assert str(error) == 'spare_limit'\n"
        "else:\n    raise AssertionError('unbounded spare accepted')\n"
    )
    assert stdout == stderr == b""


def test_failed_receive_closes_transferred_descriptors():
    stdout, stderr = run_helper(
        "import array, os, socket\n"
        "parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "held = os.open('/dev/null', os.O_RDONLY)\n"
        "before = t['_open_fds']()\n"
        "parent.sendmsg([b'null'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [held, held]))])\n"
        "try:\n    t['_receive_confinement'](child)\n"
        "except t['TemplateError']:\n    pass\n"
        "else:\n    raise AssertionError('malformed receive accepted')\n"
        "assert t['_open_fds']() == before\n"
        "parent.close(); child.close(); os.close(held)\n"
    )
    assert stdout == stderr == b""
