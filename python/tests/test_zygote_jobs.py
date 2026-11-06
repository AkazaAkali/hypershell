"""Private job protocol: genuine install, sealed JSON, stdio, and go barrier."""

from contextlib import contextmanager
import array
import ctypes
import json
import os
from pathlib import Path
import tempfile
import socket

import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Python Zygote execution requires Linux')

from test_zygote_confinement import (
    _bpf, _command, _failed_child, _packet, _spare, spare_template,
)
from test_zygote_template import RUNTIME_FD_SOURCE, SOURCE, run_helper


def _ruleset():
    """A genuine read-root ruleset; full policy denial tests live in Rust/SDK."""
    if os.uname().machine not in ("x86_64", "aarch64"):
        pytest.fail("native confinement requires x86_64 or AArch64")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    handled = ctypes.c_uint64(1 << 2)  # LANDLOCK_ACCESS_FS_READ_FILE
    descriptor = libc.syscall(ctypes.c_long(444), ctypes.byref(handled),
                              ctypes.c_size_t(8), ctypes.c_uint(0))
    if descriptor < 0:
        pytest.fail(f"Landlock create_ruleset unavailable: errno={ctypes.get_errno()}")

    class PathRule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed", ctypes.c_uint64), ("parent", ctypes.c_int32)]

    parent = os.open("/", os.O_PATH | os.O_CLOEXEC)
    try:
        rule = PathRule(handled.value, parent)
        result = libc.syscall(ctypes.c_long(445), ctypes.c_int(descriptor),
                              ctypes.c_int(1), ctypes.byref(rule), ctypes.c_uint(0))
        assert result == 0, ctypes.get_errno()
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise
    finally:
        os.close(parent)


def _payload(job, *, cwd="/", env=None, workspace=None):
    payload = {"cwd": cwd, "env": {"PATH": "/usr/bin:/bin"} if env is None else env,
               "job": job}
    if workspace is not None:
        payload["workspace"] = workspace
    return payload


def _sealed(data, *, sealed=True):
    return _bpf(data, sealed=sealed)


@contextmanager
def _job(template, payload, *, stdin=b"", sealed=True, invalid_ruleset=False,
         descriptor_count=6):
    process, channel = template
    pid, job_channel = _spare(process, channel)
    streams = [tempfile.TemporaryFile() for _ in range(3)]
    streams[0].write(stdin)
    streams[0].seek(0)
    encoded = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    descriptors = [os.open("/dev/null", os.O_RDONLY) if invalid_ruleset else _ruleset(),
                   _bpf(), _sealed(encoded, sealed=sealed)]
    try:
        rights = descriptors + [stream.fileno() for stream in streams]
        rights = (rights + rights)[:descriptor_count]
        _packet(job_channel, {"schema": 1, "op": "run", "id": 42,
                              "seccomp_instructions": 1}, rights)
        yield process, channel, pid, job_channel, streams
    finally:
        for descriptor in descriptors:
            os.close(descriptor)
        job_channel.close()
        for stream in streams:
            stream.close()


def _output(streams):
    result = []
    for stream in streams[1:]:
        stream.seek(0)
        result.append(stream.read())
    return tuple(result)


def _finish(job, expected_exit=0):
    process, channel, pid, job_channel, streams = job
    assert _command(process, channel, "reap", pid=pid) == {
        "schema": 1, "type": "reaped", "pid": pid, "exit_code": expected_exit,
    }
    assert job_channel.recv(4097) == b""
    assert not Path(f"/proc/{pid}").exists()
    return _output(streams)


@pytest.mark.parametrize("spare_template", [SOURCE, RUNTIME_FD_SOURCE], indirect=True)
def test_code_gets_binary_stdio_and_no_private_descriptors(spare_template):
    runtime_fds = {int(fd) for fd in os.listdir(f"/proc/{spare_template[0].pid}/fd") if int(fd) > 2}
    code = (
        "import os, sys\n"
        "assert os.getpgrp() == os.getpid()\n"
        "fds = []\n"
        "for name in os.listdir('/proc/self/fd'):\n"
        "    try: os.fstat(int(name)); fds.append(int(name))\n"
        "    except OSError: pass\n"
        f"assert set(fds) == {{0, 1, 2}} | {runtime_fds!r}, fds\n"
        # Allocate enough callbacks to require new libffi trampoline tables;
        # its import-owned backing FD must remain valid in the disposable child.
        "import ctypes\n"
        "callback = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int)\n"
        "callbacks = [callback(lambda value: value + 1) for _ in range(2048)]\n"
        "assert all(function(41) == 42 for function in callbacks)\n"
        "sys.stdout.buffer.write(sys.stdin.buffer.read()[::-1])\n"
        "sys.stderr.buffer.write(b'err\\x00\\xff')\n"
    )
    with _job(spare_template, _payload({"kind": "code", "code": code}),
              stdin=b"in\x00\xff\n") as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        assert _finish(job) == (b"\n\xff\x00ni", b"err\x00\xff")


def test_job_environment_cwd_and_imports_are_prepared_after_install(spare_template, tmp_path):
    workspace = tmp_path / "workspace"
    scratch = tmp_path / "scratch"
    workspace.mkdir()
    scratch.mkdir()
    (workspace / "job_module.py").write_text("answer = 42\n", encoding="utf-8")
    environment = {"ONLY_JOB": "yes", "TMPDIR": str(scratch)}
    code = (
        "import json, os, tempfile, job_module\n"
        "print(json.dumps([dict(os.environ), os.getcwd(), tempfile.gettempdir(), job_module.answer]))\n"
    )
    with _job(spare_template, _payload({"kind": "code", "code": code},
                                     cwd=str(scratch), env=environment,
                                     workspace=str(workspace))) as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        stdout, stderr = _finish(job)
        assert stderr == b""
        assert json.loads(stdout) == [environment, str(scratch), str(scratch), 42]


def test_path_executes_main_and_imports_script_siblings(spare_template, tmp_path):
    (tmp_path / "script_sibling.py").write_text("value = 73\n", encoding="utf-8")
    script = tmp_path / "script.py"
    script.write_text("import script_sibling, sys\n"
                      "assert __name__ == '__main__'\n"
                      "print(script_sibling.value, sys.argv[0])\n", encoding="utf-8")
    with _job(spare_template, _payload({"kind": "path", "path": str(script)})) as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        assert _finish(job) == (f"73 {script}\n".encode(), b"")


def test_call_json_and_prints_use_separate_streams(spare_template, tmp_path):
    (tmp_path / "call_module.py").write_text(
        "print('import message')\n"
        "class Functions:\n"
        "    @staticmethod\n"
        "    def answer(value):\n"
        "        print('call message')\n"
        "        return {'result': value, 'ok': True}\n", encoding="utf-8")
    payload = _payload({"kind": "call", "function": "call_module:Functions.answer",
                        "args": {"value": [1, None, "中文"]}}, cwd=str(tmp_path))
    with _job(spare_template, payload) as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        stdout, stderr = _finish(job)
        assert json.loads(stdout) == {"result": [1, None, "中文"], "ok": True}
        assert stderr == b"import message\ncall message\n"


@pytest.mark.parametrize("code,expected_exit,stderr_fragment", [
    ("raise SystemExit(7)", 7, b""),
    ("raise SystemExit(-1)", 255, b""),
    ("raise SystemExit(None)", 0, b""),
    ("raise SystemExit('exit message')", 1, b"exit message"),
    ("raise ValueError('job failure')", 1, b"ValueError: job failure"),
    ("this is invalid python!", 1, b"SyntaxError"),
])
def test_user_failures_have_real_exit_status(spare_template, code, expected_exit, stderr_fragment):
    with _job(spare_template, _payload({"kind": "code", "code": code})) as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        stdout, stderr = _finish(job, expected_exit)
        assert stdout == b""
        assert stderr_fragment in stderr


@pytest.mark.parametrize("go", [b"bad", b"GG", b""])
def test_go_barrier_prevents_any_user_code(spare_template, tmp_path, go):
    marker = tmp_path / "must-not-exist"
    payload = _payload({"kind": "code", "code": f"open({str(marker)!r}, 'w').write('ran')"})
    with _job(spare_template, payload) as job:
        assert job[3].recv(4096) == b"C"
        assert not marker.exists()
        if go:
            job[3].send(go)
        else:
            job[3].shutdown(1)
        assert _finish(job, 125) == (b"", b"")
        assert not marker.exists()


def test_bad_landlock_never_exposes_job_readiness_or_output(spare_template):
    payload = _payload({"kind": "code", "code": "print('must not run')"})
    with _job(spare_template, payload, invalid_ruleset=True) as job:
        process, channel, pid, job_channel, streams = job
        _failed_child(process, channel, pid, job_channel)
        assert _output(streams) == (b"", b"")


def test_go_rejects_ancillary_descriptors(spare_template, tmp_path):
    marker = tmp_path / "must-not-exist"
    payload = _payload({"kind": "code", "code": f"open({str(marker)!r}, 'w').write('ran')"})
    with _job(spare_template, payload) as job:
        assert job[3].recv(4096) == b"C"
        job[3].sendmsg([b"G"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                array.array("i", [job[4][0].fileno()]))])
        assert _finish(job, 125) == (b"", b"")
        assert not marker.exists()


@pytest.mark.parametrize("count", [0, 2, 5, 7])
def test_job_requires_exactly_six_descriptors(spare_template, count):
    with _job(spare_template, _payload({"kind": "code", "code": "pass"}),
              descriptor_count=count) as job:
        _failed_child(*job[:4])
        assert _output(job[4]) == (b"", b"")


@pytest.mark.parametrize("payload", [
    b"", b"x" * 65537,
    json.dumps(_payload({"kind": "code", "code": "pass"})).encode("utf-16"),
    b'{"cwd":"/","env":{},"job":{"kind":"code","code":"pass","code":"print(1)"}}',
    b'{"cwd":"/","env":{},"job":{"kind":"call","function":"json:dumps","args":{"obj":NaN}}}',
    b'{"cwd":"/","env":{},"job":{"kind":"call","function":"json:dumps","args":{"obj":1e999}}}',
    _payload({"kind": "code", "code": "pass"}, cwd="relative"),
    _payload({"kind": "code", "code": "pass"}, cwd="/bad\0path"),
    _payload({"kind": "code", "code": "pass"}, workspace="relative"),
    _payload({"kind": "code", "code": "pass"}, workspace=True),
    _payload({"kind": "code", "code": "pass"}, env={"A": True}),
    _payload({"kind": "code", "code": "pass"}, env={"A=B": "value"}),
    _payload({"kind": "code", "code": "pass"}, env={"A": "\ud800"}),
    _payload({"kind": "code", "code": "pass", "extra": 1}),
    _payload({"kind": "path", "path": "relative.py"}),
    _payload({"kind": "call", "function": "json:dumps", "args": []}),
    _payload({"kind": "call", "function": "json:dumps.<locals>", "args": {}}),
    _payload({"kind": "call", "function": "json..other:dumps", "args": {}}),
    _payload({"kind": "call", "function": "json:dumps:other", "args": {}}),
    {"cwd": "/", "env": {}, "job": {"kind": "code", "code": "pass"}, "extra": 1},
])
def test_invalid_sealed_job_fails_before_install(spare_template, payload):
    with _job(spare_template, payload) as job:
        _failed_child(*job[:4])
        assert _output(job[4]) == (b"", b"")


def test_job_memfd_must_have_all_seals(spare_template):
    with _job(spare_template, _payload({"kind": "code", "code": "pass"}), sealed=False) as job:
        _failed_child(*job[:4])
        assert _output(job[4]) == (b"", b"")


def test_invalid_job_receive_closes_all_six_transferred_descriptors():
    stdout, stderr = run_helper(
        "import array, os, socket\n"
        "parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "held = os.open('/dev/null', os.O_RDONLY)\n"
        "before = t['_open_fds']()\n"
        "packet = b'{\"schema\":1,\"op\":\"run\",\"id\":1,\"seccomp_instructions\":1}'\n"
        "parent.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [held]*6))])\n"
        "try:\n    t['_receive_confinement'](child)\n"
        "except (t['TemplateError'], OSError):\n    pass\n"
        "else:\n    raise AssertionError('invalid descriptors accepted')\n"
        "assert t['_open_fds']() == before\n"
        "parent.close(); child.close(); os.close(held)\n"
    )
    assert stdout == stderr == b""
