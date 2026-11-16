"""Private job protocol: genuine install, sealed JSON, stdio, and go barrier.

Every job installs the mandatory mount namespace from a sealed plan. Landlock
is the optional second layer, so the positive paths run with and without it.
"""

from contextlib import contextmanager
import array
import ctypes
import json
import os
from pathlib import Path
import struct
import sysconfig
import tempfile
import socket

import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Python Zygote execution requires Linux')

from test_zygote_confinement import (
    _bpf, _command, _failed_child, _packet, _spare, spare_template,
)
from test_zygote_template import RUNTIME_FD_SOURCE, SOURCE, run_helper

LANDLOCK_MODES = pytest.mark.parametrize(
    "landlock", [False, True], ids=["namespace", "namespace+landlock"])


def _ruleset(parents):
    """A genuine ruleset that keeps file reads inside the pinned grants.

    The rules use the namespace plan's own source descriptors, as the Runtime
    does; full policy denial tests live in Rust/SDK.
    """
    if os.uname().machine not in ("x86_64", "aarch64"):
        pytest.fail("native confinement requires x86_64 or AArch64")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    handled = ctypes.c_uint64(1 << 2)  # LANDLOCK_ACCESS_FS_READ_FILE
    descriptor = libc.syscall(ctypes.c_long(444), ctypes.byref(handled),
                              ctypes.c_size_t(8), ctypes.c_uint(0))
    if descriptor < 0:
        reason = f"Landlock create_ruleset unavailable: errno={ctypes.get_errno()}"
        if os.environ.get("HYPERSHELL_REQUIRE_ZYGOTE_CONFINEMENT"):
            pytest.fail(reason)
        pytest.skip(reason)

    try:
        for parent in parents:
            # struct landlock_path_beneath_attr is packed: u64 access, s32 fd.
            rule = ctypes.create_string_buffer(struct.pack("=Qi", handled.value, parent))
            result = libc.syscall(ctypes.c_long(445), ctypes.c_int(descriptor),
                                  ctypes.c_int(1), rule, ctypes.c_uint(0))
            assert result == 0, ctypes.get_errno()
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _payload(job, *, cwd="/", env=None, workspace=None):
    payload = {"cwd": cwd, "env": {"PATH": "/usr/bin:/bin"} if env is None else env,
               "job": job}
    if workspace is not None:
        payload["workspace"] = workspace
    return payload


def _sealed(data, *, sealed=True):
    return _bpf(data, sealed=sealed)


def _grant(path, *, writable=False):
    return {"path": os.path.realpath(path), "writable": writable,
            "directory": True, "device": False}


def _mounts(grants=()):
    """The job's whole filesystem: the interpreter library plus test grants.

    The library roots are granted read-only and explicitly, like the Runtime's
    own profile does; nothing else of the host is visible to the job.
    """
    library = {os.path.realpath(sysconfig.get_path(name)) for name in ("stdlib", "platstdlib")}
    mounts = [_grant(path) for path in library] + list(grants)
    # The plan lists parents before children.
    return sorted(mounts, key=lambda mount: (mount["path"].count("/"), mount["path"]))


@contextmanager
def _job(template, payload, *, stdin=b"", sealed=True, grants=(), landlock=False,
         invalid_ruleset=False, plan_sealed=True, descriptor_count=None):
    """Send one schema 2 run request.

    The descriptor prefix is ``[sealed namespace plan, sealed BPF, optional
    Landlock ruleset, staging directory, one pinned source per mount]``; a run
    appends ``[sealed job, stdin, stdout, stderr]``. ``descriptor_count`` maps
    that exact count to a wrong one.
    """
    process, channel = template
    pid, job_channel = _spare(process, channel)
    streams = [tempfile.TemporaryFile() for _ in range(3)]
    streams[0].write(stdin)
    streams[0].seek(0)
    encoded = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    mounts = _mounts(grants)
    plan = {"schema": 1, "uid": os.getuid(), "gid": os.getgid(),
            "mounts": mounts, "aliases": []}
    # The installer mounts the synthetic root here, inside its own namespace.
    staging = tempfile.mkdtemp(prefix="hypershell-zygote-staging-")
    descriptors = []
    try:
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        sources = [os.open(path, flags)
                   for path in [staging] + [mount["path"] for mount in mounts]]
        descriptors.extend(sources)
        prefix = [_sealed(json.dumps(plan).encode(), sealed=plan_sealed), _bpf()]
        descriptors.extend(prefix)
        if landlock:
            prefix.append(os.open("/dev/null", os.O_RDONLY) if invalid_ruleset
                          else _ruleset(sources[1:]))
            descriptors.append(prefix[-1])
        job = _sealed(encoded, sealed=sealed)
        descriptors.append(job)
        rights = prefix + sources + [job] + [stream.fileno() for stream in streams]
        if descriptor_count is not None:
            rights = (rights + rights)[:descriptor_count(len(rights))]
        _packet(job_channel, {"schema": 2, "op": "run", "id": 42,
                              "seccomp_instructions": 1, "landlock": landlock,
                              "namespace_fds": len(sources)}, rights)
        yield process, channel, pid, job_channel, streams
    finally:
        for descriptor in descriptors:
            os.close(descriptor)
        job_channel.close()
        for stream in streams:
            stream.close()
        # Fails if the installer created anything in the host directory.
        os.rmdir(staging)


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


@LANDLOCK_MODES
@pytest.mark.parametrize("spare_template", [SOURCE, RUNTIME_FD_SOURCE], indirect=True)
def test_code_gets_binary_stdio_and_no_private_descriptors(spare_template, landlock):
    runtime_fds = {int(fd) for fd in os.listdir(f"/proc/{spare_template[0].pid}/fd") if int(fd) > 2}
    visible = sorted({mount["path"].split("/")[1] for mount in _mounts()})
    code = (
        "import os, sys\n"
        "assert os.getpgrp() == os.getpid()\n"
        # The new root holds the granted paths only: no /proc, no host tree.
        f"assert sorted(os.listdir('/')) == {visible!r}, os.listdir('/')\n"
        # Without /proc, probe every descriptor number the process may hold.
        "fds = []\n"
        "for fd in range(os.sysconf('SC_OPEN_MAX')):\n"
        "    try: os.fstat(fd)\n"
        "    except OSError: continue\n"
        "    fds.append(fd)\n"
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
              stdin=b"in\x00\xff\n", landlock=landlock) as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        assert _finish(job) == (b"\n\xff\x00ni", b"err\x00\xff")


@LANDLOCK_MODES
def test_job_environment_cwd_and_imports_are_prepared_after_install(spare_template, tmp_path,
                                                                    landlock):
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
    # A read-only workspace and a writable scratch: temporary files need the latter.
    grants = [_grant(workspace), _grant(scratch, writable=True)]
    with _job(spare_template, _payload({"kind": "code", "code": code},
                                     cwd=str(scratch), env=environment,
                                     workspace=str(workspace)),
              grants=grants, landlock=landlock) as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        stdout, stderr = _finish(job)
        assert stderr == b""
        assert json.loads(stdout) == [environment, str(scratch), str(scratch), 42]


@LANDLOCK_MODES
def test_path_executes_main_and_imports_script_siblings(spare_template, tmp_path, landlock):
    (tmp_path / "script_sibling.py").write_text("value = 73\n", encoding="utf-8")
    script = tmp_path / "script.py"
    script.write_text("import script_sibling, sys\n"
                      "assert __name__ == '__main__'\n"
                      "print(script_sibling.value, sys.argv[0])\n", encoding="utf-8")
    with _job(spare_template, _payload({"kind": "path", "path": str(script)}),
              grants=[_grant(tmp_path)], landlock=landlock) as job:
        assert job[3].recv(4096) == b"C"
        job[3].send(b"G")
        assert _finish(job) == (f"73 {script}\n".encode(), b"")


@LANDLOCK_MODES
def test_call_json_and_prints_use_separate_streams(spare_template, tmp_path, landlock):
    (tmp_path / "call_module.py").write_text(
        "print('import message')\n"
        "class Functions:\n"
        "    @staticmethod\n"
        "    def answer(value):\n"
        "        print('call message')\n"
        "        return {'result': value, 'ok': True}\n", encoding="utf-8")
    payload = _payload({"kind": "call", "function": "call_module:Functions.answer",
                        "args": {"value": [1, None, "中文"]}}, cwd=str(tmp_path))
    with _job(spare_template, payload, grants=[_grant(tmp_path)], landlock=landlock) as job:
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
    # Writable on purpose: the marker would reach the host if the job ever ran.
    with _job(spare_template, payload, grants=[_grant(tmp_path, writable=True)]) as job:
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
    with _job(spare_template, payload, landlock=True, invalid_ruleset=True) as job:
        process, channel, pid, job_channel, streams = job
        _failed_child(process, channel, pid, job_channel)
        assert _output(streams) == (b"", b"")


def test_go_rejects_ancillary_descriptors(spare_template, tmp_path):
    marker = tmp_path / "must-not-exist"
    payload = _payload({"kind": "code", "code": f"open({str(marker)!r}, 'w').write('ran')"})
    with _job(spare_template, payload, grants=[_grant(tmp_path, writable=True)]) as job:
        assert job[3].recv(4096) == b"C"
        job[3].sendmsg([b"G"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                array.array("i", [job[4][0].fileno()]))])
        assert _finish(job, 125) == (b"", b"")
        assert not marker.exists()


@pytest.mark.parametrize("landlock", [False, True])
@pytest.mark.parametrize("count", [
    lambda exact: 0, lambda exact: 2, lambda exact: exact - 1, lambda exact: exact + 1,
], ids=["none", "two", "one-missing", "one-extra"])
def test_job_requires_the_exact_descriptor_count(spare_template, count, landlock):
    with _job(spare_template, _payload({"kind": "code", "code": "pass"}),
              landlock=landlock, descriptor_count=count) as job:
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


def test_namespace_plan_memfd_must_have_all_seals(spare_template):
    with _job(spare_template, _payload({"kind": "code", "code": "pass"}),
              plan_sealed=False) as job:
        _failed_child(*job[:4])
        assert _output(job[4]) == (b"", b"")


def test_invalid_job_receive_closes_all_transferred_descriptors():
    # A well-formed run request with the exact count for one namespace
    # descriptor: plan, BPF, staging, job and three stdio descriptors. It is
    # refused only when the descriptors themselves are inspected.
    stdout, stderr = run_helper(
        "import array, os, socket\n"
        "parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "held = os.open('/dev/null', os.O_RDONLY)\n"
        "before = t['_open_fds']()\n"
        "packet = (b'{\"schema\":2,\"op\":\"run\",\"id\":1,\"seccomp_instructions\":1,'\n"
        "          b'\"landlock\":false,\"namespace_fds\":1}')\n"
        "parent.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [held]*7))])\n"
        "try:\n    t['_receive_confinement'](child)\n"
        "except (t['TemplateError'], OSError):\n    pass\n"
        "else:\n    raise AssertionError('invalid descriptors accepted')\n"
        "assert t['_open_fds']() == before\n"
        "parent.close(); child.close(); os.close(held)\n"
    )
    assert stdout == stderr == b""
