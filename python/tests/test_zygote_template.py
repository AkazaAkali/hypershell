"""Private template checks; all subprocesses use the real isolated interpreter."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Python Zygote execution requires Linux')


TEMPLATE = Path(__file__).resolve().parents[1] / "_zygote" / "template.py"
SOURCE = TEMPLATE.read_text(encoding="utf-8")
# Exercise import-owned mapped FDs even on libffi builds without static trampolines.
RUNTIME_FD_SOURCE = SOURCE.replace(
    "import ctypes\n_CTYPES_FDS =",
    "import ctypes\n_runtime_test_fd = os.open(sys.executable, os.O_RDONLY)\n_CTYPES_FDS =",
)
assert RUNTIME_FD_SOURCE != SOURCE
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


def launch(source=SOURCE, *, environment=None, cwd="/"):
    return subprocess.Popen(
        [sys.executable, "-I", "-S", "-u", "-c", source],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=cwd, env=ENVIRONMENT if environment is None else environment,
        start_new_session=True,
    )


def read_message(process):
    line = process.stdout.readline(4097)
    assert line.endswith(b"\n") and len(line) <= 4096, line
    return json.loads(line)


def send(process, operation):
    process.stdin.write(json.dumps({"schema": 1, "op": operation}).encode() + b"\n")
    process.stdin.flush()
    return read_message(process)


def assert_startup_fds(pid, fds):
    assert fds[:3] == [0, 1, 2]
    assert fds == sorted(set(fds)) and 3 <= len(fds) <= 8
    live = sorted(int(name) for name in os.listdir(f"/proc/{pid}/fd"))
    assert live == fds
    maps = Path(f"/proc/{pid}/maps").read_text(encoding="ascii")
    for fd in fds[3:]:
        target = os.readlink(f"/proc/{pid}/fd/{fd}")
        flags = int(
            Path(f"/proc/{pid}/fdinfo/{fd}").read_text(encoding="ascii").split("flags:\t", 1)[1].split()[0],
            8,
        )
        assert os.path.isfile(f"/proc/{pid}/fd/{fd}")
        assert os.path.isabs(target) and target in maps
        assert flags & os.O_ACCMODE == os.O_RDONLY


def finish(process):
    assert send(process, "shutdown") == {"schema": 1, "type": "bye"}
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0
    assert stdout == stderr == b""


@pytest.fixture
def template():
    process = launch()
    try:
        ready = read_message(process)
        assert ready["type"] == "ready", ready
        yield process, ready
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=10)


def helper_source(body):
    # runpy loads definitions without __main__; production has no test switches.
    return f"import runpy\nt = runpy.run_path({str(TEMPLATE)!r})\n" + body


def run_helper(body):
    process = launch(helper_source(body))
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0, (stdout, stderr)
    return stdout, stderr


def test_ready_is_clean_and_frozen(template):
    process, ready = template
    assert ready["schema"] == 1
    assert ready["pid"] == process.pid
    assert ready["ppid"] == os.getpid()
    assert ready["threads"] == 1
    assert ready["isolated"] is ready["no_site"] is ready["no_user_site"] is True
    assert ready["frozen_objects"] > 0
    assert ready["cwd"] == "/"
    assert ready["environment_keys"] == ["LANG", "LC_ALL", "PATH"]
    assert_startup_fds(ready["pid"], ready["open_fds"])
    assert all(path.startswith("/") and path != "/" for path in ready["sys_path"])
    assert str(TEMPLATE.parents[2]) not in ready["sys_path"]
    finish(process)


def test_probe_runs_cpython_hooks_reseeds_random_and_reaps(template):
    process, ready = template
    for _ in range(3):
        reply = send(process, "fork_probe")
        assert reply["schema"] == 1 and reply["type"] == "forked"
        assert reply["pid"] != process.pid
        assert reply["parent_pid"] == process.pid
        assert reply["threads"] == 1
        # Frozen objects remain outside cyclic GC, but ordinary reference
        # counting can free trusted import caches between readiness and fork.
        assert 0 < reply["frozen_objects"] <= ready["frozen_objects"]
        assert all(reply[name] is True for name in (
            "at_fork_before", "at_fork_parent", "at_fork_child",
            "random_reseeded", "reaped",
        ))
        assert reply["exit_code"] == 0
        assert not Path(f"/proc/{reply['pid']}").exists()
        children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text()
        assert not children.strip()
    finish(process)


@pytest.mark.parametrize("data", [
    b'{"schema":1,"op":"exec","code":"raise Exception()"}\n',
    b'{"schema":1,"op":"fork_probe","source":"print(1)"}\n',
    b'{"schema":true,"op":"fork_probe"}\n',
    b'{"schema":1.0,"op":"fork_probe"}\n',
    b'{"schema":2,"op":"fork_probe"}\n',
    b'{"schema":1,"op":null}\n',
    b'{"op":"shutdown"}\n',
    b'{"schema":1,"op":"shutdown","op":"fork_probe"}\n',
    b'[]\n', b'null\n', b'{\n', b'\xff\n',
    b'[' * 2000 + b'\n',
    b' ' * 4096 + b'\n',
    b'{"schema":1,"op":"fork_probe"}',
])
def test_protocol_failures_exit_without_fork(template, data):
    process, _ = template
    stdout, stderr = process.communicate(input=data, timeout=10)
    assert process.returncode == 125
    assert stderr == b""
    lines = stdout.splitlines()
    assert len(lines) == 1
    reply = json.loads(lines[0])
    assert reply["schema"] == 1 and reply["type"] == "error"
    assert "forked" not in stdout.decode()


def test_eof_is_not_an_implicit_success(template):
    process, _ = template
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 125 and stderr == b""
    assert json.loads(stdout)["code"] == "incomplete_line"


def test_oversized_unterminated_input_is_bounded(template):
    process, _ = template
    process.stdin.write(b"x" * 4097)
    process.stdin.flush()
    reply = read_message(process)
    assert reply["code"] == "line_too_large"
    process.communicate(timeout=10)
    assert process.returncode == 125


@pytest.mark.parametrize("change", [
    {"SECRET_TOKEN": "must-not-appear"},
    {"PYTHONPATH": "/tmp/untrusted"},
    {"PATH": "/tmp/untrusted"},
])
def test_unclean_environment_fails_before_ready(change):
    process = launch(environment={**ENVIRONMENT, **change})
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 125 and stderr == b""
    assert json.loads(stdout) == {
        "schema": 1, "type": "error", "code": "unexpected_environment",
    }
    assert b"must-not-appear" not in stdout


def test_workspace_cwd_is_rejected_before_ready(tmp_path):
    process = launch(cwd=str(tmp_path))
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 125 and stderr == b""
    assert json.loads(stdout)["code"] == "unexpected_cwd"


def test_inherited_extra_descriptor_is_rejected_before_ready():
    process = launch("import os\nheld = os.open('/dev/null', os.O_RDONLY)\n" + SOURCE)
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 125 and stderr == b""
    assert json.loads(stdout)["code"] == "unexpected_descriptors"


def test_inherited_mapped_readonly_file_is_not_an_import_owned_fd():
    process = launch("import os, sys\nheld = os.open(sys.executable, os.O_RDONLY)\n" + SOURCE)
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 125 and stderr == b""
    assert json.loads(stdout)["code"] == "unexpected_descriptors"


def test_import_owned_mapped_fd_survives_startup_and_fork_probe():
    process = launch(RUNTIME_FD_SOURCE)
    try:
        ready = read_message(process)
        assert ready["type"] == "ready", ready
        assert len(ready["open_fds"]) > 3
        assert_startup_fds(process.pid, ready["open_fds"])
        assert send(process, "fork_probe")["exit_code"] == 0
        finish(process)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=10)


def test_reused_import_fd_is_rejected_before_ready():
    source = RUNTIME_FD_SOURCE.replace(
        "    sys.exit(main())",
        "    os.close(_runtime_test_fd)\n"
        "    replacement = os.open('/dev/null', os.O_RDONLY)\n"
        "    assert replacement == _runtime_test_fd\n"
        "    sys.exit(main())",
    )
    process = launch(source)
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 125 and stderr == b""
    assert json.loads(stdout)["code"] == "unexpected_descriptors"


def test_stdio_hygiene_ignores_mapped_readonly_runtime_libraries():
    stdout, stderr = run_helper(
        "import os\n"
        "assert t['_unexpected_fds']({0, 1, 2}) == []\n"
        "held = os.open('/dev/null', os.O_RDONLY)\n"
        "assert t['_unexpected_fds']({0, 1, 2}) == [held]\n"
        "os.close(held)\n"
        "t['validate_startup']()\n"
    )
    assert stdout == stderr == b""


def test_startup_rejects_existing_native_threads():
    stdout, stderr = run_helper(
        "import threading\n"
        "started = threading.Event(); stop = threading.Event()\n"
        "def worker():\n    started.set(); stop.wait()\n"
        "thread = threading.Thread(target=worker); thread.start(); started.wait()\n"
        "try:\n    t['validate_startup']()\n"
        "except t['TemplateError'] as error:\n    assert str(error) == 'template_multithreaded'\n"
        "else:\n    raise AssertionError('multithreaded startup accepted')\n"
        "finally:\n    stop.set(); thread.join()\n"
    )
    assert stdout == stderr == b""


def test_kernel_threads_are_checked_before_every_fork():
    stdout, stderr = run_helper(
        "import threading\n"
        "t['validate_startup']()\n"
        "started = threading.Event(); stop = threading.Event()\n"
        "def worker():\n    started.set(); stop.wait()\n"
        "thread = threading.Thread(target=worker); thread.start(); started.wait()\n"
        "assert t['thread_count']() >= 2\n"
        "t['fork_probe'].__globals__['os'].fork = lambda: (_ for _ in ()).throw(AssertionError('fork ran'))\n"
        "try:\n"
        "    t['fork_probe']()\n"
        "except t['TemplateError'] as error:\n"
        "    assert str(error) == 'template_multithreaded'\n"
        "else:\n    raise AssertionError('threaded fork accepted')\n"
        "finally:\n    stop.set(); thread.join()\n"
    )
    assert stdout == stderr == b""


def test_native_thread_cannot_hide_from_thread_count():
    stdout, stderr = run_helper(
        "import ctypes, threading\n"
        "t['validate_startup']()\n"
        "libc = ctypes.CDLL(None)\n"
        "callback_type = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)\n"
        "started = threading.Event(); stop = threading.Event()\n"
        "@callback_type\n"
        "def native_worker(argument):\n    started.set(); stop.wait(); return None\n"
        "identity = ctypes.c_ulong()\n"
        "libc.pthread_create.argtypes = [ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, callback_type, ctypes.c_void_p]\n"
        "libc.pthread_join.argtypes = [ctypes.c_ulong, ctypes.c_void_p]\n"
        "assert libc.pthread_create(ctypes.byref(identity), None, native_worker, None) == 0\n"
        "started.wait()\n"
        "assert t['thread_count']() >= 2\n"
        "try:\n"
        "    t['fork_probe']()\n"
        "except t['TemplateError'] as error:\n"
        "    assert str(error) == 'template_multithreaded'\n"
        "else:\n    raise AssertionError('native threaded fork accepted')\n"
        "finally:\n    stop.set(); assert libc.pthread_join(identity, None) == 0\n"
    )
    assert stdout == stderr == b""


def test_fork_deprecation_warning_is_fatal():
    stdout, stderr = run_helper(
        "import warnings\n"
        "t['validate_startup']()\n"
        "def warned_fork():\n    warnings.warn('threaded fork', DeprecationWarning); raise AssertionError('continued')\n"
        "t['fork_probe'].__globals__['os'].fork = warned_fork\n"
        "try:\n    t['fork_probe']()\n"
        "except DeprecationWarning:\n    pass\n"
        "else:\n    raise AssertionError('warning ignored')\n"
    )
    assert stdout == stderr == b""


def test_unfrozen_template_never_forks():
    stdout, stderr = run_helper(
        "t['fork_probe'].__globals__['os'].fork = lambda: (_ for _ in ()).throw(AssertionError('fork ran'))\n"
        "try:\n    t['fork_probe']()\n"
        "except t['TemplateError'] as error:\n    assert str(error) == 'gc_not_frozen'\n"
        "else:\n    raise AssertionError('unfrozen fork accepted')\n"
    )
    assert stdout == stderr == b""


def test_failed_child_is_reaped_before_error():
    stdout, stderr = run_helper(
        "import os\n"
        "t['validate_startup']()\n"
        "t['fork_probe'].__globals__['random'].getstate = lambda: ('unchanged',)\n"
        "try:\n    t['fork_probe']()\n"
        "except t['TemplateError'] as error:\n    assert str(error) == 'child_probe_failed'\n"
        "else:\n    raise AssertionError('child hygiene failure accepted')\n"
        "try:\n    os.waitpid(-1, os.WNOHANG)\n"
        "except ChildProcessError:\n    pass\n"
        "else:\n    raise AssertionError('unreaped clone remains')\n"
    )
    assert stdout == stderr == b""


def test_parent_death_signal_rejects_parent_race():
    stdout, stderr = run_helper(
        "try:\n    t['_set_parent_death_signal'](-1)\n"
        "except t['TemplateError'] as error:\n    assert str(error) == 'parent_changed'\n"
        "else:\n    raise AssertionError('parent race accepted')\n"
    )
    assert stdout == stderr == b""


def test_clone_is_killed_when_template_parent_dies():
    body = (
        "import json, os, signal, sys\n"
        "parent = os.getpid()\n"
        "read_fd, write_fd = os.pipe()\n"
        "child = os.fork()\n"
        "if child == 0:\n"
        "    os.close(read_fd)\n"
        "    t['_set_parent_death_signal'](parent)\n"
        "    os.write(write_fd, b'ready'); os.close(write_fd)\n"
        "    for fd in (0, 1, 2): os.close(fd)\n"
        "    while True: signal.pause()\n"
        "os.close(write_fd); assert os.read(read_fd, 5) == b'ready'; os.close(read_fd)\n"
        "print(json.dumps({'child': child}), flush=True)\n"
        "sys.stdin.readline()\n"
        "os._exit(0)\n"
    )
    process = launch(helper_source(body))
    child = None
    try:
        child = read_message(process)["child"]
        process.communicate(input=b"exit\n", timeout=10)
        assert process.returncode == 0
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status = Path(f"/proc/{child}/stat")
            if not status.exists() or status.read_text().split(") ", 1)[1][0] == "Z":
                break
            time.sleep(0.01)
        else:
            pytest.fail("probe clone survived parent death")
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=10)
        if child is not None:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
