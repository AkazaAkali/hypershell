"""Draft collector parsing and isolated real-strace collection regressions."""

import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import tomllib
import warnings

import pytest


COLLECTOR = Path(__file__).resolve().parents[2] / "_learn" / "learn.py"
SOURCE = COLLECTOR.read_text(encoding="utf-8")
BASELINE = (COLLECTOR.parents[2] / "profiles" / "python-code.toml").read_text(encoding="utf-8")
SPEC = importlib.util.spec_from_file_location("hypershell_private_learn", COLLECTOR)
learn = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(learn)


def run_main(arguments):
    return learn.main(["--baseline", BASELINE, *arguments])


def expected_draft():
    policy = tomllib.loads(BASELINE)
    policy["metadata"]["name"] = "learned-draft"
    return policy


def escaped(value):
    return "".join("\\x{:02x}".format(byte) for byte in value.encode())


def opened(path, flags="O_RDONLY", *, pid=42, call="openat"):
    arguments = {
        "open": '"ignored-source", ' + flags,
        "openat": 'AT_FDCWD, "ignored-source", ' + flags,
        "openat2": 'AT_FDCWD, "ignored-source", {flags=' + flags + ', resolve=0}, 24',
        "creat": '"ignored-source", 0600',
    }[call]
    return "{} {}({}) = 3<{}>\n".format(pid, call, arguments, escaped(path))


@pytest.mark.parametrize("value", ["/plain", '/with,comma/and"quote', "/Unicode/中文/é",
                                      "/tabs\tand\nnewline", "/angle<>[]", "/DEL\x7f"])
def test_hex_byte_paths_round_trip(value):
    assert learn.decode_c_string(escaped(value)) == value
    assert learn.decode_c_string('"' + escaped(value) + '"') == value


@pytest.mark.parametrize("value", [r"\x", r"\xgg", r"\777", r"\q", r"\x00",
                                      r"\xff", '"unfinished', "x" * 4097])
def test_invalid_or_unbounded_trace_strings_fail(value):
    with pytest.raises(learn.LearnError):
        learn.decode_c_string(value)


def test_c_style_escaping_and_octal():
    assert learn.decode_c_string(r'"/a\040b\n\t\"\\"') == '/a b\n\t"\\'


def test_exact_resolved_path_without_parent_widening_and_writable_precedence():
    trace = (opened("/resolved/actual") + opened("/resolved/actual", "O_RDWR")
             + opened("/other/sibling") + opened("/resolved/child"))
    result = learn.parse_trace(trace)
    assert result["readonly"] == ["/other/sibling", "/resolved/child"]
    assert result["writable"] == ["/resolved/actual"]
    assert "/resolved" not in result["readonly"] + result["writable"]
    assert result["successful_calls"] == 4


@pytest.mark.parametrize("operation,flags", [
    ("open", "O_RDONLY|O_CREAT"), ("openat", "O_RDONLY|O_TRUNC"),
    ("openat2", "O_RDWR|O_TMPFILE|O_CLOEXEC"), ("creat", "O_RDONLY"),
])
def test_all_open_variants_and_write_flags(operation, flags):
    result = learn.parse_trace(opened("/exact/file", flags, call=operation))
    assert result["writable"] == ["/exact/file"]
    assert result["readonly"] == []


def test_readonly_opath_and_failed_calls_never_grant():
    result = learn.parse_trace(opened("/metadata", "O_PATH|O_CLOEXEC")
                               + '42 openat(AT_FDCWD, "missing"..., O_RDWR) = -1 ENOENT (No such file)\n')
    assert result["readonly"] == ["/metadata"]
    assert result["writable"] == []
    assert result["failed_calls"] == 1


@pytest.mark.parametrize("kind,device", [("char", "1:3"), ("block", "7:0")])
def test_device_annotation_keeps_only_exact_observed_path(kind, device):
    record = opened("/dev/null", "O_RDWR").replace(">\n", "<{} {}>>\n".format(kind, device))
    result = learn.parse_trace(record)
    assert result["devices"] == ["/dev/null"]
    assert result["readonly"] == result["writable"] == []


def test_other_device_paths_do_not_become_grant_suggestions():
    off_tree_device = opened("/somewhere/node").replace(">\n", "<char 1:3>>\n")
    host_pty = opened("/dev/pts/3").replace(">\n", "<char 136:3>>\n")
    trace = opened("/dev") + opened("/dev/plain", "O_RDWR") + host_pty + off_tree_device
    result = learn.parse_trace(trace)
    assert result["readonly"] == result["writable"] == result["devices"] == []
    assert result["other_device_paths"] == ["/dev", "/dev/plain", "/dev/pts/3", "/somewhere/node"]
    draft = learn.render_draft(result, BASELINE)
    assert '# devices_allow = [\n# ]' in draft
    assert '#   "/dev/plain"\n' in draft
    assert tomllib.loads(draft) == expected_draft()


def test_interleaved_unfinished_and_resumed_records_match_pid():
    trace = ('41 openat(AT_FDCWD, "relative", O_RDONLY <unfinished ...>\n'
             + opened("/second", pid=42)
             + '41 <... openat resumed>) = 3<' + escaped("/first") + '>\n')
    assert learn.parse_trace(trace)["readonly"] == ["/first", "/second"]


def test_bracket_pid_prefix():
    trace = opened("/file").replace("42 ", "[pid 42] ", 1)
    assert learn.parse_trace(trace)["readonly"] == ["/file"]


@pytest.mark.parametrize("record", [
    '42 openat(AT_FDCWD, "a", O_RDONLY <unfinished ...>\n',
    '42 <... openat resumed>) = 3</a>\n',
    '42 openat(AT_FDCWD, "a", O_RDONLY) = 3\n',
    '42 openat(AT_FDCWD, "a", O_RDONLY) = 3<relative>\n',
    '42 openat(AT_FDCWD, "a", O_RDONLY) = 3</a (deleted)>\n',
    '42 openat(AT_FDCWD, "a", O_RDONLY) = 3</a<unknown 1:3>>\n',
    '42 openat(AT_FDCWD, "a", O_RDONLY|O_UNKNOWN) = 3</a>\n',
    '42 openat(AT_FDCWD, "a", 0x80000000) = 3</a>\n',
    '42 openat(AT_FDCWD, "a", O_CLOEXEC) = 3</a>\n',
    '42 openat(AT_FDCWD, "a", O_RDONLY) = ? ERESTARTSYS\n',
    '42 connect(3, {sa_family=AF_BLUETOOTH}, 16) = 0\n',
    '42 connect(3, {sa_family=AF_INET}, 16) = 0\n',
    '42 bind(3, {sa_family=AF_UNIX, sun_path="truncated"...}, 16) = 0\n',
    '42 +++ killed by SIGKILL +++\n',
    '42 stat("unselected", 0) = 0\n',
])
def test_unknown_truncated_or_incomplete_success_fails_closed(record):
    with pytest.raises(learn.LearnError):
        learn.parse_trace(record)


def test_network_observations_and_socket_annotation_arrow():
    trace = (
        '42 connect(4<TCP:[127.0.0.1:1->127.0.0.1:2]>, '
        '{sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("' + escaped("127.0.0.1") + '")}, 16) = 0\n'
        '42 bind(5<TCPv6:[1]>, {sa_family=AF_INET6, sin6_port=htons(0), '
        'inet_pton(AF_INET6, "' + escaped("::1") + '", &sin6_addr)}, 28) = 0\n'
        '42 bind(6<UNIX:[2]>, {sa_family=AF_UNIX, sun_path=@"' + escaped("socket-name") + '"}, 14) = 0\n'
    )
    result = learn.parse_trace(trace)
    assert {tuple(sorted(item.items())) for item in result["network"]} == {
        tuple(sorted(item.items())) for item in [
            {"operation": "connect", "family": "AF_INET", "port": 443, "address": "127.0.0.1"},
            {"operation": "bind", "family": "AF_INET6", "port": 0, "address": "::1"},
            {"operation": "bind", "family": "AF_UNIX", "path": "@socket-name"},
        ]
    }


def test_draft_toml_has_no_active_observed_grants():
    result = learn.parse_trace(opened('/sensitive/中文/"\n\x7f', "O_RDWR"))
    result["network"].append({"operation": "connect", "family": "AF_INET", "port": 443, "address": "1.2.3.4"})
    draft = learn.render_draft(result, BASELINE)
    assert draft.startswith("# WARNING: DRAFT")
    assert tomllib.loads(draft) == expected_draft()
    assert "incomplete" in draft or "neither minimal nor complete" in draft
    assert "1.2.3.4" in draft
    assert "device, ioctl" in draft
    assert all(line.startswith("#") for line in draft.splitlines() if "writable" in line or "readonly" in line)


def test_trace_and_entry_limits(monkeypatch):
    monkeypatch.setattr(learn, "MAX_TRACE", 8)
    with pytest.raises(learn.LearnError, match="limit"):
        learn.parse_trace(opened("/file"))
    monkeypatch.setattr(learn, "MAX_TRACE", 1024)
    monkeypatch.setattr(learn, "MAX_ENTRIES", 1)
    with pytest.raises(learn.LearnError, match="entries"):
        learn.parse_trace(opened("/one") + opened("/two"))


def test_new_output_mode_and_successful_publication(tmp_path):
    path = tmp_path / "draft.toml"
    reserved = learn.ReservedOutput(path)
    assert path.stat().st_mode & 0o777 == 0o600
    reserved.publish("schema = 1\n")
    reserved.close()
    assert path.read_text() == "schema = 1\n"


@pytest.mark.parametrize("kind", ["existing", "symlink", "dangling"])
def test_existing_outputs_are_never_overwritten(tmp_path, kind):
    output, target = tmp_path / "draft.toml", tmp_path / "target"
    target.write_text("preserved")
    if kind == "existing":
        output.write_text("existing")
    else:
        output.symlink_to(target if kind == "symlink" else tmp_path / "missing")
    with pytest.raises(OSError):
        learn.ReservedOutput(output)
    assert target.read_text() == "preserved"
    if kind == "existing":
        assert output.read_text() == "existing"
    else:
        assert output.is_symlink()


def test_replaced_destination_is_not_published_or_removed(tmp_path):
    output = tmp_path / "draft.toml"
    reserved = learn.ReservedOutput(output)
    output.unlink()
    output.write_text("replacement")
    try:
        with pytest.raises(learn.LearnError, match="replaced"):
            reserved.publish("schema = 1\n")
    finally:
        reserved.close()
    assert output.read_text() == "replacement"


def test_failed_or_interrupted_publication_removes_only_own_reservation(tmp_path):
    output = tmp_path / "draft.toml"
    reserved = learn.ReservedOutput(output)
    with pytest.raises(InterruptedError):
        reserved.publish("schema = 1\n", [signal.SIGTERM])
    reserved.close()
    assert not output.exists()


def test_replacement_during_fsync_is_detected(tmp_path, monkeypatch):
    output = tmp_path / "draft.toml"
    reserved = learn.ReservedOutput(output)

    def replace(_fd):
        output.unlink()
        output.write_text("replacement")

    monkeypatch.setattr(os, "fsync", replace)
    try:
        with pytest.raises(learn.LearnError, match="replaced"):
            reserved.publish("schema = 1\n")
    finally:
        reserved.close()
    assert output.read_text() == "replacement"


def test_close_failure_is_reported_without_traceback_and_closes_fds(tmp_path, monkeypatch, capfd):
    output = tmp_path / "draft.toml"
    reserved_objects = []
    original_reserve = learn.ReservedOutput
    original_unlink = os.unlink

    def reserve(path):
        result = original_reserve(path)
        reserved_objects.append((result, result.fd, result.directory))
        return result

    def fail_unlink(path, *args, **kwargs):
        if path == output.name:
            raise PermissionError("test parent directory no longer writable")
        return original_unlink(path, *args, **kwargs)

    def fail_collect(*_args):
        raise TimeoutError()

    monkeypatch.setattr(learn, "ReservedOutput", reserve)
    monkeypatch.setattr(learn, "collect", fail_collect)
    monkeypatch.setattr(os, "unlink", fail_unlink)
    assert run_main(["--output", str(output), "--", "/usr/bin/true"]) == 125
    _, stderr = capfd.readouterr()
    assert "cleanup failed; reservation may remain" in stderr
    assert "Traceback" not in stderr
    assert output.exists()
    result, file_fd, directory_fd = reserved_objects[0]
    assert result.fd is None
    for descriptor in (file_fd, directory_fd):
        with pytest.raises(OSError):
            os.fstat(descriptor)


def test_collector_compiles_without_syntax_warnings():
    with warnings.catch_warnings():
        warnings.simplefilter("error", SyntaxWarning)
        compile(SOURCE, str(COLLECTOR), "exec")


@pytest.mark.parametrize("failure", [RuntimeError("unexpected"), KeyboardInterrupt(), SystemExit(7)])
def test_cleanup_failure_does_not_suppress_unhandled_exception(tmp_path, monkeypatch, capfd, failure):
    output = tmp_path / "draft.toml"
    close = learn.ReservedOutput.close
    handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}

    def fail_collect(*_args):
        raise failure

    def fail_close(reserved):
        close(reserved)
        raise OSError("cleanup failure after closing resources")

    monkeypatch.setattr(learn, "collect", fail_collect)
    monkeypatch.setattr(learn.ReservedOutput, "close", fail_close)
    with pytest.raises(type(failure)) as result:
        run_main(["--output", str(output), "--", "/usr/bin/true"])
    assert result.value is failure
    assert "cleanup failed; reservation may remain" in capfd.readouterr().err
    assert not output.exists()
    assert all(signal.getsignal(number) == handler for number, handler in handlers.items())


def test_existing_output_prevents_command_execution(tmp_path, monkeypatch):
    output = tmp_path / "draft.toml"
    output.write_text("existing")
    invoked = []
    monkeypatch.setattr(learn, "collect", lambda *_args: invoked.append(True))
    assert run_main(["--output", str(output), "--", "/usr/bin/true"]) == 125
    assert not invoked
    assert output.read_text() == "existing"


@pytest.mark.parametrize("exception,expected", [
    (TimeoutError("timeout"), 124), (learn.LearnError("bounded diagnostic"), 125),
    (InterruptedError(), 130), (OSError("do not expose details"), 125),
])
def test_collection_failure_removes_reservation(tmp_path, monkeypatch, exception, expected):
    output = tmp_path / "draft.toml"

    def fail(*_args):
        raise exception

    monkeypatch.setattr(learn, "collect", fail)
    assert run_main(["--output", str(output), "--", "/usr/bin/true"]) == expected
    assert not output.exists()


@pytest.mark.parametrize("status,expected", [(7, 7), (-signal.SIGKILL, 137)])
def test_command_failure_propagates_without_draft(tmp_path, monkeypatch, status, expected):
    output = tmp_path / "draft.toml"
    monkeypatch.setattr(learn, "collect", lambda *_args: (status, "", {"stdout": b"", "stderr": b""}))
    assert run_main(["--output", str(output), "--", "/usr/bin/true"]) == expected
    assert not output.exists()


def test_strace_infrastructure_diagnostic_cannot_be_success(tmp_path, monkeypatch):
    output = tmp_path / "draft.toml"
    monkeypatch.setattr(learn, "collect", lambda *_args: (
        1, "", {"stdout": b"", "stderr": b"strace: ptrace: Operation not permitted\n"}))
    assert run_main(["--output", str(output), "--", "/usr/bin/true"]) == 125
    assert not output.exists()


def test_missing_command_has_no_draft(tmp_path):
    output = tmp_path / "draft.toml"
    assert run_main(["--output", str(output), "--", str(tmp_path / "absent")]) == 127
    assert not output.exists()


@pytest.mark.parametrize("arguments", [[], ["--output", "relative", "--", "true"],
                                          ["--output", "/tmp/test", "--timeout", "0", "--", "true"],
                                          ["--output", "/tmp/test", "--timeout", "301", "--", "true"],
                                          ["--output", "/tmp/test", "--"]])
def test_invalid_arguments(arguments):
    with pytest.raises(SystemExit) as result:
        learn.parse_args(["--baseline", BASELINE, *arguments])
    assert result.value.code == 2


def test_fixed_preexec_installs_parent_death_signal_and_checks_parent(monkeypatch):
    calls = []
    monkeypatch.setattr(learn, "_PRCTL", lambda *args: calls.append(args) or 0)
    monkeypatch.setattr(os, "getppid", lambda: 123)
    learn.tracer_parent_death(123)()
    assert calls == [(1, signal.SIGKILL, 0, 0, 0)]


@pytest.mark.parametrize("prctl_result,parent", [(1, 123), (0, 999)])
def test_fixed_preexec_failure_exits_without_running_tracer(monkeypatch, prctl_result, parent):
    monkeypatch.setattr(learn, "_PRCTL", lambda *_args: prctl_result)
    monkeypatch.setattr(os, "getppid", lambda: parent)

    def exit_child(code):
        raise SystemExit(code)

    monkeypatch.setattr(os, "_exit", exit_child)
    with pytest.raises(SystemExit) as result:
        learn.tracer_parent_death(123)()
    assert result.value.code == 125


@pytest.fixture
def real_strace():
    if not Path("/usr/bin/strace").is_file():
        if os.environ.get("HYPERSHELL_REQUIRE_LEARN_TESTS") == "1":
            pytest.fail("required real strace collector tests unavailable")
        pytest.skip("real Linux strace collector unavailable")
    try:
        learn.require_strace()
    except learn.LearnError as error:
        if os.environ.get("HYPERSHELL_REQUIRE_LEARN_TESTS") == "1":
            pytest.fail(str(error))
        pytest.skip(str(error))


def fake_strace(tmp_path, supports_kill_on_exit):
    path = tmp_path / "strace"
    option = "  --kill-on-exit  kill tracees on exit" if supports_kill_on_exit else "  -f  follow forks"
    path.write_text("#!/bin/sh\nprintf '%s\\n' '" + option + "'\n", encoding="ascii")
    path.chmod(0o755)
    return path


def test_require_strace_rejects_a_tracer_without_kill_on_exit(tmp_path):
    supported = fake_strace(tmp_path, True)
    assert learn.require_strace(str(supported)) is None

    old = fake_strace(tmp_path, False)
    with pytest.raises(learn.LearnError, match="6.6"):
        learn.require_strace(str(old))


def test_unsupported_strace_never_runs_the_command(tmp_path, monkeypatch):
    monkeypatch.setattr(learn, "STRACE", str(fake_strace(tmp_path, False)))
    marker = tmp_path / "ran"
    output = tmp_path / "draft.toml"
    status = learn.main([
        "--baseline", BASELINE,
        "--output", str(output),
        "--",
        "/bin/sh", "-c", "touch " + str(marker),
    ])
    assert status == 125
    assert not marker.exists()
    assert not output.exists()


def scaled_timeout(seconds):
    scale = int(os.environ.get("HYPERSHELL_TEST_TIMEOUT_SCALE", "1"))
    assert 1 <= scale <= 10, "HYPERSHELL_TEST_TIMEOUT_SCALE must be an integer from 1 to 10"
    return seconds * scale


def collector_arguments(output, code, timeout, source=SOURCE):
    return [sys.executable, "-I", "-S", "-u", "-c", source, "--baseline", BASELINE, "--output", str(output),
            "--timeout", str(timeout), "--", sys.executable, "-I", "-S", "-c", code]


def run_collector(output, code, timeout=10, *, wait=20, source=SOURCE):
    return subprocess.run(collector_arguments(output, code, timeout, source),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=scaled_timeout(wait))


def wait_for_pid(process, path, seconds=5):
    deadline = time.monotonic() + scaled_timeout(seconds)
    while process.poll() is None and time.monotonic() < deadline:
        marker = path.read_text() if path.exists() else ""
        # File creation precedes the buffered write; wait for its complete record.
        if marker.endswith("\n") and marker.strip().isdigit() and int(marker) > 0:
            return int(marker)
        time.sleep(0.02)
    diagnostic = process.communicate(timeout=scaled_timeout(5)) if process.poll() is not None else "still starting"
    pytest.fail("collector did not publish a complete tracee PID within {} seconds: {!r}".format(
        scaled_timeout(seconds), diagnostic))


def test_real_trace_resolves_relative_unicode_symlink_and_writes_inactive_draft(tmp_path, real_strace):
    exact = tmp_path / 'actual,"中文.txt'
    exact.write_text("safe")
    link = tmp_path / "link"
    link.symlink_to(exact.name)
    output = tmp_path / "draft.toml"
    code = ("import os; os.chdir(" + repr(str(tmp_path)) + "); "
            "f=open('link'); f.close(); f=open(" + repr(exact.name) + ",'a'); f.close(); print('collected')")
    result = run_collector(output, code)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert b"UNCONFINED" in result.stderr and b"collected" in result.stdout
    draft = output.read_text()
    assert json.dumps(str(exact), ensure_ascii=True) in draft
    assert json.dumps(str(link), ensure_ascii=True) not in draft
    assert tomllib.loads(draft) == expected_draft()
    assert output.stat().st_mode & 0o777 == 0o600


def test_real_null_device_annotation_is_exact_path(tmp_path, real_strace):
    output = tmp_path / "draft.toml"
    result = run_collector(output, "f=open('/dev/null','w'); f.close()")
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    draft = output.read_text()
    assert '# devices_allow = [\n#   "/dev/null",\n# ]' in draft
    assert tomllib.loads(draft) == expected_draft()
    assert "char 1:3" not in draft


def test_real_nonzero_and_timeout_produce_no_drafts(tmp_path, real_strace):
    failed, timed = tmp_path / "failed.toml", tmp_path / "timed.toml"
    result = run_collector(failed, "raise SystemExit(9)")
    assert result.returncode == 9, result.stderr
    result = run_collector(timed, "import time; time.sleep(30)", timeout=1)
    assert result.returncode == 124, result.stderr
    assert not failed.exists() and not timed.exists()


def assert_dead(pid):
    deadline = time.monotonic() + scaled_timeout(3)
    while time.monotonic() < deadline:
        if not Path("/proc/{}".format(pid)).exists():
            return
        time.sleep(0.02)
    pytest.fail("collector-owned process {} survived cleanup".format(pid))


def test_real_timeout_reaps_setsid_descendant(tmp_path, real_strace):
    output, pidfile = tmp_path / "draft.toml", tmp_path / "child.pid"
    code = ("import os,time; pid=os.fork(); "
            "\nif pid == 0:\n os.setsid(); open(" + repr(str(pidfile))
            + ",'w').write(str(os.getpid())+'\\n')"
            "\nwhile True: time.sleep(10)")
    # Include interpreter/strace startup in the test's requested deadline and
    # require a live detached descendant before asserting timeout cleanup.
    timeout = scaled_timeout(8) + 1
    process = subprocess.Popen(collector_arguments(output, code, timeout),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        pid = wait_for_pid(process, pidfile, seconds=8)
        _, stderr = process.communicate(timeout=timeout + scaled_timeout(5))
        assert process.returncode == 124, stderr
        assert not output.exists()
        assert_dead(pid)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=scaled_timeout(10))


def test_real_output_flood_is_bounded_and_reaped(tmp_path, real_strace):
    output, pidfile = tmp_path / "draft.toml", tmp_path / "child.pid"
    code = ("import os; open(" + repr(str(pidfile)) + ",'w').write(str(os.getpid())); "
            "\nwhile True: os.write(1,b'x'*65536)")
    result = run_collector(output, code)
    assert result.returncode == 125, result.stderr
    assert b"output exceeds" in result.stderr
    assert len(result.stdout) <= learn.MAX_OUTPUT
    assert not output.exists()
    assert_dead(int(pidfile.read_text()))


def test_real_fifo_trace_flood_is_bounded_and_reaped(tmp_path, real_strace):
    output, pidfile = tmp_path / "draft.toml", tmp_path / "child.pid"
    # Test only: reduce the byte ceiling in an isolated source fixture. The
    # production helper has no alternate source, limit option or test switch.
    source = SOURCE.replace("MAX_TRACE = 16 * 1024 * 1024", "MAX_TRACE = 128 * 1024", 1)
    assert source != SOURCE
    code = ("import os; open(" + repr(str(pidfile)) + ",'w').write(str(os.getpid())); "
            "\nwhile True:\n fd=os.open('/dev/null',os.O_RDONLY); os.close(fd)")
    result = run_collector(output, code, source=source)
    assert result.returncode == 125, result.stderr
    assert b"trace exceeds" in result.stderr
    assert not output.exists()
    assert pidfile.exists(), "loader exhausted trace limit before flood workload started"
    assert_dead(int(pidfile.read_text()))


def test_real_sigterm_reaps_owned_processes(tmp_path, real_strace):
    output, pidfile = tmp_path / "draft.toml", tmp_path / "child.pid"
    code = ("import os,time; open(" + repr(str(pidfile))
            + ",'w').write(str(os.getpid())+'\\n')\nwhile True: time.sleep(10)")
    process = subprocess.Popen(
        collector_arguments(output, code, scaled_timeout(10)),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        pid = wait_for_pid(process, pidfile)
        process.send_signal(signal.SIGTERM)
        _, stderr = process.communicate(timeout=scaled_timeout(10))
        assert process.returncode == 143, stderr
        assert not output.exists()
        assert_dead(pid)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=scaled_timeout(10))
