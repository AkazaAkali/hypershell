"""Exercise the public SDK against the real, independently built Rust Runtime.

Set HYPERSHELL_TEST_RUNTIME to select the test artifact. This is a test seam;
the installed client resolves only its package's bundled executable.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from hypershell import Sandbox
from hypershell import client as client_module
from hypershell.errors import HypershellError


PAYLOAD_PYTHON = str(Path("/usr/bin/python3").resolve())


PROFILE = """schema = 1
name = "sdk-test"
abi_required = 3
supervisor_required = false
[fs]
backend = "scratch"
tmp = "private"
readonly = ["/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"]
writable = ["{job_scratch}", "/dev/null"]
[net]
mode = "none"
[unix]
mode = "deny"
[limits]
max_memory = "128M"
max_processes = 16
timeout = 5000
max_output_bytes = 1048576
[process]
clean_env = true
no_new_privs = true
interactive = false
[degrade]
allow = ["no_cgroup"]
"""

# Explicit test policy only; shipped ARM profiles are provided separately.
if sys.platform == "linux" and os.uname().machine in ("aarch64", "arm64"):
    PROFILE = PROFILE.replace(', "/lib64"', "")


@pytest.fixture
def sdk_environment(tmp_path, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("the sandbox Runtime requires Linux")
    artifact = os.environ.get("HYPERSHELL_TEST_RUNTIME")
    target = ("aarch64-unknown-linux-musl" if os.uname().machine in ("aarch64", "arm64")
              else "x86_64-unknown-linux-musl")
    runtime = (
        Path(artifact).resolve()
        if artifact
        else Path(__file__).resolve().parents[2]
        / "target" / target / "debug/hypershell"
    )
    required = bool(os.environ.get("HYPERSHELL_REQUIRE_SDK_CGROUP"))
    if not Path(PAYLOAD_PYTHON).is_file() or not os.access(PAYLOAD_PYTHON, os.X_OK):
        if required:
            pytest.fail("required system payload interpreter /usr/bin/python3 is unavailable")
        pytest.skip("system payload interpreter /usr/bin/python3 is unavailable")
    if not runtime.is_file():
        if required or artifact:
            pytest.fail(f"required real SDK test Runtime is missing: {runtime}")
        pytest.skip(f"build the real Runtime or set HYPERSHELL_TEST_RUNTIME: {runtime}")
    for name in ("home", "config", "automatic"):
        (tmp_path / name).mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("TMPDIR", str(tmp_path / "automatic"))
    monkeypatch.setattr(client_module, "bundled_runtime_path", lambda: runtime)
    completed = subprocess.run(
        [str(runtime), "check", "--probe-only", "--json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
        check=True,
    )
    probe = json.loads(completed.stdout)
    if required:
        assert probe["cgroup_writable"], probe
    if (not all(probe[key] for key in ("landlock_ok", "nnp_ok", "seccomp_ok"))
            or (probe.get("abi") or 0) < 3):
        if required:
            pytest.fail(f"required SDK kernel capabilities unavailable: {probe}")
        pytest.skip(f"Landlock/NNP/seccomp unavailable: {probe}")
    services = []
    original_popen = subprocess.Popen

    def spawn(args, *positional, **kwargs):
        process = original_popen(args, *positional, **kwargs)
        if args == [str(runtime), "serve", "--stdio"]:
            services.append(process)
        return process

    monkeypatch.setattr(client_module.subprocess, "Popen", spawn)
    profile = tmp_path / "sdk.toml"
    profile.write_text(PROFILE)
    yield {"root": tmp_path, "profile": profile, "probe": probe}
    leaked = []
    for process in services:
        if process.poll() is None:
            leaked.append(process.pid)
            process.terminate()
            process.wait(timeout=5)
    assert not leaked, f"SDK did not wait for owned Runtime processes: {leaked}"
    assert list((tmp_path / "automatic").iterdir()) == [], "SDK leaked managed scratch"
    if probe.get("cgroup_delegated_path"):
        children = list(Path(probe["cgroup_delegated_path"]).iterdir())
        for process in services:
            prefix = f"hypershell.{process.pid}."
            assert not any(path.name.startswith(prefix) for path in children), \
                f"SDK left a cgroup leaf for service {process.pid}"


def assert_reaped(result):
    assert result.reaped is True
    assert result.generation > 0
    assert len(result.profile_hash) == 64
    assert isinstance(result.stdout, bytes)
    assert isinstance(result.stderr, bytes)
    assert result.elapsed >= 0
    assert "reaped" in result.state_history


def test_default_profile_executes_with_delegation_and_fails_closed_without_it(sdk_environment):
    with Sandbox() as sandbox:
        if sdk_environment["probe"]["cgroup_writable"]:
            result = sandbox.run(["/bin/true"])
            assert result.exit_code == 0
            assert result.stdout == result.stderr == b""
            assert_reaped(result)
        else:
            with pytest.raises(HypershellError) as error:
                sandbox.run(["/bin/true"])
            assert error.value.exit_code == 126
            assert error.value.code == "execution_failed"
            assert "cgroup" in str(error.value)


@pytest.mark.parametrize("profile", [None, "default"])
def test_default_profiles_support_shell_background_jobs_and_devnull(sdk_environment, profile):
    if not sdk_environment["probe"]["cgroup_writable"]:
        pytest.skip("default-profile compatibility requires real cgroup delegation")
    with Sandbox(profile=profile) as sandbox:
        result = sandbox.run([
            "/bin/sh", "-c",
            "set -eu; printf ignored >/dev/null; "
            "test -z \"$(/bin/cat </dev/null)\"; "
            "(/bin/sleep 0.1; printf 'background-ok\\n' >child-marker) & child=$!; "
            "wait \"$child\"; test \"$(/bin/cat child-marker)\" = background-ok; "
            "printf 'shell-ok\\n'",
        ])
        assert result.exit_code == 0, result.stderr
        assert result.stdout == b"shell-ok\n"
        assert result.stderr == b""
        assert result.cgroup_stats is not None
        assert_reaped(result)
        result = sandbox.run([
            PAYLOAD_PYTHON, "-I", "-c",
            "import subprocess; "
            "subprocess.run(['/bin/sh','-c', "
            "'set -eu; test -z \"$(/bin/cat)\"; printf hidden; printf hidden >&2'], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, "
            "stderr=subprocess.DEVNULL, check=True); print('devnull-ok')",
        ])
        assert result.exit_code == 0, result.stderr
        assert result.stdout == b"devnull-ok\n"
        assert result.stderr == b""
        assert result.cgroup_stats is not None
        assert_reaped(result)


def test_exact_argv_binary_streams_and_nonzero_exit_are_results(sdk_environment):
    with Sandbox(profile=sdk_environment["profile"]) as sandbox:
        result = sandbox.run([
            "/bin/sh", "-c",
            "printf '\\377\\000\\200\\177'; printf '\\000\\376\\201\\001' >&2; "
            "[ \"$1\" = 'a b; $HOME' ] || exit 99; exit 7",
            "sdk-argv", "a b; $HOME",
        ])
        assert result.stdout == bytes([255, 0, 128, 127])
        assert result.stderr == bytes([0, 254, 129, 1])
        assert result.exit_code == 7
        assert result.reason == {"kind": "exited", "code": 7}
        assert_reaped(result)


def test_false_and_missing_executable_preserve_runtime_exit_codes(sdk_environment):
    with Sandbox(profile=sdk_environment["profile"]) as sandbox:
        result = sandbox.run(["/bin/false"])
        assert result.exit_code == 1
        assert result.reason == {"kind": "exited", "code": 1}
        assert_reaped(result)
        result = sandbox.run(["/bin/hypershell-sdk-no-such-executable"])
        assert result.exit_code == 127
        assert result.reason["kind"] == "setup_failed"
        assert result.reason["stage"] == "Exec"
        assert_reaped(result)
        with pytest.raises(HypershellError) as error:
            sandbox.run(["hypershell-sdk-no-such-executable"])
        assert error.value.exit_code == 127
        assert error.value.code == "execution_failed"


def test_stdin_is_eof_and_environment_is_clean(sdk_environment, monkeypatch):
    monkeypatch.setenv("HYPERSHELL_SDK_SECRET", "must-not-reach-payload")
    with Sandbox(profile=sdk_environment["profile"]) as sandbox:
        result = sandbox.run([
            PAYLOAD_PYTHON, "-I", "-c",
            "import os,sys; "
            "assert sys.stdin.buffer.read()==b''; "
            "assert 'HYPERSHELL_SDK_SECRET' not in os.environ; "
            "assert os.environ['TMPDIR']==os.environ['TMP']==os.environ['TEMP']; "
            "open(os.environ['TMPDIR']+'/sdk-private','w').write('ok'); print('ok')",
        ])
        assert result.exit_code == 0, result.stderr
        assert result.stdout == b"ok\n"
        assert_reaped(result)


def test_timeout_uses_seconds_and_waits_for_reaping(sdk_environment):
    profile = None if sdk_environment["probe"]["cgroup_writable"] else sdk_environment["profile"]
    with Sandbox(profile=profile) as sandbox:
        started = time.monotonic()
        result = sandbox.run(["/bin/sleep", "30"], timeout=0.08)
        assert result.exit_code == 124
        assert result.reason["kind"] == "timeout"
        assert time.monotonic() - started < 5
        assert_reaped(result)


def test_output_budget_is_enforced_without_silent_truncation(sdk_environment):
    profile = None if sdk_environment["probe"]["cgroup_writable"] else sdk_environment["profile"]
    with Sandbox(profile=profile) as sandbox:
        result = sandbox.run(
            [PAYLOAD_PYTHON, "-I", "-c", "import os; os.write(1,b'x'*65536)"],
            max_output_bytes=128,
        )
        assert result.exit_code == 125
        assert result.reason["kind"] == "output_limit"
        assert len(result.stdout) + len(result.stderr) <= 128
        assert_reaped(result)


@pytest.mark.parametrize("family", ["AF_INET", "AF_UNIX"])
def test_network_none_denies_tcp_and_unix_sockets(sdk_environment, family):
    profile = None if sdk_environment["probe"]["cgroup_writable"] else sdk_environment["profile"]
    with Sandbox(profile=profile, network="none") as sandbox:
        result = sandbox.run([
            PAYLOAD_PYTHON, "-I", "-c",
            "import errno,socket; "
            f"family=socket.{family}; "
            "\ntry: socket.socket(family,socket.SOCK_STREAM)"
            "\nexcept OSError as e: assert e.errno in (errno.EPERM,errno.EACCES); print('denied')"
            "\nelse: raise AssertionError('network-none allowed socket')",
        ])
        assert result.exit_code == 0, result.stderr
        assert result.stdout == b"denied\n"
        assert_reaped(result)


@pytest.mark.parametrize("kwargs", [
    {"fs_readonly": ["/etc"]},
    {"fs_writable": ["/usr"]},
    {"fs_writable": ["/dev/zero"]},
    {"fs_writable": ["/dev"]},
    {"network": "host"},
    {"unix": "host"},
    {"clean_env": False},
    {"max_memory": "1G"},
    {"max_processes": 64},
])
def test_sdk_overlays_cannot_expand_default_profile_authority(sdk_environment, kwargs):
    with pytest.raises(HypershellError) as error:
        with Sandbox(**kwargs) as sandbox:
            sandbox.run(["/bin/true"])
    assert error.value.exit_code == 126
    assert error.value.code == "policy_rejected"


def test_tightened_sdk_memory_and_process_limits_reach_real_cgroups(sdk_environment):
    if not sdk_environment["probe"]["cgroup_writable"]:
        pytest.skip("positive hard-limit test requires a delegated memory/pids cgroup")
    with Sandbox(max_memory="64M", max_processes=8) as sandbox:
        result = sandbox.run([
            PAYLOAD_PYTHON, "-I", "-c",
            "blocks=[bytearray(1024*1024) for _ in range(256)]; print('not limited')",
        ])
        assert result.exit_code == 137
        assert result.reason["kind"] == "oom"
        assert result.cgroup_stats["memory_oom_kill"] > 0
        assert_reaped(result)
        result = sandbox.run([
            PAYLOAD_PYTHON, "-I", "-c",
            "import errno,os,time; children=[]"
            "\nwhile True:"
            "\n try: pid=os.fork()"
            "\n except OSError as e:"
            "\n  assert e.errno==errno.EAGAIN; print(len(children)); break"
            "\n if pid==0: time.sleep(30); os._exit(0)"
            "\n children.append(pid)",
        ])
        assert result.exit_code == 0, result.stderr
        assert 0 < int(result.stdout) < 8
        assert result.cgroup_stats["pids_max"] > 0
        assert_reaped(result)


def test_each_run_forgets_job_and_policy_before_registry_capacity_is_reached(sdk_environment):
    with Sandbox(profile=sdk_environment["profile"]) as sandbox:
        generations = set()
        hashes = set()
        for _ in range(130):
            result = sandbox.run(["/bin/true"])
            assert result.exit_code == 0
            assert_reaped(result)
            generations.add(result.generation)
            hashes.add(result.profile_hash)
        assert len(generations) == 130
        assert len(hashes) == 130, "each execution needs a fresh scratch-bound snapshot"
        assert sandbox._client.request("job.list")["jobs"] == []


def test_context_exception_closes_runtime_and_close_is_idempotent(sdk_environment):
    sandbox = Sandbox(profile=sdk_environment["profile"])
    with pytest.raises(LookupError, match="application error"):
        with sandbox:
            assert sandbox.run(["/bin/true"]).exit_code == 0
            raise LookupError("application error")
    sandbox.close()
    sandbox.close()
    with pytest.raises(HypershellError):
        sandbox.run(["/bin/true"])


def test_close_cancels_an_inflight_job_and_reaps_its_descendants(sdk_environment):
    sandbox = Sandbox(profile=sdk_environment["profile"])
    outcomes = []

    def run():
        try:
            outcomes.append(sandbox.run([
                "/bin/sh", "-c",
                "trap '' INT TERM; /bin/sleep 30 & child=$!; "
                "printf '%s\\n%s\\n' \"$$\" \"$child\" > ready; wait",
            ]))
        except HypershellError as error:
            outcomes.append(error)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    deadline = time.monotonic() + 5
    ready = None
    try:
        while time.monotonic() < deadline:
            candidates = list((sdk_environment["root"] / "automatic").glob("*/ready"))
            if candidates:
                lines = candidates[0].read_text().splitlines()
                if len(lines) == 2:
                    ready = [int(line) for line in lines]
                    break
            time.sleep(0.01)
        assert ready is not None, outcomes
        started = time.monotonic()
        sandbox.close()
        assert time.monotonic() - started < 5
        worker.join(timeout=5)
        assert not worker.is_alive(), "run stayed blocked after close"
        assert len(outcomes) == 1
        for pid in ready:
            assert not Path(f"/proc/{pid}").exists(), f"SDK left descendant {pid}"
    finally:
        sandbox.close()
        worker.join(timeout=5)
