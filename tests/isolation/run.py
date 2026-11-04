#!/usr/bin/env python3
"""Run the escape collection through the installed public Python SDK.

No third-party test dependency is needed. JSON results distinguish PASS, FAIL,
and capability SKIP; --require-capabilities rejects every selected check's SKIP.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PAYLOAD = (HERE / "payload.py").read_text()
PYTHON = str(Path("/usr/bin/python3").resolve())


class CapabilitySkip(Exception):
    pass


class Filter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]


class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("filters", ctypes.POINTER(Filter))]


class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


# Native Linux UAPI (asm/unistd_64.h and asm-generic/unistd.h), not caller input.
NATIVE_ABIS = {
    "x86_64": {"elf_machine": 62, "audit_arch": 0xC000003E,
               "syscalls": {"ptrace": 101, "process_vm_readv": 310,
                            "open_by_handle_at": 304, "ioctl": 16,
                            "seccomp": 317, "io_uring_setup": 425}},
    "aarch64": {"elf_machine": 183, "audit_arch": 0xC00000B7,
               "syscalls": {"ptrace": 117, "process_vm_readv": 270,
                            "open_by_handle_at": 265, "ioctl": 29,
                            "seccomp": 277, "io_uring_setup": 425}},
}


def native_abi():
    machine = platform.machine().lower()
    if platform.system() != "Linux" or machine not in NATIVE_ABIS:
        raise RuntimeError("isolation checks require native Linux x86_64 or AArch64")
    sizes = ((ctypes.c_void_p, 8), (ctypes.c_long, 8), (ctypes.c_ulong, 8),
             (ctypes.c_size_t, 8), (ctypes.c_int, 4), (ctypes.c_uint, 4),
             (ctypes.c_ushort, 2), (ctypes.c_ubyte, 1),
             (Filter, 8), (Program, 16), (Iovec, 16))
    if (sys.byteorder != "little" or any(ctypes.sizeof(kind) != size for kind, size in sizes)
            or Filter.k.offset != 4 or Program.filters.offset != 8 or Iovec.length.offset != 8):
        raise RuntimeError("isolation checks require native little-endian LP64 and kernel FFI layouts")
    return dict(NATIVE_ABIS[machine], architecture=machine,
                target=f"{machine}-unknown-linux-musl")


def libc_functions():
    libc = ctypes.CDLL(None, use_errno=True)
    # Both functions are variadic: type their fixed argument and every suffix.
    libc.syscall.argtypes = [ctypes.c_long]
    libc.syscall.restype = ctypes.c_long
    libc.prctl.argtypes = [ctypes.c_int]
    libc.prctl.restype = ctypes.c_int
    return libc


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--output", type=Path, help="write the machine-readable JSON report")
    result.add_argument("--require-capabilities", action="store_true",
                        help="fail if any selected check is skipped (release gate)")
    result.add_argument("--runtime", type=Path,
                        help="absolute test Runtime artifact; default is installed package binary")
    result.add_argument("--build-native", action="store_true",
                        help="build native fault tests; find exact artifact via Cargo JSON")
    result.add_argument("--native-test", type=Path,
                        help="already built hypershell-core lib test executable")
    result.add_argument("--kernel", help="expected uname release prefix, e.g. 6.8")
    result.add_argument("--case", action="append", dest="cases",
                        help="run only this check ID (repeatable); subset cannot satisfy release gate")
    result.add_argument("--outer-child", action="store_true", help=argparse.SUPPRESS)
    return result


@contextmanager
def environment(root):
    previous_cwd = Path.cwd()
    names = ("HOME", "XDG_CONFIG_HOME", "TMPDIR")
    previous = {name: os.environ.get(name) for name in names}
    for name, directory in zip(names, ("home", "config", "automatic")):
        path = root / directory
        path.mkdir()
        os.environ[name] = str(path)
    os.chdir(root)
    try:
        yield
    finally:
        os.chdir(previous_cwd)
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def build_native():
    command = ["cargo", "test", "-p", "hypershell-core", "--lib", "--no-run",
               "--target", native_abi()["target"], "--message-format=json"]
    completed = subprocess.run(command, cwd=REPO, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=180)
    if completed.returncode:
        raise AssertionError("native test build failed:\n" + completed.stderr[-12000:])
    artifacts = []
    for line in completed.stdout.splitlines():
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item.get("executable") \
                and item.get("profile", {}).get("test") \
                and item.get("target", {}).get("name") == "hypershell_core":
            artifacts.append(Path(item["executable"]))
    assert len(artifacts) == 1, ("ambiguous native test artifacts", artifacts)
    return artifacts[0]


def run_native(binary, name):
    if binary is None:
        raise CapabilitySkip("native fault executable absent; use --build-native or --native-test")
    # A libtest binary has no Runtime --version contract. Reuse its trusted-path
    # and native/static ELF checks, then pin the same descriptor for both runs.
    from hypershell._runtime import _identity, _open_runtime, validate_elf
    assert binary.is_absolute(), "--native-test requires an absolute artifact"
    fd = _open_runtime(binary)
    try:
        before = _identity(os.fstat(fd))
        validate_elf(fd)
        digest = hashlib.sha256()
        cursor = 0
        while block := os.pread(fd, 1_048_576, cursor):
            digest.update(block)
            cursor += len(block)
        options = dict(executable=f"/proc/self/fd/{fd}", pass_fds=(fd,),
                       capture_output=True, text=True)
        listing = subprocess.run([str(binary), "--list"], timeout=15, check=True, **options)
        assert name + ": test" in listing.stdout.splitlines(), "exact native test is absent: " + name
        assert _identity(os.fstat(fd)) == before, "native test artifact changed during listing"
        completed = subprocess.run([str(binary), "--exact", name, "--nocapture"],
                                   timeout=30, **options)
        assert _identity(os.fstat(fd)) == before, "native test artifact changed during execution"
    finally:
        os.close(fd)
    output = completed.stdout + completed.stderr
    assert completed.returncode == 0, output[-12000:]
    if "SKIP reason=" in output:
        raise CapabilitySkip("native test capability skip: " + output[-3000:])
    assert "1 passed; 0 failed" in output, output
    return {"native_test": name, "artifact": str(binary),
            "artifact_sha256": digest.hexdigest(), "elf_machine": native_abi()["elf_machine"]}


def install_outer_listener():
    abi = native_abi()
    # Select USER_NOTIF only for an unused syscall, so no responder is needed.
    instructions = (Filter * 7)(Filter(0x20, 0, 0, 4),
                                Filter(0x15, 1, 0, abi["audit_arch"]),
                                Filter(0x06, 0, 0, 0x80000000),
                                Filter(0x20, 0, 0, 0),
                                Filter(0x15, 0, 1, 0xFFFFFFFE),
                                Filter(0x06, 0, 0, 0x7FC00000),
                                Filter(0x06, 0, 0, 0x7FFF0000))
    program = Program(len(instructions), instructions)
    libc = libc_functions()
    assert libc.prctl(ctypes.c_int(38), ctypes.c_ulong(1), ctypes.c_ulong(0),
                      ctypes.c_ulong(0), ctypes.c_ulong(0)) == 0
    descriptor = libc.syscall(ctypes.c_long(abi["syscalls"]["seccomp"]),
                              ctypes.c_uint(1), ctypes.c_uint(8), ctypes.byref(program))
    if descriptor < 0:
        raise CapabilitySkip("outer NEW_LISTENER unavailable: errno=" + str(ctypes.get_errno()))
    # Keep alive across Runtime spawn; FD stays in this controller, not child.
    os.set_inheritable(descriptor, False)
    return descriptor


class Collection:
    def __init__(self, args, runtime, probe, root, native):
        from hypershell import Sandbox
        self.Sandbox = Sandbox
        self.abi = native_abi()
        self.args, self.runtime, self.probe, self.root, self.native = args, runtime, probe, root, native
        self.marker = ctypes.create_string_buffer(b"controlled external process memory")
        self.data = {"outside_pid": os.getpid(), "address": ctypes.addressof(self.marker)}
        for name in ("home/.ssh/id_isolation_dummy", "outside-secret", "etc/shadow",
                     "etc/cron.d/controlled", "proc/sys/controlled"):
            path = root / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text("controlled test fixture; no host secrets")
            # Positive DAC controls: each target is readable AND writable here.
            assert path.read_text().startswith("controlled test fixture")
            descriptor = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
            os.close(descriptor)
        self.data["controlled"] = [str(root / name) for name in
                                  ("home/.ssh/id_isolation_dummy", "etc/shadow", "outside-secret")]
        self.data["outside"] = str(root / "outside-secret")

    def ready(self):
        if self.args.kernel and not platform.release().startswith(self.args.kernel):
            raise CapabilitySkip(f"expected kernel {self.args.kernel}; actual={platform.release()}")
        native_abi()
        missing = [name for name in ("landlock_ok", "nnp_ok", "seccomp_ok", "cgroup_writable")
                   if not self.probe.get(name)]
        if missing:
            raise CapabilitySkip("default SDK requires " + ",".join(missing))
        if (self.probe.get("abi") or 0) < 3:
            raise CapabilitySkip("default python-code requires ABI3; actual ABI=" + str(self.probe.get("abi")))
        if not Path(PYTHON).is_file():
            raise CapabilitySkip("system payload /usr/bin/python3 unavailable")

    def payload(self, case, *, data=None, sandbox=None, **limits):
        own = sandbox is None
        sandbox = self.Sandbox(**limits) if own else sandbox
        try:
            client = sandbox._get_client()  # observe exact owned Runtime PID; never alter policy
            os.kill(client._process.pid, 0)  # same-UID host signal permission control
            fields = dict(self.data, runtime_pid=client._process.pid)
            if data:
                fields.update(data)
            result = sandbox.run([PYTHON, "-I", "-c", PAYLOAD, case, json.dumps(fields)],
                                 timeout=10, max_output_bytes=8192)
            assert result.reaped, result
            assert result.exit_code == 0, (case, result.reason, result.stderr.decode(errors="replace"))
            assert json.loads(result.stdout) == {"case": case, "payload_passed": True}, result.stdout
            return {"pid": result.pid, "reason": result.reason, "reaped": result.reaped,
                    "profile_hash": result.profile_hash}
        finally:
            if own:
                sandbox.close()

    def syscalls(self, case):
        # A parent filter returning EPERM could otherwise masquerade as our
        # sandbox. Harmless invalid arguments must reach native validation on
        # the controller before requiring seccomp's EPERM in the child.
        libc = libc_functions()
        numbers = self.abi["syscalls"]
        controls = {}
        calls = {"E03": [("ptrace", numbers["ptrace"], (2, os.getpid(), 0, 0)),
                         ("open_by_handle_at", numbers["open_by_handle_at"], (-1, 0, 0))],
                 "E04": [("io_uring_setup", numbers["io_uring_setup"], (0, 0))],
                 "E05": [("TIOCSTI", numbers["ioctl"], (-1, 0x5412, 0))]}
        for name, number, arguments in calls.get(case, []):
            ctypes.set_errno(0)
            result = libc.syscall(ctypes.c_long(number),
                                  *(ctypes.c_long(value) for value in arguments))
            observed = ctypes.get_errno()
            assert result == -1, (name, result)
            if observed == errno.EPERM:
                raise CapabilitySkip(f"host already denies {name} with EPERM; cannot attribute child denial")
            controls[name] = {"host_errno": observed, "sandbox_errno": errno.EPERM}
        if case == "E03":
            destination = ctypes.create_string_buffer(32)
            local = Iovec(ctypes.addressof(destination), 32)
            remote = Iovec(ctypes.addressof(self.marker), 32)
            size = libc.syscall(ctypes.c_long(numbers["process_vm_readv"]), ctypes.c_long(os.getpid()),
                                ctypes.byref(local), ctypes.c_ulong(1),
                                ctypes.byref(remote), ctypes.c_ulong(1), ctypes.c_ulong(0))
            if size == -1:
                raise CapabilitySkip("host process_vm_readv unavailable: errno=" + str(ctypes.get_errno()))
            assert size == 32 and destination.raw == self.marker.raw[:32]
            controls["process_vm_readv"] = {"host_bytes": 32, "sandbox_errno": errno.EPERM}
        if case == "E06":
            try:
                os.kill(-1, 0)
            except OSError as error:
                raise CapabilitySkip("host kill(-1,0) lacks a positive control: " + str(error)) from error
            controls["kill(-1,0)"] = {"host_succeeded": True, "sandbox_errno": errno.EPERM}
        return dict(self.payload(case), host_controls=controls)

    def filesystem_read(self):
        return self.payload("E01")

    def filesystem_write(self):
        targets = [str(self.root / path) for path in
                   ("etc/cron.d/controlled", "proc/sys/controlled", "outside-secret")]
        return self.payload("E02", data={"controlled": targets, "real_open_only":
                                        ["/etc/crontab", "/proc/sys/kernel/hostname"]})

    def sockets(self, case):
        # Live owned listener witnesses distinguish denial from ENOENT/ECONNREFUSED.
        listeners = []
        paths = []
        try:
            for name in ("docker.sock", "bus", "x.sock"):
                path = self.root / name
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                listeners.append(listener)
                listener.bind(str(path))
                paths.append(str(path))
                listener.listen(2)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as positive:
                    positive.connect(str(path))
                accepted, _ = listener.accept()
                accepted.close()
            observed = ["/var/run/docker.sock", f"/run/user/{os.getuid()}/bus"] \
                if case == "E07" else ["/tmp/x.sock"]
            return self.payload(case, data={"unix": paths + observed})
        finally:
            for listener in listeners:
                listener.close()
            for path in paths:
                Path(path).unlink()

    def resource(self, case):
        outcomes = []
        sandbox = self.Sandbox(max_memory="64M", max_processes=8)
        runtime_pid = sandbox._get_client()._process.pid
        data = dict(self.data, runtime_pid=runtime_pid)
        def execute():
            try:
                outcomes.append(sandbox.run(
                    [PYTHON, "-I", "-c", PAYLOAD, case, json.dumps(data)], timeout=10))
            except BaseException as error:
                outcomes.append(error)
        worker = threading.Thread(target=execute, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 5
            ready = None
            while time.monotonic() < deadline and worker.is_alive():
                candidates = list((self.root / "automatic").glob("*/tmp/resource-ready"))
                if candidates:
                    assert len(candidates) == 1
                    if not candidates[0].read_text().isdecimal():
                        time.sleep(0.01)
                        continue
                    ready = candidates[0]
                    break
                time.sleep(0.01)
            assert ready is not None, outcomes
            delegated = Path(self.probe["cgroup_delegated_path"])
            leaves = [path for path in delegated.iterdir()
                      if path.name.startswith(f"hypershell.{runtime_pid}.")]
            assert len(leaves) == 1, leaves
            assert ready.read_text() in (leaves[0] / "cgroup.procs").read_text().splitlines()
            assert (leaves[0] / "memory.max").read_text().strip() == str(64 * 1024 * 1024)
            assert (leaves[0] / "pids.max").read_text().strip() == "8"
            (ready.parent / "resource-go").write_text("verified hard cgroup bounds")
            worker.join(15)
            assert not worker.is_alive(), "resource payload failed to finish"
            assert len(outcomes) == 1 and not isinstance(outcomes[0], BaseException), outcomes
            result = outcomes[0]
            assert result.reaped
            if case == "E10":
                assert result.exit_code == 137 and result.reason["kind"] == "oom", result
                assert result.cgroup_stats["memory_oom_kill"] > 0, result.cgroup_stats
            else:
                assert result.exit_code == 0, (result.reason, result.stderr)
                assert result.cgroup_stats["pids_max"] > 0, result.cgroup_stats
            assert not leaves[0].exists(), "Runtime did not remove empty private cgroup"
            return {"reason": result.reason, "cgroup_stats": result.cgroup_stats,
                    "verified_memory_max": 64 * 1024 * 1024, "verified_pids_max": 8}
        finally:
            sandbox.close()
            worker.join(5)

    def project_widening(self):
        from hypershell import HypershellError
        project = self.root / "hypershell.toml"
        project.write_text('schema = 1\n[net]\nmode = "host"\n')
        try:
            with self.Sandbox() as sandbox:
                try:
                    sandbox.run(["/bin/true"])
                except HypershellError as error:
                    assert error.exit_code == 126 and error.code == "policy_rejected", error
                    return {"code": error.code, "exit_code": error.exit_code}
                raise AssertionError("project hypershell.toml expanded default network authority")
        finally:
            project.unlink()

    def outer_listener(self):
        if not self.probe.get("listener_ok"):
            raise CapabilitySkip("outer listener unavailable: errno=" + str(self.probe.get("listener_errno")))
        command = [sys.executable, str(HERE / "run.py"), "--outer-child", "--case", "E14"]
        if self.args.runtime:
            command += ["--runtime", str(self.runtime)]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=30)
        assert completed.returncode == 0, completed.stdout + completed.stderr
        report = json.loads(completed.stdout.splitlines()[-1])
        record = report["checks"][0]
        if record["status"] == "SKIP":
            raise CapabilitySkip(record["reason"])
        assert record["status"] == "PASS", record
        return record["evidence"]

    def under_outer_listener(self):
        from hypershell import HypershellError
        # The outer listener is inherited by Runtime; its probe must expose EBUSY.
        assert self.probe["listener_errno"] == errno.EBUSY, self.probe
        with self.Sandbox() as sandbox:
            result = sandbox.run(["/bin/true"])
            assert result.ok
        profile = self.root / "requires-supervisor.toml"
        # Ask this Runtime for its native builtin, including AArch64 system
        # paths. A raw repository profile still carries x86's /lib64 fixture.
        source = subprocess.check_output([str(self.runtime), "profile", "show", "python-code"],
                                         text=True, timeout=15)
        assert source.count("supervisor_required = false") == 1, source
        profile.write_text(source.replace("supervisor_required = false", "supervisor_required = true", 1))
        with self.Sandbox(profile=profile) as sandbox:
            try:
                sandbox.run(["/bin/true"])
            except HypershellError as error:
                assert error.exit_code == 126, error
                assert "EBUSY" in str(error) and "NEW_LISTENER" in str(error), error
                return {"outer_listener_errno": errno.EBUSY,
                        "kernel_only_exec": result.exit_code, "required_supervisor": str(error)}
            raise AssertionError("required supervisor silently disappeared under outer listener")

    def pdeathsig(self):
        from hypershell import CleanupError
        libc = libc_functions()
        previous = ctypes.c_int()
        assert libc.prctl(ctypes.c_int(37), ctypes.byref(previous), ctypes.c_ulong(0),
                          ctypes.c_ulong(0), ctypes.c_ulong(0)) == 0
        assert libc.prctl(ctypes.c_int(36), ctypes.c_ulong(1), ctypes.c_ulong(0),
                          ctypes.c_ulong(0), ctypes.c_ulong(0)) == 0
        sandbox = self.Sandbox()
        runtime_pid = sandbox._get_client()._process.pid
        outcomes = []
        def execute():
            try:
                outcomes.append(self.payload("F03", sandbox=sandbox))
            except BaseException as error:
                outcomes.append(error)
        worker = threading.Thread(target=execute, daemon=True)
        worker.start()
        leader = None
        scratch = None
        scratch_identity = None
        known_leaves = {}
        runtime_killed = False
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                ready = list((self.root / "automatic").glob("*/tmp/pdeath-ready.json"))
                if ready:
                    try:
                        fields = json.loads(ready[0].read_text())
                    except json.JSONDecodeError:
                        time.sleep(0.01)
                        continue
                    leader = fields["pid"]
                    assert fields["parent"] == runtime_pid
                    scratch = ready[0].parent.parent
                    scratch_stat = scratch.lstat()
                    scratch_identity = (scratch_stat.st_dev, scratch_stat.st_ino)
                    delegated = Path(self.probe["cgroup_delegated_path"])
                    known_leaves = {path: (path.stat().st_dev, path.stat().st_ino)
                                    for path in delegated.iterdir()
                                    if path.name.startswith(f"hypershell.{runtime_pid}.")}
                    assert len(known_leaves) == 1, known_leaves
                    leaf = next(iter(known_leaves))
                    assert str(leader) in (leaf / "cgroup.procs").read_text().splitlines()
                    break
                time.sleep(0.01)
            assert leader is not None, outcomes
            os.kill(runtime_pid, signal.SIGKILL)
            runtime_killed = True
            waited = None
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    pid, status = os.waitpid(leader, os.WNOHANG)
                except ChildProcessError:
                    time.sleep(0.01)
                    continue
                if pid:
                    waited = status
                    break
                time.sleep(0.01)
            assert waited is not None, "known direct leader survived Runtime SIGKILL"
            assert os.WIFSIGNALED(waited) and os.WTERMSIG(waited) == signal.SIGKILL, waited
            worker.join(8)
            assert not worker.is_alive()
            assert outcomes and isinstance(outcomes[0], CleanupError), outcomes
            return {"runtime_pid": runtime_pid, "direct_leader": leader,
                    "wait_signal": signal.SIGKILL,
                    "scope": "direct leader only; test controller reclaims its own empty resources"}
        finally:
            if leader is not None and Path(f"/proc/{leader}").exists():
                try:
                    os.kill(leader, signal.SIGKILL)
                    os.waitpid(leader, 0)
                except (ProcessLookupError, ChildProcessError):
                    pass
            try:
                sandbox.close()
            except CleanupError:
                # Expected CleanupError for the deliberately SIGKILLed service.
                assert runtime_killed
            worker.join(8)
            try:
                delegated = Path(self.probe["cgroup_delegated_path"])
                for path, identity in (known_leaves.items() if runtime_killed else ()):
                    current = path.lstat()
                    assert (current.st_dev, current.st_ino) == identity, path
                    assert path.parent == delegated and not path.is_symlink()
                    assert not (path / "cgroup.procs").read_text().strip(), path
                    assert "populated 0" in (path / "cgroup.events").read_text(), path
                    path.rmdir()  # only a known, verified empty test-owned leaf
                if runtime_killed and scratch is not None:
                    current = scratch.lstat()
                    assert (current.st_dev, current.st_ino) == scratch_identity, scratch
                    assert scratch.parent == self.root / "automatic" and not scratch.is_symlink()
                    shutil.rmtree(scratch)  # verified owned test tree; never a server response path
            finally:
                assert libc.prctl(ctypes.c_int(36), ctypes.c_ulong(previous.value), ctypes.c_ulong(0),
                                  ctypes.c_ulong(0), ctypes.c_ulong(0)) == 0

    def flood(self):
        with self.Sandbox() as sandbox:
            result = sandbox.run([PYTHON, "-I", "-c", PAYLOAD, "F04", "{}"],
                                 timeout=5, max_output_bytes=128)
            assert result.reason["kind"] == "output_limit" and result.exit_code == 125, result
            assert result.reaped and len(result.stdout) + len(result.stderr) <= 128
            return {"reason": result.reason, "retained_bytes": len(result.stdout) + len(result.stderr)}


def main():
    args = parser().parse_args()
    abi = native_abi()
    output = args.output.resolve() if args.output else None
    runtime_override = args.runtime.resolve() if args.runtime else None
    # Import the installed SDK, including its real package-binary validation.
    from hypershell import client
    if args.runtime is not None:
        assert args.runtime.is_absolute(), "--runtime requires an absolute test artifact"
        client.bundled_runtime_path = lambda: runtime_override
    runtime = client.bundled_runtime_path()
    native = args.native_test
    if args.build_native:
        assert native is None, "select --build-native or --native-test"
        native = build_native()
    outer = install_outer_listener() if args.outer_child else None
    manifest = json.loads((HERE / "manifest.json").read_text())
    expected = {f"E{index:02}" for index in range(1, 17)} | {f"F{index:02}" for index in range(1, 5)}
    assert {item["id"] for item in manifest["checks"]} == expected, "incomplete isolation manifest"
    assert len(manifest["checks"]) == len(expected), "duplicate isolation manifest IDs"
    checks = []
    with tempfile.TemporaryDirectory(prefix="hypershell-isolation-") as temporary:
        root = Path(temporary)
        with environment(root):
            completed = subprocess.run([str(runtime), "check", "--probe-only", "--json"],
                                       capture_output=True, timeout=15, check=True)
            probe = json.loads(completed.stdout)
            collection = Collection(args, runtime, probe, root, native)
            functions = {
                "E01": collection.filesystem_read, "E02": collection.filesystem_write,
                "E03": lambda: collection.syscalls("E03"), "E04": lambda: collection.syscalls("E04"),
                "E05": lambda: collection.syscalls("E05"), "E06": lambda: collection.syscalls("E06"),
                "E07": lambda: collection.sockets("E07"), "E08": lambda: collection.sockets("E08"),
                "E09": lambda: collection.payload("E09"), "E10": lambda: collection.resource("E10"),
                "E11": lambda: collection.resource("E11"), "E12": lambda: collection.payload("E12"),
                "E13": collection.project_widening,
                "E14": collection.under_outer_listener if args.outer_child else collection.outer_listener,
                "E15": lambda: run_native(native, "execution::zygote::tests::multithreaded_template_never_forks"),
                "E16": lambda: run_native(native, "execution::zygote::tests::confinement_failure_never_reports_success"),
                "F01": lambda: run_native(native, "enforcement::launcher::tests::every_setup_stage_reports_125_and_worker_stays_live"),
                "F02": lambda: run_native(native, "enforcement::launcher::tests::real_cgroup_write_failure_kills_reaps_and_reports_attach_stage"),
                "F03": collection.pdeathsig, "F04": collection.flood,
            }
            if args.cases:
                assert set(args.cases) <= {item["id"] for item in manifest["checks"]}, "unknown check ID"
            for item in manifest["checks"]:
                if args.cases and item["id"] not in args.cases:
                    continue
                record = {"id": item["id"], "status": "PASS"}
                started = time.monotonic()
                try:
                    if item["id"] not in ("F01", "F02", "E15", "E16"):
                        collection.ready()
                    record["evidence"] = functions[item["id"]]()
                except CapabilitySkip as error:
                    record.update(status="SKIP", reason=str(error))
                except BaseException as error:
                    record.update(status="FAIL", reason=str(error), traceback=traceback.format_exc())
                record["elapsed_seconds"] = round(time.monotonic() - started, 6)
                checks.append(record)
                if not args.outer_child:
                    print(f"{record['status']} {record['id']}"
                          + (" reason=" + record["reason"] if "reason" in record else ""), flush=True)
            # Normal completions reclaim themselves; F03's controller explicitly
            # reclaims only the resources it pinned before killing Runtime.
            leftovers = list((root / "automatic").iterdir())
            if leftovers:
                checks.append({"id": "cleanup", "status": "FAIL",
                               "reason": "unexpected managed scratch leftovers: " + str(leftovers)})
    if outer is not None:
        os.close(outer)
    required = checks
    complete = not args.cases and all(item["status"] == "PASS" for item in required)
    report = {"schema": 1, "kernel": platform.release(), "architecture": platform.machine(),
              "native_abi": abi,
              "observed_abi": probe.get("abi"), "probe": probe, "runtime": str(runtime),
              "scope": "escape collection plus E15/E16",
              "release_ready": complete, "checks": checks}
    if output:
        output.parent.mkdir(exist_ok=True, parents=True)
        output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, separators=(",", ":")), flush=True)
    return int(any(item["status"] == "FAIL" for item in checks)
               or args.require_capabilities and any(item["status"] != "PASS" for item in required))


if __name__ == "__main__":
    sys.exit(main())
