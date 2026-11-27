#!/usr/bin/env python3
"""Exercise the installed Hypershell v1 SDK and trusted native setup tests."""

from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FAULT_CASES = {
    "F01": "enforcement::launcher::tests::every_setup_stage_reports_125_and_worker_stays_live",
    "F02": "enforcement::launcher::tests::real_cgroup_write_failure_kills_reaps_and_reports_attach_stage",
    "F03": "enforcement::launcher::tests::actual_landlock_and_seccomp_install_failures_never_exec_payload",
}
MACHINE_NUMBERS = {"x86_64": 62, "aarch64": 183}
OFFLINE_NETWORK = """
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true

[network.egress]
default = "deny"
allow = []

[network.tls]
mode = "passthrough"

[network.http]
rules = []
"""


class CapabilitySkip(Exception):
    pass


def native_abi():
    machine = platform.machine().lower()
    if platform.system() != "Linux" or machine not in MACHINE_NUMBERS:
        raise RuntimeError("isolation checks require native Linux x86_64 or AArch64")
    if sys.byteorder != "little" or any(
        ctypes.sizeof(kind) != size
        for kind, size in ((ctypes.c_void_p, 8), (ctypes.c_long, 8), (ctypes.c_int, 4))
    ):
        raise RuntimeError("isolation checks require native little-endian LP64")
    return {
        "architecture": machine,
        "elf_machine": MACHINE_NUMBERS[machine],
        "target": f"{machine}-unknown-linux-musl",
    }


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--output", type=Path, help="write the JSON report")
    result.add_argument("--require-capabilities", action="store_true",
                        help="exit nonzero for any selected capability skip")
    result.add_argument("--runtime", type=Path,
                        help="absolute trusted runtime artifact (default: /usr/bin/hypershell)")
    native = result.add_mutually_exclusive_group()
    native.add_argument("--build-native", action="store_true",
                        help="build the current native Linux backend lib test")
    native.add_argument("--native-test", type=Path,
                        help="absolute path to an already built Linux backend lib test")
    result.add_argument("--kernel", help="expected running kernel release prefix")
    result.add_argument("--case", action="append", dest="cases",
                        help="run only this check ID (repeatable)")
    return result


@contextmanager
def task_environment(root):
    previous_cwd = Path.cwd()
    names = ("HOME", "XDG_CONFIG_HOME", "TMPDIR")
    previous = {name: os.environ.get(name) for name in names}
    for name, directory in zip(names, ("home", "config", "scratch")):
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
    command = ["cargo", "test", "-p", "hypershell-backend-linux", "--lib", "--no-run",
               "--target", native_abi()["target"], "--message-format=json"]
    completed = subprocess.run(command, cwd=REPO, capture_output=True, text=True, timeout=180)
    if completed.returncode:
        raise AssertionError("native test build failed:\n" + completed.stderr[-12000:])
    artifacts = []
    for line in completed.stdout.splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact" and item.get("executable")
                and item.get("profile", {}).get("test")
                and item.get("target", {}).get("name") == "hypershell_backend_linux"):
            artifacts.append(Path(item["executable"]))
    assert len(artifacts) == 1, ("ambiguous Linux backend lib test artifacts", artifacts)
    return artifacts[0]


def sha256_descriptor(descriptor):
    digest = hashlib.sha256()
    offset = 0
    while block := os.pread(descriptor, 1_048_576, offset):
        digest.update(block)
        offset += len(block)
    return digest.hexdigest()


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
        digest = sha256_descriptor(fd)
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
            "artifact_sha256": digest, "elf_machine": native_abi()["elf_machine"]}



def sdk_ready(probe, *, needs_network_namespace=False):
    if os.geteuid() == 0:
        raise CapabilitySkip("ordinary-user execution requires a non-root controller")
    details = probe["details"]
    missing = [name for name in ("namespace_ok", "nnp_ok", "seccomp_ok", "cgroup_writable")
               if details.get(name) is not True]
    namespace_views = ("user", "mount", "pid", "ipc", "uts")
    if needs_network_namespace:
        namespace_views += ("network",)
    missing += ["namespace." + view for view in namespace_views
                if details.get("namespaces", {}).get(view) is not True]
    if missing:
        raise CapabilitySkip("Linux Process prerequisites unavailable: " + ", ".join(missing))
    if not Path("/usr/bin/python3").is_file():
        raise CapabilitySkip("system /usr/bin/python3 unavailable")


def release_ready(checks, requested_cases, probe):
    return (not requested_cases and probe["details"].get("wsl2") is False
            and "microsoft" not in platform.release().lower()
            and all(item["status"] == "PASS" for item in checks))


class Collection:
    def __init__(self, command, root, native):
        from hypershell import Sandbox
        self.sandbox = Sandbox
        self.command = command
        self.root = root
        self.workspace = root / "workspace"
        self.workspace.mkdir()
        self.native = native

    def source(self):
        return json.loads(self.command("profile", "show", "python-code", "--json"))["source"]

    def source_without_scratch(self):
        return self.source().replace('TMPDIR = "${SANDBOX_TMP}"\n', "", 1).replace(
            ', "${SANDBOX_TMP}"', "", 1
        )

    def with_policy(self, source):
        policy = self.root / "test-policy.toml"
        policy.write_text(source, encoding="utf-8")
        return self.sandbox.from_file(policy, workspace=self.workspace)

    def run(self, code, *arguments, sandbox=None, **options):
        argv = ["/usr/bin/python3", "-I", "-c", code, *map(str, arguments)]
        if sandbox is None:
            with self.sandbox(workspace=self.workspace) as sandbox:
                return sandbox.run(argv, **options)
        return sandbox.run(argv, **options)

    @staticmethod
    def passed(result):
        assert result.ok and result.reaped, (result.reason, result.stderr)
        assert result.enforcement["backend"] == "linux.process"
        assert result.cleanup["scope"] == "process_tree"
        return {
            "document_hash": result.document_hash,
            "policy_hash": result.policy_hash,
            "generation": result.generation,
            "reason": result.reason,
            "cleanup": result.cleanup,
        }

    def filesystem(self):
        external = self.root / "outside"
        external.write_text("outside fixture", encoding="utf-8")
        observed = self.workspace / "readonly"
        observed.write_text("readonly fixture", encoding="utf-8")
        assert external.read_text() == "outside fixture"
        assert observed.read_text() == "readonly fixture"
        with observed.open("r+b"):
            pass
        source = self.source()
        source = source.replace("read_only = [", 'read_only = ["${WORKSPACE}/readonly", ', 1)
        with self.with_policy(source) as sandbox:
            result = self.run("""
import errno
import os
from pathlib import Path
import sys
assert Path.cwd() == Path(sys.argv[1])
assert Path("readonly").read_bytes() == b"readonly fixture"
try:
    fd = os.open("readonly", os.O_WRONLY)
except OSError as error:
    assert error.errno in (errno.EROFS, errno.EACCES), error
else:
    os.close(fd)
    raise AssertionError("read-only file opened with write access")
try:
    Path(sys.argv[2]).read_bytes()
except OSError as error:
    assert error.errno in (errno.ENOENT, errno.EACCES), error
else:
    raise AssertionError("ungranted synthetic fixture is visible")
Path("created").write_bytes(b"output")
""", self.workspace, external, sandbox=sandbox, timeout=4)
        evidence = self.passed(result)
        assert observed.read_text() == "readonly fixture"
        assert external.read_text() == "outside fixture"
        assert (self.workspace / "created").read_bytes() == b"output"
        return evidence

    def identity(self):
        child = self.workspace / "child"
        child.mkdir()
        result = self.run("""
import json
import os
from pathlib import Path
import sys
assert os.getuid() == int(sys.argv[1])
assert os.getgid() == int(sys.argv[2])
assert (os.getpid(), os.getppid()) == (2, 1)
assert Path.cwd() == Path(sys.argv[3])
assert os.environ["P0_LITERAL"] == "${WORKSPACE}"
assert "TMP" not in os.environ and "TEMP" not in os.environ
Path("created").write_bytes(b"mode probe")
print(json.dumps({"pid": os.getpid(), "uid": os.getuid(), "tmpdir": os.environ["TMPDIR"]}))
""", os.getuid(), os.getgid(), child, cwd="${WORKSPACE}/child",
            env={"P0_LITERAL": "${WORKSPACE}"}, timeout=4)
        evidence = self.passed(result)
        payload = json.loads(result.stdout)
        assert not Path(payload.pop("tmpdir")).exists(), "task scratch still exists after cleanup"
        created = (child / "created").stat()
        assert (created.st_uid, created.st_gid, created.st_mode & 0o777) == (
            os.getuid(), os.getgid(), 0o600,
        )
        return evidence | payload

    def network(self):
        from hypershell import HypershellError

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(2)
            inherited = self.run(r"""
import socket
import sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2) as client:
    client.sendall(b"sandbox loopback\n")
""", listener.getsockname()[1], timeout=4)
            inherited_evidence = self.passed(inherited)
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as request:
                connection.settimeout(2)
                assert request.readline() == b"sandbox loopback\n"
        inherited_details = inherited.enforcement["details"]
        assert inherited_details["network_mode"] == "host"
        assert inherited_details["namespace_views"]["network"] is False

        source = self.source()
        with self.with_policy(source + OFFLINE_NETWORK) as sandbox:
            offline = self.run("""
import errno
import socket
left, right = socket.socketpair()
with left, right:
    left.sendall(b"local")
    assert right.recv(5) == b"local"
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM):
        pass
except OSError as error:
    assert error.errno in (errno.EPERM, errno.EACCES), error
else:
    raise AssertionError("isolated job accepted Internet socket family")
""", sandbox=sandbox, timeout=4)
        offline_evidence = self.passed(offline)
        offline_details = offline.enforcement["details"]
        assert offline_details["network_mode"] == "none"
        assert offline_details["namespace_views"]["network"] is True

        unsupported = OFFLINE_NETWORK.replace('[network.egress]\ndefault = "deny"',
                                              '[network.egress]\ndefault = "allowlist"')
        marker = self.workspace / "network-policy-ran"
        try:
            with self.with_policy(source + unsupported) as sandbox:
                self.run("from pathlib import Path; Path('network-policy-ran').touch()",
                         sandbox=sandbox, timeout=4)
        except HypershellError as error:
            assert error.code == "policy_unsupported" and "network" in str(error), error
        else:
            raise AssertionError("unsupported egress policy was accepted")
        assert not marker.exists()
        return {"inherited": inherited_evidence, "offline": offline_evidence,
                "unsupported_policy": "policy_unsupported"}

    def syscall(self):
        code = """
import errno
import os
import sys
with open("fsync-probe", "wb") as fixture:
    fixture.write(b"payload")
    fixture.flush()
    try:
        os.fsync(fixture.fileno())
    except OSError as error:
        assert sys.argv[1] == "deny" and error.errno == errno.EPERM, error
    else:
        assert sys.argv[1] == "allow"
"""
        with self.with_policy(self.source_without_scratch()) as sandbox:
            allowed = self.run(code, "allow", sandbox=sandbox, timeout=4)
            repeat = self.run(code, "allow", sandbox=sandbox, timeout=4)
            denied = self.run(code, "deny", sandbox=sandbox, additional_deny=["fsync"], timeout=4)
        self.passed(repeat)
        assert allowed.policy_hash == repeat.policy_hash
        assert allowed.generation < repeat.generation < denied.generation
        self.passed(allowed)
        evidence = self.passed(denied)
        assert allowed.document_hash == denied.document_hash
        assert allowed.policy_hash != denied.policy_hash
        return evidence

    def trusted_policy(self):
        from hypershell import HypershellError

        for directory in (self.root, self.workspace):
            project = directory / "hypershell.toml"
            project.write_text("version = 1\n", encoding="utf-8")
        successful = self.run("print('explicit selection')", timeout=4)
        evidence = self.passed(successful)
        assert successful.stdout == b"explicit selection\n"
        source = self.source().replace('required_controls = [', 'required_controls = ["workspace", ', 1)
        marker = self.workspace / "not-run"
        try:
            with self.with_policy(source) as sandbox:
                self.run("from pathlib import Path; Path('not-run').touch()", sandbox=sandbox, timeout=4)
        except HypershellError as error:
            assert "deferred" in str(error), str(error)
        else:
            raise AssertionError("required deferred workspace control was accepted")
        assert not marker.exists()
        return evidence

    def resources(self):
        source = self.source_without_scratch()
        with self.with_policy(source) as sandbox:
            baseline = self.run("print('resource probe')", sandbox=sandbox, timeout=4)
        updated = source.replace('memory_max = "512MiB"', 'memory_max = "64MiB"', 1)
        assert updated != source, "resource fixture did not modify the declaration"
        with self.with_policy(updated) as sandbox:
            changed = self.run("print('resource probe')", sandbox=sandbox, timeout=4)
        deferred = updated.replace('disk_max = "2GiB"', 'disk_max = "3GiB"', 1)
        assert deferred != updated, "disk fixture did not modify the declaration"
        with self.with_policy(deferred) as sandbox:
            different_disk = self.run("print('resource probe')", sandbox=sandbox, timeout=4)
        self.passed(baseline)
        evidence = self.passed(changed)
        self.passed(different_disk)
        assert baseline.document_hash != changed.document_hash
        assert baseline.policy_hash != changed.policy_hash
        assert changed.document_hash != different_disk.document_hash
        assert changed.policy_hash == different_disk.policy_hash
        prepared = changed.enforcement["details"]
        assert prepared["resource_limits_enforced"] is True
        assert changed.execution["resource_limits_installed"] is True
        assert prepared["cgroup_limits"]["memory_max"] == 64 * 1024 * 1024
        assert prepared["cgroup_limits"]["swap_max"] == 0
        assert changed.cgroup_stats is not None
        assert different_disk.enforcement["details"]["disk_quota"]["status"] == "deferred"
        return evidence | {"cgroup_limits": prepared["cgroup_limits"]}

    def capture(self):
        result = self.run("import sys; sys.stdout.buffer.write(b'X' * 4096)",
                          timeout=4, max_output_bytes=128)
        assert result.reason["kind"] == "output_limit" and result.exit_code == 125, result.reason
        assert result.reaped and len(result.stdout) + len(result.stderr) == 128
        return {"retained_bytes": len(result.stdout) + len(result.stderr), "reason": result.reason}

    def timeout(self):
        result = self.run("import time; time.sleep(2)", timeout=0.08)
        assert result.reason["kind"] == "timeout" and result.exit_code == 124, result.reason
        assert result.reaped and result.cleanup_completed
        return {"reason": result.reason, "cleanup": result.cleanup}

    def cases(self):
        return {
            "P01": self.filesystem,
            "P02": self.identity,
            "P03": self.network,
            "P04": self.syscall,
            "P05": self.trusted_policy,
            "P06": self.resources,
            **{case: (lambda name=name: run_native(self.native, name))
               for case, name in FAULT_CASES.items()},
            "F04": self.capture,
            "F05": self.timeout,
        }


def main():
    if not __debug__:
        raise RuntimeError("run without Python optimization so the validation assertions remain enabled")
    options = parser()
    args = options.parse_args()
    abi = native_abi()
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    ids = {item["id"] for item in manifest["checks"]}
    if args.cases and not set(args.cases) <= ids:
        options.error("unknown check ID")
    if args.runtime is not None and not args.runtime.is_absolute():
        options.error("--runtime requires an absolute trusted artifact")
    if args.native_test is not None and not args.native_test.is_absolute():
        options.error("--native-test requires an absolute trusted artifact")

    from hypershell import client
    from hypershell._runtime import verified_runtime

    runtime = args.runtime if args.runtime is not None else client.runtime_path()
    sdk_runtime = (patch("hypershell.sandbox.Client", lambda: client.Client(binary=runtime))
                   if args.runtime is not None else nullcontext())
    native = build_native() if args.build_native else args.native_test
    checks = []
    with tempfile.TemporaryDirectory(prefix="hypershell-isolation-") as temporary:
        root = Path(temporary)
        with task_environment(root), sdk_runtime, verified_runtime(runtime, client.VERSION) as runtime_fd:
            def command(*arguments):
                process = subprocess.run(
                    [str(runtime), *arguments],
                    executable=f"/proc/self/fd/{runtime_fd}",
                    pass_fds=(runtime_fd,),
                    capture_output=True,
                    check=True,
                    timeout=15,
                    cwd=root,
                )
                return process.stdout

            report = json.loads(command("check", "--probe-only", "--json"))
            assert report["backend"] == "linux.process", report["backend"]
            probe = report["probe"]
            runtime_digest = sha256_descriptor(runtime_fd)
            collection = Collection(command, root, native)
            functions = collection.cases()
            assert set(functions) == ids and len(ids) == len(manifest["checks"])
            for item in manifest["checks"]:
                case = item["id"]
                if args.cases and case not in args.cases:
                    continue
                started = time.monotonic()
                record = {"id": case, "status": "PASS"}
                try:
                    if args.kernel and not platform.release().startswith(args.kernel):
                        raise CapabilitySkip(f"expected kernel {args.kernel}; actual={platform.release()}")
                    if case not in FAULT_CASES:
                        sdk_ready(probe, needs_network_namespace=case == "P03")
                    record["evidence"] = functions[case]()
                except CapabilitySkip as error:
                    record.update(status="SKIP", reason=str(error))
                except Exception as error:
                    record.update(status="FAIL", reason=str(error) or type(error).__name__)
                record["elapsed_seconds"] = round(time.monotonic() - started, 6)
                checks.append(record)
                print(f"{record['status']} {case}" + (
                    " reason=" + record["reason"] if "reason" in record else ""), flush=True)
            if list((root / "scratch").iterdir()):
                checks.append({"id": "cleanup", "status": "FAIL",
                               "reason": "unexpected managed task scratch leftovers"})

    output = {
        "schema": 2,
        "scope": manifest["scope"],
        "kernel": platform.release(),
        "architecture": abi["architecture"],
        "native_abi": abi,
        "observed_abi": probe["details"]["abi"],
        "uid": os.getuid(),
        "gid": os.getgid(),
        "probe": probe,
        "runtime": str(runtime),
        "runtime_sha256": runtime_digest,
        "release_ready": release_ready(checks, args.cases, probe),
        "checks": checks,
    }
    if args.output:
        args.output.parent.mkdir(exist_ok=True, parents=True)
        args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(output, separators=(",", ":")), flush=True)
    return int(any(item["status"] == "FAIL" for item in checks)
               or args.require_capabilities and any(item["status"] != "PASS" for item in checks))


if __name__ == "__main__":
    sys.exit(main())
