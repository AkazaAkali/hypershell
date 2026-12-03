"""Check the Windows MXC CLI with temporary, controller-owned fixtures."""

import argparse
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import time


PAYLOAD = r"""
$ErrorActionPreference = 'Stop'
Set-Content -LiteralPath './result.txt' -Value 'workspace-write' -Encoding ASCII
try {
    Get-Content -LiteralPath '../private.txt' | Out-Null
    exit 19
} catch [System.UnauthorizedAccessException] {
    Write-Output 'windows-mxc-smoke-passed'
}
"""


def loopback_payload(port4, port6):
    return f"""
$ErrorActionPreference = 'Stop'
foreach ($endpoint in @(@{{host='127.0.0.1'; port={port4}}}, @{{host='::1'; port={port6}}})) {{
    $ip = [System.Net.IPAddress]::Parse($endpoint.host)
    $client = New-Object System.Net.Sockets.TcpClient -ArgumentList $ip.AddressFamily
    try {{
        $connect = $client.BeginConnect($ip, [int]$endpoint.port, $null, $null)
        if (!$connect.AsyncWaitHandle.WaitOne(1500)) {{ Write-Output 'blocked'; continue }}
        $client.EndConnect($connect)
        Write-Output 'connected'
    }} catch [System.Net.Sockets.SocketException] {{
        Write-Output 'blocked'
    }} finally {{
        $client.Dispose()
    }}
}}
"""


TREE_PAYLOAD = r"""
$ErrorActionPreference = 'Stop'
$p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @(
    '-NoProfile', '-NonInteractive', '-Command', '"Start-Sleep -Seconds 60"'
) -PassThru
Set-Content -LiteralPath 'descendant.pid' -Value $p.Id -Encoding ASCII
while (!(Test-Path -LiteralPath 'foreground.exit')) {
    Start-Sleep -Milliseconds 50
}
"""

BINARY_PAYLOAD = r"""
$ErrorActionPreference = 'Stop'
$stdin = [Console]::OpenStandardInput()
$stdout = [Console]::OpenStandardOutput()
$stdin.CopyTo($stdout)
$stdout.Flush()
"""


def wait_job(client, job_id):
    from hypershell.result import Result

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        response = client.request("job.wait", job_id=job_id, timeout_ms=1000)
        if response["type"] == "job.done":
            return Result.from_wire(response)
    raise RuntimeError("job did not reach a terminal state")


def start_tree(client, workspace, selector, shell):
    fields = {"workspace": str(workspace)}
    profile = Path(selector)
    if profile.is_file():
        fields["source"] = profile.read_text(encoding="utf-8")
    else:
        fields["profile"] = selector
    policy = client.request("policy.register", **fields)
    started = client.request(
        "job.run", instance_id=policy["instance_id"], generation=policy["generation"],
        argv=[*shell, TREE_PAYLOAD], timeout_ms=30_000,
    )
    pid_file = workspace / "descendant.pid"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            pid = int(pid_file.read_text(encoding="ascii"))
        except (FileNotFoundError, ValueError):
            time.sleep(0.05)
        else:
            return started["job_id"], pid
    raise RuntimeError("workload did not start a descendant")


def verify_tree_cleanup(runtime, workspace, selector, shell, mode):
    from ctypes import WinDLL, WinError, get_last_error, wintypes
    from hypershell.client import Client

    kernel = WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    with Client(binary=runtime) as client:
        job_id, pid = start_tree(client, workspace, selector, shell)
        process = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not process:
            raise WinError(get_last_error())
        try:
            if kernel.WaitForSingleObject(process, 0) != 0x102:
                raise RuntimeError("descendant was not alive before cleanup")
            if mode == "disconnect":
                client.close()
            else:
                if mode == "cancel":
                    client.request("job.kill", job_id=job_id)
                else:
                    (workspace / "foreground.exit").touch()
                result = wait_job(client, job_id)
                expected = "killed" if mode == "cancel" else "exited"
                if result.reason["kind"] != expected or not result.cleanup_completed:
                    raise RuntimeError(f"{mode} did not confirm process-tree cleanup: {result.reason}")
            if kernel.WaitForSingleObject(process, 3000) != 0:
                raise RuntimeError("descendant survived cleanup")
        finally:
            kernel.CloseHandle(process)


def workspace_smoke_passed(workspace, exit_code, stdout):
    result = workspace / "result.txt"
    return (exit_code == 0
            and b"windows-mxc-smoke-passed" in stdout.splitlines()
            and result.is_file()
            and result.read_text(encoding="ascii").strip() == "workspace-write")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--profile", default="windows-tool-execution")
    parser.add_argument("--sdk", action="store_true", help="exercise the installed wheel and its bundled runtime")
    args = parser.parse_args()
    if sys.platform != "win32" or platform.machine().lower() not in {"amd64", "x86_64"}:
        parser.exit(2, "UNVERIFIED: requires Windows x64 and a native MXC runtime\n")

    runtime = args.runtime.resolve(strict=True)
    powershell = (
        Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell"
        / "v1.0" / "powershell.exe"
    ).resolve(strict=True)
    shell = [str(powershell), "-NoProfile", "-NonInteractive", "-Command"]
    profile = Path(args.profile)
    selector = str(profile.resolve()) if profile.is_file() else args.profile
    with tempfile.TemporaryDirectory(prefix="hypershell-mxc-") as root:
        workspace = Path(root) / "workspace"
        workspace.mkdir()
        (workspace.parent / "private.txt").write_text("host fixture", encoding="ascii")
        baseline = subprocess.run(shell + [PAYLOAD], cwd=workspace, timeout=30)
        if baseline.returncode != 19:
            parser.exit(2, "UNVERIFIED: host fixture must be readable from the same cwd\n")
        cli = [str(runtime), "run", "--workspace", str(workspace)]
        for mode, profile_args in [("default", []), ("explicit", ["--profile", selector])]:
            (workspace / "result.txt").unlink()
            sandbox = subprocess.run(
                [*cli, *profile_args, "--", *shell, PAYLOAD],
                cwd=workspace, capture_output=True, timeout=150,
            )
            if not workspace_smoke_passed(workspace, sandbox.returncode, sandbox.stdout):
                sys.stderr.buffer.write(sandbox.stderr)
                parser.exit(1, f"FAIL: {mode} CLI profile launch or filesystem enforcement\n")

        missing = str(workspace / "missing.exe")
        failed = subprocess.run(
            [*cli, "--max-output-bytes", "1", "--", missing],
            cwd=workspace, capture_output=True, timeout=30,
        )
        if failed.returncode != 125 or b"CreateProcessW failed" not in failed.stderr or failed.stdout:
            sys.stderr.buffer.write(failed.stderr)
            parser.exit(1, "FAIL: CLI did not report the MXC launch failure\n")
        if args.sdk:
            from hypershell import Executor, HypershellError, Sandbox

            (workspace / "result.txt").unlink()
            with Sandbox(workspace=workspace) as sdk:
                checked = sdk.run([*shell, PAYLOAD])
                if (not workspace_smoke_passed(workspace, checked.exit_code, checked.stdout)
                        or not checked.cleanup_completed):
                    raise RuntimeError(f"default SDK profile failed: {checked.reason}; {checked.stderr!r}")
                for status in (256, -1073741515):
                    exited = sdk.run([*shell, f"exit {status}"])
                    if (exited.exit_code != status
                            or exited.reason != {"kind": "exited", "code": status}):
                        raise RuntimeError(f"SDK changed the Windows exit status: {exited.reason}")
                failed = sdk.run([missing], max_output_bytes=1)
                if (failed.exit_code != 125 or failed.pid is not None or failed.stdout
                        or failed.reason["kind"] != "runtime_error"
                        or "CreateProcessW failed" not in failed.reason["message"]):
                    raise RuntimeError(f"SDK did not report the MXC launch failure: {failed.reason}")

            policy = (Sandbox.from_file(selector, workspace=workspace) if Path(selector).is_file()
                      else Sandbox(profile=selector, workspace=workspace))
            with policy as sdk, socket.socket(socket.AF_INET) as ipv4, socket.socket(socket.AF_INET6) as ipv6:
                for name in (".git", ".agents", ".codex"):
                    directory = workspace / name
                    directory.mkdir()
                    marker = directory / "protected.txt"
                    marker.write_text("host-only write", encoding="ascii")
                    checked = sdk.run([*shell, (
                        "$ErrorActionPreference='Stop'; "
                        f"Get-Content -LiteralPath '{name}/protected.txt'; "
                        f"try {{ Set-Content -LiteralPath '{name}/protected.txt' -Value 'changed'; exit 19 }} "
                        "catch [System.UnauthorizedAccessException] { exit 0 }"
                    )], filesystem={"read_only": []})
                    if (checked.exit_code or checked.stdout.strip() != b"host-only write"
                            or marker.read_text(encoding="ascii") != "host-only write"):
                        raise RuntimeError(f"{name} was not readable and write-protected")
                ipv4.bind(("127.0.0.1", 0))
                ipv6.bind(("::1", 0))
                ipv4.listen()
                ipv6.listen()
                payload = loopback_payload(ipv4.getsockname()[1], ipv6.getsockname()[1])
                baseline = subprocess.run([*shell, payload], capture_output=True, timeout=15)
                if baseline.returncode or baseline.stdout.splitlines() != [b"connected", b"connected"]:
                    parser.exit(2, "UNVERIFIED: IPv4 and IPv6 host controls must connect\n")
                offline = sdk.run([*shell, payload])
                if offline.exit_code or offline.stdout.splitlines() != [b"blocked", b"blocked"]:
                    raise RuntimeError("offline SDK workload did not deny both loopback connections")
                timed = sdk.run([*shell, "Start-Sleep -Seconds 60"], timeout=3)
                if timed.reason["kind"] != "timeout" or not timed.cleanup_completed:
                    raise RuntimeError("SDK timeout did not confirm cleanup")
                data = bytes(range(256)) * 1024
                echoed = sdk.run([*shell, BINARY_PAYLOAD], cwd=workspace, stdin=data)
                if echoed.exit_code or echoed.stdout != data or not echoed.cleanup_completed:
                    raise RuntimeError("SDK binary stdio round-trip failed")
            script = workspace / "executor fixture.py"
            script.write_text("print('executor path')", encoding="utf-8")
            (workspace / "executor_fixture.py").write_text(
                "def double(value):\n    return value * 2\n", encoding="utf-8",
            )
            worker = (Executor.from_file(selector, workspace=workspace) if Path(selector).is_file()
                      else Executor(profile=selector, workspace=workspace))
            with worker as executor:
                for run, expected in [
                    (executor.run(code="print('executor code')"), b"executor code"),
                    (executor.run(path=script), b"executor path"),
                    (executor.call("executor_fixture:double", {"value": 7}), b"14"),
                ]:
                    if run.exit_code or run.stdout.strip() != expected or not run.cleanup_completed:
                        raise RuntimeError(f"Executor failed: {run.reason}; {run.stderr!r}")
                try:
                    executor.run(code="pass", filesystem={"read_only": []})
                except HypershellError as error:
                    if "excludes the Python runtime installation" not in str(error):
                        raise
                else:
                    raise RuntimeError("Executor restored an excluded Python installation grant")
            for mode in ("cancel", "disconnect", "foreground exit"):
                for marker in ("descendant.pid", "foreground.exit"):
                    (workspace / marker).unlink(missing_ok=True)
                verify_tree_cleanup(runtime, workspace, selector, shell, mode)
            print("PASS: SDK IPv4/IPv6 offline, binary stdio and task cleanup")
    print("PASS: workspace write and denial of a host-readable sibling file")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
