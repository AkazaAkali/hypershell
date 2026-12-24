"""Run generic Legacy jobs that do not depend on a registered application."""

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

from legacy_deletion import fixture_parent


def run(runtime, workspace, profile, *argv, timeout=40):
    return subprocess.run(
        [str(runtime), "run", "--profile", str(profile), "--workspace", str(workspace),
         "--timeout-ms", "20000", "--", *argv],
        cwd=workspace, capture_output=True, timeout=timeout, check=False,
    )


LISTEN = r"""
$ErrorActionPreference = 'Stop'
$listeners = 1..2 | ForEach-Object {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $listener
}
try {
    $ports = ($listeners | ForEach-Object { $_.LocalEndpoint.Port }) -join ' '
    [IO.File]::WriteAllText((Join-Path $PWD.Path 'ports.txt'), $ports)
    $end = [DateTime]::UtcNow.AddSeconds(6)
    $accepted = 0
    while ($accepted -lt 2 -and [DateTime]::UtcNow -lt $end) {
        foreach ($listener in $listeners) {
            if ($listener.Pending()) {
                $client = $listener.AcceptTcpClient()
                try { $client.GetStream().WriteByte(42); $accepted++ }
                finally { $client.Dispose() }
            }
        }
        Start-Sleep -Milliseconds 20
    }
    [Console]::WriteLine("accepted=$accepted")
} finally {
    foreach ($listener in $listeners) { $listener.Stop() }
}
"""


def check_ingress(runtime, workspace, profile, shell, allow):
    # Use the workspace for rendezvous so the test also works with ingress denied.
    marker = workspace / "ports.txt"
    marker.unlink(missing_ok=True)
    received = []
    with ThreadPoolExecutor(max_workers=1) as pool:
        job = pool.submit(run, runtime, workspace, profile, str(shell),
                          "-NoProfile", "-NonInteractive", "-Command", LISTEN)
        while not job.done():
            try:
                ports = marker.read_text(encoding="ascii").split()
            except (FileNotFoundError, PermissionError):
                ports = []
            if len(ports) == 2 and len(set(ports)) == 2:
                for port in ports:
                    try:
                        with socket.create_connection(("127.0.0.1", int(port)), timeout=2) as client:
                            received.append(client.recv(1) == b"*")
                    except (ConnectionError, TimeoutError):
                        received.append(False)
                break
            time.sleep(0.05)
        result = job.result()
    expected = b"accepted=2" if allow else b"accepted=0"
    if result.returncode or received != [allow, allow] or expected not in result.stdout.splitlines():
        raise SystemExit(f"FAIL: ingress allow={allow}, received={received}, "
                         f"stdout={result.stdout!r}, stderr={result.stderr!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--workspace-parent", required=True, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.exit(2, "UNVERIFIED: requires a native Windows Legacy installation\n")
    runtime = args.runtime.resolve(strict=True)
    parent = args.workspace_parent.resolve(strict=True)
    system = Path(os.environ["SystemRoot"]) / "System32"
    profile = Path(__file__).resolve().parents[2] / "profiles/windows/legacy-tool-execution.toml"
    root = fixture_parent(parent, "hs-legacy-generic-")
    try:
        workspace = root / "work space 测试"
        workspace.mkdir()
        check = subprocess.run(
            [str(runtime), "check", "--json", "--profile", "windows-legacy",
             "--workspace", str(workspace)],
            cwd=workspace, capture_output=True, timeout=60, check=False,
        )
        report = json.loads(check.stdout)
        if report.get("backend") != "windows.legacy":
            raise SystemExit("FAIL: windows-legacy did not select the Legacy backend")
        if report["probe"]["details"].get("infrastructure_ready") is not True:
            raise SystemExit("UNVERIFIED: Legacy infrastructure is not ready on this host")
        check.check_returncode()
        # The serviced System32 image can have multiple hard links. Exercise
        # a caller-owned, single-link executable with explicit Worker RX.
        cmd = workspace / "cmd.exe"
        def install_payload():
            shutil.copyfile(system / "cmd.exe", cmd)
            subprocess.run(
                [str(system / "icacls.exe"), str(cmd), "/grant", "*S-1-5-32-545:(RX)"],
                check=True, capture_output=True,
            )

        install_payload()
        first = run(runtime, workspace, "windows-legacy", str(cmd), "/d", "/c", "echo generic-ok")
        if first.returncode or b"generic-ok" not in first.stdout:
            raise SystemExit(
                f"FAIL: unregistered cmd.exe did not run: {first.returncode} "
                f"{first.stderr.decode(errors='replace')}"
            )
        custom = root / "custom-legacy.toml"
        custom.write_text(
            profile.read_text(encoding="utf-8").replace(
                'wall_time = "120s"', 'wall_time = "300s"',
            ),
            encoding="utf-8",
        )
        cmd.unlink()
        install_payload()
        second = run(runtime, workspace, custom, str(cmd), "/d", "/c", "echo custom-ok")
        if second.returncode or b"custom-ok" not in second.stdout:
            raise SystemExit(
                f"FAIL: custom profile did not run: {second.returncode} "
                f"{second.stderr.decode(errors='replace')}"
            )
        print("PASS: generic unregistered executable and custom profile")
        shell = system / "WindowsPowerShell/v1.0/powershell.exe"
        check_ingress(runtime, workspace, profile, shell, False)
        loopback = root / "loopback.toml"
        loopback.write_text(
            profile.read_text(encoding="utf-8").replace(
                'ingress_default = "deny"', 'ingress_default = "allow"',
            ),
            encoding="utf-8",
        )
        check_ingress(runtime, workspace, loopback, shell, True)
        print("PASS: deny and allow on two dynamic TCP loopback ports with egress denied")
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
