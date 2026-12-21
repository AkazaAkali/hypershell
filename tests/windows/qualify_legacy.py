"""Require a real non-PSEC Windows guest before counting Legacy acceptance."""

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
from pathlib import Path


def invoke_json(runtime: Path, *args: str, cwd: Path | None = None):
    completed = subprocess.run(
        [str(runtime), *args], cwd=cwd, capture_output=True, timeout=60, check=False,
    )
    if completed.returncode:
        raise RuntimeError(
            f"{runtime.name} {' '.join(args[:2])} returned {completed.returncode}: "
            f"{completed.stderr.decode(errors='replace').strip()}"
        )
    output = json.loads(completed.stdout)
    if not isinstance(output, dict):
        raise ValueError("runtime did not return a JSON object")
    return output


LEGACY_PROFILE = "windows-legacy"


def nested_dict(value: dict, key: str) -> dict:
    child = value.get(key)
    return child if isinstance(child, dict) else {}


def no_psec(report: dict) -> bool:
    details = nested_dict(nested_dict(report, "probe"), "details")
    return report.get("backend") == "windows.mxc" and details.get("psec_api_present") is False


def current_windows_identity() -> dict:
    import winreg

    version = sys.getwindowsversion()
    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                       winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as current:
        values = {name: winreg.QueryValueEx(current, name)[0]
                  for name in ("EditionID", "DisplayVersion", "UBR")}
    if not isinstance(values["UBR"], int) or values["UBR"] < 0:
        raise ValueError("invalid Windows revision")
    return {
        "architecture": platform.machine(),
        "edition": values["EditionID"],
        "display_version": values["DisplayVersion"],
        "full_build": f"{version.build}.{values['UBR']}",
    }


def verified_selection(report: dict) -> bool:
    enforcement = nested_dict(report, "execution_enforcement")
    controls = nested_dict(enforcement, "controls")
    return (
        enforcement.get("backend") == "windows.legacy"
        and report.get("workload_executed") is False
        and report.get("execution_policy_compiled") is True
        and all(controls.get(control) in {"native", "equivalent"}
                for control in (
                    "identity",
                    "windows.legacy.workspace_acl",
                    "windows.legacy.direct_network",
                ))
        and all(controls.get(control) in {"native", "equivalent", "partial"}
                for control in ("filesystem", "network"))
    )


def digest(path: Path) -> bytes:
    result = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            result.update(chunk)
    return result.digest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mxc-baseline", type=Path, required=True,
                        help="original, unmodified HyperShell build")
    parser.add_argument("--runtime", type=Path, required=True,
                        help="candidate containing the explicit windows-legacy profile")
    parser.add_argument("--powershell", type=Path, help="PowerShell executable for the shared suite")
    parser.add_argument("--sdk", action="store_true",
                        help="also require the installed wheel to contain this exact candidate")
    parser.add_argument("--tree-observer-dir", type=Path,
                        help="same fresh observation directory used by the SYSTEM observer")
    args = parser.parse_args()
    if args.tree_observer_dir is not None and not args.sdk:
        parser.error("--tree-observer-dir requires --sdk")
    if sys.platform != "win32" or platform.machine().lower() not in {"amd64", "x86_64"}:
        parser.exit(2, "UNVERIFIED: requires a Windows x64 guest.\n")

    baseline = args.mxc_baseline.resolve(strict=True)
    runtime = args.runtime.resolve(strict=True)
    try:
        identity = current_windows_identity()
        host = invoke_json(baseline, "check", "--probe-only", "--json")
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"UNVERIFIED: cannot establish the baseline MXC capability: {error}\n")
    if not no_psec(host):
        parser.exit(2, f"UNVERIFIED: {identity['edition']} build {identity['full_build']} did not prove PSEC is absent.\n")

    runtime_digest = digest(runtime)
    if args.sdk:
        try:
            from hypershell.client import bundled_runtime_path
            if digest(bundled_runtime_path()) != runtime_digest:
                parser.exit(2, "UNVERIFIED: installed SDK wheel is not using the candidate binary.\n")
        except (ImportError, OSError, RuntimeError) as error:
            parser.exit(2, f"UNVERIFIED: installed SDK runtime cannot be confirmed: {error}\n")

    with tempfile.TemporaryDirectory(prefix="hypershell-legacy-check-") as root:
        workspace = Path(root)
        try:
            selected = invoke_json(runtime, "check", "--json", "--profile", LEGACY_PROFILE,
                                   "--workspace", str(workspace), cwd=workspace)
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            parser.exit(1, f"FAIL: explicit Legacy policy did not prepare safely: {error}\n")
        if not verified_selection(selected):
            parser.exit(1, "FAIL: explicit policy did not prepare with required windows.legacy workspace ACL, identity, and direct network controls.\n")
    print(json.dumps({
        **identity,
        "psec_api_present": False,
        "selected_backend": selected["execution_enforcement"]["backend"],
        "baseline_sha256": digest(baseline).hex(),
        "candidate_sha256": runtime_digest.hex(),
        "sdk_candidate_verified": args.sdk,
    }, sort_keys=True), flush=True)
    command = [sys.executable, str(Path(__file__).with_name("smoke.py")),
               "--runtime", str(runtime), "--profile", LEGACY_PROFILE]
    if args.powershell:
        command += ["--powershell", str(args.powershell)]
    if args.sdk:
        command.append("--sdk")
    if args.tree_observer_dir is not None:
        command += ["--tree-observer-dir", str(args.tree_observer_dir.resolve(strict=True))]
    result = subprocess.run(command, check=False)
    if result.returncode == 0:
        print(f"PASS: native non-PSEC Windows {identity['edition']} build {identity['full_build']}"
              f" (CLI{' and installed SDK' if args.sdk else ' only'}).")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
