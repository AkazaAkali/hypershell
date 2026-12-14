#!/usr/bin/env python3
"""README quick-start smoke test: the first sandboxed command after install.

Exercises the documented first steps per platform:

- Linux: ``hypershell run /bin/echo hello`` and the SDK ``Sandbox`` example.
  Hosts without a delegated cgroup (CI runners) run the same steps with a
  derived profile using external resource management (docs/resources.md);
  the probe result is always reported.
- macOS: the SDK ``Sandbox`` example with the bundled runtime, plus the CLI
  run when a CLI is available.
- Windows: SDK import only; sandboxed execution is the Windows 11 VM
  acceptance gate (tests/windows/README.md), not a runner assertion.

Usage:
    quickstart.py --venv DIR [--cli PATH]
"""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

# python-code with [resources] replaced by the external mode from
# docs/resources.md; external mode refuses resource quotas and the
# required_controls list does not include "resources".
EXTERNAL_RESOURCES = """[resources]
mode = "external"
open_files_max = 256
wall_time = "5m"
stdout_max = "1MiB"
stderr_max = "1MiB"
"""

# uutils coreutils (default on Ubuntu 26.04 images) rejects the runtime's
# fd-verified execution of its multicall utilities ("Security violation:
# Requested utility ... does not match executable name"), so the quick-start
# payloads use /bin/sh builtins instead of coreutils binaries; dash and bash
# do not dispatch on the executed filename.
CLI_PAYLOAD = ["/bin/sh", "-c", "echo hello"]
SDK_PAYLOAD = ["/bin/sh", "-c", "printf ok"]

SDK_EXAMPLE = """
from tempfile import TemporaryDirectory
from hypershell import Sandbox

with TemporaryDirectory() as workspace:
    with {constructor} as sandbox:
        result = sandbox.run({payload}, timeout=2, max_output_bytes=65536)
        assert result.exit_code == 0, result
        assert result.stdout == b"ok", result
        print("SDK sandbox run ok:", result.exit_code, result.stdout)
"""


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, timeout=120, **kwargs)


def venv_python(venv):
    if sys.platform == "win32":
        candidate = Path(venv) / "Scripts" / "python.exe"
    else:
        candidate = Path(venv) / "bin" / "python"
    if not candidate.is_file():
        raise SystemExit(f"quickstart: virtualenv python not found: {candidate}")
    return str(candidate)


def find_cli(explicit):
    if explicit:
        return str(Path(explicit).resolve())
    return shutil.which("hypershell") or shutil.which("hypershell.exe")


def report_probe(cli):
    completed = run([cli, "check", "--probe-only", "--json"])
    if completed.returncode != 0:
        print(completed.stdout.decode(errors="replace"))
        print(completed.stderr.decode(errors="replace"))
        raise SystemExit("quickstart: probe failed")
    details = json.loads(completed.stdout)["probe"]["details"]
    keys = ("namespace_ok", "nnp_ok", "seccomp_ok", "cgroup_writable")
    print("probe:", {key: details.get(key) for key in keys})
    return details


def write_external_profile(destination, source):
    text = source.read_text(encoding="utf-8")
    start = text.index("[resources]")
    end = text.index("[execution]")
    profile = text[:start] + EXTERNAL_RESOURCES + "\n" + text[end:]
    Path(destination).write_text(profile, encoding="utf-8")
    return str(destination)


def cli_echo(cli, profile_args, workspace):
    workspace.mkdir(parents=True, exist_ok=True)
    completed = run([cli, "run", *profile_args, *CLI_PAYLOAD],
                    cwd=workspace)
    output = completed.stdout.decode(errors="replace")
    if completed.returncode != 0 or "hello" not in output:
        print(completed.stdout.decode(errors="replace"))
        print(completed.stderr.decode(errors="replace"))
        raise SystemExit(f"quickstart: CLI run failed with exit code "
                         f"{completed.returncode}")
    print("CLI sandbox run ok:", output.strip())


def sdk_example(python, constructor):
    code = SDK_EXAMPLE.format(constructor=constructor, payload=SDK_PAYLOAD)
    completed = run([python, "-c", code])
    if completed.returncode != 0:
        print(completed.stdout.decode(errors="replace"))
        print(completed.stderr.decode(errors="replace"))
        raise SystemExit("quickstart: SDK example failed")
    print(completed.stdout.decode(errors="replace").strip())


def linux(python, cli, root):
    if cli is None:
        raise SystemExit("quickstart: the Linux leg requires a hypershell CLI")
    details = report_probe(cli)
    if details.get("cgroup_writable") is True:
        profile_args = []
        sdk = 'Sandbox(profile="python-code", workspace=workspace)'
    else:
        print("cgroup delegation unavailable; using external resource mode")
        profile = write_external_profile(root / "ci-external.toml",
                                         Path(__file__).resolve().parents[2]
                                         / "profiles" / "python-code.toml")
        profile_args = ["--profile", profile]
        sdk = f'Sandbox.from_file(r"{profile}", workspace=workspace)'
    cli_echo(cli, profile_args, root / "cli-workspace")
    sdk_example(python, sdk)


def darwin(python, cli, root):
    # The default macOS template leaves allow_child_processes unset, so the
    # runtime cannot confirm descendant cleanup and one-shot runs end at 125
    # (launcher.rs, asserted by tests/macos_plan.rs). Derive the no-fork
    # profile exactly as the README quick start documents: dump the
    # registered template from the wheel's bundled runtime and flip the key.
    runtime = run([python, "-c",
                   "from hypershell.client import bundled_runtime_path; "
                   "print(bundled_runtime_path())"])
    if runtime.returncode != 0:
        print(runtime.stderr.decode(errors="replace"))
        raise SystemExit("quickstart: bundled runtime not importable")
    executable = runtime.stdout.decode().strip()
    dump = run([executable, "profile", "show", "macos-tool-execution"])
    if dump.returncode != 0:
        print(dump.stderr.decode(errors="replace"))
        raise SystemExit("quickstart: profile show macos-tool-execution failed")
    template = dump.stdout.decode("utf-8")
    assert "[execution]" in template, "template changed shape"
    profile = root / "ci-macos.toml"
    profile.write_text(template.replace(
        "[execution]", "[execution]\nallow_child_processes = false"),
        encoding="utf-8")
    assert "allow_child_processes = false" in profile.read_text(encoding="utf-8")
    if cli is not None:
        cli_echo(cli, ["--profile", str(profile)], root / "cli-workspace")
    else:
        print("CLI not on PATH; SDK example only")
    sdk_example(python, f'Sandbox.from_file(r"{profile}", workspace=workspace)')


def win32(python):
    completed = run([python, "-c", "import hypershell; print(hypershell.__version__)"])
    if completed.returncode != 0:
        print(completed.stderr.decode(errors="replace"))
        raise SystemExit("quickstart: SDK import failed")
    print("SDK import ok:", completed.stdout.decode(errors="replace").strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--venv", required=True, help="virtualenv with the SDK installed")
    parser.add_argument("--cli", help="hypershell CLI path (default: PATH lookup)")
    args = parser.parse_args()

    python = venv_python(args.venv)
    cli = find_cli(args.cli)
    with tempfile.TemporaryDirectory(prefix="hypershell-quickstart-") as directory:
        root = Path(directory)
        if sys.platform == "linux":
            linux(python, cli, root)
        elif sys.platform == "darwin":
            darwin(python, cli, root)
        else:
            win32(python)
    print("quickstart: PASS")


if __name__ == "__main__":
    main()
