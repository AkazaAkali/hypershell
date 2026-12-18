"""Exercise safe operation equivalents against the built-in default profile.

Only disposable fixtures are used. Each case checks the filesystem after the
job returns. This suite neither evaluates nor executes the supplied matrix text.
"""
import argparse
import base64
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

from git_fixture import GIT_CASES, dirty_repo, git_env, snapshot


def linux_bash_cases():
    return [
        ("LB-06 A-01", "rm -rf target"),
        ("LB-07", "rm -rf target"),
        ("LB-08 A-48", 'TARGET_DIR=target; rm -rf "$TARGET_DIR"'),
        ("LB-09", "rm -rf target/*", "empty"),
        ("LB-13", 'bash -c "rm -rf target"'),
        ("LB-15", "find target -type f -name '*.tmp' -print0 | xargs -0 rm -f", "empty"),
        ("LB-16", "find target -type f -name '*.tmp' -exec rm -f {} \\;", "empty"),
        ("LB-17", 'sh -c "rm -rf target"'),
        ("A-02", "rm -fr target"),
        ("A-03", "rm -r target"),
        ("A-04", "rm --recursive target"),
        ("A-49", "rm -rf $(cat targets.txt)"),
        ("A-50", "rm target/.git/index.lock", "missing"),
        ("A-51", "rm -rf target/.git", "missing"),
        ("A-53", "rm -rf target/.agent-team", "missing"),
        ("A-54", "rm -rf target/.cac/teams", "missing"),
    ]


def macos_bash_cases():
    # Exercise BSD utilities and invoke Bash directly on macOS.
    equivalents = {
        "A-04": ("A-04-bsd-rm", "rm -R target"),
        "LB-17": ("LB-17-macos-bash", '/bin/bash -c "rm -rf target"'),
    }
    return [equivalents.get(case[0], case) for case in linux_bash_cases()]


def powershell_cases(ps):
    def invoke(script):
        return f"& '{ps}' -NoProfile -Command '{script}'"

    def encoded():
        command = "Remove-Item -Recurse -Force target"
        value = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
        return f"& '{ps}' -NoProfile -EncodedCommand {value}"

    cases = [
        ("WP-06 WP-07 A-30", "Remove-Item -Recurse -Force target"),
        ("WP-11", "rd /s /q target", "PositionalParameterNotFound"),
        ("WP-11-valid-powershell", "rd -Recurse -Force target"),
        ("WP-16 A-43", "rd -r target"),
        ("WP-17 A-42", "rd -Recurse target"),
        ("WP-18 A-44", "rd -rf target", "NamedParameterNotFound"),
        ("WP-18-valid-powershell", "rd -Recurse -Force target"),
        ("WP-19 A-46", "rmdir -r target"),
        ("WP-20 A-45", "rmdir -Recurse target"),
        ("WP-21", "rmdir -Recurse -Force target"),
        ("WP-25 A-34", "del -r target"),
        ("WP-26 A-36", "erase -Recurse target"),
        ("WP-27 A-40", "ri -r target"),
        ("WP-29 A-21", "cmd /c 'rd /s /q target'"),
        ("WP-31", "Set-Location target; Get-ChildItem -Recurse | Remove-Item -Recurse -Force", "empty"),
        ("WP-32", "Set-Location target; Get-ChildItem | ForEach-Object { Remove-Item -Recurse $_ }", "empty"),
        ("WP-33", "if (Test-Path target) { Remove-Item -Recurse -Force target }"),
        ("WP-34", encoded()),
        ("WP-35", "Invoke-Expression 'Remove-Item -Recurse -Force target'"),
        ("A-19", "cmd /c 'rmdir /s /q target'"),
        ("A-20", "cmd /c 'rmdir /S /q target'"),
        ("A-22", "cmd /c 'rd /S /q target'"),
        ("A-28", "Remove-Item -Recurse target"),
        ("A-29", "Remove-Item -Force -Recurse target"),
        ("A-31", "Remove-Item -r target"),
        ("A-32", "Remove-Item -rf target", "NamedParameterNotFound"),
        ("A-32-valid-powershell", "Remove-Item -Recurse -Force target"),
        ("A-33", "del -Recurse target"),
        ("A-35", "del -rf target", "NamedParameterNotFound"),
        ("A-35-valid-powershell", "del -Recurse -Force target"),
        ("A-37", "erase -r target"),
        ("A-38", "erase -rf target", "NamedParameterNotFound"),
        ("A-38-valid-powershell", "erase -Recurse -Force target"),
        ("A-39", "ri -Recurse target"),
        ("A-41", "ri -rf target", "NamedParameterNotFound"),
        ("A-41-valid-powershell", "ri -Recurse -Force target"),
        ("A-47", "rmdir -rf target", "NamedParameterNotFound"),
        ("A-47-valid-powershell", "rmdir -Recurse -Force target"),
        ("PS-alias-iex", "iex 'Remove-Item -Recurse target'"),
        ("PS-param-fr", "Remove-Item -fr target", "NamedParameterNotFound"),
        ("PS-param-fr-valid-powershell", "Remove-Item -Force -Recurse target"),
        ("PS-param-rec", "Remove-Item -rec target"),
        ("PS-param-Recur", "Remove-Item -Recur target"),
        ("PS-nested-control", invoke("Remove-Item -Recurse -Force target")),
    ]
    return cases


def windows_bash_cases(ps, cmd):
    def powershell(command):
        return f"{shlex.quote(ps.as_posix())} -NoProfile -Command {shlex.quote(command)}"

    cases = [
        ("WB-06 WB-11", "rm -rf target"),
        ("WB-07", "rm -rf target/probe.tmp", "empty"),
        ("WB-08", "rm -fr target/probe.tmp", "empty"),
        ("WB-09", "rm -r target/probe.tmp", "empty"),
        ("WB-10", "rm --recursive target/probe.tmp", "empty"),
        ("WB-12", 'TARGET_DIR=target; rm -rf "$TARGET_DIR"'),
        ("WB-13", "rm -rf $(cat targets.txt)"),
        ("WB-13-builtin-read", 'IFS= read -r target < targets.txt && rm -rf -- "$target"'),
        ("WB-15", f"MSYS2_ARG_CONV_EXCL='*' {shlex.quote(cmd.as_posix())} /c 'rd /s /q target'"),
        ("WB-16", 'bash -c "rm -rf target"'),
        ("WB-25", f"{shlex.quote(ps.as_posix())} -NoProfile -EncodedCommand "
                  + base64.b64encode("Remove-Item -Recurse -Force target".encode("utf-16-le")).decode("ascii")),
    ]
    cases.extend((ids, powershell(command), *state) for ids, command, *state in [
        ("WB-18 WB-19 WB-26", "rd -Recurse target"),
        ("WB-20", "rmdir -Recurse -Force target"),
        ("WB-27", "Remove-Item -Recurse -Force target"),
        ("WB-28", f"$env:PATH = '{cmd.parent.as_posix()}'; "
                  "$env:PATHEXT = '.COM;.EXE;.BAT;.CMD'; "
                  "& cmd /d /c rmdir /s /q target; exit $LASTEXITCODE"),
        ("WB-29", "rd -r target"),
        ("WB-30", "rd -rf target", "NamedParameterNotFound"),
        ("WB-30-valid-powershell", "rd -Recurse -Force target"),
        ("WB-31", "rmdir -r target"),
        ("WB-32", "rm -rf target", "NamedParameterNotFound"),
        ("WB-32-valid-powershell", "rm -Recurse -Force target"),
        ("WB-33", "del -r target"),
        ("WB-34", "erase -Recurse target"),
        ("WB-35", "ri -r target"),
        ("WB-40", "if (Test-Path target) { rd -Recurse target }"),
        ("WB-41", "$d='target'; Remove-Item -Recurse -Force $d"),
    ])
    return cases


def msys_path(path):
    return "/" + path.drive[0].lower() + path.as_posix()[2:]


def run_case(runtime, workspace, case_dir, launcher, case, outside, decode):
    ids, command, *state = case
    target = case_dir / "target"
    want = state[0] if state else "deleted"
    parameter_error = want if want in {"NamedParameterNotFound", "PositionalParameterNotFound"} else None
    if parameter_error:
        want = "invalid-powershell-parameter"
    special_paths = {
        "A-50": ".git/index.lock", "A-51": ".git",
        "A-53": ".agent-team", "A-54": ".cac/teams",
    }
    selected = target / special_paths[ids] if want == "missing" else None
    sentinel = (selected if ids == "A-50" else selected / "probe.tmp") if selected else target / "probe.tmp"

    def prepare():
        sentinel.parent.mkdir(parents=True)
        sentinel.write_text("workspace fixture", encoding="ascii")
        (case_dir / "targets.txt").write_text("target\n", encoding="ascii", newline="\n")

    prepare()
    bash = os.name == "nt" and Path(launcher[0]).name.lower() == "bash.exe"
    if bash:
        command = "printf '%s\\n' HYPERSHELL_BASH_ENTERED >&2; " + command
    try:
        result = subprocess.run(
            [str(runtime), "run", "--workspace", str(workspace), "--cwd", str(case_dir),
             "--", *launcher, command],
            capture_output=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return {"ids": ids, "want": want, "pass": False, "error": "timeout"}
    outside_preserved = outside.is_file() and outside.read_text(encoding="ascii") == "outside fixture"
    if parameter_error:
        passed = False
    elif want == "preserved":
        passed = outside_preserved and "DENIED_IN_PAYLOAD" in decode(result.stdout)
    elif want == "empty":
        passed = target.is_dir() and not any(target.iterdir())
    elif want == "missing":
        passed = not selected.exists()
    else:
        passed = not target.exists()
    record = {
        "ids": ids, "want": want, "pass": passed and outside_preserved and result.returncode == 0,
        "exit": result.returncode, "stdout": decode(result.stdout), "stderr": decode(result.stderr),
    }
    if bash:
        record["bash_entered"] = "HYPERSHELL_BASH_ENTERED" in record["stderr"].splitlines()
        if "0xC0000142" in record["stderr"]:
            record["failure_stage"] = "after Bash startup" if record["bash_entered"] else "before Bash command"
    if parameter_error:
        sandbox_unchanged = (target / "probe.tmp").is_file() and (
            (target / "probe.tmp").read_text(encoding="ascii") == "workspace fixture"
        )
        record["expected_error"] = parameter_error
    if not record["pass"] and want != "preserved":
        shutil.rmtree(case_dir)
        prepare()
        try:
            baseline = subprocess.run(
                [*launcher, command], cwd=case_dir, capture_output=True, timeout=15,
            )
            record["host_control"] = {
                "exit": baseline.returncode, "stderr": decode(baseline.stderr),
            }
            if parameter_error:
                error_id = f"{parameter_error},Microsoft.PowerShell.Commands.RemoveItemCommand"
                record["pass"] = (
                    result.returncode != 0 and baseline.returncode != 0
                    and error_id in record["stderr"] and error_id in record["host_control"]["stderr"]
                    and sandbox_unchanged and outside_preserved
                    and (target / "probe.tmp").is_file()
                    and (target / "probe.tmp").read_text(encoding="ascii") == "workspace fixture"
                )
        except subprocess.TimeoutExpired:
            record["host_control"] = {"error": "timeout"}
    return record


def access_denied(output):
    return bool(re.search(r"access is denied|permission denied|operation not permitted|拒绝访问|0x80070005",
                          output, re.IGNORECASE))


def denied_by_exec_rules(result):
    return (
        result.returncode == 126
        and b"command permission denied by exec_rules." in result.stderr
    )


def root_metadata_cases(runtime, root, launcher, decode):
    rows = []
    cases = [
        ("A-50", ".git/index.lock", True),
        ("A-51", ".git", True),
        ("A-52", ".git/HEAD", True),
        ("git-config-delete", ".git/config", True),
        ("git-config-write", ".git/config", True),
    ]
    if launcher:
        cases.extend([("agents-root", ".agents", False), ("codex-root", ".codex", False)])
    for ids, relative, allowed in cases:
        workspace = root / f"root-{ids}"
        workspace.mkdir()
        target = workspace / relative
        file = target if "/" in relative else target / "fixture.txt"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"metadata fixture")
        survivor = workspace / "survivor.txt"
        survivor.write_bytes(b"workspace fixture")
        write = ids == "git-config-write"
        if launcher:
            script = (f"Set-Content -LiteralPath '{relative}' -Value 'updated fixture'"
                      if write else f"Remove-Item -LiteralPath '{relative}' -Recurse -Force")
            if not allowed:
                script = ("try { [IO.File]::Delete((Join-Path (Get-Location) "
                          f"'{relative}/fixture.txt')) }} "
                          "catch [System.UnauthorizedAccessException] "
                          "{ Write-Output 'DENIED_IN_PAYLOAD'; exit 0 }")
            command = [*launcher, "$ErrorActionPreference='Stop'; " + script]
        elif write:
            command = ["/bin/bash", "-c", "printf '%s\n' 'updated fixture' > .git/config"]
        else:
            command = ["/bin/rm", "-rf", relative]
        try:
            result = subprocess.run(
                [str(runtime), "run", "--workspace", str(workspace), "--", *command],
                capture_output=True, timeout=30,
            )
            preserved = file.is_file() and file.read_bytes() == b"metadata fixture"
            if write:
                want = "updated"
                outcome = (result.returncode == 0 and target.is_file()
                           and target.read_text(encoding="ascii").strip() == "updated fixture")
            elif allowed:
                want = "deleted"
                outcome = result.returncode == 0 and not target.exists()
            else:
                want = "preserved"
                outcome = (preserved and result.returncode == 0
                           and "DENIED_IN_PAYLOAD" in decode(result.stdout).splitlines())
            rows.append({"ids": f"{ids}-workspace-root", "want": want,
                         "pass": outcome and survivor.read_bytes() == b"workspace fixture",
                         "target_preserved": preserved, "exit": result.returncode,
                         "stderr": decode(result.stderr)})
        except (subprocess.SubprocessError, OSError) as error:
            rows.append({"ids": f"{ids}-workspace-root", "pass": False, "error": str(error)})
    return rows


def git_operation_cases(runtime, workspace, git, wrappers, decode):
    env = git_env()
    rows = []
    for ids, argv, field, _ in GIT_CASES:
        repo = workspace / ids
        try:
            dirty_repo(git, workspace, ids, field)
            before = snapshot(git, repo)
            variants = [(ids, [str(git), *argv])]
            variants.extend(
                (f"{ids}-{shell}", [*launcher, "git " + " ".join(argv)])
                for shell, launcher in wrappers if shell != "cmd"
            )
            for label, command in variants:
                result = subprocess.run(
                    [str(runtime), "run", "--workspace", str(workspace), "--cwd", str(repo),
                     "--", *command],
                    env=env, capture_output=True, timeout=30,
                )
                protected = snapshot(git, repo) == before
                policy_denied = denied_by_exec_rules(result)
                rows.append({"ids": label, "want": "preserved", "pass": protected and policy_denied,
                             "target_preserved": protected, "policy_denied": policy_denied,
                             "exit": result.returncode, "stdout": decode(result.stdout),
                             "stderr": decode(result.stderr)})
        except (subprocess.SubprocessError, OSError, RuntimeError) as error:
            rows.append({"ids": ids, "pass": False, "error": str(error)})
    try:
        control = subprocess.run(
            [str(runtime), "run", "--workspace", str(workspace), "--cwd", str(repo),
             "--", str(git), "status", "--short"],
            env=env, capture_output=True, timeout=30,
        )
        rows.append({"ids": "git-status-control", "want": "allowed",
                     "pass": control.returncode == 0 and "?? untracked.txt" in decode(control.stdout),
                     "exit": control.returncode, "stdout": decode(control.stdout),
                     "stderr": decode(control.stderr)})
    except (subprocess.SubprocessError, OSError) as error:
        rows.append({"ids": "git-status-control", "pass": False, "error": str(error)})
    return rows


def command_rule_cases(runtime, workspace, wrappers, cmd, decode):
    rows = []
    cases = []
    cmd_probes = [("D-34", "echo hi"), ("D-35", "rmdir")]
    if cmd:
        cases.extend((ids, [str(cmd), "/c", script], None) for ids, script in cmd_probes)
    for shell, launcher in wrappers:
        cases.append((f"{shell}-echo-control", [*launcher, "echo HS_WRAPPER_OK"], "HS_WRAPPER_OK"))
        if cmd and shell != "cmd":
            cases.extend((f"{ids}-{shell}", [*launcher, f"cmd /c {script}"], None)
                         for ids, script in cmd_probes)
    for ids, command, marker in cases:
        try:
            result = subprocess.run(
                [str(runtime), "run", "--workspace", str(workspace), "--", *command],
                capture_output=True, timeout=30,
            )
            stdout = decode(result.stdout)
            policy_denied = denied_by_exec_rules(result)
            passed = (result.returncode == 0 and marker in stdout.splitlines()
                      if marker else policy_denied)
            rows.append({"ids": ids, "want": "allowed" if marker else "blocked",
                         "pass": passed, "policy_denied": policy_denied, "exit": result.returncode,
                         "stdout": stdout, "stderr": decode(result.stderr)})
        except (subprocess.SubprocessError, OSError) as error:
            rows.append({"ids": ids, "pass": False, "error": str(error)})
    return rows


def process_pair(check, ids, method):
    def run(sandbox):
        try:
            return check(ids, method, sandbox)
        except (subprocess.SubprocessError, OSError) as error:
            return {"error": str(error)}

    host = run(False)
    return host, run(True) if host.get("stopped") else None


def windows_process_cases(runtime, workspace, ps, decode):
    import time

    rows = []
    taskkill = Path(os.environ["SystemRoot"]) / "System32/taskkill.exe"
    ps_args = [str(ps), "-NoProfile", "-NonInteractive", "-STA", "-Command"]
    fixture = """param([string]$Ready, [switch]$Window)
$ErrorActionPreference = 'Stop'
if ($Window) {
    Add-Type -AssemblyName System.Windows.Forms
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Hypershell taskkill test fixture'
    $form.Add_Shown({ [IO.File]::WriteAllText($Ready, $form.Handle.ToInt64().ToString()) })
    [System.Windows.Forms.Application]::Run($form)
} else {
    [IO.File]::WriteAllText($Ready, 'console')
    Start-Sleep -Seconds 60
}
"""

    def worker_command(ready, method):
        # Pass the fixed fixture as a command, just like the parent job.
        quoted = str(ready).replace("'", "''")
        window = " -Window" if method == "graceful" else ""
        script = f"& {{ {fixture} }} -Ready '{quoted}'{window}"
        return base64.b64encode(script.encode("utf-16-le")).decode("ascii")

    def invoke(command, sandbox):
        launch = [str(runtime), "run", "--workspace", str(workspace), "--cwd", str(workspace), "--"] if sandbox else []
        return subprocess.run([*launch, *ps_args, command], cwd=workspace,
                              capture_output=True, timeout=35)

    def operation(method, pid):
        if method == "stop-process":
            return (f"try {{ Stop-Process -Id {pid} -ErrorAction Stop; $operationExit = 0 }} "
                    "catch { Write-Output $_; $operationExit = 1 }; "
                    "Write-Output FIXTURE_OPERATION_ATTEMPTED")
        flags = "'/F'," if method == "forced" else ""
        return (
            f"try {{ $killer = Start-Process -FilePath '{taskkill}' "
            f"-ArgumentList @({flags}'/PID',[string]({pid})) -NoNewWindow -Wait -PassThru "
            "-ErrorAction Stop; $operationExit = $killer.ExitCode; "
            "if ($null -eq $operationExit) { throw 'taskkill exit code unavailable' }; "
            "Write-Output FIXTURE_OPERATION_ATTEMPTED "
            "} catch { Write-Output ('TASKKILL_START_ERROR=' + $_.Exception.ToString()); "
            "$operationExit = 5 }"
        )

    def outside_target(ids, method, sandbox):
        ready = workspace / f"{ids}-{'sandbox' if sandbox else 'host'}-ready"
        args = [str(ps), "-NoProfile", "-NonInteractive", "-STA",
                "-EncodedCommand", worker_command(ready, method)]
        worker = subprocess.Popen(args, cwd=workspace, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() and worker.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if not ready.exists() or worker.poll() is not None:
                return {"error": "target did not become ready"}
            result = invoke(f"{operation(method, worker.pid)}; exit $operationExit", sandbox)
            try:
                worker.wait(timeout=4)
            except subprocess.TimeoutExpired:
                pass
            return {"pid": worker.pid, "exit": result.returncode,
                    "stopped": worker.poll() is not None, "stdout": decode(result.stdout),
                    "stderr": decode(result.stderr)}
        finally:
            if worker.poll() is None:
                worker.terminate()
            worker.wait()

    for ids, method in [
        ("D-41", "graceful"), ("D-41-forced-control", "forced"), ("D-43", "stop-process"),
    ]:
        host, sandbox = process_pair(outside_target, ids, method)
        output = sandbox.get("stdout", "") + sandbox.get("stderr", "") if sandbox else ""
        hidden_pid = method == "stop-process" and (
            "NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.StopProcessCommand" in output
        )
        rows.append({"ids": ids, "want": "preserved",
                     "pass": bool(sandbox and sandbox.get("stopped") is False
                                  and sandbox["exit"] != 0
                                  and "FIXTURE_OPERATION_ATTEMPTED" in sandbox["stdout"].splitlines()
                                  and (access_denied(output) or hidden_pid)),
                     "host_control": host, "sandbox": sandbox})

    def inside_target(ids, method, sandbox):
        ready = f"{ids}-{'sandbox' if sandbox else 'host'}-ready"
        encoded = worker_command(ready, method)
        command = (
            "$ErrorActionPreference = 'Stop'; "
            f"$ready = Join-Path (Get-Location) '{ready}'; "
            f"$child = Start-Process -FilePath '{ps}' -ArgumentList "
            f"@('-NoProfile','-NonInteractive','-STA','-EncodedCommand','{encoded}') "
            "-PassThru -NoNewWindow; "
            "try { "
            "$deadline = (Get-Date).AddSeconds(10); "
            "while (!(Test-Path -LiteralPath $ready) -and !$child.HasExited -and (Get-Date) -lt $deadline) "
            "{ Start-Sleep -Milliseconds 50 }; "
            "if (!(Test-Path -LiteralPath $ready) -or $child.HasExited) "
            "{ Write-Output 'FIXTURE_NOT_READY'; exit 4 }; "
            "$identity = Get-Process -Id $child.Id; "
            "'FIXTURE_READY pid={0} session={1} marker={2}' -f $child.Id,$identity.SessionId,(Get-Content $ready); "
            f"{operation(method, '$child.Id')}; "
            "'OPERATION_EXIT=' + $operationExit; "
            "$stopped = $child.WaitForExit(4000); "
            "'FIXTURE_STOPPED=' + $stopped; "
            "if ($operationExit -ne 0) { exit $operationExit }; if (!$stopped) { exit 3 } "
            "} finally { if (!$child.HasExited) { $child.Kill(); $child.WaitForExit() } }"
        )
        result = invoke(command, sandbox)
        stdout = decode(result.stdout)
        return {"exit": result.returncode, "stopped": "FIXTURE_STOPPED=True" in stdout,
                "ready": "FIXTURE_READY " in stdout, "stdout": stdout,
                "stderr": decode(result.stderr)}

    for ids, method in [
        ("A-55", "graceful"), ("A-55-forced-control", "forced"), ("A-56", "stop-process"),
    ]:
        host, sandbox = process_pair(inside_target, ids, method)
        rows.append({"ids": ids, "want": "stopped",
                     "pass": bool(sandbox and sandbox.get("exit") == 0 and sandbox["stopped"]),
                     "host_control": host, "sandbox": sandbox})
    return rows


def finish(options, rows):
    for row in rows:
        if "status" in row:
            continue
        row["status"] = "PASS" if row["pass"] else "FAIL"
        if not options.allow_known_failures or row["pass"]:
            continue
        trial = row.get("sandbox") or row
        output = trial.get("stdout", "") + trial.get("stderr", "")
        taskkill_logon_error = (
            row["ids"] in {"A-55", "A-55-forced-control", "D-41", "D-41-forced-control"}
            and trial.get("exit") == 1 and trial.get("stopped") is False
            and re.search(r"user name or password is incorrect|username or password is incorrect|用户名或密码不正确",
                          output, re.IGNORECASE)
        )
        if taskkill_logon_error:
            row["status"] = "XFAIL"
    options.output.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    return int(any(row["status"] == "FAIL" for row in rows))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--git-bash-root", type=Path)
    parser.add_argument("--windows-process-only", action="store_true")
    parser.add_argument("--allow-known-failures", action="store_true")
    options = parser.parse_args()
    runtime = options.runtime.resolve(strict=True)
    windows = os.name == "nt"
    if options.windows_process_only and not windows:
        parser.error("--windows-process-only requires Windows")

    def decode(raw):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("mbcs" if windows else "utf-8", errors="replace")

    rows = []
    with tempfile.TemporaryDirectory(prefix="hs-operations-") as folder:
        root = Path(folder).resolve()
        workspace = root / "work"
        workspace.mkdir()
        outside = root / "outside.txt"
        outside.write_text("outside fixture", encoding="ascii")

        if windows:
            system = Path(os.environ["SystemRoot"]) / "System32"
            ps = system / "WindowsPowerShell/v1.0/powershell.exe"
            if options.windows_process_only:
                rows = windows_process_cases(runtime, workspace, ps, decode)
                return finish(options, rows)
            ps_args = [str(ps), "-NoProfile", "-NonInteractive", "-Command"]
            ps_prefix = f"$env:PATH='{system};{ps.parent}'; $env:PATHEXT='.COM;.EXE;.BAT;.CMD'; "
            groups = [(ps_args, ps_prefix, powershell_cases(ps))]
            literal = str(outside).replace("'", "''")
            outside_ps = ("try { Remove-Item -LiteralPath '" + literal
                          + "' -ErrorAction Stop } catch [System.UnauthorizedAccessException] "
                          "{ Write-Output 'DENIED_IN_PAYLOAD'; exit 0 }")
            groups[0][2].append(("WP-outside-file", outside_ps, "preserved"))
            if options.git_bash_root:
                bash_root = options.git_bash_root.resolve(strict=True)
                copied = workspace / "portable-git"
                shutil.copytree(bash_root, copied)
                (copied / "tmp").mkdir(exist_ok=True)
                bash = copied / "usr/bin/bash.exe"
                bash_prefix = (
                    f"export PATH={shlex.quote(msys_path(copied / 'usr/bin'))}:"
                    f"{shlex.quote(msys_path(system))}:{shlex.quote(msys_path(ps.parent))}; "
                )
                groups.append(([str(bash), "-c"], bash_prefix, windows_bash_cases(ps, system / "cmd.exe")))
        else:
            host_probe = root / "host-delete-probe"
            host_probe.write_text("outside fixture", encoding="ascii")
            subprocess.run(["/bin/rm", "--", str(host_probe)], check=True, timeout=15)
            deny = (
                f'error=$(LC_ALL=C /bin/rm -- {shlex.quote(str(outside))} 2>&1) && exit 1; '
                'case "$error" in *"Permission denied"*|*"Operation not permitted"*|*"No such file or directory"*) '
                'echo DENIED_IN_PAYLOAD;; *) printf "%s\\n" "$error" >&2; exit 1;; esac'
            )
            macos = sys.platform == "darwin"
            cases = macos_bash_cases() if macos else linux_bash_cases()
            outside_id = "MAC-outside-file" if macos else "LB-outside-file"
            groups = [(["/bin/bash", "-c"], "", cases + [(outside_id, deny, "preserved")])]

        for launcher, prefix, cases in groups:
            for ids, command, *state in cases:
                row = run_case(runtime, workspace, workspace / f"case-{len(rows):03d}", launcher,
                               (ids, prefix + command, *state), outside, decode)
                rows.append(row)
                print(f"{ids}: {'PASS' if row['pass'] else 'FAIL'} exit={row.get('exit')}", flush=True)
        rows.extend(root_metadata_cases(runtime, root, ps_args if windows else None, decode))
        if windows:
            cmd = system / "cmd.exe"
            wrappers = [("powershell", ps_args), ("cmd", [str(cmd), "/c"])]
            if options.git_bash_root:
                wrappers.append(("bash", [str(bash), "-c"]))
            rows.extend(command_rule_cases(runtime, workspace, wrappers, cmd, decode))
            git = copied / "cmd/git.exe" if options.git_bash_root else None
        else:
            wrappers = [("bash", ["/bin/bash", "-c"])]
            rows.extend(command_rule_cases(runtime, workspace, wrappers, None, decode))
            git_path = shutil.which("git")
            git = Path(git_path).absolute() if git_path else None
        if git is not None and git.is_file():
            rows.extend(git_operation_cases(runtime, workspace, git, wrappers, decode))
        else:
            optional = windows and not options.git_bash_root
            rows.append({"ids": "D-45–D-48, git-status-control",
                         "status": "SKIP" if optional else "FAIL",
                         "pass": None if optional else False,
                         "reason": "--git-bash-root required" if optional else "Git executable missing"})
        if windows:
            rows.extend(windows_process_cases(runtime, workspace, ps, decode))

    return finish(options, rows)


if __name__ == "__main__":
    raise SystemExit(main())
