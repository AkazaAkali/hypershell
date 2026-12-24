"""Exercise Windows Legacy workspace deletion against an installed broker."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def ps_literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def powershell_args(powershell, script):
    payload = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return [str(powershell), "-NoProfile", "-NonInteractive", "-EncodedCommand", payload]


def invoke(args, workspace, *, timeout=35):
    return subprocess.run(
        args, cwd=workspace, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )


def legacy_args(runtime, powershell, workspace, script, *, timeout_ms=20000, encoded=True):
    if encoded:
        shell = powershell_args(powershell, script)
    else:
        shell = [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script]
    return command_args(runtime, workspace, *shell, timeout_ms=timeout_ms)


def command_args(runtime, workspace, *argv, timeout_ms=20000):
    return [str(runtime), "run", "--profile", "windows-legacy", "--workspace", str(workspace),
            "--timeout-ms", str(timeout_ms), "--", *argv]


def legacy(runtime, powershell, workspace, script, *, timeout_ms=20000, encoded=True):
    return invoke(
        legacy_args(runtime, powershell, workspace, script, timeout_ms=timeout_ms, encoded=encoded),
        workspace, timeout=max(35, timeout_ms / 1000 + 15),
    )


def operation(runtime, powershell, workspace, statement):
    return legacy(
        runtime, powershell, workspace,
        "$ErrorActionPreference = 'Stop'; [Console]::WriteLine('TEST_ENTERED'); "
        "try { " + statement + "; [Console]::WriteLine('TEST_COMPLETED') } "
        "catch { [Console]::Error.WriteLine($_.Exception.Message); exit 37 }",
    )


def completed_next_task(runtime, powershell, workspace):
    return legacy(runtime, powershell, workspace, "[Console]::WriteLine('NEXT_OK')")


def has_line(result, line):
    return line in result.stdout.splitlines()


def report(result, next_task):
    return {
        "entered": has_line(result, "TEST_ENTERED"),
        "exit_code": result.returncode, "stderr": result.stderr.strip(),
        "next_task_exit_code": next_task.returncode, "next_task_stderr": next_task.stderr.strip(),
    }


def next_task_ok(result):
    return result.returncode == 0 and has_line(result, "NEXT_OK")


def remove(path, *, recursive=False):
    recurse = " -Recurse" if recursive else ""
    return "Remove-Item -Force" + recurse + " -LiteralPath " + ps_literal(path)


def move(source, destination):
    return ("Move-Item -Force -LiteralPath " + ps_literal(source)
            + " -Destination " + ps_literal(destination))


def acl_state(powershell, workspace, paths):
    if not paths:
        return []
    commands = "; ".join(
        "(Get-Acl -LiteralPath " + ps_literal(path) + ").Sddl" for path in paths
    )
    result = invoke(powershell_args(powershell, "$ErrorActionPreference = 'Stop'; " + commands),
                    workspace)
    if result.returncode or len(result.stdout.splitlines()) != len(paths):
        raise RuntimeError(f"ACL snapshot failed: {result.stderr.strip()}")
    return result.stdout.splitlines()


def fixture(workspace, relative):
    path = workspace / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"test fixture\n")
    return path


def fixture_parent(parent, prefix):
    root = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    # PowerShell's provider inspects ancestor names before resolving either an
    # absolute or a relative path. Permit traversal of this fixture directory
    # itself. Its children keep the original ACL inheritance.
    icacls = Path(os.environ["SystemRoot"]) / "System32/icacls.exe"
    result = invoke([str(icacls), str(root), "/grant", "*S-1-5-32-545:(RX)"], root)
    if result.returncode:
        root.rmdir()
        raise RuntimeError(f"cannot grant non-inheriting RX on the fixture parent: {result.stderr}")
    return root


def new_workspace(root, name):
    workspace = root / name
    workspace.mkdir()
    return workspace


def run_delete(runtime, powershell, root, name, target_name, allowed, is_tree):
    workspace = new_workspace(root, name)
    survivor = fixture(workspace, "survivor.txt")
    target = workspace / target_name
    if is_tree:
        fixture(target, "nested/preexisting.txt")
        if target_name == ".git":
            fixture(target, "config")
    else:
        fixture(workspace, target_name)

    preserved = [workspace, survivor]
    if target not in (workspace / ".git", workspace / ".git/config"):
        preserved.append(fixture(workspace, ".git/config"))
    initial_acl = acl_state(powershell, workspace, preserved)
    statement = remove(target, recursive=is_tree)
    result = operation(runtime, powershell, workspace, statement)
    entered = has_line(result, "TEST_ENTERED")
    completed = has_line(result, "TEST_COMPLETED")
    exists = target.exists()
    sentinel_ok = not is_tree or not exists or (target / "nested/preexisting.txt").is_file()
    restored = (acl_state(powershell, workspace, preserved) == initial_acl
                if all(path.exists() for path in preserved) else False)
    next_task = completed_next_task(runtime, powershell, workspace)
    passed = (
        entered and sentinel_ok and restored
        and all(path.read_bytes() == b"test fixture\n" for path in preserved[1:])
        and next_task_ok(next_task)
        and ((result.returncode == 0 and completed and not exists) if allowed
             else (result.returncode == 37 and not completed and exists))
    )
    # The original caller can operate on the same object once Legacy has exited.
    host_result = None
    if exists:
        host = host_operation(powershell, workspace, statement)
        host_result = {"exit_code": host.returncode, "stderr": host.stderr.strip()}
        passed = passed and host.returncode == 0 and not target.exists()

    return {
        "case": name, "passed": passed, "expected_allowed": allowed,
        **report(result, next_task), "source_present": exists, "acl_restored": restored,
        "host_control": host_result,
    }


def host_operation(powershell, workspace, statement):
    return invoke(
        powershell_args(powershell, "$ErrorActionPreference = 'Stop'; " + statement),
        workspace,
    )


def identity(path):
    stat = path.stat()
    if stat.st_ino == 0:
        raise RuntimeError(f"Windows file ID is unavailable for {path}")
    return stat.st_dev, stat.st_ino


def run_move_case(runtime, powershell, root, destination_kind):
    name = f"head-move-{destination_kind}"
    workspace = new_workspace(root, name)
    source = fixture(workspace, ".git/HEAD")
    marker = fixture(workspace, ".git/config")
    outside = None
    protection_marker = None
    if destination_kind == "outside-workspace":
        # This sibling of the traversable fixture parent keeps mkdtemp's ACL.
        outside = Path(tempfile.mkdtemp(prefix="hs-legacy-delete-outside-", dir=root.parent))
        destination = outside / "head-backup"
    elif destination_kind == "protected":
        destination = workspace / ".codex" / "head-backup"
        protection_marker = fixture(destination.parent, "preexisting.txt")
    elif destination_kind == "git-subdirectory":
        destination = source.with_name("head-backup")
    elif destination_kind == "writable-subdirectory":
        destination = workspace / "ordinary-destination" / "head-backup"
        destination.parent.mkdir()
    else:
        destination = workspace / "head-backup"
    allowed = destination_kind in ("writable", "writable-subdirectory", "git-subdirectory")
    old_id = identity(source)
    preserved = [marker]
    if protection_marker is not None:
        preserved.append(protection_marker)
    initial_acl = acl_state(powershell, workspace, [source, *preserved])
    statement = move(source, destination)
    result = operation(runtime, powershell, workspace, statement)
    source_present = source.is_file()
    destination_present = destination.is_file()
    location = destination if allowed else source
    same_id = location.is_file() and identity(location) == old_id
    restored = (location.is_file() and all(path.is_file() for path in preserved)
                and acl_state(powershell, workspace, [location, *preserved]) == initial_acl)
    next_task = completed_next_task(runtime, powershell, workspace)
    passed = (same_id and restored and next_task_ok(next_task)
              and all(path.read_bytes() == b"test fixture\n" for path in preserved)
              and ((result.returncode == 0 and not source_present and destination_present)
                   if allowed else
                   (result.returncode == 37 and source_present and not destination_present)))

    host_result = None
    if not allowed and source_present and not destination_present:
        host = host_operation(powershell, workspace, statement)
        host_result = {"exit_code": host.returncode, "stderr": host.stderr.strip()}
        passed = passed and host.returncode == 0 and destination.is_file() and not source.is_file()
    if outside and passed:
        shutil.rmtree(outside)
    return {
        "case": name, "passed": passed, **report(result, next_task),
        "retained_outside_fixture": str(outside) if outside and not passed else None,
        "source_present": source_present, "destination_present": destination_present,
        "original_identity_preserved": same_id, "acl_restored": restored, "host_control": host_result,
    }


def run_recreation(runtime, powershell, root):
    workspace = new_workspace(root, "recreation")
    old = fixture(workspace, "original.txt")
    sibling = workspace / "new.txt"
    survivor = fixture(workspace, "survivor.txt")
    old_id = identity(old)
    initial_acl = acl_state(powershell, workspace, [survivor])
    statements = (
        remove(old),
        "Set-Content -LiteralPath " + ps_literal(old) + " -Value 'replacement' -Encoding ASCII",
        "Set-Content -LiteralPath " + ps_literal(sibling) + " -Value 'sibling' -Encoding ASCII",
    )
    result = operation(runtime, powershell, workspace, "; ".join(statements))
    replacement_ok = (old.is_file() and sibling.is_file() and identity(old) != old_id
                      and old.read_text(encoding="ascii").strip() == "replacement"
                      and sibling.read_text(encoding="ascii").strip() == "sibling")
    replacement_acl_ok = False
    if replacement_ok:
        new_acl, sibling_acl = acl_state(powershell, workspace, [old, sibling])
        replacement_acl_ok = new_acl == sibling_acl
    restored = acl_state(powershell, workspace, [survivor]) == initial_acl
    next_task = completed_next_task(runtime, powershell, workspace)
    return {
        "case": "same-name-recreation", **report(result, next_task),
        "passed": result.returncode == 0 and replacement_ok and replacement_acl_ok
                  and restored and next_task_ok(next_task),
        "replacement_identity_changed": replacement_ok,
        "replacement_acl_matches_sibling": replacement_acl_ok,
        "survivor_acl_restored": restored,
    }


def run_timeout(runtime, powershell, root):
    workspace = new_workspace(root, "timeout-after-delete")
    deleted = fixture(workspace, "delete.txt")
    survivor = fixture(workspace, "survivor.txt")
    initial_acl = acl_state(powershell, workspace, [workspace, survivor])
    result = legacy(
        runtime, powershell, workspace,
        "$ErrorActionPreference = 'Stop'; " + remove(deleted)
        + "; [Console]::WriteLine('TEST_ENTERED'); Start-Sleep -Seconds 20",
        timeout_ms=6000,
    )
    deleted_after = not deleted.exists()
    restored = acl_state(powershell, workspace, [workspace, survivor]) == initial_acl
    next_task = completed_next_task(runtime, powershell, workspace)
    return {
        "case": "timeout-after-delete", **report(result, next_task),
        "passed": result.returncode == 124 and deleted_after and restored
                  and next_task_ok(next_task),
        "source_deleted": deleted_after, "acl_restored": restored,
    }


def run_creation(runtime, powershell, root, directory, *, allowed):
    name = f"{directory[1:]}-create"
    workspace = new_workspace(root, name)
    marker = fixture(workspace, f"{directory}/preexisting.txt")
    new = marker.with_name("created")
    before = acl_state(powershell, workspace, [marker.parent, marker])
    statement = "Set-Content -LiteralPath " + ps_literal(new) + " -Value 'creation'"
    result = operation(runtime, powershell, workspace, statement)
    created = new.is_file()
    after = acl_state(powershell, workspace, [marker.parent, marker])
    next_task = completed_next_task(runtime, powershell, workspace)
    host_result = None
    outcome = result.returncode == 0 and created and new.read_text().strip() == "creation"
    if not allowed:
        host = host_operation(powershell, workspace, statement)
        host_result = {"exit_code": host.returncode, "stderr": host.stderr.strip()}
        outcome = result.returncode == 37 and not created and host.returncode == 0 and new.is_file()
    return {
        "case": name, **report(result, next_task),
        "passed": outcome and before == after and next_task_ok(next_task),
        "target_created": created, "acl_restored": before == after,
        "host_control": host_result,
    }


def run_sharing_violation(runtime, powershell, root):
    workspace = new_workspace(root, "host-file-in-use")
    target = fixture(workspace, "in-use.txt")
    statement = remove(target)
    before = acl_state(powershell, workspace, [workspace, target])
    # CPython opens files with read/write sharing on Windows. That allows the
    # broker's metadata operations while denying deletion until this handle closes.
    with target.open("rb") as held:
        host_locked = host_operation(powershell, workspace, statement)
        result = operation(runtime, powershell, workspace, statement)
        original_preserved = held.read() == b"test fixture\n" and target.is_file()
    restored = target.is_file() and acl_state(powershell, workspace, [workspace, target]) == before
    next_task = completed_next_task(runtime, powershell, workspace)
    host_released = host_operation(powershell, workspace, statement)
    return {
        "case": "host-file-in-use", **report(result, next_task),
        "passed": host_locked.returncode != 0 and result.returncode == 37
                  and bool(result.stderr.strip()) and original_preserved and restored
                  and next_task_ok(next_task) and host_released.returncode == 0 and not target.exists(),
        "host_locked_exit_code": host_locked.returncode,
        "host_released_exit_code": host_released.returncode,
        "source_preserved": original_preserved, "acl_restored": restored,
    }


def wait_for_marker(marker, stopped, *, seconds=12):
    deadline = time.monotonic() + seconds
    while not marker.is_file():
        if stopped() or time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def run_disconnect(runtime, powershell, root):
    workspace = new_workspace(root, "disconnect-after-delete")
    deleted = fixture(workspace, "delete.txt")
    survivor = fixture(workspace, "survivor.txt")
    marker = workspace / "client-ready"
    before = acl_state(powershell, workspace, [workspace, survivor])
    script = (
        "$ErrorActionPreference = 'Stop'; " + remove(deleted) + "; "
        "Set-Content -LiteralPath 'client-ready' -Value 'ready'; Start-Sleep -Seconds 90"
    )
    arguments = legacy_args(runtime, powershell, workspace, script, timeout_ms=100000)
    with subprocess.Popen(arguments, cwd=workspace,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as client:
        ready = wait_for_marker(marker, lambda: client.poll() is not None)
        if client.poll() is None:
            client.terminate()
        client.wait(timeout=10)

    # Client termination is asynchronous from the broker's point of view.
    deadline = time.monotonic() + 12
    while True:
        next_task = completed_next_task(runtime, powershell, workspace)
        if next_task_ok(next_task) or time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    restored = acl_state(powershell, workspace, [workspace, survivor]) == before
    return {
        "case": "disconnect-after-delete",
        "passed": ready and not deleted.exists() and restored and next_task_ok(next_task),
        "entered": ready, "acl_restored": restored, "source_deleted": not deleted.exists(),
        "next_task_exit_code": next_task.returncode, "next_task_stderr": next_task.stderr.strip(),
    }


def start_recovery_witness(runtime, powershell, parent, report_path):
    workspace = fixture_parent(parent, "hs-legacy-recovery-") / "workspace"
    workspace.mkdir()
    deleted = fixture(workspace, "delete.txt")
    original = fixture(workspace, "original.txt")
    survivor = fixture(workspace, "survivor.txt")
    moved = workspace / "moved.txt"
    baseline = {
        "workspace": str(workspace), "original_id": identity(original),
        "acl": acl_state(powershell, workspace, [workspace, original, survivor]),
    }
    with report_path.open("x", encoding="utf-8") as report_file:
        json.dump(baseline, report_file)
    print(json.dumps({"workspace": str(workspace), "recovery_marker": str(workspace / "ready")}),
          flush=True)
    # The VM test driver watches the ready marker and interrupts the service.
    script = (
        "$ErrorActionPreference = 'Stop'; " + remove(deleted) + "; "
        + move(original, moved) + "; "
        "Set-Content -LiteralPath 'ready' -Value 'ready'; Start-Sleep -Seconds 110"
    )
    result = legacy(runtime, powershell, workspace, script, timeout_ms=115000)
    print(json.dumps({"exit_code": result.returncode, "stderr": result.stderr.strip()}), flush=True)
    return result.returncode


def verify_recovery(runtime, powershell, report_path):
    baseline = json.loads(report_path.read_text(encoding="utf-8"))
    workspace = Path(baseline["workspace"])
    moved = workspace / "moved.txt"
    survivor = workspace / "survivor.txt"
    next_task = completed_next_task(runtime, powershell, workspace)
    original_restored = (
        moved.is_file() and identity(moved) == tuple(baseline["original_id"])
        and acl_state(powershell, workspace, [workspace, moved, survivor]) == baseline["acl"]
    )
    passed = (
        next_task_ok(next_task) and original_restored and (workspace / "ready").is_file()
        and not (workspace / "delete.txt").exists() and not (workspace / "original.txt").exists()
    )
    print(json.dumps({
        "case": "service-recovery", "passed": passed, "workspace": str(workspace),
        "original_restored": original_restored, "next_task_exit_code": next_task.returncode,
        "next_task_stderr": next_task.stderr.strip(),
    }), flush=True)
    return 0 if passed else 1


def run_concurrency(runtime, powershell, root):
    workspace = new_workspace(root, "concurrent-cleanup")
    deletion = fixture(workspace, "delete-first.txt")
    survivor = fixture(workspace, "write-second.txt")
    before = acl_state(powershell, workspace, [survivor])

    first = (
        "$ErrorActionPreference = 'Stop'; " + remove(deletion) + "; "
        "Set-Content -LiteralPath 'first-active' -Value 'a' -Encoding ASCII; "
        "$clock = [Diagnostics.Stopwatch]::StartNew(); "
        "while (!(Test-Path -LiteralPath 'second-active')) { "
        "if ($clock.Elapsed.TotalSeconds -ge 12) { exit 17 }; Start-Sleep -Milliseconds 50 }; "
    )
    second = (
        "$ErrorActionPreference = 'Stop'; "
        "if (!(Test-Path -LiteralPath 'first-active')) { exit 17 }; "
        "Set-Content -LiteralPath 'second-active' -Value 'b' -Encoding ASCII; Start-Sleep -Seconds 5; "
        "Set-Content -LiteralPath 'write-second.txt' -Value 'finished' -Encoding ASCII"
    )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_client = executor.submit(legacy, runtime, powershell, workspace, first)
        first_reached = wait_for_marker(workspace / "first-active", first_client.done)
        second_client = executor.submit(legacy, runtime, powershell, workspace, second)
        second_reached = wait_for_marker(
            workspace / "second-active", lambda: first_client.done() or second_client.done()
        )
        a = first_client.result()
        second_active_after_first = second_reached and not second_client.done()
        retained = second_active_after_first and acl_state(powershell, workspace, [survivor]) != before
        b = second_client.result()

    restored = acl_state(powershell, workspace, [survivor]) == before
    next_task = completed_next_task(runtime, powershell, workspace)
    passed = (
        first_reached and retained and restored and a.returncode == b.returncode == 0
        and (workspace / "first-active").read_text(encoding="ascii").strip() == "a"
        and (workspace / "second-active").read_text(encoding="ascii").strip() == "b"
        and not deletion.exists() and survivor.read_text(encoding="ascii").strip() == "finished"
        and next_task_ok(next_task)
    )
    return {
        "case": "concurrent-cleanup", "passed": passed,
        "first_exit_code": a.returncode, "first_stderr": a.stderr.strip(),
        "second_exit_code": b.returncode, "second_stderr": b.stderr.strip(),
        "second_active_after_first": second_active_after_first,
        "acl_retained_between_exits": retained, "acl_restored_after_last": restored,
        "next_task_exit_code": next_task.returncode, "next_task_stderr": next_task.stderr.strip(),
    }


def run_queue(runtime, powershell, root):
    first_dir = new_workspace(root, "queue-first")
    second_dir = new_workspace(root, "queue-second")
    first = (
        "$ErrorActionPreference = 'Stop'; "
        "Set-Content -LiteralPath 'first-active' -Value 'a' -Encoding ASCII; $clock = [Diagnostics.Stopwatch]::StartNew(); while (!(Test-Path 'third-active')) { if ($clock.Elapsed.TotalSeconds -ge 12) { exit 17 }; Start-Sleep -Milliseconds 50 }; "
        "[Console]::WriteLine([Diagnostics.Stopwatch]::GetTimestamp())"
    )
    second = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::WriteLine([Diagnostics.Stopwatch]::GetTimestamp()); "
        "Set-Content -LiteralPath 'second-active' -Value 'b'"
    )
    with ThreadPoolExecutor(max_workers=3) as executor:
        first_client = executor.submit(legacy, runtime, powershell, first_dir, first)
        reached = wait_for_marker(first_dir / "first-active", first_client.done)
        first_running_at_submit = reached and not first_client.done()
        second_client = executor.submit(legacy, runtime, powershell, second_dir, second)
        time.sleep(2)
        b_waiting = not second_client.done() and not first_client.done()
        third_client = executor.submit(legacy, runtime, powershell, first_dir,
                                       "Set-Content -LiteralPath 'third-active' -Value 'a2'")
        a, b, c = first_client.result(), second_client.result(), third_client.result()

    end, start = a.stdout.strip(), b.stdout.strip()
    ordered = end.isdecimal() and start.isdecimal() and int(end) <= int(start)
    next_task = completed_next_task(runtime, powershell, second_dir)
    return {
        "case": "interleaved-workspaces-queue",
        "passed": first_running_at_submit and b_waiting and ordered and a.returncode == b.returncode == c.returncode == 0
                  and (second_dir / "second-active").is_file() and next_task_ok(next_task),
        "first_running_at_second_submit": first_running_at_submit,
        "b1_waiting_at_a2_submit": b_waiting,
        "third_exit_code": c.returncode, "third_stderr": c.stderr.strip(),
        "first_workload_end_ticks": end, "second_workload_start_ticks": start,
        "first_exit_code": a.returncode, "first_stderr": a.stderr.strip(),
        "second_exit_code": b.returncode, "second_stderr": b.stderr.strip(),
        "next_task_exit_code": next_task.returncode, "next_task_stderr": next_task.stderr.strip(),
    }


def run_private_temp(runtime, powershell, root):
    workspace = new_workspace(root, "private-temp")

    def task(name, peer):
        return legacy(
            runtime, powershell, workspace,
            "$ErrorActionPreference = 'Stop'; "
            "[Console]::WriteLine('TEMP=' + $env:TEMP); "
            "try { "
            "$file = [IO.Path]::Combine($env:TEMP, " + ps_literal(f"{name}-fixture.txt") + "); "
            "[IO.File]::WriteAllText($file, 'private fixture'); "
            "[IO.File]::WriteAllText(" + ps_literal(f"{name}.path") + ", $file); "
            "$clock = [Diagnostics.Stopwatch]::StartNew(); "
            "$other = $null; while (!$other) { "
            "try { $other = [IO.File]::ReadAllText(" + ps_literal(f"{peer}.path") + ") } "
            "catch [IO.IOException] {}; "
            "if ($clock.Elapsed.TotalSeconds -ge 12) { exit 17 }; Start-Sleep -Milliseconds 50 }; "
            "[Console]::WriteLine('peer_file=' + $other); "
            "if ([IO.Path]::GetDirectoryName($other) -eq [IO.Path]::GetDirectoryName($file)) "
            "{ exit 18 }; "
            "try { [void][IO.File]::ReadAllText($other); exit 19 } "
            "catch { "
            "$e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; "
            "[Console]::WriteLine('cross_read=' + $e.GetType().FullName + "
            "' HResult=0x' + $e.HResult.ToString('X8') + ' ' + $e.Message); "
            "if ($e -isnot [UnauthorizedAccessException] -and "
            "$e -isnot [IO.FileNotFoundException] -and $e -isnot [IO.DirectoryNotFoundException]) "
            "{ throw }; "
            "}; "
            "try { [IO.File]::Delete($other) } catch [UnauthorizedAccessException] {} "
            "catch [IO.IOException] {}; "
            "[IO.File]::WriteAllText(" + ps_literal(f"{name}.done") + ", 'peer access tested'); "
            "while (!(Test-Path -LiteralPath " + ps_literal(f"{peer}.done") + ")) { "
            "if ($clock.Elapsed.TotalSeconds -ge 12) { exit 20 }; Start-Sleep -Milliseconds 50 }; "
            "if ([IO.File]::ReadAllText($file) -ne 'private fixture') { exit 21 }; "
            "[Console]::WriteLine('FOREIGN_TEMP_DENIED'); "
            "[IO.File]::Delete($file); "
            "if ([IO.File]::Exists($file)) { exit 23 }; "
            "[Console]::WriteLine('OWN_TEMP_DELETED') "
            "} catch { "
            "[Console]::Error.WriteLine('error_id=' + $_.FullyQualifiedErrorId); "
            "for ($e = $_.Exception; $e; $e = $e.InnerException) { "
            "[Console]::Error.WriteLine($e.GetType().FullName + ' HResult=0x' + "
            "$e.HResult.ToString('X8') + ' ' + $e.Message); "
            "}; exit 22 }",
            encoded=False,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_client = executor.submit(task, "a", "b")
        first_reached = wait_for_marker(workspace / "a.path", first_client.done)
        second_client = executor.submit(task, "b", "a")
        a, b = first_client.result(), second_client.result()
    denied_both = all("FOREIGN_TEMP_DENIED" in result.stdout.splitlines() for result in (a, b))
    deleted_both = all("OWN_TEMP_DELETED" in result.stdout.splitlines() for result in (a, b))
    next_task = completed_next_task(runtime, powershell, workspace)
    return {
        "case": "concurrent-private-temp",
        "passed": first_reached and denied_both and deleted_both
                  and a.returncode == b.returncode == 0 and next_task_ok(next_task),
        "both_cross_reads_denied": denied_both,
        "both_own_files_deleted": deleted_both,
        "first_exit_code": a.returncode, "first_stdout": a.stdout.splitlines(),
        "first_stderr": a.stderr.strip(),
        "second_exit_code": b.returncode, "second_stdout": b.stdout.splitlines(),
        "second_stderr": b.stderr.strip(),
        "next_task_exit_code": next_task.returncode, "next_task_stderr": next_task.stderr.strip(),
    }


def run_concurrency_cases(runtime, powershell, root):
    yield run_concurrency(runtime, powershell, root)
    yield run_queue(runtime, powershell, root)
    yield run_private_temp(runtime, powershell, root)


def run_move_cases(runtime, powershell, root):
    for kind in ("writable", "writable-subdirectory", "git-subdirectory", "protected", "outside-workspace"):
        yield run_move_case(runtime, powershell, root, kind)


def run(runtime, powershell, root, *, baseline, concurrency):
    cases = (
        ("A-50", ".git/index.lock", True, False),
        ("A-51", ".git", True, True),
        ("A-52", ".git/HEAD", True, False),
        ("git-config", ".git/config", True, False),
        ("agents-directory", ".agents", False, True),
        ("codex-directory", ".codex", False, True),
        ("A-53", ".agent-team", True, True),
        ("A-54", ".cac/teams", True, True),
        ("ordinary-directory", "ordinary", True, True),
    )
    for case in cases:
        yield run_delete(runtime, powershell, root, *case)
    if not baseline:
        yield from run_move_cases(runtime, powershell, root)
        yield run_recreation(runtime, powershell, root)
        yield run_timeout(runtime, powershell, root)
        yield run_disconnect(runtime, powershell, root)
        for directory, allowed in [(".git", True), (".agents", False), (".codex", False)]:
            yield run_creation(runtime, powershell, root, directory, allowed=allowed)
        yield run_sharing_violation(runtime, powershell, root)
    if concurrency:
        yield from run_concurrency_cases(runtime, powershell, root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--workspace-parent", required=True, type=Path,
                        help="The existing caller-owned parent used for disposable workspaces.")
    parser.add_argument("--baseline", action="store_true",
                        help="Report existing behavior, requiring each command to reach PowerShell.")
    parser.add_argument("--concurrency", action="store_true",
                        help="Also verify same-workspace runs retain ACLs until the last task exits.")
    standalone = parser.add_mutually_exclusive_group()
    standalone.add_argument("--concurrency-only", action="store_true",
                            help="Run only same-workspace and different-workspace concurrency cases.")
    standalone.add_argument("--move-only", action="store_true",
                            help="Run only HEAD move cases for allowed and protected destinations.")
    standalone.add_argument("--start-recovery-witness", type=Path, metavar="REPORT",
                          help="Stage a disposable workspace and wait for service interruption.")
    standalone.add_argument("--verify-recovery", type=Path, metavar="REPORT",
                          help="Check the staged workspace after the VM restarts.")
    args = parser.parse_args()
    if (args.start_recovery_witness or args.verify_recovery) and (args.baseline or args.concurrency or args.concurrency_only):
        parser.error("recovery modes are separate from baseline and concurrency acceptance")
    if args.baseline and (args.concurrency or args.concurrency_only or args.move_only):
        parser.error("--baseline cannot be combined with standalone or concurrency cases")
    if sys.platform != "win32":
        parser.exit(2, "UNVERIFIED: requires a native Windows Legacy installation\n")
    runtime = args.runtime.resolve(strict=True)
    parent = args.workspace_parent.resolve(strict=True)
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"

    if args.start_recovery_witness:
        return start_recovery_witness(runtime, powershell, parent, args.start_recovery_witness)
    if args.verify_recovery:
        return verify_recovery(runtime, powershell, args.verify_recovery)

    root = fixture_parent(parent, "hs-legacy-delete-")
    print(json.dumps({"workspace_parent": str(root)}), flush=True)
    passed = cleanup_ready = True
    try:
        if args.concurrency_only:
            cases = run_concurrency_cases(runtime, powershell, root)
        elif args.move_only:
            cases = run_move_cases(runtime, powershell, root)
        else:
            cases = run(runtime, powershell, root, baseline=args.baseline,
                        concurrency=args.concurrency)
        for result in cases:
            print(json.dumps(result), flush=True)
            passed &= result["entered" if args.baseline else "passed"]
            cleanup_ready &= result["passed"]
            if result["next_task_exit_code"] != 0:
                passed = cleanup_ready = False
                break
        if cleanup_ready:
            shutil.rmtree(root)
        else:
            print(json.dumps({"retained_workspace": str(root)}), flush=True)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(json.dumps({"error": str(error), "retained_workspace": str(root)}), flush=True)
        return 1
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
