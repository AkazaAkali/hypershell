"""Check a provisioned Legacy broker with its matching release and caller."""

import argparse
import os
from pathlib import Path
import shutil
import time

from hypershell.client import Client
from hypershell.result import Result
from legacy_deletion import fixture_parent, powershell_args, wait_for_marker


def start(client, workspace, source, script, **options):
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    policy = client.request("policy.register", source=source, workspace=str(workspace))
    started = client.request("job.run", instance_id=policy["instance_id"],
                             generation=policy["generation"], argv=powershell_args(shell, script),
                             **options)
    assert started["enforcement"]["backend"] == "windows.legacy", started
    return started["job_id"]


def finish(client, job, *, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        reply = client.request("job.wait", job_id=job, timeout_ms=500)
        if reply["type"] == "job.done":
            result = Result.from_wire(reply)
            assert result.cleanup_completed and result.reaped, result
            assert reply["result"]["workload_executed"] == (result.pid is not None), result
            client.request("job.forget", job_id=job)
            return result
    raise AssertionError(f"no result within {seconds} seconds for {job}")


def check_queue(runtime, root, source):
    a, b = root / "first", root / "waiting"
    a.mkdir()
    b.mkdir()
    with Client(runtime) as owner, Client(runtime) as waiter:
        first = start(owner, a, source, "Set-Content ready yes; Start-Sleep -Seconds 660")
        assert wait_for_marker(a / "ready", lambda: False), "owner never signalled readiness"
        # Cancel one waiter while another request still owns the authorization.
        cancelled = start(waiter, b, source, "Set-Content unexpected yes")
        assert waiter.request("job.wait", job_id=cancelled, timeout_ms=1000)["type"] == "job.pending"
        waiter.request("job.kill", job_id=cancelled)
        rejected = finish(waiter, cancelled)
        assert rejected.pid is None and "admission cancelled" in rejected.reason["message"], rejected
        assert rejected.queue_duration > 0, rejected

        waiting = start(waiter, b, source, "Set-Content unexpected yes")
        rejected = finish(waiter, waiting, seconds=610)
        assert rejected.pid is None and rejected.exit_code == 125, rejected
        assert rejected.reason["kind"] == "runtime_error", rejected
        assert "admission timed out after 572 seconds" in rejected.reason["message"], rejected
        assert rejected.queue_duration >= 572 and not (b / "unexpected").exists(), rejected
        assert owner.request("job.wait", job_id=first, timeout_ms=0)["type"] == "job.pending"
        owner.request("job.kill", job_id=first)
        assert finish(owner, first).reason["kind"] == "killed"
        assert finish(waiter, start(waiter, b, source, "Write-Output ready")).ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--workspace-parent", required=True, type=Path)
    parser.add_argument("--registration", required=True, choices=("120s", "unlimited"))
    parser.add_argument("--queue", action="store_true", help="also wait for the 572-second deadline")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O so all acceptance checks execute")
    unlimited = args.registration == "unlimited"
    if args.queue and not unlimited:
        parser.error("--queue requires an unlimited registration")
    runtime = args.runtime.resolve(strict=True)
    profile = Path(__file__).resolve().parents[2] / "profiles/windows/legacy-tool-execution.toml"
    default = profile.read_text(encoding="utf-8")
    assert default.count('wall_time = "120s"') == 1
    extended = default.replace('wall_time = "120s"', 'wall_time = "unlimited"')
    source, mismatch = (extended, default) if unlimited else (default, extended)
    root = fixture_parent(args.workspace_parent.resolve(strict=True), "hs-legacy-wall-")
    try:
        workspace = root / "jobs"
        workspace.mkdir()
        with Client(runtime) as client:
            def run(script, **options):
                return finish(client, start(client, workspace, source, script, **options))

            wrong = start(client, workspace, mismatch, "Set-Content unexpected yes")
            rejected = finish(client, wrong)
            assert rejected.pid is None and not (workspace / "unexpected").exists(), rejected
            assert "registration does not match the trusted policy" in rejected.reason["message"], rejected
            timed = run("Start-Sleep -Seconds 30", timeout_ms=1000)
            assert timed.timed_out and timed.exit_code == 124, timed
            capped = run("[Console]::Write('x' * 4096)", max_output_bytes=128)
            assert capped.reason["kind"] == "output_limit" and capped.exit_code == 125, capped
            running = start(client, workspace, source, "Set-Content ready yes; Start-Sleep -Seconds 60")
            assert wait_for_marker(workspace / "ready", lambda: False), "job never signalled readiness"
            client.request("job.kill", job_id=running)
            assert finish(client, running).reason["kind"] == "killed"
            long_job = start(client, workspace, source, "Start-Sleep -Seconds 125; Write-Output done")
            result = finish(client, long_job, seconds=165)
            if unlimited:
                assert result.ok and result.elapsed > 120 and result.stdout.strip() == b"done", result
            else:
                assert result.timed_out and result.exit_code == 124 and result.elapsed >= 120, result
        if args.queue:
            check_queue(runtime, root, source)
        print(f"PASS: Legacy {args.registration} registration, queue test={args.queue}")
    finally:
        shutil.rmtree(root)


if __name__ == "__main__":
    main()
