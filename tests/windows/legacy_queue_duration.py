"""Verify the broker's queue duration reaches the Python SDK on Windows."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil

from hypershell import Sandbox
from legacy_deletion import fixture_parent, wait_for_marker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace-parent", required=True, type=Path)
    parent = parser.parse_args().workspace_parent.resolve(strict=True)
    root = fixture_parent(parent, "hs-legacy-queue-duration-")
    a, b = root / "a", root / "b"
    a.mkdir()
    b.mkdir()
    ps = str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")

    def run(workspace, script):
        with Sandbox(profile="windows-legacy", workspace=workspace) as sandbox:
            return sandbox.run([ps, "-NoProfile", "-Command", script], timeout=20)

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(run, a, "Set-Content ready yes; Start-Sleep -Seconds 7")
            assert wait_for_marker(a / "ready", first.done)
            second = executor.submit(run, b, "Write-Output second")
            one, two = first.result(), second.result()
        print(f"A1 queue={one.queue_duration}s; B1 queue={two.queue_duration}s")
        assert one.exit_code == two.exit_code == 0
        assert two.queue_duration >= 2, two.queue_duration
    finally:
        shutil.rmtree(root)


if __name__ == "__main__":
    main()
