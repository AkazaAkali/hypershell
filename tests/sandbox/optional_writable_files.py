"""Native exact-file grants in read-only directories (macOS Seatbelt and MXC)."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    windows = sys.platform == "win32"
    if not windows and sys.platform != "darwin":
        parser.error("requires native Windows MXC or macOS Seatbelt")
    profiles = Path(__file__).resolve().parents[2] / "profiles"
    source = (profiles / ("windows/tool-execution.toml" if windows else
                          "macos/tool-execution.toml")).read_text(encoding="utf-8")
    source = source.replace("[filesystem]", '[filesystem]\nread_write_files_if_exists = ["${WORKSPACE}/.git/HEAD"]')
    source = source.replace("read_only_if_exists = [", 'read_only_if_exists = ["${WORKSPACE}/.git", ')
    rows = []
    with tempfile.TemporaryDirectory(prefix="hs-file-grant-") as tmp:
        root = Path(tmp).resolve()
        profile = root / "exact.toml"
        workspace = root / "workspace"
        git = workspace / ".git"
        git.mkdir(parents=True)
        head, config = git / "HEAD", git / "config"
        config.write_bytes(b"protected")
        head.write_bytes(b"original")

        ps_path = Path(os.environ.get("SystemRoot", "")) / "System32/WindowsPowerShell/v1.0/powershell.exe"

        def run(case, script, *, entered=True, effect=lambda: True, grant=None):
            profile.write_text(source if grant is None else source.replace(
                "${WORKSPACE}/.git/HEAD", grant), encoding="utf-8")
            if windows:
                command = [str(ps_path), "-NoProfile", "-NonInteractive", "-Command",
                           "$ErrorActionPreference='Stop'; Write-Output ENTERED; " + script]
            else:
                command = ["/bin/sh", "-c", "echo ENTERED; " + script]
            result = subprocess.run([str(args.runtime.resolve()), "run", "--profile", str(profile),
                                     "--workspace", str(workspace), "--", *command],
                                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                                    timeout=60)
            reached = "ENTERED" in result.stdout.splitlines()
            passed = (reached == entered and (result.returncode == 0 if entered else
                                             result.returncode == 126 and
                                             "filesystem.read_write_files_if_exists" in result.stderr) and effect()
                      and config.is_file() and config.read_bytes() == b"protected")
            rows.append(dict(case=case, passed=passed, exit=result.returncode,
                             stdout=result.stdout, stderr=result.stderr, head_exists=head.exists()))
            print(case, passed, result.returncode, flush=True)

        if windows:
            overwrite = "[IO.File]::WriteAllBytes('.git/HEAD',[Text.Encoding]::ASCII.GetBytes('changed'))"
            delete = "Remove-Item -LiteralPath '.git/HEAD' -Force"
            protect = "try { Remove-Item -LiteralPath '.git/config' -Force; exit 2 } catch { exit 0 }"
            create = "try { Set-Content -LiteralPath '.git/HEAD' -Value x; exit 2 } catch { exit 0 }"
        else:
            overwrite, delete = "printf changed > .git/HEAD", "rm .git/HEAD"
            protect = "if rm .git/config; then exit 2; fi"
            create = "if printf x > .git/HEAD; then exit 2; fi"
        run("overwrite-existing", overwrite, effect=lambda: head.read_bytes() == b"changed")
        run("protected-sibling", protect)
        if windows:
            edit_config = "try { Set-Content -LiteralPath '.git/config' -Value x; exit 2 } catch { exit 0 }"
        else:
            edit_config = "if printf x > .git/config; then exit 2; fi"
        run("protected-sibling-write", edit_config)
        if windows:
            recreate = delete + "; try { Set-Content -LiteralPath '.git/HEAD' -Value replacement; Write-Output RECREATED } catch { Write-Output RECREATE_DENIED }"
        else:
            recreate = delete + "; if printf replacement > .git/HEAD; then echo RECREATED; else echo RECREATE_DENIED; fi"
        run("same-job-recreate", recreate,
            effect=lambda: (not head.exists() or head.read_bytes().strip() == b"replacement"))
        if not head.exists():
            head.write_bytes(b"original")
        run("delete-existing", delete, effect=lambda: not head.exists())
        run("missing-file-no-create", create, effect=lambda: not head.exists())
        head.write_bytes(b"original")
        link = git / "peer"
        os.link(head, link)
        run("hardlink-refused", "exit 0", entered=False, effect=lambda: head.read_bytes() == b"original")
        link.unlink()
        head.unlink()
        head.mkdir()
        if windows:
            child = "try { Set-Content -LiteralPath '.git/HEAD/child' -Value x; exit 2 } catch { exit 0 }"
        else:
            child = "if printf x > .git/HEAD/child; then exit 2; fi"
        run("directory-no-grant", child, effect=lambda: not (head / "child").exists())
        head.rmdir()
        if not windows:
            head.symlink_to(config)
            run("final-symlink-no-grant", "if printf x > .git/HEAD; then exit 2; fi")
            head.unlink()
        # An ancestor junction/symlink must not grant a file through an alias.
        real = git / "real"
        real.mkdir()
        (real / "HEAD").write_bytes(b"original")
        alias = git / "alias"
        if windows:
            subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(real)], check=True)
        else:
            alias.symlink_to(real, target_is_directory=True)
        try:
            run("ancestor-link-refused", "exit 0", entered=False,
                grant="${WORKSPACE}/.git/alias/HEAD")
        finally:
            if windows:
                alias.rmdir()
            else:
                alias.unlink()
        outside = root / "outside"
        outside.write_bytes(b"outside")
        run("outside-workspace-refused", "exit 0", entered=False,
            grant=outside.as_posix())
        if windows:
            # A spoofed launcher environment must not redirect the protected
            # current account profile. Only probe admission, no host writes.
            actual_home = Path.home().resolve()
            home_profile = source.replace(
                'read_write = ["${WORKSPACE}", "${SANDBOX_TMP}"]',
                'read_write = ["${WORKSPACE}", "${SANDBOX_TMP}", ' +
                json.dumps(actual_home.as_posix()) + ']')
            profile.write_text(home_profile, encoding="utf-8")
            result = subprocess.run(
                [str(args.runtime.resolve()), "run", "--profile", str(profile),
                 "--workspace", str(workspace), "--", str(ps_path), "-NoProfile",
                 "-Command", "Write-Output ENTERED"],
                env={**os.environ, "HOME": str(root), "USERPROFILE": str(root)},
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=60)
            passed = (result.returncode == 126 and "ENTERED" not in result.stdout.splitlines()
                      and "user home directory or its ancestors" in result.stderr)
            rows.append(dict(case="spoofed-home-denied", passed=passed, exit=result.returncode,
                             stdout=result.stdout, stderr=result.stderr))
            print("spoofed-home-denied", passed, result.returncode, flush=True)

    args.output.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    return int(not all(row["passed"] for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
