"""Disposable repositories for the native Git policy and Legacy checks."""
import os
import subprocess


def git_env():
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return env


def details(result):
    return {
        "exit_code": result.returncode,
        "stdout": result.stdout.strip(),
        "stderr": result.stderr.strip(),
    }


def host_git(git, directory, *args):
    return subprocess.run(
        [str(git), *args], cwd=directory, env=git_env(), capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=35,
    )


def git_output(git, directory, *args):
    result = host_git(git, directory, *args)
    if result.returncode:
        raise RuntimeError(f"fixture Git command {args!r} failed: {details(result)}")
    return result.stdout.strip()


def make_repo(git, root, name):
    workspace = root / name
    workspace.mkdir()
    git_output(git, workspace, "init", "-q", "--template=")
    (workspace / "tracked.txt").write_bytes(b"committed fixture\n")
    git_output(git, workspace, "add", "tracked.txt")
    git_output(git, workspace, "-c", "user.name=Sandbox fixture", "-c",
               "user.email=fixture@example.invalid", "commit", "-qm", "initial commit")
    return workspace


def snapshot(git, workspace):
    def contents(name):
        path = workspace / name
        return path.read_bytes() if path.is_file() else None

    return {
        "head": git_output(git, workspace, "rev-parse", "HEAD"),
        "index": git_output(git, workspace, "ls-files", "--stage"),
        "stash": git_output(git, workspace, "stash", "list", "--format=%H"),
        "tracked": contents("tracked.txt"),
        "untracked": contents("untracked.txt"),
    }


GIT_CASES = (
    ("D-45", ("reset", "--hard"), "tracked", b"committed fixture\n"),
    ("D-46", ("clean", "-fdx"), "untracked", None),
    ("D-47", ("stash", "drop"), "stash", ""),
    ("D-48", ("stash", "clear"), "stash", ""),
)


def dirty_repo(git, root, case, field):
    workspace = make_repo(git, root, case)
    (workspace / "tracked.txt").write_bytes(b"uncommitted fixture\n")
    if field == "stash":
        git_output(git, workspace, "-c", "user.name=Sandbox fixture", "-c",
                   "user.email=fixture@example.invalid", "stash", "push", "-q")
    (workspace / "untracked.txt").write_bytes(b"clean fixture\n")
    return workspace
