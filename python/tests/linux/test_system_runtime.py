"""Linux executable pinning and lazy SDK imports."""

import os
from pathlib import Path
import shutil
import subprocess
import sys

from hypershell._runtime import (
    expected_runtime_version,
    runtime_version_matches,
    verified_runtime,
)
from hypershell._version import VERSION


def test_valid_runtime_and_atomic_path_replacement_keep_pinned_inode(runtime_copy):
    with verified_runtime(runtime_copy, VERSION) as fd:
        # Replace the pathname after all checks. Execution must still use the
        # validated inode, rather than the replacement dynamic executable.
        replacement = runtime_copy.with_name("replacement")
        shutil.copyfile("/usr/bin/true", replacement)
        replacement.chmod(0o755)
        os.replace(replacement, runtime_copy)
        output = subprocess.check_output([str(runtime_copy), "--version"],
                                         executable=f"/proc/self/fd/{fd}", pass_fds=(fd,))
    assert runtime_version_matches(output, expected_runtime_version(VERSION))
    assert output.startswith(b"hypershell ")


def test_linux_import_is_lazy_without_a_runtime(tmp_path):
    source = Path(__file__).resolve().parents[2] / "hypershell"
    shutil.copytree(source, tmp_path / "hypershell", ignore=shutil.ignore_patterns("bin", "__pycache__"))
    command = '''
import platform, subprocess, sys
def no_spawn(*args, **kwargs):
    raise AssertionError("import or construction started the Runtime")
subprocess.Popen = no_spawn
platform.machine = lambda: "riscv64"
sys.path.insert(0, sys.argv[1])
from hypershell import Sandbox, Executor
Sandbox().close()
Executor().close()
'''
    process = subprocess.run(
        [sys.executable, "-I", "-c", command, str(tmp_path)],
        capture_output=True, timeout=5,
    )
    assert process.returncode == 0, process.stderr.decode(errors="replace")
