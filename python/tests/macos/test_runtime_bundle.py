"""Native macOS bundle imports, dependency checks and signature verification."""

import os
import shutil
import subprocess
import sys

import pytest

from hypershell._runtime import RuntimeValidationError, _macho_dependencies, verified_runtime
from hypershell._version import VERSION
from hypershell.client import bundled_runtime_path


@pytest.mark.parametrize("failure", ["missing", "permissions", "dynamic", "version", "symlink"])
def test_macos_import_checks_bundle_and_never_uses_path(tmp_path, failure):
    source = bundled_runtime_path().parent.parent
    package = tmp_path / "hypershell"
    shutil.copytree(source, package, ignore=shutil.ignore_patterns("__pycache__"))
    binary = package / "bin/hypershell"
    if failure == "missing":
        binary.unlink()
    elif failure == "permissions":
        binary.chmod(0o777)
    elif failure == "dynamic":
        shutil.copyfile("/usr/bin/true", binary)
    elif failure == "version":
        (package / "_version.py").write_text('VERSION = "9.9.9a0"\n')
    else:
        binary.unlink()
        binary.symlink_to(bundled_runtime_path())
    command = "import sys; sys.path.insert(0, sys.argv[1]); import hypershell"
    process = subprocess.run([sys.executable, "-I", "-c", command, str(tmp_path)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5,
                             env={**os.environ, "PATH": str(bundled_runtime_path().parent)})
    assert process.returncode != 0
    assert b"RuntimeUnavailable" in process.stderr
    assert not process.stdout


def test_native_macho_dependencies_match_otool():
    path = bundled_runtime_path()
    output = subprocess.check_output(["/usr/bin/otool", "-L", str(path)], text=True)
    expected = [line.strip().split(" (", 1)[0] for line in output.splitlines()[1:]]
    with path.open("rb") as source:
        assert _macho_dependencies(source.fileno()) == expected


def test_native_modified_code_still_fails_signature(runtime_copy):
    with verified_runtime(runtime_copy, VERSION):
        pass
    with runtime_copy.open("r+b") as file:
        file.seek(4096)
        byte = file.read(1)
        file.seek(4096)
        file.write(bytes([byte[0] ^ 1]))
    with pytest.raises(RuntimeValidationError, match="signature"):
        with verified_runtime(runtime_copy, VERSION):
            pass
