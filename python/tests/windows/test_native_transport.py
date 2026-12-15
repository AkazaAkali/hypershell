"""Native Windows file handle validation on x64."""

import os
import platform
import struct

import pytest

from hypershell._runtime import verified_runtime
from hypershell._version import VERSION


def test_verified_runtime_opens_native_pe(tmp_path, pe_image):
    if platform.machine().lower() not in {"amd64", "x86_64"} or struct.calcsize("P") != 8:
        pytest.skip("requires a Windows x64 process")
    path = tmp_path / "hypershell.exe"
    path.write_bytes(pe_image)
    with verified_runtime(path, VERSION, check_version=False) as fd:
        assert os.fstat(fd).st_size == len(pe_image)
