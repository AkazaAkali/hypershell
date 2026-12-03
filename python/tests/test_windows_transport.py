"""Portable tests for Windows runtime and blocking pipe helpers."""

import os
import platform
import struct
import sys
import threading
import time

import pytest

from hypershell._runtime import RuntimeValidationError, _identity, validate_pe, verified_runtime
from hypershell._version import VERSION
from hypershell.client import Client
from hypershell.errors import ProtocolError


def test_pe_requires_amd64_executable(tmp_path):
    image = bytearray(90)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 64)
    image[64:70] = b"PE\0\0\x64\x86"
    struct.pack_into("<HH", image, 86, 2, 0x20B)
    path = tmp_path / "hypershell.exe"
    path.write_bytes(image)
    with path.open("rb") as stream:
        validate_pe(stream.fileno())
        assert stream.tell() == 0
    if (sys.platform == "win32" and platform.machine().lower() in {"amd64", "x86_64"}
            and struct.calcsize("P") == 8):
        with verified_runtime(path, VERSION, check_version=False) as fd:
            assert os.fstat(fd).st_size == len(image)
    struct.pack_into("<H", image, 86, 0x2002)
    path.write_bytes(image)
    with path.open("rb") as stream, pytest.raises(RuntimeValidationError, match="DLL"):
        validate_pe(stream.fileno())


def test_windows_path_identity_ignores_only_execute_bits(monkeypatch):
    opened = os.stat_result((0o100666, 1, 2, 1, 0, 0, 90, 0, 0, 0))
    named = os.stat_result((0o100777, 1, 2, 1, 0, 0, 90, 0, 0, 0))
    replacement = os.stat_result((0o100777, 3, 2, 1, 0, 0, 90, 0, 0, 0))

    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "win32")
        assert _identity(opened, compare_with_path=True) == _identity(named, compare_with_path=True)
        assert _identity(opened, compare_with_path=True) != _identity(replacement, compare_with_path=True)
        assert _identity(opened) != _identity(named)


def test_blocking_pipe_deadline_and_descriptor_ownership():
    client = Client.__new__(Client)
    client._closed = threading.Event()
    client._lifecycle = threading.Lock()
    reader, writer = os.pipe()
    released = threading.Event()

    def read(fd):
        try:
            return os.read(fd, 1)
        finally:
            released.set()

    try:
        os.write(writer, b"x")
        assert client._windows_pipe(reader, time.monotonic() + 2, read) == b"x"
        released.clear()
        with pytest.raises(ProtocolError, match="timed out"):
            client._windows_pipe(reader, time.monotonic() + 0.05, read)
        os.write(writer, b"y")
        assert released.wait(2)
    finally:
        os.close(writer)
        os.close(reader)
