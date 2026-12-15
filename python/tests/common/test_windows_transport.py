"""Portable tests for Windows runtime and blocking pipe helpers."""

import os
import struct
import sys
import threading
import time

import pytest

from hypershell._runtime import RuntimeValidationError, _identity, validate_pe
from hypershell.client import Client
from hypershell.errors import ProtocolError


def test_pe_requires_amd64_executable(tmp_path, pe_image):
    path = tmp_path / "hypershell.exe"
    path.write_bytes(pe_image)
    with path.open("rb") as stream:
        validate_pe(stream.fileno())
        assert stream.tell() == 0
    struct.pack_into("<H", pe_image, 86, 0x2002)
    path.write_bytes(pe_image)
    with path.open("rb") as stream, pytest.raises(RuntimeValidationError, match="DLL"):
        validate_pe(stream.fileno())


def test_windows_path_identity_uses_stable_file_metadata(monkeypatch):
    opened = os.stat_result((0o100666, 1, 2, 1, 0, 0, 90, 0, 0, 0), {"st_ctime_ns": 1})
    named = os.stat_result((0o100777, 1, 2, 1, 0, 0, 90, 0, 0, 0), {"st_ctime_ns": 2})
    replacement = os.stat_result((0o100777, 3, 2, 1, 0, 0, 90, 0, 0, 0))

    with monkeypatch.context() as m:
        m.setattr(sys, "platform", "win32")
        assert _identity(opened) == _identity(named)
        assert _identity(opened) != _identity(replacement)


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
