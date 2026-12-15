"""Validate ELF binaries against the real Linux host architecture."""

import struct

import pytest

from hypershell._runtime import RuntimeValidationError, _native_elf_machine, validate_elf


@pytest.mark.parametrize("change", ["truncated", "architecture", "table", "interpreter", "needed"])
def test_malformed_or_dynamic_elf_is_rejected(tmp_path, elf_image, change):
    data = elf_image(_native_elf_machine())
    if change == "truncated":
        data = data[:32]
    elif change == "architecture":
        struct.pack_into("<H", data, 18, 183 if _native_elf_machine() == 62 else 62)
    elif change == "table":
        struct.pack_into("<Q", data, 32, 1 << 62)
    elif change == "interpreter":
        struct.pack_into("<I", data, 120, 3)
    else:
        struct.pack_into("<q", data, 176, 1)
    path = tmp_path / "bad-elf"
    path.write_bytes(data)
    with path.open("rb") as file, pytest.raises(RuntimeValidationError):
        validate_elf(file.fileno())
