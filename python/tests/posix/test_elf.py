"""ELF parsing on POSIX hosts with pread, including simulated Linux ABIs."""

import struct

import pytest

from hypershell._runtime import RuntimeValidationError, _native_elf_machine, validate_elf


@pytest.mark.parametrize("host,native", [
    ("x86_64", 62), ("AMD64", 62), ("aarch64", 183), ("ARM64", 183),
])
def test_native_architecture_accepts_only_its_own_elf(tmp_path, elf_image, monkeypatch, host, native):
    import hypershell._runtime as validation
    path = tmp_path / "architecture-elf"
    actual_size = struct.calcsize
    with monkeypatch.context() as patch:
        patch.setattr(validation.platform, "machine", lambda: host)
        patch.setattr(validation.sys, "platform", "linux")
        patch.setattr(validation.sys, "byteorder", "little")
        patch.setattr(validation.struct, "calcsize",
                      lambda fmt: 8 if fmt in ("P", "l") else actual_size(fmt))
        assert _native_elf_machine() == native
        path.write_bytes(elf_image(native))
        with path.open("rb") as file:
            validate_elf(file.fileno())
        for foreign in ({62, 183, 243} - {native}):
            path.write_bytes(elf_image(foreign))
            with path.open("rb") as file, pytest.raises(
                    RuntimeValidationError, match="native architecture"):
                validate_elf(file.fileno())


@pytest.mark.parametrize("host,system,byteorder,pointer_size,long_size", [
    ("i686", "linux", "little", 8, 8),
    ("armv7l", "linux", "little", 8, 8),
    ("riscv64", "linux", "little", 8, 8),
    ("aarch64_be", "linux", "little", 8, 8),
    ("", "linux", "little", 8, 8),
    ("x86_64", "darwin", "little", 8, 8),
    ("aarch64", "win32", "little", 8, 8),
    ("aarch64", "linux", "big", 8, 8),
    ("x86_64", "linux", "little", 4, 8),
    ("aarch64", "linux", "little", 8, 4),
])
def test_runtime_open_and_elf_validation_reject_unsupported_host(
        tmp_path, elf_image, monkeypatch, host, system, byteorder, pointer_size, long_size):
    import hypershell._runtime as validation
    path = tmp_path / "native-elf"
    path.write_bytes(elf_image(62))
    actual_size = struct.calcsize
    with path.open("rb") as file, monkeypatch.context() as patch:
        patch.setattr(validation.platform, "machine", lambda: host)
        patch.setattr(validation.sys, "platform", system)
        patch.setattr(validation.sys, "byteorder", byteorder)
        patch.setattr(validation.struct, "calcsize", lambda fmt:
                      {"P": pointer_size, "l": long_size}.get(fmt, actual_size(fmt)))
        for operation in (lambda: validation._open_runtime(path),
                          lambda: validate_elf(file.fileno())):
            with pytest.raises(RuntimeValidationError, match="little-endian LP64 Linux"):
                operation()
