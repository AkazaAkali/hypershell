"""Native artifact identity shared by SDK packaging and validation tools."""
import platform
import struct
import sys


def native_identity():
    machine = platform.machine().lower()
    if (sys.platform == "win32" and sys.byteorder == "little"
            and struct.calcsize("P") == 8 and machine in {"amd64", "x86_64"}):
        return "x86_64-pc-windows-msvc", "win_amd64"
    if (sys.byteorder != "little" or struct.calcsize("P") != 8
            or struct.calcsize("l") != 8):
        raise RuntimeError("runtime requires a native little-endian LP64 host")
    if sys.platform == "linux":
        arch = {"x86_64": "x86_64", "amd64": "x86_64",
                "aarch64": "aarch64", "arm64": "aarch64"}.get(machine)
        if arch is not None:
            return f"{arch}-unknown-linux-musl", f"linux_{arch}"
    elif sys.platform == "darwin" and machine == "arm64":
        return "aarch64-apple-darwin", "macosx_26_0_arm64"
    raise RuntimeError("runtime requires native little-endian LP64 Linux x86_64/AArch64 or macOS arm64")


DEFAULT_PROFILE = {"darwin": "macos-tool-execution", "win32": "windows-tool-execution"}.get(
    sys.platform, "python-code"
)


def __getattr__(name):
    if name in ("TARGET", "WHEEL_TAG"):
        target, wheel_tag = native_identity()
        return target if name == "TARGET" else wheel_tag
    raise AttributeError(name)
