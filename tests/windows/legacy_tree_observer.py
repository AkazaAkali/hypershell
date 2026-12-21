"""Hold the exact process handle for the ordinary-caller Legacy smoke suite."""

import argparse
import json
from pathlib import Path
import sys
import time


def publish(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


def receive(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {path}")


def run(directory):
    from ctypes import WinDLL, WinError, get_last_error, wintypes

    kernel = WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    for mode in ("cancel", "disconnect", "foreground-exit"):
        pid = receive(directory / f"{mode}.request", 150)["pid"]
        handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            error = get_last_error()
            publish(directory / f"{mode}.ack", {"pid": pid, "alive": False, "error": error})
            raise WinError(error)
        try:
            alive = kernel.WaitForSingleObject(handle, 0) == 0x102
            publish(directory / f"{mode}.ack", {"pid": pid, "alive": alive})
            if not alive:
                raise RuntimeError("descendant was not alive before cleanup")
            action = receive(directory / f"{mode}.action", 30)
            if action.get("pid") != pid:
                raise RuntimeError("cleanup observation PID changed")
            exited = kernel.WaitForSingleObject(handle, 3000) == 0
            publish(directory / f"{mode}.result", {"pid": pid, "exited": exited})
            if not exited:
                raise RuntimeError("descendant survived cleanup")
            print(f"PASS: {mode} descendant {pid} exited", flush=True)
        finally:
            kernel.CloseHandle(handle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True,
                        help="fresh caller-accessible witness directory in a disposable VM")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.exit(2, "UNVERIFIED: requires Windows\n")
    directory = args.directory.resolve(strict=True)
    if not directory.is_dir() or any(directory.iterdir()):
        parser.error("provide an existing empty observation directory")
    run(directory)


if __name__ == "__main__":
    main()
