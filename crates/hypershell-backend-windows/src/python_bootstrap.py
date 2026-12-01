"""One-use Python worker running after Windows MXC confinement."""

import contextlib
import importlib
import json
import os
import runpy
import sys


def read_exact(size):
    data = bytearray()
    while len(data) < size:
        chunk = os.read(0, min(65536, size - len(data)))
        if not chunk:
            raise EOFError("incomplete Hypershell Python request")
        data.extend(chunk)
    return data


# Read only the control packet. Task input remains available on fd 0.
if sys.platform == "win32":
    import msvcrt
    msvcrt.setmode(0, os.O_BINARY)
size = int.from_bytes(read_exact(4), "little")
packet = json.loads(read_exact(size))
job = packet["job"]
sys.path[:0] = [packet["workspace"], os.getcwd()]

if job["kind"] == "code":
    sys.argv[:] = ["-c"]
    scope = {"__name__": "__main__", "__builtins__": __builtins__}
    exec(compile(job["code"], "<hypershell-worker>", "exec"), scope)
elif job["kind"] == "path":
    path = os.path.abspath(job["path"])
    sys.path.insert(0, os.path.dirname(path))
    sys.argv[:] = [path]
    runpy.run_path(path, run_name="__main__")
elif job["kind"] == "call":
    module, _, qualified = job["function"].partition(":")
    with contextlib.redirect_stdout(sys.stderr):
        function = importlib.import_module(module)
        for part in qualified.split("."):
            function = getattr(function, part)
        value = function(**job["args"])
    print(json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")))
else:
    raise ValueError("unknown Python Worker job")
