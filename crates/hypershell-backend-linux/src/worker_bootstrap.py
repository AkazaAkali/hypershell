"""Fixed bootstrap for a one-use process after native Linux confinement."""

import os
import sys


def _worker():
    # The launcher preserves only this sealed input capability across exec.
    # Close it before restoring the task environment or importing user code.
    descriptor = int(sys.argv.pop())
    with os.fdopen(descriptor, "rb") as request:
        packet = request.read()

    import json

    payload = json.loads(packet)
    os.environb.clear()
    for key, value in payload["environment"]:
        os.environb[bytes.fromhex(key)] = bytes.fromhex(value)

    job = payload["job"]
    if job["kind"] == "call":
        import contextlib
        import importlib
    elif job["kind"] == "path":
        import runpy

    sys.path.insert(0, os.getcwd())
    if payload["workspace"] is not None:
        sys.path.insert(0, os.fsdecode(bytes.fromhex(payload["workspace"])))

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


_worker()
