import json
from pathlib import Path
import subprocess
import sys

import pytest


BOOTSTRAP = (Path(__file__).resolve().parents[2]
             / "crates/hypershell-backend-windows/src/python_bootstrap.py")


@pytest.mark.parametrize(("job", "stdout", "stderr"), [
    ({"kind": "code", "code": "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"},
     b"\x00\r\n\x1a\xff", b""),
    ({"kind": "path", "path": "script with spaces.py"}, b"script", b""),
    ({"kind": "call", "function": "fixture:plus", "args": {"value": 4}}, b"5", b"call log"),
])
def test_windows_executor_worker_packet(tmp_path, job, stdout, stderr):
    if not BOOTSTRAP.is_file():
        pytest.skip("requires the Rust source checkout")
    (tmp_path / "script with spaces.py").write_text("print('script')", encoding="utf-8")
    (tmp_path / "fixture.py").write_text(
        "def plus(value):\n    print('call log')\n    return value + 1\n", encoding="utf-8",
    )
    if job["kind"] == "path":
        job = {**job, "path": str(tmp_path / job["path"])}
    control = json.dumps({"job": job, "workspace": str(tmp_path)}).encode()
    data = b"\x00\r\n\x1a\xff" if job["kind"] == "code" else b""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-u", "-X", "utf8", "-c", BOOTSTRAP.read_text()],
        input=len(control).to_bytes(4, "little") + control + data,
        cwd=tmp_path, capture_output=True, timeout=5, check=True,
    )
    assert (result.stdout if data else result.stdout.rstrip(b"\r\n")) == stdout
    assert result.stderr.rstrip(b"\r\n") == stderr
