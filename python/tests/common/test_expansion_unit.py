"""Per-job filesystem additions in the SDK, without a kernel or runtime binary.

The calling Agent approves additions; the SDK only validates their shape and
sends them inside ``restrictions.filesystem``.
"""

from __future__ import annotations

import pytest

import hypershell.sandbox as sandbox_module
from hypershell import Sandbox
from hypershell.errors import ProtocolError

from test_sandbox_unit import FakeClient


class ExpandingClient(FakeClient):
    """Reports the grants a job.run added, as the Runtime does."""

    def request(self, kind, **fields):
        response = super().request(kind, **fields)
        added = [{"mode": mode, "path": path}
                 for key, mode in (("add_read_write", "read_write"), ("add_read_only", "read_only"))
                 for path in fields.get("restrictions", {}).get("filesystem", {}).get(key, [])]
        if kind == "job.run":
            self.added = added or None
            response["expansion"] = self.added
        if kind == "job.wait" and response["type"] == "job.done":
            response["expansion"] = self.added
        return response


@pytest.fixture(autouse=True)
def fake_service(monkeypatch):
    FakeClient.instances.clear()
    monkeypatch.setattr(sandbox_module, "Client", ExpandingClient)
    yield
    for client in FakeClient.instances:
        assert client.closed, "tests must close every fake owned service"


def job_run(client):
    return next(fields for kind, fields in client.calls if kind == "job.run")


def test_additions_are_sent_inside_filesystem_restrictions(tmp_path):
    work = str(tmp_path / "work")
    sdk = str(tmp_path / "sdk")
    cache = str(tmp_path / "cache")
    with Sandbox() as sandbox:
        result = sandbox.run(["/bin/true"], filesystem={
            "read_write": [work], "add_read_only": [sdk], "add_read_write": [cache],
        })
    fields = job_run(FakeClient.instances[0])
    assert fields["restrictions"] == {"filesystem": {
        "read_write": [work], "add_read_only": [sdk], "add_read_write": [cache],
    }}
    assert "expansion" not in fields
    assert result.expansion == ({"mode": "read_write", "path": cache},
                                {"mode": "read_only", "path": sdk})


def test_a_job_without_additions_reports_no_expansion():
    with Sandbox() as sandbox:
        assert sandbox.run(["/bin/true"]).expansion is None


@pytest.mark.parametrize("filesystem, error", [
    ({"add_read_write": ["relative"]}, ValueError),
    ({"add_read_write": "not-a-list"}, TypeError),
    ({"expand": []}, ValueError),
])
def test_invalid_additions_fail_before_ipc(filesystem, error):
    with Sandbox() as sandbox:
        with pytest.raises(error):
            sandbox.run(["/bin/true"], filesystem=filesystem)
    assert all(not client.calls for client in FakeClient.instances)


@pytest.mark.parametrize("removed", ["expand", "justification"])
def test_the_approval_era_keywords_are_gone(removed):
    with Sandbox() as sandbox:
        with pytest.raises(TypeError):
            sandbox.run(["/bin/true"], **{removed: {}})
    with pytest.raises(TypeError):
        Sandbox(approver=lambda request: None)


def test_a_malformed_expansion_report_is_a_protocol_error(monkeypatch, tmp_path):
    class Malformed(ExpandingClient):
        def request(self, kind, **fields):
            response = super().request(kind, **fields)
            if kind == "job.wait" and response["type"] == "job.done":
                response["expansion"] = {"entries": []}
            return response

    monkeypatch.setattr(sandbox_module, "Client", Malformed)
    sandbox = Sandbox()
    with pytest.raises(ProtocolError):
        sandbox.run(["/bin/true"], filesystem={"add_read_write": [str(tmp_path / "cache")]})
    sandbox.close()
