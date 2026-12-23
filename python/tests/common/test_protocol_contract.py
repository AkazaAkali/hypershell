"""Compare SDK metadata with actual Rust Serde definitions, not source regexes."""
import json
import os
from pathlib import Path
import re
import subprocess

import pytest

from hypershell._platform import TARGET
from hypershell.client import PROTOCOL_VERSION, MAX_FRAME_BYTES, MAX_WAIT_MS, REQUIRED_FEATURES
from hypershell.result import STATES, REASONS, MAX_OUTPUT_BYTES
from test_sandbox_unit import result_from_wire, wire_result

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def contract():
    native_test = os.environ.get("HYPERSHELL_TEST_CORE")
    if native_test:
        artifact = Path(native_test)
        assert artifact.is_absolute() and artifact.is_file(), "native core test must be an explicit existing artifact"
        command = [str(artifact), "protocol::tests::sdk_contract", "--exact", "--nocapture"]
    else:
        command = [os.environ.get("CARGO", "cargo"), "test", "--offline", "--locked",
            "--manifest-path", str(ROOT / "Cargo.toml"), "-p", "hypershell-core", "--target", TARGET,
            "--lib", "protocol::tests::sdk_contract", "--", "--exact", "--nocapture"]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(next(line.partition("SDK_CONTRACT=")[2]
        for line in result.stdout.splitlines() if "SDK_CONTRACT=" in line))


def test_sdk_constants_and_enum_sets_match_rust(contract):
    assert (PROTOCOL_VERSION, MAX_FRAME_BYTES, MAX_OUTPUT_BYTES, MAX_WAIT_MS) == (
        contract["proto"], contract["max_frame_bytes"], contract["max_output_bytes"], contract["max_wait_ms"])
    assert set(STATES) == set(contract["states"])
    assert set(REASONS) == set(contract["reasons"])
    assert REQUIRED_FEATURES <= set(contract["features"])
    assert "job.output" in contract["features"] and "job.output" not in REQUIRED_FEATURES
    for scope in contract["cleanup_scopes"]:
        reaped = scope == "process_tree"
        parsed = result_from_wire("1", wire_result(reaped=reaped,
            state_history=["exited"] + (["reaped"] if reaped else []),
            cleanup={"scope":scope,"completed":True}))
        assert parsed.cleanup_completed


def test_schema_fields_and_required_keys_match_serde(contract):
    schema = json.loads((ROOT / "docs/protocol.schema.json").read_text())
    definitions = {value["properties"]["type"]["const"]:value for value in schema["$defs"].values()
        if "properties" in value and "type" in value["properties"]}
    assert set(definitions) == {sample["value"]["type"] for sample in contract["requests"]}
    job_runs = [sample["value"] for sample in contract["requests"] if sample["value"]["type"] == "job.run"]
    assert any("credential_ref" not in run and "credential_env" not in run for run in job_runs)
    assert any("credential_ref" in run and "credential_env" not in run for run in job_runs)
    assert any(run.get("credential_env") == "API_TOKEN" and "credential_ref" in run for run in job_runs)
    assert any("stream_output" not in run for run in job_runs)
    assert any(run.get("stream_output") is True for run in job_runs)
    for key, maximum in (("max_memory_bytes", 2**64 - 1), ("max_cpu_percent", 100),
                         ("max_processes", 2**32 - 2)):
        assert any(key in run for run in job_runs)
        assert any(key not in run for run in job_runs)
        prop, nullable = definitions["job.run"]["properties"][key]["anyOf"]
        assert nullable == {"type": "null"}
        assert prop["type"] == "integer"
        assert (prop["minimum"], prop["maximum"]) == (1, maximum)
    for sample in contract["requests"]:
        definition = definitions[sample["value"]["type"]]
        properties = set(definition["properties"])
        if sample["value"]["type"] == "job.run":
            for key in ("stream_output", "credential_ref", "credential_env",
                        "max_memory_bytes", "max_cpu_percent", "max_processes"):
                if key not in sample["value"]:
                    properties.remove(key)
        assert properties == set(sample["value"])
        assert set(definition["required"]) == set(sample["required"])
    assert schema["$defs"]["jobRun"]["properties"]["max_output_bytes"]["anyOf"][0]["maximum"] == MAX_OUTPUT_BYTES
    assert schema["$defs"]["jobWait"]["properties"]["timeout_ms"]["anyOf"][0]["maximum"] == MAX_WAIT_MS
    output = schema["$defs"]["jobOutput"]["properties"]
    assert output["max_bytes"]["maximum"] == MAX_OUTPUT_BYTES
    assert output["timeout_ms"]["maximum"] == MAX_WAIT_MS


@pytest.mark.parametrize("field", ["read_only", "read_write", "deny"])
def test_schema_job_filesystem_absolute_paths(field):
    schema = json.loads((ROOT / "docs/protocol.schema.json").read_text(encoding="utf-8"))
    fields = schema["$defs"]["jobFilesystemRestrictions"]["properties"]
    pattern = re.compile(fields[field]["items"]["pattern"])
    for path in ("/", "/work/data", "/work/*.pem", r"C:\work\data", "d:/work/data"):
        assert pattern.search(path)
    for path in ("work/data", "C:work/data", "C:/", "d:\\", "${WORKSPACE}/data"):
        assert not pattern.search(path)
    for path in (r"C:\work\**\*.pem", "C:/work/**/*.pem", "d:/work/key?.json"):
        assert bool(pattern.search(path)) == (field == "deny")
    if field == "deny":
        assert not pattern.search("C://work")
