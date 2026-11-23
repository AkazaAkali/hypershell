# hypershell (Python)

Hypershell is a Python 3.11+ client for its bundled Rust Runtime. `Sandbox` starts an owned `hypershell serve --stdio` service and runs commands with a complete v1 policy. On Linux, `Executor` uses the same policy model to run Python in a fresh worker. The Linux execution path targets ordinary users with the required namespace, seccomp, and cgroup mechanisms. See [macOS support gaps](../docs/macos-support-gaps.md) for the macOS status.

## Run a command

```python
from pathlib import Path
from hypershell import Sandbox

workspace = Path("/home/alice/agent-work")
with Sandbox(profile="python-code", workspace=workspace) as sandbox:
    result = sandbox.run(
        ["/usr/bin/python3", "-I", "task.py"],
        timeout=5,
        env={"TASK_ID": "example"},
    )
    print(result.returncode)
    print(result.stdout)
    print(result.document_hash, result.policy_hash)
```

Use `Sandbox.from_file("trusted.toml", workspace=workspace)` to select a complete v1 policy file. Supply absolute `workspace` and `agent_state` bindings when the selected policy references them. Rust validates declarations and prepares the runtime policy. A job can narrow filesystem grants or add denials with `filesystem`, `capability_drop`, and `additional_deny`. The SDK exposes `generation` and `instance_id` on the result alongside both digests.

In a trusted profile, set `[isolation]` fields `process_view`, `ipc_scope`, and `hostname_scope` to `private` or `inherit`. Set `hostname = "agent-runner"` with `hostname_scope = "private"` to give the Linux task a custom hostname. With `hostname_scope = "inherit"`, omit `hostname` to use the launcher's UTS namespace. [Policy isolation views](../docs/policy.md#隔离视图)

Output is captured as bytes with a combined 1 MiB IPC ceiling. Nonzero workload exits and timeouts return a `Result`. Policy, protocol, setup and cleanup failures raise `HypershellError` or a corresponding subclass. The context manager closes the private service and checks cleanup.

## Run Python code

```python
from hypershell import Executor

with Executor(profile="python-code", workspace=workspace) as executor:
    result = executor.run(code="print(6 * 7)", timeout=5)
    print(result.stdout)
```

`Executor` also accepts an authorized script path or a `module:function` call with JSON arguments. Its `workers` argument bounds local SDK submissions. Each task uses a fresh isolated worker.

## Build and stage

For a local editable checkout on native Linux, follow the [deployment prerequisites](../docs/deployment.md), including cgroup delegation for real execution. Stage the native release and install it in a virtual environment.

```bash
umask 0022
python3 python/tools/stage_runtime.py --build
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
python -m pytest -q python/tests
```

The staging helper builds the native static musl release on Linux or the native arm64 release on macOS. It validates the binary and replaces the package-local ignored artifact atomically. `--source` can point to the same repository native release location. The wheel bundles both the binary and its provenance.

```bash
python3 -m pip install build wheel
python3 -m build --wheel --outdir dist python
python3 python/tools/verify_wheel.py dist/*.whl
```

At import the SDK verifies ownership, mode, architecture, executable format and version at the fixed package-local path. The service repeats verification and checks proto=3 during startup. On Linux it executes the verified descriptor. See the [Python SDK guide](../docs/python-sdk.md) for the Sandbox and Executor APIs.
