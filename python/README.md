# hypershell (Python)

Hypershell is a Python 3.11+ client for the Rust Runtime. On Linux, install the matching system package for `/usr/bin/hypershell` (openEuler RPM or Ubuntu DEB). On macOS, the native wheel includes the Runtime. `Sandbox` starts a private `hypershell serve --stdio` service and runs commands with a complete v1 policy. On Linux, `Executor` uses the same policy model to run Python in a fresh worker. The Linux execution path targets ordinary users with the required namespace, seccomp, and cgroup mechanisms. See [deployment](../docs/deployment.md#packaging-and-verification) and [macOS support gaps](../docs/macos-support-gaps.md).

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

Use `Sandbox.from_file("trusted.toml", workspace=workspace)` to select a complete v1 policy file. Supply absolute `workspace` and `agent_root` bindings when the selected policy references them. Rust validates declarations and prepares the runtime policy. A job can narrow filesystem grants or add denials with `filesystem`, `capability_drop`, and `additional_deny`. The SDK exposes `generation` and `instance_id` on the result alongside both digests.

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

## Build and test

On Linux, build the release packages with `python tools/build_release.py --artifacts rpm deb wheel`, or select just the formats you need. Install the matching system package and wheel from the output directory. For an editable SDK checkout with the system package already installed:

```bash
umask 0022
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
python -m pytest -q python/tests
```

Run `python -m pytest -q python/tests` from the repository root on all three platforms.
Pytest collects `common/` everywhere, `posix/` on Linux and macOS, and the host's
`linux/`, `macos/` or `windows/` directory. Put tests that simulate another OS in
the most widely supported directory their dependencies allow. Keep runtime skips
for missing host capabilities such as insufficient file descriptors.

The protocol tests run Cargo offline. Fetch dependencies in the root workspace
with `cargo fetch --locked` before the first run, including on Windows.
For local Linux tests, `HYPERSHELL_TEST_RUNTIME` can point to a trusted release build. On macOS, build the native Runtime before the editable install, or run `python tools/build_release.py --artifacts wheel` for the bundled wheel.

```bash
python3 -m pip install build wheel
python3 -m build --wheel --outdir dist python
python3 python/tools/verify_wheel.py dist/*.whl
```

On Linux, the SDK verifies ownership, mode, architecture and ELF format when it starts a service, executes the verified descriptor, then checks the Runtime version and proto=3. A missing system Runtime raises `RuntimeUnavailable` with an installation command. On macOS, the SDK also validates the bundled Runtime at import. See the [Python SDK guide](../docs/python-sdk.md) for the API and [cgroup delegation](../docs/cgroup-delegate.md) for Linux execution prerequisites.
