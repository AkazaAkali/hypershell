# Hypershell: Lightweight, Hardware-Aware, Multi-Backend Isolation for AI Agents

English | [简体中文](README.zh-CN.md)

Hypershell is an extensible sandboxing framework designed for AI agents and their execution workloads, aiming to provide lightweight, efficient, secure and hardware-aware isolation. It exposes two interfaces:

- **CLI** — launch and isolate whole agent applications (JiuwenSwarm, Hermes, OpenClaw and others).
- **Python SDK** — run high-risk tool calls and AI-generated code in isolated environments.

Backends cover Linux (user/mount namespaces, optional Landlock, seccomp, cgroups) and macOS 26 arm64 (Seatbelt); MicroVM (firecracker) remains a planned backend. See [architecture](docs/architecture-current.md) and [security boundaries](SECURITY.md).

## Platform support

| Platform | Enforcement |
|---|---|
| Linux AArch64 / x86_64 | User/mount namespaces, optional Landlock, seccomp, cgroup v2; static musl runtime |
| macOS 26 arm64 | Native Seatbelt runtime |

Unsupported policy requirements fail closed. See [security boundaries](SECURITY.md) and [enforcement](docs/enforcement.md).

Linux uses namespace filesystem isolation in every mode. `landlock = "auto"` adds Landlock when available; `required` requires it and `off` disables only that additional layer. See [policy modes](docs/policy.md) and the [pending namespace test plan](docs/namespace-testing.md).

On macOS, spawned tasks currently raise `CleanupError` because complete descendant cleanup cannot be confirmed. When an execution result was observed, inspect `error.details["result"]` for the exit reason and bounded output; cleanup remains unconfirmed and scratch is retained.

## Quick start

Prerequisites: stable Rust (>= 1.85), a native C toolchain, Git, and Python 3.11+ for the SDK. 

Build and run the CLI (ARM64 Linux example):

```bash
umask 0022
rustup target add aarch64-unknown-linux-musl
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --locked --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/hypershell check --profile python-code --json
./target/aarch64-unknown-linux-musl/release/hypershell run -- /bin/echo hello
```

For x86_64, macOS, offline builds, system dependencies, permission checks and optional Lima/QEMU, see [deployment preparation](docs/deployment.md). If `check` reports that cgroup delegation is unavailable, see [cgroup delegation](docs/cgroup-delegate.md).

Install the Python SDK and run a minimal sandbox:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
```

```python
from hypershell import Sandbox

with Sandbox(network="none") as sandbox:
    result = sandbox.run(["/usr/bin/true"], timeout=2, max_output_bytes=65536)
    print(result.exit_code, result.stdout)   # result.stdout is bytes
```

See [Python SDK](docs/python-sdk.md) for the full API, the Linux Executor and platform limits.

## Documentation

- [CLI](docs/cli.md), [Python SDK](docs/python-sdk.md), [protocol](docs/protocol.md), [policy](docs/policy.md)
- [Security and vulnerability reports](SECURITY.md), [enforcement](docs/enforcement.md), [lifecycle](docs/lifecycle.md)
- [Filesystem](docs/filesystem.md), [network](docs/network.md), [PTY](docs/pty.md), [audit](docs/audit.md), [learn](docs/learn.md)
- [cgroup delegation](docs/cgroup-delegate.md), [Zygote template](docs/zygote-template.md), [architecture](docs/architecture-current.md)
- [Deployment and packaging](docs/deployment.md), [contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md)

Hypershell is licensed under [Apache-2.0](LICENSE). Third-party components retain their own licenses.
