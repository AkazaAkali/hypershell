# Hypershell: Lightweight, Hardware-Aware, Multi-Backend Isolation for AI Agents

English | [简体中文](README.zh-CN.md)

Hypershell is an extensible sandboxing framework designed for AI agents and their execution workloads, aiming to provide lightweight, efficient, secure and hardware-aware isolation. It exposes two interfaces:

- **CLI** — launch and isolate whole agent applications (JiuwenSwarm, Hermes, OpenClaw and others).
- **Python SDK** — run high-risk tool calls and AI-generated code in isolated environments.

Backends cover Linux (user/mount namespaces, optional Landlock, seccomp, cgroups), macOS 26 arm64 (Seatbelt), and Windows 11 x64 (MXC process containers); MicroVM (firecracker) remains a planned backend. See [architecture](docs/architecture.md) and [security boundaries](SECURITY.md).

## Platform support

| Platform | Enforcement |
|---|---|
| Linux AArch64 / x86_64 | User/mount namespaces, optional Landlock, seccomp, cgroup v2; static musl runtime |
| macOS 26 arm64 | Native Seatbelt runtime |
| Windows 11 x64 | MXC process containers with launch-time policy; Job Object supervision |

Policy v1 and the controller are shared. Each build links its native backend. Linux Process is the ordinary-user execution path and uses Landlock when available. The macOS backend probes Seatbelt and rejects v1 requirements it cannot enforce, such as private namespaces. See [policy](docs/policy.md).

Linux uses delegated cgroup v2 in the default resource mode. Deployments that enforce limits in an outer cgroup can select [external resource management](docs/resources.md#资源管理模式). Read-only grants are subject to the [Linux filesystem checks](docs/filesystem.md#namespace-文件系统视图), including the checks on nested mounts.

Optional profile `[exec_rules]` checks submitted command arguments before preparing the task sandbox on all three platforms. Deny rules take precedence; omitted rules retain existing behavior, and the default templates allow unmatched commands. See [command rules](docs/policy.md#命令权限) for configuration, examples and limits.

The Windows backend maps the shared policy onto MXC: filesystem grants and denials become container path rules, and timeout, cancellation, disconnect and foreground-exit cleanup are enforced through a Job Object. MXC capabilities are probed up front and requirements the host cannot enforce — for example `filesystem.deny` without native deny-path support — are refused rather than relaxed. The backend is wired into the CLI, `serve --stdio`, and the Python SDK, and lives in its own cargo workspace (`crates/hypershell-backend-windows`) because the MXC SDK is a git dependency; build and acceptance for Windows, including the `win_amd64` wheel, are documented in [Windows acceptance](tests/windows/README.md).

## Quick start

Install the latest [release](https://gitcode.com/openeuler/hypershell/releases) with one command: it picks the right files for the platform (RPM/DEB for Linux x86_64/AArch64, the bundled wheel for macOS arm64, x64 packages for Windows), verifies every SHA256 checksum, installs the native package, and creates a `.venv` with the Python SDK:

```bash
curl -fsSL https://raw.gitcode.com/openeuler/hypershell/raw/master/packaging/install.sh | bash
```

Run the first sandboxed command (Linux; the SDK example is in [Python SDK](docs/python-sdk.md)):

```bash
hypershell run /bin/echo hello
```

Installer options (`--version`, `--venv`, `--skip-sdk`, `--apparmor`, `--cli`) and the Windows installer (`packaging/install.ps1`) are documented in the script headers; manual and offline installation is covered in [deployment](docs/deployment.md#packaging-and-verification).

## Run an AI agent

Verified launch templates are bundled for JiuwenSwarm and the Hermes agent CLI. One command scaffolds a personalized profile, and the launch directory stays the agent's writable task workspace, so the habitual command works from any project directory.

### JiuwenSwarm

JiuwenSwarm executes in-process (no gateway delegation) but derives both its data root and its `~/.config` sidecar from HOME. The template redirects HOME into the state root — a fake home — so every home-derived path stays inside the one granted tree while the project workspace stays writable and the project's `.venv` resolves the CLI. `jiuwenswarm-start` launches the whole service stack — the web UI is the normal access path, the CLI is secondary:

```bash
hypershell profile init jiuwenswarm
cd /path/to/project && hypershell run --profile jiuwenswarm -- jiuwenswarm-start
```

### Hermes

The Hermes template binds the agent's service tree through the `agent_root = "~/.hermes"` convention:

```bash
hypershell profile init hermes
cd /path/to/project && hypershell run --profile hermes -- hermes ...
```

The personalized copy shadows the bundled template under its own name; `profile list` shows both origins.

**Confining the agent, not just its CLI.** Agent CLIs are often thin clients that delegate tool execution to a long-lived, unsandboxed gateway over a unix socket inside the agent root — a channel filesystem grants alone cannot close (the socket lives in an authorized directory). The bundled template closes it: `[syscalls] session_control = true` allows the CLI to self-start the gateway as its own child, which lands inside the sandbox. Stop the host gateway for the duration of the run (for a systemd user service, `systemctl --user stop hermes-gateway`, then start it again afterwards) and the whole agent — model loop and every tool call — executes inside the sandbox, reusing the system-installed agent environment with no extra bootstrap. A private-home variant without the stop window is kept as a commented option in the template header. Verified end to end: `write_file` outside the grants fails with EROFS. Details and the full evidence chain are in [agent delegation](docs/agent-delegation.md).

### What the sandbox guarantees

Inside the sandbox the agent's service tree and the task workspace are the only writable areas: everything outside is read-only or invisible, the agent gets a private process view, and resource limits apply. The captured-output CLI suits non-interactive use (`--version`, `serve`); interactive TUI sessions are out of scope, and network egress is not yet confined. See the recipe header in `profiles/hermes.toml` and [policy](docs/policy.md) for what a profile declares. For other agents, start from `profile init NAME --from hermes --agent-root /path/to/agent` and adjust the grants.

## Python SDK

Build the requested release packages with `python tools/build_release.py --artifacts rpm deb wheel`. On Linux, install the matching RPM or DEB before running the SDK example. On Ubuntu 24.04, use the opt-in AppArmor package if the default policy blocks user namespaces. See [package installation and verification](docs/deployment.md#packaging-and-verification).

Install the Python SDK and run a minimal sandbox:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
```

```python
from tempfile import TemporaryDirectory
from hypershell import Sandbox

with TemporaryDirectory() as workspace, Sandbox(workspace=workspace) as sandbox:
    result = sandbox.run(["/usr/bin/true"], timeout=2, max_output_bytes=65536)
    print(result.exit_code, result.stdout)   # result.stdout is bytes
```

See [Python SDK](docs/python-sdk.md) for the API and phase support.

## Build from source

Prerequisites: stable Rust (>= 1.85), a native C toolchain, Git, and Python 3.11+ for the SDK.

Build and run the CLI (ARM64 Linux example):

```bash
umask 0022
rustup target add aarch64-unknown-linux-musl
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --locked --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/hypershell policy check python-code --json
./target/aarch64-unknown-linux-musl/release/hypershell run /bin/echo hello
```

For x86_64, macOS, offline builds, system dependencies, permission checks and optional Lima/QEMU, see [deployment preparation](docs/deployment.md). If `check` reports that cgroup delegation is unavailable, see [cgroup delegation](docs/cgroup-delegate.md). To build and validate the Windows backend, follow [Windows acceptance](tests/windows/README.md).

## Documentation

- [CLI](docs/cli.md), [Python SDK](docs/python-sdk.md), [protocol](docs/protocol.md), [policy](docs/policy.md)
- [Security and vulnerability reports](SECURITY.md), [enforcement](docs/enforcement.md), [lifecycle](docs/lifecycle.md)
- [Filesystem](docs/filesystem.md), [network](docs/network.md), [PTY](docs/pty.md), [audit](docs/audit.md), [learn](docs/learn.md)
- [Agent delegation](docs/agent-delegation.md), [cgroup delegation](docs/cgroup-delegate.md), [Zygote template](docs/zygote-template.md), [architecture](docs/architecture.md)
- [Deployment and packaging](docs/deployment.md), [contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md)

Hypershell is licensed under [Apache-2.0](LICENSE). Third-party components retain their own licenses.
