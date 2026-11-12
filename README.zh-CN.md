# Hypershell: 面向AI Agent的轻量级、硬件亲和、多后端隔离框架

[English](README.md) | 简体中文

Hypershell 是一个面向AI Agent及其执行工作负载设计的可扩展沙箱框架，旨在提供轻量、高效、安全且硬件亲和的隔离能力。它提供两种接口：

- **CLI：** 启动并隔离整个 Agent 应用（JiuwenSwarm、Hermes、OpenClaw 等）。
- **Python SDK：** 在隔离环境中执行工具调用、AI 生成代码等高风险操作。

后端覆盖 Linux（user/mount namespace、可选 Landlock、seccomp、cgroups）与 macOS 26 arm64（Seatbelt）；MicroVM（firecracker）仍是计划中的后端。详见[架构](docs/architecture-current.md)与[安全边界](SECURITY.md)。

## 平台支持

| 平台 | 强制机制 |
|---|---|
| Linux AArch64 / x86_64 | user/mount namespace、可选 Landlock、seccomp、cgroup v2；静态 musl Runtime |
| macOS 26 arm64 | 原生 Seatbelt Runtime |

不支持的要求会失败关闭。详见[安全边界](SECURITY.md)与[隔离机制](docs/enforcement.md)。

Linux 始终使用 namespace 文件系统隔离；`landlock = "auto"` 默认在可用时叠加 Landlock，`required` 要求该增强层可用，`off` 仅关闭增强层。详见[策略模式](docs/policy.md)和[待执行的 namespace 测试计划](docs/namespace-testing.md)。

在 macOS 上，已启动的任务目前会因无法确认完整后代清理而抛出 `CleanupError`。若已观察到执行结果，可从 `error.details["result"]` 查看退出原因及有界输出；清理仍未确认，scratch 会保留。

## 快速开始

前置条件：稳定版 Rust（>= 1.85）、原生 C 工具链、Git，以及用于 SDK 的 Python 3.11+。

构建并运行 CLI（以 ARM64 Linux 为例）：

```bash
umask 0022
rustup target add aarch64-unknown-linux-musl
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --locked --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/hypershell check --profile python-code --json
./target/aarch64-unknown-linux-musl/release/hypershell run -- /bin/echo hello
```

x86_64、macOS、离线构建、系统依赖、权限检查与可选的 Lima/QEMU 见[部署准备](docs/deployment.md)。若 `check` 提示 cgroup 委托不可用，见 [cgroup 委托](docs/cgroup-delegate.md)。

安装 Python SDK 并运行最小沙箱：

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
```

```python
from hypershell import Sandbox

with Sandbox(network="none") as sandbox:
    result = sandbox.run(["/usr/bin/true"], timeout=2, max_output_bytes=65536)
    print(result.exit_code, result.stdout)   # result.stdout 为 bytes
```

完整 API、Linux Executor 与平台限制见 [Python SDK](docs/python-sdk.md)。

## 文档

- [CLI](docs/cli.md)、[Python SDK](docs/python-sdk.md)、[协议](docs/protocol.md)、[策略](docs/policy.md)
- [安全与漏洞报告](SECURITY.md)、[隔离机制](docs/enforcement.md)、[生命周期](docs/lifecycle.md)
- [文件系统](docs/filesystem.md)、[网络](docs/network.md)、[PTY](docs/pty.md)、[审计](docs/audit.md)、[learn](docs/learn.md)
- [cgroup 委托](docs/cgroup-delegate.md)、[Zygote 模板](docs/zygote-template.md)、[架构](docs/architecture-current.md)
- [部署与打包](docs/deployment.md)、[贡献指南](CONTRIBUTING.md)、[变更记录](CHANGELOG.md)

Hypershell 使用 [Apache-2.0](LICENSE) 许可。第三方组件保留各自许可。
