# Hypershell

[English](README.md) | 简体中文

**面向 AI Agent 的轻量级、多后端隔离基础设施。**

Hypershell 是一个面向 AI Agent 及其执行工作负载设计的可扩展沙箱框架，旨在提供轻量、高效、安全且硬件亲和的隔离能力。

项目提供两种统一的对外接口：

- **CLI：** 一键启动并隔离整个 AI Agent，包括 JiuwenSwarm、Hermes、OpenClaw 等 Agent 应用及其受控的子进程。
- **Python SDK：** 为工具调用、AI 生成代码执行等高风险操作提供独立的隔离执行环境。

Hypershell 基于统一的 Rust Core 和可插拔后端架构，探索跨平台的多种隔离技术：

- **Linux：** 基于 Landlock、seccomp、namespaces 和 cgroups 实现轻量级进程隔离。
- **macOS：** 基于 Seatbelt 实现原生进程沙箱隔离。
- **MicroVM：** 基于 firecracker 及支持快照能力的实现，提供更强的虚拟机级隔离。

同时，Hypershell 探索通过进程级 Copy-on-Write（COW）、预初始化 Worker Pool、虚拟机快照与恢复等技术，降低沙箱创建和任务执行开销。

**我们的目标是让安全隔离成为 AI Agent 生态中轻量化、可组合、可扩展的基础设施。**

---

**Secure Isolation as the Foundation of AI Agents.**

## 平台支持

| 平台 | 强制机制 | 要求与限制 |
|---|---|---|
| Linux AArch64（主要）/ x86_64（小端 LP64） | Landlock、seccomp、cgroup v2；静态 musl Runtime | 默认 profile 需要 Landlock ABI 3 和真实的 systemd 用户 cgroup 委托。更高 ABI 的内核运行同一 ABI3 契约，不依赖 ABI4+ 功能。 |
| macOS 26 arm64 | 原生 Seatbelt Runtime | 仅进程组清理；无 PTY，也无硬性内存/pids 限额。另建 session 的后代可能逃逸取消。内核构建变化后需重建。显式文件拒绝同样约束内置设备授权；sysctl 读取使用精确名称白名单。 |

不支持的策略要求会失败关闭。Exec 默认 `network=none`，用于离线执行；`network=host` 允许访问 localhost、私网及云元数据。尚未实现受限出网。详见[安全边界](SECURITY.md)。

## 构建与运行

使用稳定版 Rust（最低 1.85）、rustfmt、Clippy 及 Python 3.11+（用于 SDK）。在 ARM64 Linux 的仓库根目录运行：

```bash
rustup target add aarch64-unknown-linux-musl
rustup component add rust-docs
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --locked --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/hypershell check --profile python-code --json
./target/aarch64-unknown-linux-musl/release/hypershell run -- /bin/echo hello
```

musl 目标使用 Rust 自带的 `rust-lld`；普通 `cargo build` 使用宿主目标。默认 Linux profile 需要先配置 [cgroup 委托](docs/cgroup-delegate.md)。`check --probe-only` 返回零仅表示探测结束；应使用 profile 检查判断就绪状态。不要用降级掩盖未满足的要求。

原生 Linux x86_64 将上述所有 AArch64 目标与产物路径替换为 `x86_64-unknown-linux-musl`。

在原生 macOS 26 arm64 上，将目标替换为 `aarch64-apple-darwin`，省略 Linux linker PATH 设置。构建会嵌入与系统版本绑定的 probe；系统升级后执行 `cargo clean -p hypershell-core` 再重新构建。

## Python SDK

先构建上面的原生 release：

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
```

```python
from hypershell import Sandbox

with Sandbox(network="none") as sandbox:
    result = sandbox.run(["/usr/bin/true"], timeout=2, max_output_bytes=65536)
    out = sandbox.run(["/bin/sh", "-c", "pwd"], env={"LANG": "C"})
    assert result.execution_ok and result.cleanup_completed
    print(result.stdout)   # bytes
    print(result.cleanup)  # process_tree (Linux)、process_group (macOS)
```

`cleanup_completed` 只确认所报告范围内的清理。`reaped` 表示完整进程树回收，在 macOS 上保持 false。普通非零退出与超时返回 `Result`；控制、协议及清理失败抛出 `HypershellError`。SDK 参数只能收紧所选策略。交互 PTY 需要 Linux CLI。Linux 还提供已实现的 Executor API，支持一次性 Python clone 的 code/path/call、Future 和 async 提交，各任务独立编译策略并受真实限额约束。macOS 不提供 Executor 和进程池；两平台均可通过 Sandbox 执行命令。流式输出和 session 支持尚未实现。结果必须包含明确的 cleanup 证据，缺失该字段的旧响应会被拒绝。运行时打包读取原生 release 路径；`--source` 只能指定同一路径。

`job.run` 还接受可选 base64 `stdin` 载荷（<= 1 MiB），Linux 命令/Zygote 和 macOS 命令均逐字节传入子进程 fd 0。任务不能通过 fd 0 修改输入，内容写入和读取期间均无临时文件路径；否则 stdin 默认为 `/dev/null`。

私有 proto=2 stdio 服务由调用它的 SDK 持有。独立 socket 服务与 ps/inspect/kill CLI 命令已移除；任务生命周期请求仍通过 stdio 提供。

## learn 权限草稿

Linux `learn` 跟踪可信的宿主命令，生成处于未激活状态的 0600 策略草稿供人工审阅。它需要 `/usr/bin/strace`，拒绝覆盖已有输出，且不隔离被跟踪命令、不激活观测到的权限：

```bash
./target/aarch64-unknown-linux-musl/release/hypershell learn --output draft.toml --timeout 10 -- /bin/true
```

详见 [learn 使用与限制](docs/learn.md)。

## 打包

```bash
python -m pip install build
python -m build --wheel --outdir dist python
python python/tools/verify_wheel.py dist/*.whl
```

wheel 捆绑经过校验的原生 Runtime，安装时无需 Rust 编译器。仓库构建会收集锁定的 Cargo 依赖声明与构建工具链的标准库声明（含 musl 部分）；需安装 `rust-docs`；构建可能为收集其他目标的声明而获取锁定依赖。wheel 与 sdist 均保留这些声明。仓库内 build backend 位于 `python/tools/`，避免前端发现时扫描生成的工程元数据。wheel 校验还会拒绝缺失或过期的 Python 模块。依赖或工具链变化时请重建刷新。独立分发二进制时应随附同一构建生成的声明。

[贡献指南](CONTRIBUTING.md)列出了 Rust、已安装 SDK 和共享契约检查。CI 包含 Linux 与原生 macOS job，但配置存在不代表 hosted 运行通过。能力跳过不构成隔离保证。JiuwenSwarm 集成仅验证过 CLI 帮助/启动；Hermes 和 OpenClaw profile 仍为未认证占位项。

## 文档

- [CLI](docs/cli.md)、[Python SDK](docs/python-sdk.md)、[协议](docs/protocol.md)、[策略](docs/policy.md)
- [安全与漏洞报告](SECURITY.md)、[隔离机制](docs/enforcement.md)、[生命周期](docs/lifecycle.md)
- [文件系统](docs/filesystem.md)、[网络](docs/network.md)、[PTY](docs/pty.md)、[审计](docs/audit.md)、[learn](docs/learn.md)
- [cgroup 委托](docs/cgroup-delegate.md)、[Zygote 模板](docs/zygote-template.md)、[架构](docs/architecture-current.md)
- [变更记录](CHANGELOG.md)、[贡献指南](CONTRIBUTING.md)

Hypershell 使用 [Apache-2.0](LICENSE) 许可。第三方组件保留各自许可。
