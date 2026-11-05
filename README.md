# Hypershell

English | [简体中文](README_ZN.md)

**Lightweight, Multi-Backend Isolation Infrastructure for AI Agents.**

Hypershell is an extensible sandboxing framework designed to provide lightweight, secure, hardware-aware and efficient isolation for AI agents and their execution workloads.

It provides two unified interfaces:

- **CLI** — Launch and isolate entire AI agents, including JiuwenSwarm, Hermes, OpenClaw, and other agent applications.
- **Python SDK** — Run high-risk operations such as tool invocations and AI-generated code execution in isolated environments.

Powered by a shared Rust core and a pluggable backend architecture, Hypershell aims to support multiple isolation technologies across platforms:

- **Linux:** Landlock, seccomp, namespaces, and cgroups for lightweight process-level isolation.
- **macOS:** Seatbelt-based native process sandboxing.
- **MicroVM:** Lightweight virtualization powered by firecracker and snapshot-capable implementations.

Hypershell also explores low-overhead execution techniques, including process-level Copy-on-Write (COW), pre-initialized worker pools, and VM snapshot/restore, to reduce sandbox creation and execution costs.

**Our goal is to make secure isolation a lightweight and composable foundation for the AI agent ecosystem.**

## Platform support

| Platform | Enforcement | Requirements and limitations |
|---|---|---|
| Linux AArch64 (primary) / x86_64 (little-endian LP64) | Landlock, seccomp, cgroup v2; static musl runtime | Default profiles require Landlock ABI 3 and real systemd user cgroup delegation. Higher-ABI kernels run the same ABI-3 contract; ABI 4+ features are not required. |
| macOS 26 arm64 | Native Seatbelt runtime | Process-group cleanup only; no PTY or hard memory/pids limits. Descendants that create another session may escape cancellation. Rebuild after kernel build changes. Explicit file denials also apply to built-in device grants; sysctl reads use an exact-name allowlist. |

Unsupported policy requirements fail closed. `network=none` is the offline default for Exec; `network=host` permits localhost, private networks and cloud metadata access. Restricted egress is not implemented. See [security boundaries](SECURITY.md).

## Build and run

Use stable Rust (declared minimum 1.85), rustfmt, Clippy and Python 3.11+ for the SDK. Run these commands from the repository root on ARM64 Linux:

```bash
rustup target add aarch64-unknown-linux-musl
rustup component add rust-docs
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --locked --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/hypershell check --profile python-code --json
./target/aarch64-unknown-linux-musl/release/hypershell run -- /bin/echo hello
```

The musl target uses Rust's bundled `rust-lld`; plain `cargo build` selects the host target. Configure [cgroup delegation](docs/cgroup-delegate.md) before using default Linux profiles. `check --probe-only` returning zero only means probing completed; use a profile check to assess readiness. Do not enable degradation just to hide an unavailable requirement.

For native Linux x86_64, replace every AArch64 target and artifact path above with `x86_64-unknown-linux-musl`.

On a native macOS 26 arm64 host, replace the target with `aarch64-apple-darwin` and omit the Linux linker PATH setup. The build embeds an OS-specific probe; after an OS upgrade, run `cargo clean -p hypershell-core` and rebuild.

## Python SDK

After building the native release above:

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
    print(result.cleanup)  # process_tree (Linux), process_group (macOS)
```

`cleanup_completed` confirms only the reported scope. `reaped` means complete process-tree cleanup and remains false on macOS. Normal nonzero exits and timeouts return a `Result`; control, protocol and cleanup failures raise `HypershellError`. SDK options only tighten the selected policy. Interactive PTYs require the Linux CLI. Linux also provides the implemented Executor API for one-use Python clones: code/path/call, Future and async submission, with independently compiled policies and real per-job limits. Executor and pools are unavailable on macOS; Sandbox supports commands on both platforms. Streaming output and session support remain unimplemented. Results must include explicit cleanup evidence; older responses missing it are rejected. Runtime staging reads the native release path; `--source` may only name that same path.

`job.run` also accepts an optional base64 `stdin` payload (<= 1 MiB) delivered byte-for-byte to the child's fd 0 for finite input, on Linux commands/Zygote and macOS commands. The input cannot be modified through fd 0 and has no temporary pathname while its contents are written or consumed; stdin otherwise defaults to `/dev/null`.

The private proto=2 stdio service remains owned by its SDK caller. The standalone socket service and ps/inspect/kill CLI commands have been removed; job lifecycle requests remain available through stdio.

## Learn permission drafts

Linux `learn` traces a trusted host command and writes an inactive 0600 policy draft for manual review. It requires `/usr/bin/strace`, refuses an existing output, and does not sandbox the traced command or activate observed permissions:

```bash
./target/aarch64-unknown-linux-musl/release/hypershell learn --output draft.toml --timeout 10 -- /bin/true
```

See [learn usage and limits](docs/learn.md).

## Packaging

```bash
python -m pip install build
python -m build --wheel --outdir dist python
python python/tools/verify_wheel.py dist/*.whl
```

The wheel bundles a checked native runtime and needs no Rust compiler at installation time. Repository builds collect locked Cargo dependency notices and the build toolchain's standard-library notices (including musl portions); `rust-docs` must be installed; the build may fetch locked dependencies for other targets to collect their notices. Both wheel and sdist retain these notices. The in-tree build backend lives under `python/tools/` so frontend backend discovery does not scan generated project metadata. Wheel verification also rejects missing or stale Python modules. Refresh them by rebuilding when dependencies or the toolchain change. Standalone runtime distributions must carry the same notices alongside the binary.

[Contributing](CONTRIBUTING.md) lists the Rust, installed-SDK and shared-contract checks. CI includes Linux and native macOS jobs; configuration alone is not a successful hosted run. Hosted capability skips do not establish isolation guarantees. JiuwenSwarm integration has only been verified for CLI help/startup; Hermes and OpenClaw profiles remain uncertified placeholders.

## Documentation

- [CLI](docs/cli.md), [Python SDK](docs/python-sdk.md), [protocol](docs/protocol.md), [policy](docs/policy.md)
- [Security and vulnerability reports](SECURITY.md), [enforcement](docs/enforcement.md), [lifecycle](docs/lifecycle.md)
- [Filesystem](docs/filesystem.md), [network](docs/network.md), [PTY](docs/pty.md), [audit](docs/audit.md), [learn](docs/learn.md)
- [cgroup delegation](docs/cgroup-delegate.md), [Zygote template](docs/zygote-template.md), [architecture](docs/architecture-current.md)
- [Changelog](CHANGELOG.md), [contributing](CONTRIBUTING.md)

Hypershell is licensed under [Apache-2.0](LICENSE). Third-party components retain their own licenses.
