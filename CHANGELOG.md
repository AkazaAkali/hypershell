# Changelog

All notable changes to this project are documented here.

## 0.1.0

- Linux CLI and Python SDK with Landlock/seccomp enforcement, cgroup resource limits, bounded output, timeouts and process-tree cleanup.
- Native macOS 26 arm64 Seatbelt support with explicitly limited process-group cleanup; PTY and memory/pids quotas are unsupported.
- Windows 11 x64 backend on MXC process containers: launch-time filesystem path rules, Job Object supervision for timeout/cancel/cleanup, CLI, `serve --stdio` and Python SDK integration, and a `win_amd64` wheel.
- Private stdio control protocol version 3 with Base64 binary output. The earlier standalone socket service and its control commands have been removed.
- Linux Executor API with one-use Python clones (code/path/call, Future and async submission), Zygote backend and pools.
- `hypershell learn` drafts inactive policies from a trusted traced command for manual review.
- Platform wheel and self-contained sdist packaging with runtime integrity checks and bundled third-party license notices.
- Shared execution contracts, Linux and native macOS CI definitions, contributor guidance and security reporting instructions.
