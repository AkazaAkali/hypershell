# Changelog

All notable changes to this project are documented here.

## Unreleased

- Added opt-in `job.output` reads for `serve --stdio` on Linux, macOS Seatbelt and Windows MXC. The Python SDK exposes `Sandbox.start()`, replayable byte offsets, output iterators and `on_output` callbacks. The cumulative capture budget and `job.wait` result are unchanged.
- Windows MXC now flushes each forwarded output block so callers can read partial lines before the workload exits.
- Per-job filesystem additions: Job restrictions accept `filesystem.add_read_only` and `filesystem.add_read_write`, which add grants for one tool call after narrowing. The calling Agent approves them; HyperShell applies them as sent. Profile read-only paths nested in added writable paths stay read-only, and denies still win. `job.started`, `job.done` and `job.info` report the added grants as `expansion`.
- Backends opt in through the `filesystem.expansion` control: Linux, macOS Seatbelt and Windows MXC. Seatbelt now enforces read-only grants nested in writable ones.
- Python SDK: `Sandbox.run(filesystem={"add_read_only": [...], "add_read_write": [...]})` and `Result.expansion`. CLI: the same keys in `run --restrictions JSON`. Audit: `ExpansionApplied`.
- Bare executable names in command deny rules now match the file name in submitted executable paths on all platforms. Existing bare-name rules may deny invocations by absolute path that previously passed. Use a path in the first rule element to limit the match to that path. Allow rules retain their existing matching behavior.

## 0.1.0

- Linux CLI and Python SDK with Landlock/seccomp enforcement, cgroup resource limits, bounded output, timeouts and process-tree cleanup.
- Native macOS 26 arm64 Seatbelt support with explicitly limited process-group cleanup; PTY and memory/pids quotas are unsupported.
- Windows 11 x64 backend on MXC process containers: launch-time filesystem path rules, Job Object supervision for timeout/cancel/cleanup, CLI, `serve --stdio` and Python SDK integration, and a `win_amd64` wheel.
- Private stdio control protocol version 3 with Base64 binary output. The earlier standalone socket service and its control commands have been removed.
- Linux Executor API with one-use Python clones (code/path/call, Future and async submission), Zygote backend and pools.
- `hypershell learn` drafts inactive policies from a trusted traced command for manual review.
- Platform wheel and self-contained sdist packaging with runtime integrity checks and bundled third-party license notices.
- Shared execution contracts, Linux and native macOS CI definitions, contributor guidance and security reporting instructions.
