# Changelog

All notable changes to this project are documented here.

## Unreleased

- Added per-call --max-memory-bytes, --max-cpu-percent and --max-processes and corresponding SDK and job.run fields. Windows now defaults to 2 GiB, 50% of machine CPU and 128 processes. Reinstall Legacy with the matching release because older brokers reject these fields.
- Linux required mode with `devices_default = "allow"` now mounts `/dev/shm` as a separate tmpfs sized to the effective job memory limit. This affects bundled Linux profiles using required mode.
- Linux required cgroups now use the stricter of each profile limit and default when omitted. Explicit values may use the full profile allowance. OOM kills no longer target the whole group. Only a main command killed by SIGKILL with a recorded OOM kill reports Oom. Linux external mode and macOS reject explicit limits.
- With `audit.enabled = true`, `run` and `check` now use a [default audit directory](docs/audit.md) when `--audit-log` is omitted. With `audit.enabled = false`, specifying a path no longer forces logging. On Linux, `run` can now activate Seccomp Notify without an explicit path when `audit.record_denied` is enabled. Use `--no-seccomp-notify` to keep direct kernel denials.
- Linux, Windows and macOS profiles now accept `wall_time = "unlimited"`. Both Linux resource modes support it. Compatible profiles with `runtime.backend = "auto"` also accept it. Replace `wall_time = "0s"` in existing Linux `external` profiles before upgrading. Zero durations now fail validation. The bundled Linux `agent-base`, `hermes`, `jiuwenswarm` and `openclaw` profiles no longer set a runtime deadline. Per-job timeouts and output limits still apply.
- Windows MXC now enforces the bundled profiles' 120-second deadline even when no Job timeout is specified. A timeout during execution returns 124. Requesting a longer Job timeout returns 126 before launch. Use a custom profile with a longer `wall_time` or `"unlimited"` for longer jobs.
- Windows Legacy requires a matching installer registration. The 572-second workspace admission limit still applies to unlimited registrations. Queue rejections now report the reason and time spent waiting, and an active job in another workspace no longer causes a spurious cleanup failure for a timed-out waiter.

## 0.2.0

- Added opt-in `job.output` reads for `serve --stdio` on Linux, macOS Seatbelt and Windows MXC. The Python SDK exposes `Sandbox.start()`, replayable byte offsets, output iterators and `on_output` callbacks. The cumulative capture budget and `job.wait` result are unchanged.
- Windows MXC now flushes each forwarded output block so callers can read partial lines before the workload exits.
- Per-job filesystem additions: Job restrictions accept `filesystem.add_read_only` and `filesystem.add_read_write`, which add grants for one tool call after narrowing. The calling Agent approves them; HyperShell applies them as sent. Profile read-only paths nested in added writable paths stay read-only, and denies still win. `job.started`, `job.done` and `job.info` report the added grants as `expansion`.
- Backends opt in through the `filesystem.expansion` control: Linux, macOS Seatbelt and Windows MXC. Seatbelt now enforces read-only grants nested in writable ones.
- Python SDK: `Sandbox.run(filesystem={"add_read_only": [...], "add_read_write": [...]})` and `Result.expansion`. CLI: the same keys in `run --restrictions JSON`. Audit: `ExpansionApplied`.
- Bare executable names in command deny rules now match the file name in submitted executable paths on all platforms. Existing bare-name rules may deny invocations by absolute path that previously passed. Use a path in the first rule element to limit the match to that path. Allow rules retain their existing matching behavior.
- Managed network proxy enforcement on Linux: allowlist egress runs through a shared Rust L4 gateway (CONNECT passthrough with visible SNI required, ECH rejected, upstream addresses pinned, per-listener concurrency limits) or an optional mitmdump-based inspecting proxy; HTTP inspection stays tied to authorized TLS termination. Private TCP ingress can publish listeners on host loopback in offline or proxy mode, independent of egress; it requires a private PID namespace and a seccomp-restricted socket factory.
- Windows MXC network modes: host, offline and managed allowlist, with each proxy job restricted to a dedicated listener in a shared AppContainer gateway; private-network ingress requires an explicit permission and is reported as the native MXC action.
- Windows MXC filesystem deny rules support glob patterns, expanded per job with bounded scan and match budgets; explicit grants inside matched deny ranges are removed, match and removal counts are reported, and reparse-point hits or oversized scans fail preparation.
- Linux profiles may declare an explicit writable root (`/` under read_write) while keeping ordinary volumes and their permissions: devices and kernel filesystem views are installed separately, and individual files and directories can be masked. Missing or unmountable deny targets block startup, and explicit read-only symlinks are pinned and verified so protected links cannot be deleted, renamed or replaced.
- Linux jobs can authorize task-private shared memory and descriptor links on demand: a capacity-capped `/dev/shm` plus `/proc/self/fd` links cover Python process pools and Bash exec. Procfs availability is validated, and deny-rule paths are checked both as declared and as resolved so `/proc/self` resolving to the launcher PID cannot hide a conflict.
- Windows Legacy jobs can run concurrently, and Git command protections are aligned across platform profiles.
- Cross-platform installers: `packaging/install.sh` and `packaging/install.ps1` resolve the latest non-prerelease release, verify every file against SHA256SUMS, and install deb/rpm packages or a venv with the Python SDK. The README quick start installs packages instead of building from source, with a CI leg exercising the documented first command on all three platforms.
- `hypershell --version` appends the source revision when built with git metadata (`hypershell 0.2.0 (git <hash>[-dirty])`); source tarballs keep the plain version line. The Python SDK's runtime pinning accepts the well-formed revision suffix.
- Fixed: the Windows installer did not recognize checksum records in SHA256SUMS.windows, so published wheels and ZIP archives never passed verification.
- Fixed: `profile init` bound `${WORKSPACE}` and `${AGENT_ROOT}` with sequential replacements, silently rewriting a workspace path containing literal `${AGENT_ROOT}` text; placeholders are now bound in a single scan and unrepresentable bindings fail closed. Environment variable paths written by init are no longer expanded a second time at runtime.
- Fixed: `policy check` and `profile validate` reported declarations using `${AGENT_ROOT}` as fully verified because the CLI never binds it; the binding is now reported as missing and `policy explain` fails early with the binding name.
- Fixed: the Python SDK classified group- or other-writable system runtime ancestors as invalid runtimes instead of permission errors, misreported symlinks or non-directory path components as a missing runtime, and a race between streaming job submission and `job.wait` timeout selection could exceed the requested wait.

## 0.1.0

- Linux CLI and Python SDK with Landlock/seccomp enforcement, cgroup resource limits, bounded output, timeouts and process-tree cleanup.
- Native macOS 26 arm64 Seatbelt support with explicitly limited process-group cleanup; PTY and memory/pids quotas are unsupported.
- Windows 11 x64 backend on MXC process containers: launch-time filesystem path rules, Job Object supervision for timeout/cancel/cleanup, CLI, `serve --stdio` and Python SDK integration, and a `win_amd64` wheel.
- Private stdio control protocol version 3 with Base64 binary output. The earlier standalone socket service and its control commands have been removed.
- Linux Executor API with one-use Python clones (code/path/call, Future and async submission), Zygote backend and pools.
- `hypershell learn` drafts inactive policies from a trusted traced command for manual review.
- Platform wheel and self-contained sdist packaging with runtime integrity checks and bundled third-party license notices.
- Shared execution contracts, Linux and native macOS CI definitions, contributor guidance and security reporting instructions.
