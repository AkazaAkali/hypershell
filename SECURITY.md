# Security policy

There is no guaranteed security-response SLA. Reports should identify the exact commit, OS/kernel, architecture, profile and capability probe results.

## Reporting a vulnerability

Do not include exploit details, secrets or sensitive logs in a public issue. Open a private security issue on this repository: [private report](https://gitcode.com/openeuler/hypershell/issues/create?type=security).

That form creates a security issue visible only to the reporter and project members until it is fixed. From the repository Issues page, choose **安全漏洞**, then **报告安全漏洞**. If the private form is unavailable, open an issue that only asks for a private contact channel, and wait for a maintainer before sharing technical details.

Include a minimal reproducer, expected versus observed enforcement, the affected commit and platform, and whether the workload or caller controls the policy. Redact credentials and unrelated host data. There is no guaranteed response deadline.

## Trust boundary and limitations

- The host kernel, runtime installation, calling application and selected policy are trusted. Malicious root or another hostile process with the same UID is outside the threat model. Runtime file validation is not publisher authentication.
- A tool call can widen its filesystem policy through `restrictions.filesystem.add_read_only` and `add_read_write`. HyperShell does not judge these additions: the trusted calling Agent must approve them (by asking a person or through an automatic reviewer) before it sends them, and HyperShell applies them as sent. Profile and Job denies still win, a profile read-only path nested in an added writable path stays read-only, and `/` and the Linux `/dev` tree cannot be granted. Only backends that report the `filesystem.expansion` control receive such jobs.
- Unsupported policy obligations fail closed. Any explicitly allowed degradation changes the guarantees; inspect capability results and audit records. A skipped test is not evidence of isolation.
- Linux requires user/mount namespace filesystem isolation, no-new-privileges and seccomp. Default profiles also require real systemd user cgroup delegation. The backend probes for Landlock and adds it when available. Namespace setup failure always refuses execution, including when Landlock is available. A successful probe alone does not establish that a selected policy is ready.
- Filesystem grants expose host objects, not copies. Readonly mounts protect the sandbox's access to granted objects; they do not stop trusted host processes from changing those objects. Stdio is an explicit capability supplied by the caller. Root, procfs, sysfs and cgroup exposure are not substitutes for supported grants. See the filesystem restrictions below before selecting a broad directory grant.
- The namespace implementation and optional Landlock integration are validated by the workspace integration tests (`cargo test --workspace`) plus the adversarial isolation collection under `tests/isolation`. Compilation alone does not establish that these boundaries have been validated.
- The built-in profiles inherit host networking unless they declare `[network]`. Linux v1 explicit offline execution uses a private network namespace and seccomp. Non-offline Linux policies use the in-process Hypershell gateway behind an isolated-loopback bridge; destination, port, private-address and HTTP method/path rules are evaluated by the host-side gateway, and unsupported UDP/DPU controls fail closed.
- On macOS, a child process can leave the task's process group and survive after the main command exits. Hypershell cannot reliably check whether all such children have stopped. For now, every task that starts a process returns a cleanup error, even if the command itself succeeds. Hypershell keeps the task's scratch directory and reports `cleanup.completed=false` and `reaped=false`; the Python SDK raises `CleanupError`. Surviving children may still need to be stopped manually.
- macOS does not support hard memory/pids limits or PTY.
- Abrupt runtime death does not guarantee full descendant or scratch/cgroup cleanup. The normal cleanup contract must not be treated as a crash-recovery guarantee.

See [enforcement](docs/enforcement.md), [network boundaries](docs/network.md), [lifecycle](docs/lifecycle.md) and [filesystem](docs/filesystem.md).
