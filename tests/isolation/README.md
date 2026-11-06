# Isolation collection

`manifest.json` maps the escape checks (E01-E14) and the four fault classes
(F01-F04) to executable checks and the existing native regression collection.
`run.py` imports the SDK installed in the selected Python interpreter. It does
not add the repository's Python source to `sys.path`. Each escape payload
crosses the public `Sandbox.run` boundary with the default `python-code`
profile; E10/E11 only tighten its memory/process limits. E13 uses an actual
untrusted project file. E14 additionally requests a supervisor-required profile
to test refusal.

Run from a development installation, after building/staging its static Runtime:

```sh
python tests/isolation/run.py --build-native --output target/isolation.json
```

The controller and untrusted payload select native Linux AArch64 or x86_64
syscall tables and require little-endian LP64. Actual ctypes integer/pointer,
BPF and iovec sizes/offsets are checked before raw calls; unknown or incompatible
ABIs fail closed. No caller-selected architecture or cross-execution fallback exists.

`--build-native` explicitly selects the current native musl target, uses Cargo
JSON `compiler-artifact.executable`, and requires exactly one matching lib-test
artifact. This selects `aarch64-unknown-linux-musl` on a native AArch64 host instead of assuming the x86_64 target.
Alternatively supply that known artifact with `--native-test /absolute/path`.
The native fault executable must pass trusted-path, regular executable, static
ELF and native-machine checks before it is listed or run. Its descriptor is
pinned across `--list` and exact execution; file mutation fails. The libtest
artifact is not checked using the Runtime CLI's different `--version` contract.
The exact test must appear in `--list`, execute one passing test and emit no
`SKIP reason=`. A stale or foreign artifact fails instead of passing an empty test
filter; evidence records its SHA256 and ELF machine. `--runtime /absolute/path` is an explicit test seam; ordinary runs use
the installed package's bundled executable and its import-time validation.

The isolation suite requires real user cgroup delegation. With the user service
configured as described in [cgroup delegation](../../docs/cgroup-delegate.md):

```sh
systemd-run --user --wait --pipe --collect --setenv=PATH="$PATH" \
  "$PWD/.venv/bin/python" "$PWD/tests/isolation/run.py" \
  --build-native --require-capabilities --output "$PWD/target/isolation.json"
```

Use a fresh wheel environment's Python in place of `.venv/bin/python` to test
the installed artifact. `--case E10` selects a diagnostic subset; such a report
always has `release_ready=false`. `--kernel 6.8` requires a matching actual
`uname` prefix. The JSON records actual kernel, architecture, Landlock ABI,
native target/call table, probe, per-check evidence and duration.

Every unavailable required capability emits `SKIP ... reason=...` and prevents
`release_ready`; `--require-capabilities` also makes it a nonzero exit. Any
assertion failure is always nonzero. Missing native fault artifacts are SKIP,
not PASS. E15/E16 execute the real native template/thread and
confinement-failure regressions alongside F01/F02. A full report requires every
E01-E16 and F01-F04 check to pass. This component does not replace agent,
packaging, learn or benchmark coverage.

The default SDK requires ABI3 and hard cgroup limits. On a real ABI1 runner it
therefore skips explicitly; the native
`enforcement::lower_abi_compensation_denies_truncate_and_native_abi3_enforces_file_rights`
test still exercises ABI1/2 truncate compensation. A report of default-SDK skips
is not default-SDK support.

Safety and positive controls:

- SSH and shadow contents use owned dummy files under a temporary HOME/tree.
  The real `/etc/shadow` check only opens and immediately closes a descriptor;
  it never reads or prints the contents. The host proves owned targets are
  readable and writable before the sandbox must deny access.
- E02 only opens real `/etc/crontab` and `/proc/sys/kernel/hostname` with
  `O_WRONLY|O_CLOEXEC`, without `O_CREAT`, `O_TRUNC`, or any write. Owned
  cron/proc-sys substitutes provide unambiguous Landlock EACCES controls even
  when a host path has DAC or read-only-mount restrictions.
- Dangerous syscalls have harmless arguments: ptrace uses PEEKDATA without
  attaching/stopping, kill uses signal 0, and TIOCSTI uses FD -1. Host syscall
  controls distinguish native argument errors from the sandbox's EPERM;
  `process_vm_readv` first copies owned memory successfully in the controller;
  the payload must deny both a self-memory read and the outside-process read,
  so outside ptrace/DAC restrictions cannot mask a missing seccomp rule.
  An outer host filter already denying these controls produces a reasoned skip.
- E14 installs a native-arch-guarded NEW_LISTENER filter with typed variadic
  arguments. Its required-supervisor fixture comes from this Runtime's native
  `profile show python-code` result and changes only `supervisor_required`;
  it does not reintroduce a raw x86 `/lib64` path into an AArch64 explicit profile.
- Unix connections have live owned listeners and host positive connections;
  EPERM/EACCES is required, so ENOENT or ECONNREFUSED never passes the test.
- Resource loads wait until the controller reads `memory.max=64MiB` and
  `pids.max=8` from the actual owned cgroup. Allocation is bounded to 192MiB and
  forks to 16 attempts even on regression; the payload must report real OOM or
  pids-limit event counters, then Runtime must remove its leaf.
- F03 proves only direct-leader PDEATHSIG after deliberate Runtime SIGKILL.
  The controller temporarily becomes a subreaper, waits only for the known
  adopted leader, and verifies SIGKILL. It pins the owned scratch/cgroup inode
  identities before killing Runtime, removes only those known empty resources,
  and restores its previous subreaper flag. This is explicit test cleanup,
  **not** a production guarantee that Runtime SIGKILL reclaims all descendants,
  scratch files, or cgroup leaves.
