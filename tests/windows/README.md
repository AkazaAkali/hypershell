# Windows MXC acceptance

Run from an ordinary account on a Windows 11 x64 VM. The host must allow
IPv4 and IPv6 loopback for the unsandboxed control commands.

```powershell
$manifest = 'crates/hypershell-backend-windows/Cargo.toml'
cargo test --manifest-path $manifest --target x86_64-pc-windows-msvc --locked --lib
cargo build --manifest-path $manifest --target x86_64-pc-windows-msvc --features cli --locked --release
$runtime = (Resolve-Path 'crates/hypershell-backend-windows/target/x86_64-pc-windows-msvc/release/hypershell.exe').Path
& $runtime check --probe-only --json
py -m build --wheel python
py -m pip install (Get-ChildItem python/dist/*-win_amd64.whl | Select-Object -ExpandProperty FullName)
py tests/windows/smoke.py --runtime $runtime --sdk --require-deny-glob
```

Use a clean Python environment for the wheel installation. Both CLI and SDK
exercise the implicit Windows profile and verify workspace writes and denial
of a file the host can read. A missing executable checks both interfaces
report runtime status 125, no workload stdout, and a useful diagnostic;
the SDK must also report no process ID and a runtime error. The SDK test runs against the installed
bundle and checks IPv4 and IPv6 loopback denial against reachable host
listeners and round-trips binary data over stdin and stdout. On MXC it
also waits for both stdout and stderr fragments without a newline before
allowing the workload to finish, then checks the complete output. The timeout,
cancellation, disconnect and foreground-exit cases exercise task cleanup.
Cancellation, disconnect and foreground exit hold a Windows synchronization
handle to a live descendant to confirm exit.
The installed SDK also exercises `Executor.run(code=...)`,
`Executor.run(path=...)`, and `Executor.call(...)`. The SDK supplies the
base interpreter of the calling Python environment, and the MXC policy
grants that interpreter installation read-only access for Python jobs.

Use `--require-deny-glob` for Windows MXC release acceptance. The CLI test
checks Profile and Job glob denies, unaffected files, per-pattern match counts,
removal of overlapping read-only and read-write grants, writable ancestor
warnings and rejection of matching reparse points. The flag requires the
built-in `windows-tool-execution` profile (also the default) and native
deny-path support. Missing prerequisites produce `UNVERIFIED` and exit status 2.
Release acceptance also requires the remaining native filesystem and network
policy scenarios.

For routine MXC testing, omitting the flag allows the other checks to pass
on hosts without native deny-path support. The final `SKIP` line identifies
the unverified glob checks. Legacy runs do not exercise MXC glob denies.

For an apples-to-apples run, use the same candidate build, PowerShell
executable, and SDK wheel in both invocations. Only the selected profile
changes; workspace, launch failure, exit status, direct loopback, binary
stdio, and task cleanup assertions are shared. DNS behavior and the
absence of PSEC are separate platform qualifications, not weaker common
assertions. The default-MXC regression is also tested when omitting
`--profile`.

```powershell
py tests/windows/smoke.py --runtime $runtime --profile windows-tool-execution --powershell $pwsh --sdk
py tests/windows/smoke.py --runtime $runtime --profile windows-legacy --powershell $pwsh --sdk
```

## Legacy qualification (not part of the runtime)

Once a candidate runtime exists, prove the native guest does not offer PSEC
using the original binary, then exercise explicit Legacy selection and the
same Windows behavior checks using the candidate. A newer Windows VM with working
PSEC must be rejected as evidence for this gate; it is still useful for MXC
regression. Include `--sdk` with the candidate wheel installed in an isolated
Python environment to cover the SDK path.

```powershell
py tests/windows/qualify_legacy.py --mxc-baseline C:\Test\baseline\hypershell.exe --runtime C:\Test\candidate\hypershell.exe --sdk
```

### Distinguishing VM mechanism tests from native no-MXC acceptance

A VM with PSEC can cover mechanism tests and explicit Legacy execution,
but it cannot qualify a host without MXC. The no-MXC runner requires the
original binary to explicitly report PSEC absent; a build number or a
substituted mock probe is not enough. It records the Windows edition and
build, selected backend, and both executable hashes before running smoke.
Legacy checks direct network blocking and inherits system DNS; do not
interpret the result as full offline isolation.

### Product guard qualification (disposable Windows VM)

The Windows account-native test binary includes the ignored test
`guard_acceptance::product_guard_start_and_cleanup`. Run it only as SYSTEM in
a disposable workgroup VM, with `HYPERSHELL_TEST_PRODUCT_GUARD_ROOT` pointing
to a freshly provisioned local NTFS fixture. Use a protected SYSTEM-owned
`journal` directory with inheritable full control for SYSTEM and Builtin
Administrators only. In a separate `work` directory readable by Builtin
Users, create `task-temp` and two SYSTEM-owned files with protected DACLs:
`allowed.txt` (Users read-only) and `protected-world.txt` (Everyone modify).
Both must initially contain exactly `fixture`, without a line ending.

The test verifies a mismatched account SID is rejected before authorization,
and checks the persisted lease during file authorization. It drives the
actual guard through a missing executable and a fixed restricted process
that writes only the allowed file. Verify the original file security
descriptors match exactly before and after the test. The Win11 26H2 VM passed
this test with a clean journal and no disposable account left. This does
not qualify an installed CLI, interrupted file-ACL recovery, or a host
without MXC.
