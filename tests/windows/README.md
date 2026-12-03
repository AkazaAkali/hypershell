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
py tests/windows/smoke.py --runtime $runtime --sdk
```

Use a clean Python environment for the wheel installation. Both CLI and SDK
exercise the implicit Windows profile and verify workspace writes and denial
of a file the host can read. A missing executable checks that both interfaces
preserve the MXC launch diagnostic. The SDK test runs against the installed
bundle and checks IPv4 and IPv6 loopback denial against reachable host
listeners and round-trips binary data over stdin and stdout. The timeout,
cancellation, disconnect and foreground-exit cases exercise task cleanup.
Cancellation, disconnect and foreground exit hold a Windows synchronization
handle to a live descendant to confirm exit.
The installed SDK also exercises `Executor.run(code=...)`,
`Executor.run(path=...)`, and `Executor.call(...)`. The SDK supplies the
base interpreter of the calling Python environment, and the MXC policy
grants that interpreter installation read-only access for Python jobs.
Exit status 2 marks an unavailable prerequisite. Release acceptance also
requires the remaining native filesystem and network policy scenarios.
