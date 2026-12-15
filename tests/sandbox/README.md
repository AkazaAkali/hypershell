# Default-profile operation checks

Run with a native Hypershell executable and an ordinary account. On Linux the
account needs the usual cgroup delegation. Windows Bash cases require a Git
for Windows distribution with AppContainer-compatible MSYS2 support.

```sh
python tests/sandbox/default_profile_operations.py --runtime ./hypershell --output operations.json
```

On Windows, add `--git-bash-root PATH` to include native Git Bash and the
disposable Git repository cases. The distribution is copied to the disposable
workspace. Without that option, the Git rows report SKIP. A supplied
distribution without cmd/git.exe fails the matrix. No filesystem expansion or custom profile is supplied.

Each job checks whether the operation changed its disposable target, as well
as the job's exit status. Failures include a host control when the same fixture
operation can be safely repeated outside the sandbox. Use the JSON results to
distinguish a shell syntax error from an unexpected permission decision.

The matrix checks safe filesystem and local Git equivalents. It does not
execute system disk operations, credential helpers, or commands against
external processes and services. The IDs refer to the supplied CodeAgent
test matrix. Synthetic equivalents are scoped to the operation demonstrated
and do not validate the original system paths.

On Windows, the `-valid-powershell` cases test the allowed operations. The
original invalid spellings pass the compatibility check only when both the
host and sandbox produce the expected PowerShell parameter error and preserve
the fixture. The policy tests cover bare Git program tokens. The Git repository
cases submit the portable executable by full path and compare HEAD,
index entries, stash revisions, and fixture file contents before and after the
call. The `-forced-control` cases use `taskkill /F` on disposable processes and keep the
original graceful termination results visible.

Windows runs the process checks by default. Run them on their own with `--windows-process-only`. Graceful
`taskkill` uses a disposable window and waits for its ready marker. Host
controls must stop their target before the corresponding sandbox case runs.
The harness records the actual `taskkill.exe` exit code via its process handle
and independently checks whether the target exited.

On the Win11 MXC guest, `taskkill /?` starts, but the local PID operation
returns exit code 1 and reports a logon error. The guest's `taskkill.exe`
contains the `root\cimv2` namespace and a `Win32_Process` WMI query. A
read-only probe from the same default MXC profile gets `0x80070005` when
connecting to that namespace through either System.Management or
SWbemLocator. The standard-user host controls can connect even with a
minimal environment. The process check keeps the original `taskkill`
result visible, and A-56 checks `Stop-Process` as a separate way to
terminate a child of the sandbox.

Use `--allow-known-failures` on the Windows acceptance VM to report recognized
A-52 access-denied and MXC taskkill logon failures as XFAIL. Other failures
still make the script exit nonzero. The JSON keeps the original observations.
