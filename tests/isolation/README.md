# Linux Process validation

The manifest lists the checks exercised through the installed Python SDK and
the Linux backend's native test executable. Fixtures are created beneath a
temporary directory. The controller confirms host access to owned files before
checking the sandbox's same-path read, read-only and absent-file behavior.
The network check connects to a controller-owned loopback listener with the
built-in profile. It also checks that an explicit offline policy permits a
local socketpair and denies Internet socket creation, and that unsupported
egress policies stop execution before the payload runs. The syscall check
applies a Job restriction to an ordinary file operation.

The suite also checks ordinary UID/GID, the private process view, initial umask,
Job cwd and environment, task scratch cleanup, explicit policy selection,
deferred-control refusal, per-task resource limits and their effect on policy
digests, output limits and timeout cleanup. Native fault checks exercise failure
before user code and confirm teardown. The manifest records disk quotas as
deferred and does not cover worker execution or network destination rules.

## Run the collection

Use a Python environment containing the built or installed SDK and a matching
static Runtime. Run with an ordinary Linux UID and real systemd user cgroup v2
delegation. See [delegation setup](../../docs/cgroup-delegate.md) and
[namespace validation](../../docs/namespace-testing.md).

```sh
systemd-run --user --wait --pipe --collect --setenv=PATH="$PATH" \
  "$PWD/.venv/bin/python" "$PWD/tests/isolation/run.py" \
  --build-native --require-capabilities --output "$PWD/target/isolation.json"
```

`--build-native` selects the active Linux x86_64 or AArch64 architecture and uses
Cargo's JSON messages to find the exact Linux backend library test. If the target
is already built, use `--native-test /absolute/path`. The controller checks the
native ELF ABI and holds a single verified descriptor from discovery through
execution. It records the executed test name and artifact SHA256. A stale
artifact, unexpected architecture or empty test filter is a failure.

`--runtime /absolute/path` uses a selected trusted artifact after SDK Runtime
validation. The default uses the system package's `/usr/bin/hypershell`.
`--case P01` selects a diagnostic subset. `--kernel 6.18` requires the executing
kernel to have that release prefix.

## Interpreting results

The JSON records the actual kernel, ABI, UID/GID, native observations and a
PASS, FAIL or reasoned SKIP for every selected check. A failure is always
nonzero. `--require-capabilities` also exits nonzero on a skip.
`release_ready` indicates complete passing evidence from one eligible native
Linux runner. A WSL execution, a partial selection or a skipped check leaves
`release_ready=false`. Release acceptance requires separate valid x86_64 and
AArch64 reports. macOS needs its own platform-level validation.

Run the runner's artifact and reporting tests from the same SDK environment.
Set `HYPERSHELL_TEST_RUNTIME` to use a trusted local release binary in the
artifact tests.

```sh
python tests/isolation/runner_test.py
```
