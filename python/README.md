# hypershell (Python)

Python 3.11+ client for the Rust Hypershell Runtime, with a bundled native executable
(static musl on Linux AArch64/x86_64, signed Mach-O on macOS 26 arm64). `Sandbox.run(argv)` and `Executor` start that executable as an owned
`serve --stdio` process; there is no PyO3, FFI, or sandbox setup inside the
application process. The wheel needs no Rust compiler on the installation host.
Executor and pools require Linux; macOS provides Sandbox command execution with process-group cleanup, no hard memory/pids limits and no PTY. Descendants creating another session can escape macOS cancellation.
The default Linux profile requires Landlock ABI 3, seccomp and a real systemd
user cgroup delegation. Higher-ABI hosts run the same ABI3 contract.

Executor uses the system `/usr/bin/python3 -I -S`, independently of the SDK's
virtualenv. It needs CPython fork hooks and GC-freeze behavior; record that system
interpreter's version and run the template/Executor tests for its actual
distribution build. A minor version alone does not establish `ctypes`/libffi
compatibility. For SSH/CI processes outside the delegated user service tree,
follow the [cgroup diagnostics](../docs/cgroup-delegate.md) and launch the Python
application in the same context that passed the profile check.

```bash
umask 0022
python3 -m pip install dist/hypershell-0.1.0-py3-none-linux_aarch64.whl
# On native Linux x86_64, select the linux_x86_64 wheel instead.
```

Import validates the fixed package-local `hypershell/bin/hypershell`: it must
exist, be a regular executable owned by root or the current effective uid, and
have no group/world write bits. Writable ancestors and symlink components are
rejected, except root-owned sticky directories such as `/tmp`. The executable
must match the native little-endian LP64 Linux AArch64/x86_64 ABI, with neither PT_INTERP nor DT_NEEDED; macOS requires a native arm64 Mach-O, system-only dependencies and a valid code signature. A bounded `--version` subprocess must report the matching runtime
version; output is limited to 256 bytes and three seconds. A missing or incompatible bundle raises `RuntimeUnavailable`.

Set `umask 0022` or stricter before creating the checkout, build directories or
virtualenv. Existing unsafe ancestors are not repaired by changing umask; inspect
the reported paths individually. See [deployment preparation](../docs/deployment.md)
for system dependencies, path diagnostics and offline installation.

On Linux, each service launch repeats validation and executes the checked file descriptor
through `/proc/self/fd`, so pathname replacement cannot substitute another
binary between inspection and execution. macOS uses the validated pathname with identity checks; successful signature checks are cached by process and file identity. No PATH lookup, environment override,
or development artifact fallback exists. These checks do not authenticate a
publisher signature and do not defend against malicious root or another process
with the same uid. The bundled manifest records target, release profile, version
and SHA-256 for packaging integrity.

```python
from hypershell import Sandbox

with Sandbox(network="none") as sandbox:
    result = sandbox.run(["/usr/bin/true"], timeout=2, max_output_bytes=65536)
    assert result.execution_ok and result.cleanup_completed
    print(result.cleanup)  # process_tree (Linux), process_group (macOS)
    print(result.stdout)  # bytes
```

SDK options only tighten the selected profile; they cannot grant new paths,
widen networking, or silently approve missing cgroups. Select a trusted custom
TOML profile explicitly when a different baseline is needed. Host-side project
configuration also remains a mandatory narrowing overlay.

`timeout` is execution time in seconds and returns a `Result` with exit code 124
on expiry. Normal nonzero workload exits are also results. Control, policy,
transport and cleanup failures raise `HypershellError`, with `code`, `exit_code`
and `details`. Output is binary, captured after completion, with a combined
1 MiB IPC limit. Each run registers a fresh generation/scratch path and forgets
its reaped job and policy; a live `Sandbox` can run repeatedly.

`close()` is idempotent, closes the owned stdio service and waits for cleanup;
it can also cancel a run from another thread. Interrupted or failed IPC is never
retried. Unconfirmed cleanup raises `CleanupError`. `Executor.session()` is not
implemented. Interactive profiles require the CLI PTY transport; SDK output stays
captured.

The `Executor` uses a clean dedicated Python template instead of the application process. One owned
Runtime keeps a pool of 1-32 active and idle slots; every job compiles a fresh
policy generation and scratch path, with an actual private cgroup. Only the
embedded `_zygote` child uses `ctypes` to install no-new-privileges, Landlock and
seccomp. It closes its control channel before running user code; installation
failure exits 125 without executing that code. Ruleset, sealed BPF, sealed JSON
configuration and stdio descriptors travel via `SCM_RIGHTS`, without pickle or
Python callable objects.

```python
import json
from hypershell import Executor

with Executor(workers=2) as executor:
    result = executor.run(code="print('hello')", timeout=2)
    assert result.ok and result.stdout == b"hello\n"
    result = executor.call("json:loads", {"s": '{"answer": 42}'})
    assert json.loads(result.stdout) == {"answer": 42}
    future = executor.submit(code="print(6 * 7)")
    assert future.result().stdout == b"42\n"
```

`run` accepts exactly one of `code` and `path`. `call` takes an ASCII
`module:qualified_function` string and a finite JSON object expanded as keyword
arguments; its JSON-serializable return is encoded on stdout, with Python prints
during import/call redirected to stderr. `submit` returns a
`concurrent.futures.Future`; `run_async` uses `asyncio.to_thread`. Each job returns
the same binary `Result` as Sandbox. Normal user exceptions and nonzero/timeout
exits are results; policy, protocol and cleanup errors raise `HypershellError`.
Closing cancels pending Futures, stops owned jobs and closes templates after
reaping. Cancelling an asyncio await alone does not confirm job termination.

Default `python-code` does not grant workspace reads. Paths and application modules
need an explicit trusted profile granting their reads. A path is resolved against
the SDK caller's cwd, then read in the confined clone. The fixed system Python
uses `-I -S`; it does not automatically load the caller's virtualenv packages.
Workspace/cwd/path-parent import entries are installed after confinement and do
not add filesystem permissions. Noninteractive clean-environment policies and
real cgroups are required; `no_cgroup` degradation cannot replace them. The sealed
JSON job configuration is limited to 65,536 bytes, and output retains the combined
1 MiB IPC limit.

For a local editable checkout on either native Linux architecture, first follow
the [build prerequisites and linker PATH setup](../docs/deployment.md).
Then build and stage the explicit native musl release and install in a virtualenv:

```bash
umask 0022
python3 python/tools/stage_runtime.py --build
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
python -m pytest -q python/tests
```

The staging helper uses only the standard library and validates the release
before atomically replacing the ignored package-local artifact. `--build` runs
`cargo build --release --target aarch64-unknown-linux-musl` on AArch64 (primary), or
`cargo build --release --target x86_64-unknown-linux-musl` on x86_64. `--source`
is accepted only when it names that same repository native release artifact.
Cross-built releases may be transferred to that location on their native host;
staging, packaging and verification still execute the native checked binary.
There is no target override or cross-architecture validation bypass. Even client unit tests require a valid bundle
at import; fake transport subprocesses use a test-only mocked validator, with no
production bypass switch.

Build and inspect a release wheel:

```bash
python3 -m pip install build wheel
python3 -m build --wheel --outdir dist python
python3 python/tools/verify_wheel.py dist/*.whl
```

The PEP 517 backend stages only
`target/<native-musl-target>/release/hypershell`, fails on missing, unsafe,
dynamic or mismatched binaries, and checks Cargo/SDK/package version agreement.
Metadata generation does not import the package. The wheel uses
`py3-none-linux_aarch64` or `py3-none-linux_x86_64` for its native architecture,
includes the Apache-2.0 license, and declares itself
platform-specific. It does not claim a tested manylinux/musllinux libc baseline.
An sdist built with `python3 -m build --sdist --outdir dist python` includes the
validated release, integrity manifest and private `_zygote` / `_learn` source helpers; the Runtime embeds these trusted helpers. Rebuilding its wheel needs no Cargo
sources or compiler and rechecks the bundle. This sdist is architecture-specific:
its origin target must match the native build host, and a foreign-architecture
sdist fails closed. Keep each architecture's artifacts in separate directories;
the sdist filename itself does not encode the architecture. Direct legacy
`setup.py bdist_wheel` and `sdist` commands apply the same staging check; an
alternate wheel platform or unchecked `--skip-build` tree is rejected.
Release CI also runs `file` and
`ldd` gates, then installs the wheel into a fresh environment.

Integration tests use the real runtime and report capability skips; set
`HYPERSHELL_TEST_RUNTIME` to an explicit test artifact and
`HYPERSHELL_REQUIRE_SDK_CGROUP=1` in a delegated test environment to make missing
capabilities a failure. These variables are confined to the tests and do not
change production runtime discovery. See [SDK details](../docs/python-sdk.md)
and [proto=2](../docs/protocol.md).

## macOS 26 arm64

The native wheel bundles a signed Mach-O executable with system dylibs only. The SDK validates its ownership, modes, signature and version and executes the checked absolute path. Linux retains static ELF validation and descriptor-based execution. Build with `cargo build --release --target aarch64-apple-darwin`, then stage with `python3 python/tools/stage_runtime.py`.

The Mac profile uses Seatbelt for offline scratch-only writes and private temporary files. Memory/pids limits and PTY are rejected. Cleanup confirms the process group only: `Result.reaped` stays false, `Result.cleanup` reports the group outcome and `Result.execution_ok` checks exit status. Descendants creating another session can escape cancellation; this is not full process-tree containment.

Repository builds collect third-party notices from the locked Cargo dependencies and the active toolchain (install `rust-docs`). Both wheel and sdist include `THIRD_PARTY_NOTICES.txt` and `RUST_LIBRARY_COPYRIGHT.html`; wheel verification rejects missing or mismatched notices.
