# Contributing

Hypershell aims to be a minimal sandbox. Prefer small, focused changes using existing mechanisms. Discuss compatibility or adapter layers before adding them. Keep unsupported policy obligations fail-closed.

For vulnerabilities, follow [SECURITY.md](SECURITY.md). Use the project's issue tracker for non-sensitive bugs and proposals, including the revision, platform, reproduction steps and expected behavior.

## Development

Use stable Rust (declared minimum 1.85), rustfmt, Clippy, and Python 3.11+. Install the system build/venv dependencies in [README quick start](README.md#quick-start), and create build and virtualenv paths with `umask 0022` or stricter. Existing unsafe ancestors need individual inspection; see [deployment preparation](docs/deployment.md). Executor uses the system `/usr/bin/python3 -I -S`, independently of the SDK/test virtualenv, and needs CPython fork hooks and GC freeze. Run commands from the repository root. Linux AArch64:

```bash
umask 0022
rustup target add aarch64-unknown-linux-musl
rustup component add rust-docs  # Packaging requires the toolchain's copyright notices.
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --workspace --target aarch64-unknown-linux-musl --all-targets --all-features -- -D warnings
cargo test --workspace --target aarch64-unknown-linux-musl --all-features
cargo build --release --target aarch64-unknown-linux-musl
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'
export HYPERSHELL_TEST_RUNTIME="$PWD/target/aarch64-unknown-linux-musl/release/hypershell"
python tests/contracts/test_exec.py -v
python -m pytest -q python/tests
```

Linux editable installs contain the SDK. Tests can use the local release build via `HYPERSHELL_TEST_RUNTIME`. An installed SDK normally opens `/usr/bin/hypershell`. On native Linux x86_64, use `x86_64-unknown-linux-musl` for the Cargo commands and the test binary path. Keep the host-derived `RUST_HOST` and linker `PATH` lines unchanged. On macOS 26 arm64, use `aarch64-apple-darwin`, omit the Linux linker setup and `HYPERSHELL_TEST_RUNTIME`, and run `python tests/macos/test_seatbelt.py -v` as well.

Linux default-profile integration tests require actual user cgroup delegation; first follow the [delegation diagnostics](docs/cgroup-delegate.md#先检查实际启动上下文). If a direct shell is outside the delegated tree, run the tests through the documented `systemd-run --user` wrapper, preserving the working directory and toolchain PATH. A successful user-service launch alone does not establish controller availability. Report capability skips explicitly. Never loosen production policy to make tests pass.

## Pull requests

- Explain the problem, final behavior, validation performed and platform limitations.
- Add regression tests for policy, protocol and lifecycle changes. Documentation-only changes need link/example checks, not a full runtime rebuild.
- Update corresponding English and Chinese README sections together when behavior, commands, progress or risks change.
- Keep the conservative Rust production-region count within the 14,520-line budget enforced by `tools/loc_gate.py`; report test regions and total Rust lines separately and never hide production code in test paths.
- Keep commits focused; fold follow-up fixes into the relevant commit with amend and use force-with-lease when updating it. Squash merging is preferred.
- Do not commit generated binaries, credentials or private host data.

The design and mechanism documents under `docs/` describe current behavior; the README and CLI/SDK guides are the primary references.

## Distribution notices

Use [the release packaging script](docs/deployment.md#packaging-and-verification) to build the selected artifacts. Native packages and the macOS bundled wheel include locked Cargo notices and the active Rust toolchain library copyright file. Install `rust-docs` for those builds. Collection may download locked dependencies for other targets. Linux SDK wheels contain Python code and its license. If distributing a standalone native executable, include `THIRD_PARTY_NOTICES.txt` and `RUST_LIBRARY_COPYRIGHT.html` from that same build.
