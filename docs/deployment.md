# Deployment preparation and offline builds

For the minimal build-and-run commands, see the [README quick start](../README.md#quick-start).
Use a reviewed checkout or a source archive from the publisher you intend to
trust. The canonical project lives at `gitcode.com/openeuler/hypershell`, which
is also where package metadata and security reports point. Cloning a fork or
mirror only provides a source checkout for building locally; it does not change
where packages are published or vulnerabilities are reported. Build and report
against the canonical upstream revision, and keep those URLs pointed at it.

## System dependencies

Linux source builds need a native C compiler/linker for host build scripts as
well as the Rust toolchain and the selected musl standard-library target.
On Debian/Ubuntu, `build-essential` supplies the native toolchain; install `git`
when cloning and `python3-venv` when using the distribution's default Python.
Select a Python version meeting the SDK's >=3.11 requirement. The
[Ubuntu build-essential package](https://packages.ubuntu.com/noble/build-essential)
and [python3-venv package](https://packages.ubuntu.com/noble/python3-venv) describe
these dependencies; package names differ on other distributions.

A normal `python3 -m venv .venv` bootstraps pip, so a separate system
`python3-pip` package is not required for the documented virtualenv workflow.
See Python's [venv documentation](https://docs.python.org/3/library/venv.html).
The current build does not require `pkg-config`. `/usr/bin/strace` is required
for `learn` and tests that exercise it, not for ordinary sandbox execution.

On both Linux architectures, keep the README's `RUST_HOST` and linker `PATH`
setup: `.cargo/config.toml` selects `rust-lld` by name. The `rust-docs` component
provides `share/doc/rust/COPYRIGHT-library.html` for packaging notices. Compiling
the executable can succeed without it, but repository wheel/sdist creation
requires it and the license files for all locked Cargo dependencies.

## Trusted build and installation paths

Check `umask` and set `umask 0022` or `0077` before creating the checkout,
`target` directory and virtualenv. Defaults depend on the login/session setup;
there is no single umask shared by every Ubuntu or Debian installation.
Changing umask only affects subsequently created paths. Copying an existing
directory or extracting an archive can also preserve previously unsafe modes.

The native executable and its ancestors must pass the SDK's owner, mode and
symlink checks. Group/world-writable ancestors are refused, with the documented
exception for root-owned sticky directories such as `/tmp`. Scratch paths have
their own trusted-parent checks. A shared group-writable checkout is therefore
not a suitable location for an SDK runtime bundle.

On Linux, inspect the actual rejected path and each ancestor, for example with
`namei -l /absolute/path/to/hypershell` and
`stat -c '%a %U:%G %n' /absolute/path/to/the/rejected/component`.
For directories you own and intend to make private, correct only the identified
permissions, or rebuild/reinstall in a new trusted directory. Do not recursively
change permissions on a shared tree or weaken the validators. The same checks
apply to offline bundles after transfer. For resource setup failures, use the
[cgroup diagnostics](cgroup-delegate.md) before changing system configuration.

## Optional Lima/QEMU host

Lima is one way to obtain a Linux test guest; it is not a Hypershell dependency.
Running an AArch64 guest on an Intel host requires whole-system emulation.
Select QEMU explicitly, for example:

```bash
limactl start --name=hypershell-arm --vm-type=qemu --arch=aarch64 \
  --containerd=none template:ubuntu
limactl shell hypershell-arm uname -m
```

Install QEMU and the guest-agent support required by your Lima version first.
Foreign-architecture VMs are substantially slower than native execution; see
Lima's [cross-architecture guide](https://lima-vm.io/docs/config/multi-arch/).
Its optional containerd/nerdctl integration is unrelated to Hypershell and can
be disabled with `--containerd=none`; see
[Lima containerd configuration](https://lima-vm.io/docs/examples/containers/containerd/).
Enabled templates can download additional components during provisioning;
versions and sizes depend on the selected Lima release and template. Diagnose
VM image/component download failures separately from Cargo or SDK failures.

For planning, allow several minutes for first dependency downloads and builds,
and tens of minutes for a complete build/test cycle under software emulation.
These are planning allowances, not measured performance guarantees; host CPU,
cache, storage, network and guest resources determine the actual duration.
Use Cargo's progress and timing output to distinguish compilation from a
network wait. Perform isolation checks inside the guest with real delegation;
an architecture flag or successful compilation is not an enforcement test.

## Offline installation from built artifacts

The smallest offline deployment is a native wheel built and verified on a
connected host of the same supported platform/architecture. Transfer that wheel
through a trusted channel, verify its recorded checksum, create a fresh
virtualenv on the destination and install it with no package index:

```bash
umask 0022
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --no-index /absolute/path/to/hypershell-native.whl
```

Replace the example filename with the actual platform wheel. The SDK has no
third-party runtime Python dependencies. Its wheel contains the runtime and
notices and needs no Rust compiler on the destination. The destination still
needs the documented kernel/delegation capabilities and, for Executor, the
system CPython interpreter. A checksum establishes transfer integrity only
when the expected value comes from a trusted source.

## Offline source build

Prepare on a connected machine using the same Python version and native
platform as the eventual build machine. The latter must already have the
native compiler, Python/venv and the exact Rust toolchain, musl target and
`rust-docs` installed; the bundle below does not contain OS packages or rustup
components. Record `rustc -Vv`, `rustup target list --installed` and the Python
versions with the bundle.

From the reviewed repository, export the committed revision to a fresh staging
directory. `git archive HEAD` deliberately excludes uncommitted changes. The
following commands assume an active Python virtualenv with pip:

```bash
umask 0022
BUNDLE_DIR=$(mktemp -d)
git archive --format=tar --prefix=hypershell/ HEAD | tar -xf - -C "$BUNDLE_DIR"
(
  cd "$BUNDLE_DIR/hypershell"
  cargo vendor --locked --versioned-dirs vendor > vendor-config.toml
  cat vendor-config.toml >> .cargo/config.toml
  python -m pip download --only-binary=:all: --dest wheelhouse \
    build 'setuptools>=77' 'wheel>=0.43' 'pytest>=8'
)
tar -C "$BUNDLE_DIR" -czf hypershell-offline.tar.gz hypershell
sha256sum hypershell-offline.tar.gz > hypershell-offline.tar.gz.sha256
```

The generated source-replacement configuration is appended to the fresh
export's existing Cargo configuration so its target/linker settings survive.
If your checkout already has source-replacement sections, merge them explicitly
instead of duplicating them. `cargo vendor` collects the locked dependency
sources and emits the configuration; see the
[Cargo vendor reference](https://doc.rust-lang.org/cargo/commands/cargo-vendor.html).
`pip download` collects the build/test wheels and their dependencies for that
Python environment; see the [pip download reference](https://pip.pypa.io/en/stable/cli/pip_download/).
Rebuild the wheelhouse when changing Python/platform or build requirements.

Transfer both archive and checksum through the chosen trusted channel. On the
offline native host, verify the checksum and extract into an empty trusted
directory. From the extracted `hypershell` directory, AArch64 Linux uses:

```bash
umask 0022
export CARGO_NET_OFFLINE=true
export PIP_NO_INDEX=1
export PIP_FIND_LINKS="$PWD/wheelhouse"
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"
cargo build --frozen --release --target aarch64-unknown-linux-musl
python3 -m venv .venv
. .venv/bin/activate
python -m pip install build
python -m build --wheel --outdir dist python
python python/tools/verify_wheel.py dist/*.whl
```

For native x86_64 Linux, substitute `x86_64-unknown-linux-musl`; do not change
the host-derived linker lookup. Cargo's offline setting also reaches the
packaging backend's `cargo metadata` notice collection. An incomplete bundle
fails instead of fetching missing dependencies. Cross-built executables can be
transferred, but staging/packaging/verification still run on the matching native
host and validate the fixed native release path. Finally run the same
[profile/delegation checks](cgroup-delegate.md) and SDK smoke tests as an online
installation.

## Native macOS build

On a native arm64 macOS host, build for `aarch64-apple-darwin` without the Linux linker setup. The macOS backend embeds a Seatbelt probe compiled on that host and checks the kernel build when the probe runs. After an OS upgrade, run `cargo clean -p hypershell-backend-macos` and rebuild.

```bash
cargo build --release -p hypershell --target aarch64-apple-darwin
cargo test -p hypershell-backend-macos --target aarch64-apple-darwin
cargo test -p hypershell --target aarch64-apple-darwin --test macos_plan
PYTHONPATH=python python3 -B tests/macos/test_seatbelt.py -v
```

The native acceptance suite checks the probe and isolated helper using disposable payloads. It also checks v1 declaration validation, protocol v3 registration, and CLI and SDK refusal before executing payloads whose private isolation requirements exceed Seatbelt's controls. Cross-target `cargo check` verifies Rust compilation and carries no native probe artifact. Run the acceptance suite on a native macOS host to verify Seatbelt behavior.

See [macOS support gaps](macos-support-gaps.md) for the implementation and validation still pending on that platform.

## Packaging and verification

From a built checkout:

```bash
python -m pip install build
python -m build --wheel --outdir dist python
python python/tools/verify_wheel.py dist/*.whl
```

The wheel bundles a checked native runtime and needs no Rust compiler at install time. Repository builds collect locked Cargo dependency notices and the build toolchain's standard-library notices (including musl portions), so `rust-docs` must be installed and the build may fetch locked dependencies for other targets. Both wheel and sdist retain these notices, and wheel verification also rejects missing or stale Python modules. Rebuild to refresh them when dependencies or the toolchain change. Standalone runtime distributions must carry the same notices alongside the binary.
