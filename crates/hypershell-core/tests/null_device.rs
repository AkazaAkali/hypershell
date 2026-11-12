#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Device replacement is exercised in an exec'd helper's private mount
//! namespace. The parent never mounts over, renames, or unlinks host /dev/null.

use hypershell_core::{
    capabilities,
    execution::{JobSpec, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    fs, io,
    os::unix::fs::{symlink, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

const ROOT_ENV: &str = "HYPERSHELL_NULL_DEVICE_NAMESPACE_ROOT";
const PARENT_NS_ENV: &str = "HYPERSHELL_NULL_DEVICE_PARENT_NAMESPACE";
const REQUIRE_ENV: &str = "HYPERSHELL_REQUIRE_NULL_DEVICE_TESTS";
const COMPLETE: &str = "passed:2 controls,12 replacement cases";
const PAYLOAD: &str = "hypershell-null-device-payload";

fn required() -> bool {
    std::env::var_os(REQUIRE_ENV).is_some_and(|value| value == "1")
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-null-device-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for name in ["workspace", "home"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        fs::write(
            root.join("replacement"),
            "ordinary file, never a null device",
        )
        .unwrap();
        Self(root)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn null_identity() -> (u64, u64, u32, u64) {
    let metadata = fs::symlink_metadata("/dev/null").unwrap();
    (
        metadata.dev(),
        metadata.ino(),
        metadata.mode(),
        metadata.rdev(),
    )
}

#[test]
fn null_device_replacements_fail_closed_in_private_mount_namespace() {
    let fixture = Fixture::new();
    let parent_namespace = fs::read_link("/proc/self/ns/mnt").unwrap();
    let original_null = null_identity();
    let output = Command::new("/usr/bin/unshare")
        .args(["--mount", "--propagation", "private"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "null_device_namespace_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROOT_ENV, &fixture.0)
        .env(PARENT_NS_ENV, parent_namespace)
        .env("LC_ALL", "C")
        .output();
    // Check even when the helper fails: isolation must protect the parent.
    assert_eq!(null_identity(), original_null, "host /dev/null changed");
    let output = match output {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !required() => {
            eprintln!("SKIP reason=/usr/bin/unshare is unavailable: {error}");
            return;
        }
        Err(error) => panic!("cannot start null-device namespace helper: {error}"),
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success()
        && stderr.trim() == "unshare: unshare failed: Operation not permitted"
        && !required()
    {
        eprintln!("SKIP reason=mount namespace creation requires CAP_SYS_ADMIN");
        return;
    }
    assert!(
        output.status.success(),
        "namespace helper failed: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    let completion = fs::read_to_string(fixture.0.join("completed"))
        .expect("helper ran zero matching tests or did not finish its assertions");
    if let Some(reason) = completion.strip_prefix("skip:") {
        assert!(
            !required(),
            "required null-device coverage skipped: {reason}"
        );
        eprintln!("SKIP reason={reason}");
        return;
    }
    assert_eq!(completion, COMPLETE);
    eprintln!("{COMPLETE}");
}

fn skip_child(root: &Path, reason: &str) {
    assert!(
        !required(),
        "required null-device coverage unavailable: {reason}"
    );
    fs::write(root.join("completed"), format!("skip:{reason}")).unwrap();
}

/// Only callable in the independently exec'd namespace helper. No caller can
/// supply a mount target; both target paths are fixed inside that namespace.
fn mount_private_test_dev() -> io::Result<()> {
    // SAFETY: static valid target, no data/source/type are used for propagation.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all pathname/data strings are static and NUL terminated. This
    // covers /dev only in the verified private helper namespace.
    if unsafe {
        libc::mount(
            c"hypershell-test-dev".as_ptr(),
            c"/dev".as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            c"size=1m,mode=755".as_ptr().cast(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fixed names live in this helper's fresh tmpfs; 1:3 and 1:5 are
    // Linux null/zero devices, never arbitrary host device capabilities.
    if unsafe {
        libc::mknod(
            c"/dev/zero".as_ptr(),
            libc::S_IFCHR | 0o666,
            libc::makedev(1, 5),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    restore_null()
}

fn restore_null() -> io::Result<()> {
    match fs::remove_file("/dev/null") {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // SAFETY: the fixed pathname is in the helper's fresh, private /dev tmpfs.
    if unsafe {
        libc::mknod(
            c"/dev/null".as_ptr(),
            libc::S_IFCHR | 0o666,
            libc::makedev(1, 3),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn replace_null(root: &Path, replacement: &str) {
    fs::remove_file("/dev/null").unwrap();
    match replacement {
        "file" => fs::write("/dev/null", "ordinary file").unwrap(),
        "zero" => fs::hard_link("/dev/zero", "/dev/null").unwrap(),
        "symlink" => symlink(root.join("replacement"), "/dev/null").unwrap(),
        _ => unreachable!(),
    }
}

fn snapshot(root: &Path, backend: &str, name: &str) -> Arc<PolicySnapshot> {
    // This test-only policy explicitly permits no_cgroup so these device
    // assertions also run outside a delegated service. Shipped profiles retain
    // their unchanged mandatory resource limits and are tested separately.
    let libraries = if cfg!(target_arch = "x86_64") {
        r#""/usr/bin", "/usr/sbin", "/usr/lib64""#
    } else {
        r#""/usr/bin", "/usr/sbin", "/usr/lib""#
    };
    let source = format!(
        r#"schema=1
abi_required=3
[fs]
backend={backend:?}
tmp="private"
readonly=[{libraries}, "/etc/ld.so.cache", {:?}]
writable=["{{job_scratch}}", "/dev/null"]
[net]
mode="none"
[unix]
mode="deny"
[process]
clean_env=true
no_new_privs=true
[degrade]
allow=["no_cgroup"]
"#,
        root.join("workspace")
    );
    let snapshot = PolicyCompiler::new(None)
        .compile_source(
            "null-device-test",
            &source,
            &CompileContext {
                workspace: root.join("workspace"),
                job_scratch: root.join(name),
                home: root.join("home"),
                uid: unsafe { libc::geteuid() },
            },
            None,
        )
        .unwrap();
    assert!(
        snapshot
            .fs()
            .writable()
            .contains(&PathBuf::from("/dev/null")),
        "compilation redirected the literal device capability to another object"
    );
    Arc::new(snapshot)
}

fn job(snapshot: Arc<PolicySnapshot>) -> JobSpec {
    let mut job = JobSpec::new(
        snapshot,
        [
            "/bin/sh",
            "-c",
            "set -eu; printf x > /dev/null; printf reached > \"$TMPDIR/payload-executed\"; printf hypershell-null-device-payload",
        ],
    );
    job.timeout = Some(Duration::from_secs(3));
    job
}

#[test]
fn null_device_namespace_child() {
    let Some(root) = std::env::var_os(ROOT_ENV).map(PathBuf::from) else {
        return;
    };
    let parent_namespace = std::env::var_os(PARENT_NS_ENV)
        .expect("namespace helper requires the parent's mount namespace identity");
    assert_ne!(
        fs::read_link("/proc/self/ns/mnt").unwrap().as_os_str(),
        parent_namespace.as_os_str(),
        "refusing to alter /dev in the parent's mount namespace"
    );
    let probe = capabilities::probe().unwrap();
    if !probe.namespace_ok || !probe.nnp_ok || !probe.seccomp_ok {
        skip_child(
            &root,
            &format!("namespace/NNP/seccomp unavailable: {probe:?}"),
        );
        return;
    }
    if let Err(error) = mount_private_test_dev() {
        skip_child(&root, &format!("private /dev setup unavailable: {error}"));
        return;
    }
    let runtime = Runtime::new(probe).unwrap();
    let mut controls = 0;
    let mut negatives = 0;
    for backend in ["plain", "scratch"] {
        // A real successful launch proves later errors are device-specific,
        // rather than missing kernel support, invalid policy, or bad payload.
        let result = runtime
            .run(job(snapshot(&root, backend, &format!("{backend}-control"))))
            .unwrap();
        assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
        assert_eq!(result.stdout, PAYLOAD.as_bytes());
        assert!(result.stderr.is_empty(), "{:?}", result.stderr);
        assert!(result.reaped);
        controls += 1;
        for replacement in ["file", "zero", "symlink"] {
            for timing in ["before-compile", "after-compile"] {
                let name = format!("{backend}-{replacement}-{timing}");
                if timing == "before-compile" {
                    replace_null(&root, replacement);
                }
                let snapshot = snapshot(&root, backend, &name);
                if timing == "after-compile" {
                    replace_null(&root, replacement);
                }
                // Runtime::run uses the same prepare/compile/execute chain as
                // SDK/CLI. Failure must occur before the marker payload starts.
                let error = runtime.run(job(snapshot)).unwrap_err().to_string();
                assert!(error.contains("/dev/null"), "wrong failure: {error}");
                let expected: &[&str] = if replacement == "symlink" {
                    &["cannot pin namespace grant", "without symlinks"]
                } else {
                    &["wrong identity", "character device 1:3"]
                };
                assert!(
                    expected.iter().any(|part| error.contains(part)),
                    "wrong failure: {error}"
                );
                assert!(
                    !root.join(&name).join("tmp/payload-executed").exists(),
                    "device rejection ran the payload"
                );
                assert!(
                    !root.join(&name).exists(),
                    "failed preparation leaked scratch"
                );
                negatives += 1;
                restore_null().unwrap();
            }
        }
    }
    runtime.shutdown().unwrap();
    assert_eq!((controls, negatives), (2, 12));
    fs::write(root.join("completed"), COMPLETE).unwrap();
}
