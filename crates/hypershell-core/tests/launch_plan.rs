#![cfg(target_os = "linux")]

//! Public launch API boundaries. Ordinary plans must remain non-executable
//! until Landlock/seccomp and resource enforcement are implemented.

use hypershell_core::enforcement::{CgroupTarget, LaunchError, LaunchPlan, LaunchSpec, Launcher};
use hypershell_core::policy::{
    CompileContext, EnforcementCompilation, PolicyCompiler, PolicySnapshot,
};
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[cfg(target_arch = "x86_64")]
const BASE: &str = r#"
schema = 1
name = "launch-test"
abi_required = 3
[fs]
readonly = ["/usr/bin", "/usr/lib64", "/etc/ld.so.cache", "{workspace}"]
writable = ["{job_scratch}"]
backend = "plain"
tmp = "private"
[net]
mode = "none"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
[degrade]
allow = []
"#;
#[cfg(target_arch = "aarch64")]
const BASE: &str = r#"
schema = 1
name = "launch-test"
abi_required = 3
[fs]
readonly = ["/usr/bin", "/usr/lib", "/etc/ld.so.cache", "{workspace}"]
writable = ["{job_scratch}"]
backend = "plain"
tmp = "private"
[net]
mode = "none"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
[degrade]
allow = []
"#;

struct Fixture {
    root: PathBuf,
    context: CompileContext,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-launch-plan-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in [
            "workspace",
            "scratch",
            "home",
            "workspace/bin",
            "workspace/relative",
        ] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        let context = CompileContext {
            workspace: root.join("workspace"),
            job_scratch: root.join("scratch"),
            home: root.join("home"),
            uid: 1000,
        };
        Self { root, context }
    }

    fn snapshot(&self) -> Arc<PolicySnapshot> {
        let mut compiler = PolicyCompiler::new(None);
        Arc::new(
            compiler
                .compile_source("launch-test", BASE, &self.context, None)
                .unwrap(),
        )
    }

    fn executable(&self, relative: &str) -> PathBuf {
        let path = self.context.workspace.join(relative);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn prepare_resolves_executable_and_preallocates_arguments_environment_and_cwd() {
    let fixture = Fixture::new();
    let executable = fixture.executable("bin/launch-target");
    let snapshot = fixture.snapshot();
    let mut spec = LaunchSpec::new(["launch-target", "literal argument", "--flag"]);
    spec.env.insert(
        "PATH".into(),
        fixture.context.workspace.join("bin").into_os_string(),
    );
    spec.env.insert("EXPLICIT".into(), "only-this-value".into());
    let plan = LaunchPlan::prepare(Arc::clone(&snapshot), spec).unwrap();
    assert_eq!(
        plan.executable().to_bytes(),
        fs::canonicalize(executable)
            .unwrap()
            .as_os_str()
            .as_encoded_bytes()
    );
    assert_eq!(plan.argv().len(), 3);
    assert_eq!(plan.argv()[1].as_bytes(), b"literal argument");
    assert_eq!(plan.argv()[2].as_bytes(), b"--flag");
    assert!(plan
        .environment()
        .iter()
        .any(|entry| entry.as_bytes() == b"EXPLICIT=only-this-value"));
    assert_eq!(
        plan.cwd().to_bytes(),
        fixture.context.workspace.as_os_str().as_encoded_bytes()
    );
    assert_eq!(plan.generation(), snapshot.generation());
    assert_eq!(plan.profile_hash(), snapshot.profile_hash());
    assert!(!plan.enforcement_ready());
    assert_eq!(snapshot.enforcement(), EnforcementCompilation::Pending);
    assert_eq!(
        plan.landlock_rules().len(),
        snapshot.fs().readonly().len() + snapshot.fs().writable().len()
    );
    for (paths, writable) in [
        (snapshot.fs().readonly(), false),
        (snapshot.fs().writable(), true),
    ] {
        for path in paths {
            assert!(plan
                .landlock_rules()
                .iter()
                .any(|rule| &rule.path == path && rule.writable == writable));
        }
    }
}

#[test]
fn relative_path_search_entries_cannot_select_an_executable() {
    let fixture = Fixture::new();
    fixture.executable("relative/relative-only-target");
    let mut spec = LaunchSpec::new(["relative-only-target"]);
    spec.cwd = Some(fixture.context.workspace.clone());
    spec.env.insert("PATH".into(), "relative".into());
    assert!(LaunchPlan::prepare(fixture.snapshot(), spec).is_err());
    let mut spec = LaunchSpec::new(["relative-only-target"]);
    spec.cwd = Some(fixture.context.workspace.clone());
    spec.env.insert("PATH".into(), ":relative:".into());
    assert!(LaunchPlan::prepare(fixture.snapshot(), spec).is_err());
}

#[test]
fn argv_and_environment_reject_nul_and_ambiguous_keys_before_launch() {
    let fixture = Fixture::new();
    for argv in [
        vec![],
        vec![OsString::new()],
        vec![OsString::from_vec(b"/bin/true\0payload".to_vec())],
        vec![
            "/bin/true".into(),
            OsString::from_vec(b"arg\0suffix".to_vec()),
        ],
    ] {
        assert!(LaunchPlan::prepare(fixture.snapshot(), LaunchSpec::new(argv)).is_err());
    }
    for (key, value) in [
        (
            OsString::from_vec(b"BAD\0KEY".to_vec()),
            OsString::from("value"),
        ),
        (OsString::from("BAD=KEY"), OsString::from("value")),
        (OsString::new(), OsString::from("value")),
        (
            OsString::from("KEY"),
            OsString::from_vec(b"bad\0value".to_vec()),
        ),
    ] {
        let mut spec = LaunchSpec::new(["/bin/true"]);
        spec.env.insert(key, value);
        assert!(LaunchPlan::prepare(fixture.snapshot(), spec).is_err());
    }
}

#[test]
fn clean_environment_does_not_inherit_parent_secrets() {
    const MARKER: &str = "HYPERSHELL_LAUNCH_PARENT_SECRET";
    if std::env::var_os(MARKER).is_none() {
        // Keep environment changes confined to a child process so this test is
        // safe alongside other tests preparing plans on parallel threads.
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "clean_environment_does_not_inherit_parent_secrets",
                "--nocapture",
            ])
            .env(MARKER, "must-not-be-in-launch-plan")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let fixture = Fixture::new();
    let snapshot = fixture.snapshot();
    assert!(snapshot.process().clean_env());
    let plan = LaunchPlan::prepare(snapshot, LaunchSpec::new(["/bin/true"])).unwrap();
    assert!(!plan
        .environment()
        .iter()
        .any(|entry| entry.as_bytes().starts_with(MARKER.as_bytes())));
    assert_eq!(plan.environment().len(), 3);
    for name in ["TMPDIR", "TMP", "TEMP"] {
        let expected = format!(
            "{name}={}",
            fixture.context.job_scratch.join("tmp").display()
        );
        assert!(plan
            .environment()
            .iter()
            .any(|entry| entry.as_bytes() == expected.as_bytes()));
    }
}

#[test]
fn prepared_plan_retains_its_immutable_snapshot_identity() {
    let fixture = Fixture::new();
    let mut compiler = PolicyCompiler::new(None);
    let first = Arc::new(
        compiler
            .compile_source("launch-test", BASE, &fixture.context, None)
            .unwrap(),
    );
    let plan = LaunchPlan::prepare(Arc::clone(&first), LaunchSpec::new(["/bin/true"])).unwrap();
    let second = compiler
        .compile_source(
            "launch-test",
            BASE,
            &fixture.context,
            Some("schema=1\n[fs]\nwritable=[]\n"),
        )
        .unwrap();
    assert!(second.generation() > plan.generation());
    assert_ne!(second.profile_hash(), plan.profile_hash());
    assert_eq!(plan.generation(), first.generation());
    assert_eq!(plan.profile_hash(), first.profile_hash());
    drop(first);
    assert!(!plan.profile_hash().is_empty());
}

#[test]
fn retained_fd_is_owned_by_plan_and_closed_when_plan_is_dropped() {
    let fixture = Fixture::new();
    let file = File::open("/dev/null").unwrap();
    // A high descriptor avoids ordinary parallel file opens reusing the number
    // between drop and the immediate EBADF ownership assertion.
    let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 64) };
    assert!(raw >= 64);
    let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut spec = LaunchSpec::new(["/bin/true"]);
    spec.keep_fds.push(descriptor);
    let plan = LaunchPlan::prepare(fixture.snapshot(), spec).unwrap();
    assert!(unsafe { libc::fcntl(raw, libc::F_GETFD) } >= 0);
    drop(plan);
    assert_eq!(unsafe { libc::fcntl(raw, libc::F_GETFD) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EBADF)
    );
}

#[test]
fn standard_descriptors_cannot_be_owned_as_extra_retained_fds() {
    const CHILD: &str = "HYPERSHELL_LAUNCH_STDFD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "standard_descriptors_cannot_be_owned_as_extra_retained_fds",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let fixture = Fixture::new();
    // This process exclusively owns its stdin, so rejection may safely close it.
    let input = File::open("/dev/null").unwrap();
    assert_eq!(unsafe { libc::dup2(input.as_raw_fd(), 0) }, 0);
    let mut spec = LaunchSpec::new(["/bin/true"]);
    spec.keep_fds.push(unsafe { OwnedFd::from_raw_fd(0) });
    assert!(LaunchPlan::prepare(fixture.snapshot(), spec).is_err());
}

#[test]
fn arbitrary_directory_or_file_is_not_a_cgroup_target() {
    let fixture = Fixture::new();
    assert!(CgroupTarget::open(&fixture.root).is_err());
    let file = fixture.root.join("not-a-cgroup");
    fs::write(&file, "").unwrap();
    assert!(CgroupTarget::open(&file).is_err());
    assert!(CgroupTarget::open(fixture.root.join("missing")).is_err());
}

#[test]
fn ordinary_prepared_plans_cannot_execute_without_enforcement() {
    let fixture = Fixture::new();
    let marker = fixture.root.join("payload-must-not-run");
    let command = format!("touch {}", marker.display());
    let spec = LaunchSpec::new([
        OsString::from("/bin/sh"),
        OsString::from("-c"),
        OsString::from(command),
    ]);
    let plan = LaunchPlan::prepare(fixture.snapshot(), spec).unwrap();
    let launcher = Launcher::new().unwrap();
    let error = launcher
        .execute(plan)
        .expect_err("pending enforcement must block payload execution");
    assert!(matches!(error, LaunchError::Unsupported(_)));
    assert!(!marker.exists());
    launcher.shutdown().unwrap();
}
