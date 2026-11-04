#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! The static test executable enters its payload before libtest, keeping
//! captured output and execution limits independent of harness messages.

use hypershell_core::{
    capabilities::{self, ProbeReport},
    execution::{ExecutionBackend, JobHandle, JobResult, JobSpec, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    ffi::CStr,
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

const CASE: &str = "HYPERSHELL_SCRATCH_CASE";
const ROOT: &str = "HYPERSHELL_SCRATCH_ROOT";

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe scratch test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                    || (report.landlock_ok && report.nnp_ok && report.seccomp_ok),
                "required kernel enforcement is unavailable: {report:?}"
            );
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_SCRATCH_CGROUP").is_none()
                    || report.cgroup_writable,
                "required scratch delegated run has no writable cgroup"
            );
            if report.landlock_ok && report.nnp_ok && report.seccomp_ok {
                Some(report)
            } else {
                eprintln!("SKIP reason=Landlock/NNP/seccomp unavailable; report={report:?}");
                None
            }
        })
        .as_ref()
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-scratch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for name in ["workspace", "home"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        fs::write(root.join("outside-secret"), "unchanged host data").unwrap();
        Self { root }
    }

    fn scratch(&self, name: &str) -> PathBuf {
        self.root.join(format!("job-{name}"))
    }

    fn snapshot(&self, name: &str) -> Arc<PolicySnapshot> {
        self.snapshot_with_readonly(name, "")
    }

    fn snapshot_with_readonly(&self, name: &str, extra: &str) -> Arc<PolicySnapshot> {
        let source = format!(
            r#"schema = 1
abi_required = 1
supervisor_required = false
[fs]
backend = "scratch"
tmp = "host"
readonly = [{:?}, "/usr", "{{workspace}}"{extra}]
writable = ["{{job_scratch}}"]
[net]
mode = "host"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
interactive = false
[degrade]
allow = ["no_cgroup"]
"#,
            std::env::current_exe().unwrap()
        );
        Arc::new(
            PolicyCompiler::new(None)
                .compile_source(
                    "scratch-test",
                    &source,
                    &CompileContext {
                        workspace: self.root.join("workspace"),
                        job_scratch: self.scratch(name),
                        home: self.root.join("home"),
                        uid: unsafe { libc::geteuid() },
                    },
                    None,
                )
                .unwrap(),
        )
    }

    fn job(&self, name: &str, case: &str) -> JobSpec {
        self.job_with_snapshot(self.snapshot(name), case)
    }

    fn job_with_snapshot(&self, snapshot: Arc<PolicySnapshot>, case: &str) -> JobSpec {
        let mut spec = JobSpec::new(
            snapshot,
            [std::env::current_exe().unwrap().into_os_string()],
        );
        spec.env.insert(CASE.into(), case.into());
        spec.env
            .insert(ROOT.into(), self.root.clone().into_os_string());
        spec
    }

    fn assert_removed(&self, name: &str) {
        assert!(
            !self.scratch(name).exists(),
            "scratch must be removed before returning: {}",
            self.scratch(name).display()
        );
        assert_eq!(
            fs::read_to_string(self.root.join("outside-secret")).unwrap(),
            "unchanged host data"
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn started_pid(handle: &JobHandle) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(pid) = handle.pid() {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "scratch payload did not start: state={:?}, result={:?}",
            handle.state(),
            handle.result()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn assert_completed(result: &JobResult, probe: &ProbeReport) {
    assert!(result.reaped);
    assert_eq!(result.cgroup_stats.is_some(), probe.cgroup_writable);
}

#[test]
fn scratch_is_private_default_cwd_and_cannot_modify_host_files() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    assert!(!fixture.scratch("normal").exists());
    let result = runtime.run(fixture.job("normal", "normal")).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(
        result.stdout,
        fixture.scratch("normal").as_os_str().as_bytes()
    );
    assert_completed(&result, probe);
    fixture.assert_removed("normal");
}

#[test]
fn payload_chmod_zero_directories_are_restored_and_removed_after_reaping() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let result = runtime.run(fixture.job("mode-zero", "mode-zero")).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_completed(&result, probe);
    // Cleanup must recover pinned O_PATH directories using fchmodat2 with
    // AT_EMPTY_PATH, including the scratch root itself; root UID cannot bypass
    // the restore_directory_mode branch on either supported architecture.
    fixture.assert_removed("mode-zero");
    runtime.shutdown().unwrap();
}

#[test]
fn nonzero_exit_and_child_setup_failure_remove_scratch() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let result = runtime.run(fixture.job("false", "false")).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 1 });
    assert_eq!(result.exit_code, 1);
    assert_completed(&result, probe);
    fixture.assert_removed("false");
    let mut job = fixture.job("setup", "empty");
    job.cwd = Some(fixture.root.join("missing-cwd"));
    let result = runtime.run(job).unwrap();
    assert!(matches!(
        result.reason,
        TerminationReason::SetupFailed { .. }
    ));
    assert_eq!(result.exit_code, 125);
    assert_completed(&result, probe);
    fixture.assert_removed("setup");
}

#[test]
fn explicit_discard_reports_cleanup_failure_without_deleting_replacement_files() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let prepared = runtime
        .prepare(&fixture.job("discard-ok", "empty"))
        .unwrap();
    assert!(fixture.scratch("discard-ok").is_dir());
    prepared.discard().unwrap();
    fixture.assert_removed("discard-ok");

    let prepared = runtime
        .prepare(&fixture.job("discard-replaced", "empty"))
        .unwrap();
    let root = fixture.scratch("discard-replaced");
    let moved = fixture.root.join("moved-owned-directory");
    fs::rename(&root, &moved).unwrap();
    fs::create_dir(&root).unwrap();
    fs::write(root.join("caller-sentinel"), b"must survive").unwrap();
    let error = prepared.discard().unwrap_err();
    assert_eq!(error.exit_code(), 125);
    assert!(error.to_string().contains("filesystem discard"));
    assert_eq!(
        fs::read(root.join("caller-sentinel")).unwrap(),
        b"must survive"
    );
    assert!(moved.is_dir());
    runtime.shutdown().unwrap();
}

#[test]
fn timeout_and_output_limit_reap_before_removing_scratch() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for (name, case, expected) in [
        ("timeout", "hang-tree", TerminationReason::Timeout),
        ("output", "flood", TerminationReason::OutputLimit),
    ] {
        let mut job = fixture.job(name, case);
        job.timeout = Some(Duration::from_millis(80));
        job.max_output_bytes = Some(1024);
        let result = runtime.run(job).unwrap();
        assert_eq!(result.reason, expected);
        assert_completed(&result, probe);
        assert!(result.stdout.len() + result.stderr.len() <= 1024);
        if case == "hang-tree" {
            let descendant: u32 = std::str::from_utf8(&result.stdout)
                .unwrap()
                .parse()
                .unwrap();
            assert!(
                !Path::new(&format!("/proc/{descendant}")).exists(),
                "scratch cleanup must follow descendant reaping"
            );
        }
        fixture.assert_removed(name);
    }
}

#[test]
fn explicit_kill_and_revoke_remove_scratch_after_reaping() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for (name, reason) in [
        ("kill", TerminationReason::Killed),
        ("revoke", TerminationReason::Revoked),
    ] {
        let handle = runtime
            .execute(runtime.prepare(&fixture.job(name, "hang")).unwrap())
            .unwrap();
        let pid = started_pid(&handle);
        assert!(fixture.scratch(name).is_dir());
        runtime.terminate(handle.id(), reason.clone()).unwrap();
        let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
        assert_eq!(result.reason, reason);
        assert_completed(&result, probe);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        fixture.assert_removed(name);
    }
}

#[test]
fn dropping_prepared_job_and_failed_kernel_compilation_clean_created_scratch() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let prepared = runtime.prepare(&fixture.job("prepared", "empty")).unwrap();
    assert!(fixture.scratch("prepared").is_dir());
    drop(prepared);
    fixture.assert_removed("prepared");
    let absent = fixture.root.join("missing-readonly");
    let snapshot = fixture.snapshot_with_readonly("compile-error", &format!(", {absent:?}"));
    assert!(runtime
        .prepare(&fixture.job_with_snapshot(snapshot, "empty"))
        .is_err());
    fixture.assert_removed("compile-error");
}

#[test]
fn existing_scratch_directories_are_never_adopted_or_deleted() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    fs::create_dir(fixture.scratch("existing")).unwrap();
    let sentinel = fixture.scratch("existing").join("caller-owned");
    fs::write(&sentinel, "preserve caller contents").unwrap();
    assert!(runtime.prepare(&fixture.job("existing", "empty")).is_err());
    assert_eq!(
        fs::read_to_string(sentinel).unwrap(),
        "preserve caller contents"
    );
}

#[test]
fn duplicate_snapshot_preparation_cannot_share_scratch_and_other_jobs_stay_independent() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let first_job = fixture.job("first", "empty");
    let first = runtime.prepare(&first_job).unwrap();
    assert!(runtime.prepare(&first_job).is_err());
    assert!(fixture.scratch("first").is_dir());
    let second = runtime.prepare(&fixture.job("second", "empty")).unwrap();
    assert!(fixture.scratch("first").is_dir());
    assert!(fixture.scratch("second").is_dir());
    drop(first);
    fixture.assert_removed("first");
    assert!(fixture.scratch("second").is_dir());
    drop(second);
    fixture.assert_removed("second");
}

#[test]
fn shutdown_and_drop_remove_scratch_only_after_the_running_job_is_reaped() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    for (name, explicit_shutdown) in [("shutdown", true), ("drop", false)] {
        let runtime = Runtime::new(probe.clone()).unwrap();
        let handle = runtime
            .execute(runtime.prepare(&fixture.job(name, "hang")).unwrap())
            .unwrap();
        let pid = started_pid(&handle);
        assert!(fixture.scratch(name).exists());
        if explicit_shutdown {
            runtime.shutdown().unwrap();
        } else {
            drop(runtime);
        }
        let result = handle.result().expect("shutdown completed scratch job");
        assert_eq!(result.reason, TerminationReason::Killed);
        assert_completed(&result, probe);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        fixture.assert_removed(name);
    }
}

extern "C" fn payload_entry() {
    let case = unsafe { libc::getenv(c"HYPERSHELL_SCRATCH_CASE".as_ptr()) };
    if case.is_null() {
        return;
    }
    let case = unsafe { CStr::from_ptr(case) }.to_bytes();
    unsafe { libc::alarm(5) };
    match case {
        b"normal" => {
            let cwd = std::env::current_dir().unwrap();
            assert_eq!(
                fs::metadata(&cwd).unwrap().permissions().mode() & 0o777,
                0o700
            );
            fs::write("payload-created", "scratch contents").unwrap();
            assert_eq!(
                fs::read_to_string("payload-created").unwrap(),
                "scratch contents"
            );
            let root = unsafe { libc::getenv(c"HYPERSHELL_SCRATCH_ROOT".as_ptr()) };
            assert!(!root.is_null());
            let root = Path::new(std::ffi::OsStr::from_bytes(
                unsafe { CStr::from_ptr(root) }.to_bytes(),
            ));
            assert_eq!(
                fs::write(root.join("outside-secret"), "must fail")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            assert_eq!(
                fs::write(root.join("workspace/new-file"), "must fail")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES)
            );
            write_all(1, cwd.as_os_str().as_bytes());
        }
        b"mode-zero" => {
            fs::create_dir_all("locked/nested").unwrap();
            fs::write("locked/nested/payload-created", "remove after exit").unwrap();
            for directory in ["locked/nested", "locked", "."] {
                fs::set_permissions(directory, fs::Permissions::from_mode(0o0)).unwrap();
            }
        }
        b"false" => unsafe { libc::_exit(1) },
        b"hang" => {
            fs::write("started", "scratch job").unwrap();
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        b"hang-tree" => {
            fs::write("started", "scratch job").unwrap();
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child > 0 {
                write_all(1, child.to_string().as_bytes());
            }
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        b"flood" => {
            fs::write("started", "scratch job").unwrap();
            for _ in 0..1024 {
                write_all(1, &[b'x'; 1024]);
            }
        }
        b"empty" => {}
        _ => unsafe { libc::_exit(121) },
    }
    unsafe { libc::_exit(0) }
}

fn write_all(fd: i32, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if written <= 0 {
            unsafe { libc::_exit(122) }
        }
        bytes = &bytes[written as usize..];
    }
}

#[used]
#[link_section = ".init_array"]
static PAYLOAD_ENTRY: extern "C" fn() = payload_entry;
