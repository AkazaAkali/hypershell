#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Runtime integration uses the static test binary as a payload. Its constructor
//! exits before libtest starts, so byte-budget assertions include no harness text.

use hypershell_core::{
    capabilities::{self, ProbeReport},
    enforcement::{LaunchControl, LaunchError, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
    execution::{
        ExecutionBackend, ExecutionError, JobHandle, JobSpec, JobState, Runtime, TerminationReason,
        ZygoteBackend,
    },
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    ffi::{CStr, CString, OsStr},
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

const CASE: &str = "HYPERSHELL_LIFECYCLE_CASE";
const ROOT: &str = "HYPERSHELL_LIFECYCLE_ROOT";

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe lifecycle test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                    || (report.landlock_ok && report.nnp_ok && report.seccomp_ok),
                "required kernel enforcement is unavailable: {report:?}"
            );
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_LIFECYCLE_CGROUP").is_none()
                    || report.cgroup_writable,
                "required lifecycle delegated run has no writable cgroup"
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
    snapshot: Arc<PolicySnapshot>,
    source: String,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-lifecycle-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for name in ["workspace", "scratch", "home"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        let context = CompileContext {
            workspace: root.join("workspace"),
            job_scratch: root.join("scratch"),
            home: root.join("home"),
            uid: unsafe { libc::geteuid() },
        };
        let source = format!(
            r#"schema = 1
name = "lifecycle-test"
abi_required = 1
supervisor_required = false
[fs]
backend = "plain"
tmp = "host"
readonly = [{:?}, "/usr"]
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
        let snapshot = Arc::new(
            PolicyCompiler::new(None)
                .compile_source("lifecycle-test", &source, &context, None)
                .unwrap(),
        );
        Self {
            root,
            snapshot,
            source,
        }
    }

    fn job(&self, case: &str) -> JobSpec {
        let mut spec = JobSpec::new(
            self.snapshot.clone(),
            [std::env::current_exe().unwrap().into_os_string()],
        );
        spec.env.insert(CASE.into(), case.into());
        spec.env
            .insert(ROOT.into(), self.root.clone().into_os_string());
        spec
    }

    fn limited_snapshot(&self) -> Arc<PolicySnapshot> {
        let source = format!(
            "{}\n[limits]\nmax_output_bytes = 7\ntimeout = 80\n",
            self.source
        );
        let context = CompileContext {
            workspace: self.root.join("workspace"),
            job_scratch: self.root.join("scratch"),
            home: self.root.join("home"),
            uid: unsafe { libc::geteuid() },
        };
        Arc::new(
            PolicyCompiler::new(None)
                .compile_source("lifecycle-test", &source, &context, None)
                .unwrap(),
        )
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
            "job failed to start; state={:?}",
            handle.state()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn false_missing_executable_and_bad_cwd_have_distinct_exit_codes() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let result = runtime
        .run(JobSpec::new(fixture.snapshot.clone(), ["/bin/false"]))
        .unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 1 });
    assert_eq!(result.exit_code, 1);
    let result = runtime
        .run(JobSpec::new(
            fixture.snapshot.clone(),
            ["/hypershell-nonexistent-executable"],
        ))
        .unwrap();
    assert_eq!(result.exit_code, 127);
    let mut spec = fixture.job("empty");
    spec.cwd = Some(fixture.root.join("does-not-exist"));
    let result = runtime.run(spec).unwrap();
    assert!(matches!(
        result.reason,
        TerminationReason::SetupFailed { .. }
    ));
    assert_eq!(result.exit_code, 125);
    let nonexecutable = fixture.root.join("scratch/not-executable");
    fs::write(&nonexecutable, "not executable").unwrap();
    let result = runtime
        .run(JobSpec::new(
            fixture.snapshot.clone(),
            [nonexecutable.into_os_string()],
        ))
        .unwrap();
    assert!(matches!(
        result.reason,
        TerminationReason::SetupFailed { .. }
    ));
    assert_eq!(result.exit_code, 126);
}

#[test]
fn ordinary_signal_preserves_128_plus_signal_exit_code() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let result = runtime.run(fixture.job("signal")).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Signaled {
            signal: libc::SIGTERM
        }
    );
    assert_eq!(result.exit_code, 128 + libc::SIGTERM);
}

#[test]
fn binary_stdout_and_stderr_share_an_exact_byte_budget() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let mut spec = fixture.job("binary");
    spec.max_output_bytes = Some(8);
    let result = runtime.run(spec).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(result.stdout, [0xff, 0, 0x80, 0x7f]);
    assert_eq!(result.stderr, [0, 0xfe, 0x81, 1]);
    let mut spec = fixture.job("binary");
    spec.max_output_bytes = Some(7);
    let result = runtime.run(spec).unwrap();
    assert_eq!(result.reason, TerminationReason::OutputLimit);
    assert_eq!(result.stdout.len() + result.stderr.len(), 7);
}

#[test]
fn stdout_flood_is_killed_and_retained_output_is_bounded() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let mut spec = fixture.job("flood");
    spec.max_output_bytes = Some(4096);
    let started = Instant::now();
    let result = runtime.run(spec).unwrap();
    assert_eq!(result.reason, TerminationReason::OutputLimit);
    assert_eq!(result.stdout.len() + result.stderr.len(), 4096);
    assert_eq!(result.cgroup_stats.is_some(), probe.cgroup_writable);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn runtime_timeout_kills_a_payload_that_never_cooperates() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let mut spec = fixture.job("hang");
    spec.timeout = Some(Duration::from_millis(80));
    let started = Instant::now();
    let result = runtime.run(spec).unwrap();
    assert_eq!(result.reason, TerminationReason::Timeout);
    assert_eq!(result.exit_code, 124);
    assert_eq!(result.cgroup_stats.is_some(), probe.cgroup_writable);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn snapshot_limits_are_inherited_and_cannot_be_broadened_below_runtime() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let snapshot = fixture.limited_snapshot();
    for (case, expected) in [
        ("binary", TerminationReason::OutputLimit),
        ("hang", TerminationReason::Timeout),
    ] {
        let mut job = fixture.job(case);
        job.snapshot = snapshot.clone();
        assert!(job.timeout.is_none() && job.max_output_bytes.is_none());
        let result = runtime.run(job).unwrap();
        assert_eq!(result.reason, expected);
        assert!(result.stdout.len() + result.stderr.len() <= 7);
    }
    for (timeout, output) in [(Some(Duration::from_millis(81)), None), (None, Some(8))] {
        let mut job = fixture.job("empty");
        job.snapshot = snapshot.clone();
        job.timeout = timeout;
        job.max_output_bytes = output;
        assert!(matches!(
            runtime.prepare(&job),
            Err(ExecutionError::Launch(LaunchError::InvalidPlan(_)))
        ));
    }
    // The public lower-level launcher is also a security boundary: a caller's
    // control object cannot widen a compiled snapshot's resource constraints.
    let launcher = Launcher::new().unwrap();
    for (case, expected) in [
        ("binary", LaunchReason::OutputLimit),
        ("hang", LaunchReason::TimedOut),
    ] {
        let job = fixture.job(case);
        let mut spec = LaunchSpec::new(job.argv);
        spec.env = job.env;
        let plan = LaunchPlan::prepare(snapshot.clone(), spec)
            .unwrap()
            .compile_enforcement(probe)
            .unwrap();
        let control = Arc::new(LaunchControl::new(
            Some(Duration::from_secs(10)),
            Some(4096),
        ));
        let started = Instant::now();
        let result = launcher.execute_controlled(plan, control).unwrap();
        assert_eq!(result.reason, expected);
        assert!(result.stdout.len() + result.stderr.len() <= 7);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
    launcher.shutdown().unwrap();
}

#[test]
fn wait_timeout_is_observational_and_a_later_wait_returns_the_same_result() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let prepared = runtime.prepare(&fixture.job("delay")).unwrap();
    let handle = runtime.execute(prepared).unwrap();
    assert!(matches!(
        runtime.wait(&handle, Duration::from_millis(5)),
        Err(ExecutionError::WaitTimeout)
    ));
    let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(handle.state(), JobState::Reaped);
    let history = handle.history();
    assert!(history.contains(&JobState::Running));
    assert_eq!(history.last(), Some(&JobState::Reaped));
    assert_eq!(
        runtime.wait(&handle, Duration::ZERO).unwrap().reason,
        result.reason
    );
}

#[test]
fn control_plane_kill_and_revoke_preserve_the_requested_reason() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for reason in [TerminationReason::Killed, TerminationReason::Revoked] {
        let handle = runtime
            .execute(runtime.prepare(&fixture.job("hang")).unwrap())
            .unwrap();
        started_pid(&handle);
        assert!(matches!(
            runtime.wait(&handle, Duration::from_millis(20)),
            Err(ExecutionError::WaitTimeout)
        ));
        runtime.terminate(handle.id(), reason.clone()).unwrap();
        let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
        assert_eq!(result.reason, reason);
        assert_eq!(result.exit_code, 137);
        assert_eq!(handle.state(), JobState::Reaped);
    }
}

#[test]
fn dropping_or_shutting_down_runtime_cancels_jobs_and_reaps_before_returning() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    for explicit_shutdown in [false, true] {
        let runtime = Runtime::new(probe.clone()).unwrap();
        let handle = runtime
            .execute(runtime.prepare(&fixture.job("hang")).unwrap())
            .unwrap();
        let pid = started_pid(&handle);
        assert!(matches!(
            runtime.wait(&handle, Duration::from_millis(30)),
            Err(ExecutionError::WaitTimeout)
        ));
        if explicit_shutdown {
            runtime.shutdown().unwrap();
        } else {
            drop(runtime);
        }
        assert_eq!(handle.state(), JobState::Reaped);
        assert_eq!(handle.result().unwrap().reason, TerminationReason::Killed);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
}

#[test]
fn zygote_rejects_command_payload_without_panicking() {
    let fixture = Fixture::new();
    let backend = ZygoteBackend::new(capabilities::probe().unwrap()).unwrap();
    let result = backend.prepare(&fixture.job("empty"));
    assert!(matches!(
        result,
        Err(ExecutionError::Launch(LaunchError::Unsupported(_)))
    ));
    backend.shutdown().unwrap();
}

struct Unrelated(Child);
impl Drop for Unrelated {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            self.0.kill().unwrap();
        }
        self.0.wait().unwrap();
    }
}

#[test]
fn double_fork_and_inherited_output_pipe_are_reaped_without_touching_other_children() {
    let Some(probe) = kernel() else { return };
    let mut unrelated = Unrelated(Command::new("/bin/sleep").arg("10").spawn().unwrap());
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let started = Instant::now();
    let result = runtime.run(fixture.job("double-fork")).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a descendant retaining stdout must not stall EOF"
    );
    let pid: u32 = fs::read_to_string(fixture.root.join("scratch/descendant"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "descendant must be killed and reaped before completion"
    );
    assert!(
        unrelated.0.try_wait().unwrap().is_none(),
        "cleanup must neither kill nor reap unrelated children"
    );
}

#[test]
fn denied_pidfd_operations_still_reap_double_forks_without_touching_other_children() {
    const OUTER: &str = "HYPERSHELL_LIFECYCLE_DENY_PIDFD";
    if std::env::var_os(OUTER).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "denied_pidfd_operations_still_reap_double_forks_without_touching_other_children",
                "--nocapture",
            ])
            .env(OUTER, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "pidfd fallback subprocess failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    // This is a fault injector, inherited by the launcher and every descendant.
    // Install it only in this dedicated process; the parallel harness stays free.
    let mut filter = [
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
        libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: libc::SYS_pidfd_open as u32,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x0005_0000 | libc::EPERM as u32,
        },
        libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: libc::SYS_pidfd_send_signal as u32,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x0005_0000 | libc::EPERM as u32,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        },
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        0
    );
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_seccomp, 1, 0, &program) },
        0
    );
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                -1,
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    double_fork_and_inherited_output_pipe_are_reaped_without_touching_other_children();
    concurrent_cgroup_jobs_reap_orphans_and_clone_children_without_cross_waits();
}

#[test]
fn concurrent_cgroup_jobs_reap_orphans_and_clone_children_without_cross_waits() {
    let Some(probe) = kernel() else { return };
    if !probe.cgroup_writable {
        eprintln!("SKIP reason=concurrent cgroup reaping requires delegation");
        return;
    }
    let mut unrelated = Unrelated(Command::new("/bin/sleep").arg("10").spawn().unwrap());
    let mut exited = Command::new("/bin/sh")
        .args(["-c", "exit 77"])
        .spawn()
        .unwrap();
    let jobs: Vec<_> = (0..4)
        .map(|i| {
            let fixture = Fixture::new();
            let runtime = Runtime::new(probe.clone()).unwrap();
            let mut spec = fixture.job(if i % 2 == 0 {
                "double-fork"
            } else {
                "clone-orphan"
            });
            spec.env
                .insert("HYPERSHELL_LIFECYCLE_HOLD".into(), "1".into());
            let handle = runtime.execute(runtime.prepare(&spec).unwrap()).unwrap();
            (fixture, runtime, handle)
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(2);
    for (fixture, _, _) in &jobs {
        while !fs::read_to_string(fixture.root.join("scratch/descendant"))
            .is_ok_and(|s| s.parse::<u32>().is_ok())
        {
            assert!(
                Instant::now() < deadline,
                "orphan payload did not become ready"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    std::thread::scope(|scope| {
        for (i, (fixture, runtime, handle)) in jobs.iter().enumerate() {
            scope.spawn(move || {
                let descendant =
                    fs::read_to_string(fixture.root.join("scratch/descendant")).unwrap();
                if i % 2 == 0 {
                    fs::write(fixture.root.join("scratch/release"), b"go").unwrap();
                } else {
                    runtime
                        .terminate(handle.id(), TerminationReason::Killed)
                        .unwrap();
                }
                let result = runtime.wait(handle, Duration::from_secs(3)).unwrap();
                assert_eq!(
                    result.reason,
                    if i % 2 == 0 {
                        TerminationReason::Exited { code: 0 }
                    } else {
                        TerminationReason::Killed
                    }
                );
                assert!(result.reaped && result.cleanup.completed && result.cgroup_stats.is_some());
                assert!(!Path::new(&format!("/proc/{descendant}")).exists());
                if i % 2 != 0 {
                    let clone =
                        fs::read_to_string(fixture.root.join("scratch/clone-parent")).unwrap();
                    assert!(
                        !Path::new(&format!("/proc/{clone}")).exists(),
                        "non-SIGCHLD clone was not reaped"
                    );
                }
            });
        }
    });
    assert!(unrelated.0.try_wait().unwrap().is_none());
    assert_eq!(exited.wait().unwrap().code(), Some(77));
}

extern "C" fn payload_entry() {
    let case = unsafe { libc::getenv(c"HYPERSHELL_LIFECYCLE_CASE".as_ptr()) };
    if case.is_null() {
        return;
    }
    let case = unsafe { CStr::from_ptr(case) }.to_bytes();
    unsafe {
        libc::alarm(5);
    }
    match case {
        b"empty" => {}
        b"binary" => {
            write_all(1, &[0xff, 0, 0x80, 0x7f]);
            write_all(2, &[0, 0xfe, 0x81, 1]);
        }
        b"flood" => {
            for _ in 0..1024 {
                write_all(1, &[b'x'; 1024]);
            }
        }
        b"signal" => unsafe {
            libc::kill(libc::getpid(), libc::SIGTERM);
        },
        b"hang" => unsafe {
            loop {
                libc::pause();
            }
        },
        b"delay" => unsafe {
            libc::usleep(200_000);
        },
        b"double-fork" => double_fork(false),
        b"clone-orphan" => double_fork(true),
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

fn double_fork(clone_parent: bool) {
    let root = unsafe { libc::getenv(c"HYPERSHELL_LIFECYCLE_ROOT".as_ptr()) };
    if root.is_null() {
        unsafe { libc::_exit(123) }
    }
    let root = PathBuf::from(OsStr::from_bytes(
        unsafe { CStr::from_ptr(root) }.to_bytes(),
    ));
    let marker = CString::new(root.join("scratch/descendant").as_os_str().as_bytes()).unwrap();
    let mut ready = [-1; 2];
    if unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        unsafe { libc::_exit(123) }
    }
    // CLONE_PARENT without SIGCHLD also exercises adopted clone-child waiting.
    let child = if clone_parent {
        unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::CLONE_PARENT as libc::c_ulong,
                0_usize,
                0_usize,
                0_usize,
                0_usize,
            ) as libc::pid_t
        }
    } else {
        unsafe { libc::fork() }
    };
    if child < 0 {
        unsafe { libc::_exit(123) }
    }
    if child == 0 {
        if clone_parent {
            let path =
                CString::new(root.join("scratch/clone-parent").as_os_str().as_bytes()).unwrap();
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CREAT, 0o600) };
            if fd < 0 {
                unsafe { libc::_exit(123) }
            }
            write_all(fd, unsafe { libc::getpid() }.to_string().as_bytes());
            unsafe {
                libc::close(fd);
            }
        }
        unsafe {
            libc::close(ready[0]);
        }
        // A job's fixed process group is the safe non-cgroup reaping boundary.
        if unsafe { libc::setsid() } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(123) }
        }
        if unsafe { libc::setpgid(0, 0) } != -1
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
        {
            unsafe { libc::_exit(123) }
        }
        let grandchild = unsafe { libc::fork() };
        if grandchild < 0 {
            unsafe { libc::_exit(123) }
        }
        if grandchild > 0 {
            unsafe { libc::_exit(0) }
        }
        unsafe {
            libc::alarm(5);
        }
        let pid = unsafe { libc::getpid() }.to_string();
        let fd = unsafe {
            libc::open(
                marker.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
        };
        if fd < 0 {
            unsafe { libc::_exit(123) }
        }
        write_all(fd, pid.as_bytes());
        unsafe {
            libc::close(fd);
        }
        write_all(ready[1], b"R");
        unsafe {
            libc::close(ready[1]);
            loop {
                libc::pause();
            }
        }
    }
    unsafe {
        libc::close(ready[1]);
    }
    let mut byte = 0u8;
    if unsafe { libc::read(ready[0], (&mut byte as *mut u8).cast(), 1) } != 1 || byte != b'R' {
        unsafe { libc::_exit(123) }
    }
    unsafe {
        libc::close(ready[0]);
    }
    if !unsafe { libc::getenv(c"HYPERSHELL_LIFECYCLE_HOLD".as_ptr()) }.is_null() {
        let release = CString::new(root.join("scratch/release").as_os_str().as_bytes()).unwrap();
        while unsafe { libc::access(release.as_ptr(), libc::F_OK) } != 0 {
            unsafe {
                libc::usleep(1000);
            }
        }
    }
}

#[used]
#[link_section = ".init_array"]
static PAYLOAD: extern "C" fn() = payload_entry;
