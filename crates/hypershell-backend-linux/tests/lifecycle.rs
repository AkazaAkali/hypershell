#![cfg(target_os = "linux")]

use hypershell_backend_linux::{capabilities, LinuxBackend};
use hypershell_core::{
    backend::{BackendRegistry, TaskSignal},
    execution::{
        ExecutionBackend, ExecutionError, JobHandle, JobSpec, JobState, Runtime, TerminationReason,
    },
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

struct Fixture {
    root: PathBuf,
    snapshot: Arc<PolicySnapshot>,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-lifecycle-v1-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        let context = CompileContext {
            workspace: root.clone(),
            job_scratch: root.clone(),
            agent_root: PathBuf::new(),
            uid: unsafe { libc::geteuid() },
        };
        let source = include_str!("../../../profiles/default.toml");
        let snapshot = PolicyCompiler::new(None)
            .compile_source("lifecycle", source, &context, None)
            .unwrap();
        Self {
            root,
            snapshot: Arc::new(snapshot),
        }
    }

    fn job(&self, script: &str) -> JobSpec {
        JobSpec::new(Arc::clone(&self.snapshot), ["/usr/bin/bash", "-c", script])
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn runtime() -> Option<Runtime> {
    let probe = capabilities::probe().unwrap();
    if unsafe { libc::geteuid() } == 0
        || !probe.namespace_ok
        || !probe.nnp_ok
        || !probe.seccomp_ok
        || !probe.cgroup_writable
    {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "required ordinary-user sandbox unavailable: {probe:?}"
        );
        eprintln!("SKIP reason=requires ordinary-user kernel and cgroup delegation");
        return None;
    }
    let backend = Arc::new(LinuxBackend::new().unwrap());
    let registry = BackendRegistry::new(vec![backend]).unwrap();
    Some(Runtime::new(registry).unwrap())
}

fn started_pid(handle: &JobHandle) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(pid) = handle.pid() {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "job stopped: {:?}",
            handle.result()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn exit_status_and_executable_errors_survive_the_backend_boundary() {
    let Some(runtime) = runtime() else { return };
    let fixture = Fixture::new();
    let result = runtime.run(fixture.job("exit 7")).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 7 });
    assert!(result.workload_executed && result.reaped);

    let result = runtime
        .run(JobSpec::new(
            Arc::clone(&fixture.snapshot),
            ["/missing-task-command"],
        ))
        .unwrap();
    assert_eq!(result.exit_code, 127);
    assert!(!result.workload_executed && result.reaped);

    let path = fixture.root.join("not-executable");
    fs::write(&path, b"not executable").unwrap();
    let result = runtime
        .run(JobSpec::new(Arc::clone(&fixture.snapshot), [path]))
        .unwrap();
    assert_eq!(result.exit_code, 126);
    assert!(!result.workload_executed && result.reaped);
}

#[test]
fn binary_stdout_and_stderr_share_an_exact_byte_budget() {
    let Some(runtime) = runtime() else { return };
    let fixture = Fixture::new();
    let script = r"printf '\377\000\200\177'; printf '\000\376\201\001' >&2";
    let mut job = fixture.job(script);
    job.max_output_bytes = Some(8);
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(result.stdout, [0xff, 0, 0x80, 0x7f]);
    assert_eq!(result.stderr, [0, 0xfe, 0x81, 1]);
    let mut job = fixture.job(script);
    job.max_output_bytes = Some(7);
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::OutputLimit);
    assert_eq!(result.stdout.len() + result.stderr.len(), 7);
    assert!(result.reaped);
}

#[test]
fn observational_wait_and_execution_timeout_remain_distinct() {
    let Some(runtime) = runtime() else { return };
    let fixture = Fixture::new();
    let handle = runtime
        .execute(runtime.prepare(&fixture.job("sleep .12")).unwrap())
        .unwrap();
    assert!(matches!(
        runtime.wait(&handle, Duration::from_millis(5)),
        Err(ExecutionError::WaitTimeout)
    ));
    let result = runtime.wait(&handle, Duration::from_secs(2)).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(handle.state(), JobState::Reaped);
    assert_eq!(
        runtime.wait(&handle, Duration::ZERO).unwrap().reason,
        result.reason
    );
    let mut job = fixture.job("sleep 60");
    job.timeout = Some(Duration::from_millis(80));
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::Timeout);
    assert_eq!(result.exit_code, 124);
    assert!(result.reaped);
}

#[test]
fn forwarded_signal_preserves_native_exit_status() {
    let Some(runtime) = runtime() else { return };
    let fixture = Fixture::new();
    let handle = runtime
        .execute(runtime.prepare(&fixture.job("sleep 60")).unwrap())
        .unwrap();
    started_pid(&handle);
    runtime.signal(&handle, TaskSignal::Terminate).unwrap();
    let result = runtime.wait(&handle, Duration::from_secs(2)).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Signaled {
            signal: libc::SIGTERM
        }
    );
    assert_eq!(result.exit_code, 128 + libc::SIGTERM);
    assert!(result.reaped);
}

#[test]
fn kill_revoke_and_shutdown_reap_their_tasks() {
    let Some(runtime) = runtime() else { return };
    let fixture = Fixture::new();
    for reason in [TerminationReason::Killed, TerminationReason::Revoked] {
        let handle = runtime
            .execute(runtime.prepare(&fixture.job("sleep 60")).unwrap())
            .unwrap();
        let pid = started_pid(&handle);
        runtime.terminate(handle.id(), reason.clone()).unwrap();
        let result = runtime.wait(&handle, Duration::from_secs(2)).unwrap();
        assert_eq!(result.reason, reason);
        assert_eq!(result.exit_code, 137);
        assert!(result.reaped);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    let handle = runtime
        .execute(runtime.prepare(&fixture.job("sleep 60")).unwrap())
        .unwrap();
    let pid = started_pid(&handle);
    runtime.shutdown().unwrap();
    assert_eq!(handle.state(), JobState::Reaped);
    assert_eq!(handle.result().unwrap().reason, TerminationReason::Killed);
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}
