#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Arbitrary Python payload lifecycle, including a dead clean-template parent.

use hypershell_core::{
    capabilities::{self, ProbeReport},
    execution::{
        ExecutionBackend, ExecutionError, JobHandle, JobSpec, PythonJob, Runtime, TerminationReason,
    },
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<ProbeReport> = OnceLock::new();
    let report = PROBE.get_or_init(|| capabilities::probe().unwrap());
    if report.landlock_ok && report.nnp_ok && report.seccomp_ok && report.cgroup_writable {
        return Some(report);
    }
    assert!(
        std::env::var_os("HYPERSHELL_REQUIRE_CGROUP_TESTS").is_none()
            && std::env::var_os("HYPERSHELL_REQUIRE_ZYGOTE_CONFINEMENT").is_none(),
        "required Python execution needs actual delegated cgroup: {report:?}"
    );
    eprintln!("SKIP reason=Python execution needs actual cgroup delegation; report={report:?}");
    None
}

struct Fixture {
    root: PathBuf,
    snapshot: Arc<PolicySnapshot>,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-zygote-execution-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["workspace", "scratch", "home"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        let context = CompileContext {
            workspace: root.join("workspace"),
            job_scratch: root.join("scratch"),
            home: root.join("home"),
            uid: unsafe { libc::geteuid() },
        };
        // Exact fixture paths; shipped profiles are provided separately.
        let lib64 = if cfg!(target_arch = "x86_64") {
            ", \"/lib64\""
        } else {
            ""
        };
        let source = format!(
            r#"schema = 1
name = "zygote-execution"
abi_required = 3
supervisor_required = false
[fs]
backend = "plain"
tmp = "host"
readonly = ["{{workspace}}", "/usr", "/lib"{lib64}, "/etc/ld.so.cache"]
writable = ["{{job_scratch}}", "/dev/null"]
[net]
mode = "none"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
interactive = false
[limits]
max_memory = "256M"
max_processes = 8
[degrade]
allow = []
"#
        );
        let snapshot = Arc::new(
            PolicyCompiler::new(None)
                .compile_source("zygote-execution", &source, &context, None)
                .unwrap(),
        );
        Self { root, snapshot }
    }

    fn job(&self, code: &str) -> JobSpec {
        let mut job = JobSpec::new(Arc::clone(&self.snapshot), Vec::<String>::new());
        job.python = Some(PythonJob::Code { code: code.into() });
        job.pool = Some("execution-test".into());
        job.timeout = Some(Duration::from_secs(15));
        job
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn wait_until(mut condition: impl FnMut() -> bool, description: &str) {
    let deadline = Instant::now() + Duration::from_secs(8);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out: {description}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn start(runtime: &Runtime, job: &JobSpec) -> JobHandle {
    runtime.execute(runtime.prepare(job).unwrap()).unwrap()
}

fn started(handle: &JobHandle) -> u32 {
    wait_until(|| handle.pid().is_some(), "Python clone must start");
    handle.pid().unwrap()
}

fn assert_reaped(pid: u32) {
    wait_until(
        || !Path::new(&format!("/proc/{pid}")).exists(),
        "Python clone or descendant must be reaped",
    );
}

fn cgroup(pid: u32) -> PathBuf {
    let membership = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let relative = membership.trim().strip_prefix("0::/").unwrap();
    Path::new("/sys/fs/cgroup").join(relative)
}

#[test]
fn python_clone_reads_binary_stdin_and_cannot_modify_it() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    // Exceed pipe capacity to detect a launcher that blocks writing stdin before
    // its child can read. Include every byte value, not just UTF-8 text.
    let input: Vec<u8> = (0..=255).cycle().take(256 * 1024).collect();
    let mut job = fixture.job(
        "import os, sys\ntry:\n os.write(0, b'overwrite')\nexcept OSError:\n pass\nelse:\n raise RuntimeError('stdin is writable')\nsys.stdout.buffer.write(sys.stdin.buffer.read())\n",
    );
    job.stdin = Some(input.clone());
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(result.stdout, input);
    assert!(result.stderr.is_empty());
    assert!(result.reaped);
    runtime.shutdown().unwrap();
}

#[test]
fn two_python_clones_run_concurrently_and_terminate_independently() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    let initial = runtime.pool_ensure("execution-test", 2).unwrap();
    let first = start(&runtime, &fixture.job("import time; time.sleep(60)"));
    let second = start(&runtime, &fixture.job("import time; time.sleep(60)"));
    let first_pid = started(&first);
    let second_pid = started(&second);
    assert_ne!(first_pid, second_pid);
    let first_cgroup = cgroup(first_pid);
    let second_cgroup = cgroup(second_pid);
    assert_ne!(first_cgroup, second_cgroup);
    assert_eq!(unsafe { libc::getpgid(first_pid as i32) }, first_pid as i32);
    assert_eq!(
        unsafe { libc::getpgid(second_pid as i32) },
        second_pid as i32
    );
    assert!(runtime.pool_drop("execution-test").is_err());

    runtime
        .terminate(first.id(), TerminationReason::Killed)
        .unwrap();
    let result = runtime.wait(&first, Duration::from_secs(8)).unwrap();
    assert_eq!(result.reason, TerminationReason::Killed);
    assert!(result.reaped);
    assert_reaped(first_pid);
    assert!(!first_cgroup.exists());
    assert!(second.result().is_none(), "killing one job killed its peer");

    runtime
        .terminate(second.id(), TerminationReason::Revoked)
        .unwrap();
    let result = runtime.wait(&second, Duration::from_secs(8)).unwrap();
    assert_eq!(result.reason, TerminationReason::Revoked);
    assert!(result.reaped);
    assert_reaped(second_pid);
    assert!(!second_cgroup.exists());
    let replenished = runtime.pool_ensure("execution-test", 2).unwrap();
    assert_eq!(initial.template_pid, replenished.template_pid);
    assert!(replenished
        .spare_pids
        .iter()
        .all(|pid| !initial.spare_pids.contains(pid)));
    runtime.pool_drop("execution-test").unwrap();
    for pid in replenished
        .spare_pids
        .into_iter()
        .chain([initial.template_pid])
    {
        assert_reaped(pid);
    }
    runtime.shutdown().unwrap();
}

#[test]
fn code_path_and_call_use_disposable_clones_without_cross_job_state() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    let pool = runtime.pool_ensure("execution-test", 2).unwrap();
    let first = runtime
        .run(fixture.job(
            "import builtins, os\nbuiltins.arm_w2_marker = True\nos.environ['ARM_W2_MARKER'] = 'first'\nprint(os.getpid(), flush=True)\n",
        ))
        .unwrap();
    assert_eq!(first.reason, TerminationReason::Exited { code: 0 });
    assert!(first.reaped && first.enforcement.resource_limits_enforced);
    assert_eq!(first.enforcement.enforced_abi, 3);
    let mut consumed = std::collections::BTreeSet::from([first.pid.unwrap()]);
    assert_reaped(first.pid.unwrap());
    let module = fixture.root.join("workspace/arm_w2_state.py");
    fs::write(
        &module,
        "import builtins, json, os\ndef inspect_state():\n    return {'clean': not hasattr(builtins, 'arm_w2_marker'), 'env_clean': 'ARM_W2_MARKER' not in os.environ, 'pid': os.getpid()}\nif __name__ == '__main__':\n    print(json.dumps(inspect_state()), flush=True)\n",
    )
    .unwrap();
    for python in [
        PythonJob::Path { path: module },
        PythonJob::Call {
            function: "arm_w2_state:inspect_state".into(),
            args: serde_json::Map::new(),
        },
    ] {
        let mut job = fixture.job("");
        job.python = Some(python);
        let result = runtime.run(job).unwrap();
        assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
        assert!(result.reaped && result.enforcement.resource_limits_enforced);
        assert_eq!(result.enforcement.enforced_abi, 3);
        let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(value["clean"], true);
        assert_eq!(value["env_clean"], true);
        assert_eq!(value["pid"], result.pid.unwrap());
        assert!(consumed.insert(result.pid.unwrap()), "a job reused a clone");
        assert_reaped(result.pid.unwrap());
    }
    let after = runtime.pool_ensure("execution-test", 2).unwrap();
    assert_eq!(after.template_pid, pool.template_pid);
    assert!(after.spare_pids.iter().all(|pid| !consumed.contains(pid)));
    runtime.pool_drop("execution-test").unwrap();
    for pid in after.spare_pids.into_iter().chain([after.template_pid]) {
        assert_reaped(pid);
    }
    runtime.shutdown().unwrap();
}

#[test]
fn python_timeout_reaps_a_live_descendant_and_keeps_the_template_usable() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    let pool = runtime.pool_ensure("execution-test", 2).unwrap();
    let marker = fixture.root.join("scratch/timeout-descendant");
    let mut job = fixture.job(&format!(
        "import os, time\nchild = os.fork()\nif child == 0:\n    time.sleep(60)\nelse:\n    with open({:?}, 'w') as file:\n        file.write(str(child))\n    time.sleep(60)\n",
        marker.to_str().unwrap()
    ));
    // Enough time for the fixed child/descendant handshake under emulation. This
    // changes only the fixture deadline, never the Runtime timeout contract.
    job.timeout = Some(Duration::from_secs(5));
    let handle = start(&runtime, &job);
    let root = started(&handle);
    wait_until(
        || fs::read_to_string(&marker).is_ok_and(|text| text.parse::<u32>().is_ok()),
        "timeout payload must publish its live descendant",
    );
    let descendant: u32 = fs::read_to_string(marker).unwrap().parse().unwrap();
    let leaf = cgroup(root);
    assert_eq!(cgroup(descendant), leaf);
    let result = runtime.wait(&handle, Duration::from_secs(10)).unwrap();
    assert_eq!(result.reason, TerminationReason::Timeout);
    assert!(result.reaped);
    for pid in [root, descendant] {
        assert_reaped(pid);
    }
    assert!(!leaf.exists());
    let next = runtime
        .run(fixture.job("print('after-timeout', flush=True)"))
        .unwrap();
    assert_eq!(next.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(next.stdout, b"after-timeout\n");
    assert!(next.reaped);
    let after = runtime.pool_ensure("execution-test", 2).unwrap();
    assert_eq!(after.template_pid, pool.template_pid);
    runtime.pool_drop("execution-test").unwrap();
    for pid in after.spare_pids.into_iter().chain([after.template_pid]) {
        assert_reaped(pid);
    }
    runtime.shutdown().unwrap();
}

#[test]
fn dead_template_during_user_fork_reaps_adopted_root_and_descendant() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    let pool = runtime.pool_ensure("execution-test", 1).unwrap();
    let marker = fixture.root.join("scratch/descendant");
    let code = format!(
        "import os, time\nchild = os.fork()\nif child == 0:\n    time.sleep(60)\nelse:\n    with open({:?}, 'w') as file:\n        file.write(str(child))\n    time.sleep(60)\n",
        marker.to_str().unwrap()
    );
    let handle = start(&runtime, &fixture.job(&code));
    let root = started(&handle);
    wait_until(
        || {
            fs::read_to_string(&marker)
                .ok()
                .and_then(|text| text.parse::<u32>().ok())
                .is_some()
        },
        "user fork must create a live descendant",
    );
    let descendant: u32 = fs::read_to_string(marker).unwrap().parse().unwrap();
    let leaf = cgroup(root);
    assert_eq!(cgroup(descendant), leaf);
    assert_eq!(
        unsafe { libc::kill(pool.template_pid as i32, libc::SIGKILL) },
        0
    );
    let result = runtime.wait(&handle, Duration::from_secs(10)).unwrap();
    assert!(
        matches!(result.reason, TerminationReason::RuntimeError { .. }),
        "{result:?}"
    );
    assert!(
        !result.reaped,
        "template failure must remain an infrastructure error"
    );
    for pid in [root, descendant, pool.template_pid] {
        assert_reaped(pid);
    }
    assert!(!leaf.exists());
    assert!(matches!(
        runtime.shutdown(),
        Err(ExecutionError::ShutdownFailed { .. })
    ));
}

#[test]
fn dropping_runtime_with_running_python_reaps_its_tree_and_pool() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    let pool = runtime.pool_ensure("execution-test", 2).unwrap();
    let handle = start(&runtime, &fixture.job("import time; time.sleep(60)"));
    let root = started(&handle);
    let leaf = cgroup(root);
    drop(handle);
    drop(runtime);
    for pid in pool.spare_pids.into_iter().chain([root, pool.template_pid]) {
        assert_reaped(pid);
    }
    assert!(!leaf.exists());
}

#[test]
fn successful_python_exit_kills_and_reaps_its_orphaned_descendant() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    let result = runtime
        .run(fixture.job(
            "import os, time\nchild = os.fork()\nif child == 0:\n    time.sleep(60)\nelse:\n    print(child, flush=True)\n",
        ))
        .unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert!(result.reaped);
    let descendant: u32 = std::str::from_utf8(&result.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_reaped(descendant);
    assert_reaped(result.pid.unwrap());
    runtime.shutdown().unwrap();
}

#[test]
fn python_output_budget_is_combined_and_reports_excess_on_exit() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let runtime = Runtime::new(probe.clone()).unwrap();
    let mut job = fixture.job("import os\nos.write(1, b'a' * 4096)\nos.write(2, b'b' * 4096)\n");
    job.max_output_bytes = Some(5000);
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::OutputLimit, "{result:?}");
    assert_eq!(result.stdout.len() + result.stderr.len(), 5000);
    assert!(result.reaped);
    assert_reaped(result.pid.unwrap());
    runtime.shutdown().unwrap();
}
