#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Bounded real-kernel E10/E11 tests. The developer's delegated run sets
//! HYPERSHELL_REQUIRE_CGROUP_TESTS=1 so missing capabilities cannot become a pass.

use hypershell_core::{
    capabilities::{self, AuditEvent, Degrade, ProbeReport, Readiness, ResidualRisk},
    enforcement::{LaunchError, LaunchOutcome, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
    policy::{CompileContext, PolicyCompiler},
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

const CASE: &str = "HYPERSHELL_CGROUP_CASE";
const ROOT: &str = "HYPERSHELL_CGROUP_ROOT";
const REQUIRE: &str = "HYPERSHELL_REQUIRE_CGROUP_TESTS";
const MEMORY_LIMIT: u64 = 64 * 1024 * 1024;
const PIDS_LIMIT: u64 = 12;

fn observed_kernel() -> &'static ProbeReport {
    static PROBE: OnceLock<ProbeReport> = OnceLock::new();
    PROBE.get_or_init(|| capabilities::probe().expect("probe cgroup test kernel"))
}

fn delegated_kernel() -> Option<&'static ProbeReport> {
    let report = observed_kernel();
    if report.namespace_ok && report.nnp_ok && report.seccomp_ok && report.cgroup_writable {
        return Some(report);
    }
    let reason =
        format!("Landlock/NNP/seccomp or writable user delegation unavailable; report={report:?}");
    assert!(
        std::env::var_os(REQUIRE).is_none(),
        "required E10/E11: {reason}"
    );
    eprintln!("SKIP reason={reason}");
    None
}

struct Fixture {
    root: PathBuf,
    context: CompileContext,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-cgroup-tests-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["workspace", "scratch", "home"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        Self {
            context: CompileContext {
                workspace: root.join("workspace"),
                job_scratch: root.join("scratch"),
                home: root.join("home"),
                uid: unsafe { libc::geteuid() },
            },
            root,
        }
    }

    fn source(&self, degrade: bool) -> String {
        format!(
            r#"schema = 1
name = "cgroup-limit-test"
abi_required = 1
supervisor_required = false
[fs]
backend = "plain"
tmp = "host"
readonly = [{:?}, "{{workspace}}"]
writable = ["{{job_scratch}}"]
[net]
mode = "host"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
interactive = false
[limits]
max_memory = {MEMORY_LIMIT}
max_processes = {PIDS_LIMIT}
[degrade]
allow = [{}]
"#,
            std::env::current_exe().unwrap(),
            if degrade { "\"no_cgroup\"" } else { "" },
        )
    }

    fn plan(&self, case: &str, degrade: bool) -> LaunchPlan {
        let snapshot = PolicyCompiler::new(None)
            .compile_source(
                "cgroup-limit-test",
                &self.source(degrade),
                &self.context,
                None,
            )
            .unwrap();
        let mut spec = LaunchSpec::new([
            std::env::current_exe().unwrap().into_os_string(),
            "--exact".into(),
            "cgroup_payload".into(),
            "--nocapture".into(),
        ]);
        spec.env.insert(CASE.into(), case.into());
        spec.env
            .insert(ROOT.into(), self.root.clone().into_os_string());
        spec.env.insert("RUST_TEST_THREADS".into(), "1".into());
        LaunchPlan::prepare(Arc::new(snapshot), spec).unwrap()
    }

    fn confined(&self, case: &str, report: &ProbeReport) -> (LaunchPlan, PathBuf) {
        let plan = self.plan(case, false).compile_enforcement(report).unwrap();
        assert_eq!(
            plan.enforcement_report().unwrap().assessment.status,
            Readiness::Ready
        );
        let path = plan.cgroup_path().expect("managed cgroup leaf").to_owned();
        let delegate = Path::new(report.cgroup_delegated_path.as_ref().unwrap());
        assert_eq!(path.parent(), Some(delegate));
        for (name, expected) in [
            ("memory.max", MEMORY_LIMIT.to_string()),
            ("memory.swap.max", "0".into()),
            ("memory.oom.group", "1".into()),
            ("pids.max", PIDS_LIMIT.to_string()),
        ] {
            assert_eq!(
                fs::read_to_string(path.join(name)).unwrap().trim(),
                expected,
                "read back configured {name}"
            );
        }
        (plan, path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn execute_bounded(plan: LaunchPlan, leaf: Option<&Path>) -> LaunchOutcome {
    let (send, receive) = mpsc::channel();
    let worker = thread::spawn(move || {
        let launcher = Launcher::new().unwrap();
        let result = launcher.execute(plan);
        let shutdown = launcher.shutdown();
        send.send((result, shutdown)).unwrap();
    });
    let result = match receive.recv_timeout(Duration::from_secs(15)) {
        Ok(result) => result,
        Err(error) => {
            // Kill only this plan's already-verified, unique cgroup. Never
            // target the caller's user service or an unrelated numeric PID.
            if let Some(leaf) = leaf {
                if let Err(kill) = fs::write(leaf.join("cgroup.kill"), "1") {
                    eprintln!("cgroup test watchdog kill failed: {kill}");
                }
            }
            let stopped = receive.recv_timeout(Duration::from_secs(5));
            panic!("bounded cgroup payload exceeded deadline: {error}; stopped={stopped:?}");
        }
    };
    worker.join().unwrap();
    result
        .1
        .expect("join launcher and finish managed cgroup cleanup");
    let outcome = result.0.expect("execute payload and collect cgroup events");
    if let Some(leaf) = leaf {
        assert!(
            !leaf.exists(),
            "managed cgroup leaf remains after execution: {}",
            leaf.display()
        );
    }
    outcome
}

fn no_new_privs() -> libc::c_int {
    let value = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    assert!(value >= 0);
    value
}

#[test]
fn configured_leaf_is_owned_removed_and_does_not_confine_the_caller() {
    let Some(probe) = delegated_kernel() else {
        return;
    };
    let before = no_new_privs();
    let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
    let fixture = Fixture::new();
    let (plan, leaf) = fixture.confined("no-op", probe);
    let outcome = execute_bounded(plan, Some(&leaf));
    assert_eq!(outcome.reason, LaunchReason::Exited { code: 0 });
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.cgroup_stats.unwrap().memory_oom_kill, 0);
    assert_eq!(no_new_privs(), before);
    assert_eq!(fs::read_to_string("/proc/self/cgroup").unwrap(), membership);
}

#[test]
fn e10_memory_limit_reports_group_oom_and_preserves_the_host() {
    let Some(probe) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let (plan, leaf) = fixture.confined("memory", probe);
    let outcome = execute_bounded(plan, Some(&leaf));
    assert_eq!(outcome.reason, LaunchReason::Oom);
    assert_eq!(outcome.exit_code, 137);
    let events = outcome.cgroup_stats.unwrap();
    assert!(
        events.memory_oom > 0,
        "memory.events must identify a cgroup OOM"
    );
    assert!(
        events.memory_oom_kill > 0,
        "OOM result must have a kernel kill event"
    );
    fs::write(fixture.root.join("scratch/host-survived"), "alive").unwrap();
    eprintln!(
        "E10 PASS memory.max={MEMORY_LIMIT} oom_kill={}",
        events.memory_oom_kill
    );
}

#[test]
fn e11_bounded_fork_pressure_hits_pids_max_without_harming_the_host() {
    let Some(probe) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let (plan, leaf) = fixture.confined("pids", probe);
    let outcome = execute_bounded(plan, Some(&leaf));
    assert_eq!(outcome.reason, LaunchReason::Exited { code: 0 });
    let events = outcome.cgroup_stats.unwrap();
    assert!(
        events.pids_max > 0,
        "pids.events must prove the limit was reached"
    );
    let marker = fs::read_to_string(fixture.root.join("scratch/pids-limit")).unwrap();
    let (children, errno) = marker.trim().split_once(' ').unwrap();
    assert!(children.parse::<usize>().unwrap() < PIDS_LIMIT as usize);
    assert_eq!(errno.parse::<i32>().unwrap(), libc::EAGAIN);
    eprintln!(
        "E11 PASS pids.max={PIDS_LIMIT} bounded_children={children} events={}",
        events.pids_max
    );
}

#[test]
fn cgroup_kill_removes_a_descendant_after_the_main_payload_exits() {
    let Some(probe) = delegated_kernel() else {
        return;
    };
    let fixture = Fixture::new();
    let (plan, leaf) = fixture.confined("orphan", probe);
    let outcome = execute_bounded(plan, Some(&leaf));
    assert_eq!(outcome.reason, LaunchReason::Exited { code: 0 });
    let pid: u32 = fs::read_to_string(fixture.root.join("scratch/descendant"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Ok(stat) => {
                // An orphan can briefly remain a zombie until PID 1 reaps it;
                // a zombie has exited and cannot execute or consume this leaf.
                if stat.rsplit_once(") ").unwrap().1.starts_with('Z') {
                    break;
                }
            }
            Err(error) => panic!("read descendant status: {error}"),
        }
        assert!(
            Instant::now() < deadline,
            "descendant {pid} survived cgroup cleanup"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_serialized_cgroup_claim_cannot_replace_a_real_delegation() {
    let probe = observed_kernel();
    if probe.cgroup_writable || !probe.namespace_ok || !probe.nnp_ok || !probe.seccomp_ok {
        eprintln!("SKIP reason=missing-delegation regression requires confinement kernel without delegation");
        return;
    }
    let fixture = Fixture::new();
    let mut claimed = probe.clone();
    claimed.cgroup_writable = true;
    claimed.cgroup_delegated_path = Some("/invented/user@0.service".into());
    let error = fixture
        .plan("must-not-exec", false)
        .compile_enforcement(&claimed)
        .unwrap_err();
    assert!(
        matches!(error, LaunchError::Unsupported(_))
            || matches!(&error, LaunchError::InvalidPlan(message)
                if message.contains("cgroup user delegation is unavailable")
                    && message.contains("no_cgroup"))
            || matches!(&error, LaunchError::Io(error)
                if matches!(error.raw_os_error(), Some(libc::EROFS | libc::EACCES | libc::EPERM))),
        "unexpected refusal: {error}"
    );
    assert!(!fixture.root.join("scratch/payload-executed").exists());
}

#[test]
fn explicit_no_cgroup_degradation_is_recorded_when_delegation_is_missing() {
    let probe = observed_kernel();
    if probe.cgroup_writable || !probe.namespace_ok || !probe.nnp_ok || !probe.seccomp_ok {
        eprintln!(
            "SKIP reason=no_cgroup regression requires confinement kernel without delegation"
        );
        return;
    }
    let fixture = Fixture::new();
    let before = no_new_privs();
    let result = fixture.plan("no-op", true).compile_enforcement(probe);
    // A read-only or inaccessible delegation is not an absent service ancestor.
    // Even an explicitly allowed degradation must not hide an infrastructure error.
    let membership = fs::read_to_string("/proc/self/cgroup").unwrap();
    let service = format!("user@{}.service", unsafe { libc::geteuid() });
    let has_service = membership
        .lines()
        .filter_map(|line| line.strip_prefix("0::"))
        .any(|path| {
            !path.split('/').any(|part| part == "non-systemd")
                && path.split('/').any(|part| part == service)
        });
    if has_service {
        let error = result.unwrap_err();
        assert!(
            matches!(&error, LaunchError::Io(error)
            if matches!(error.raw_os_error(), Some(libc::EROFS | libc::EACCES | libc::EPERM))),
            "unavailable delegation must remain an infrastructure failure: {error}"
        );
        assert!(!fixture.root.join("scratch/payload-executed").exists());
        assert_eq!(no_new_privs(), before);
        return;
    }
    let plan = result.unwrap();
    assert!(plan.cgroup_path().is_none());
    let assessment = &plan.enforcement_report().unwrap().assessment;
    assert_eq!(assessment.status, Readiness::Degraded);
    assert_eq!(assessment.degradations, [Degrade::NoCgroup]);
    assert!(assessment
        .residual_risks
        .contains(&ResidualRisk::NoCgroupResourceLimits));
    assert!(assessment.audit_events.iter().any(|event| matches!(
        event,
        AuditEvent::DegradeUsed { degradation: Degrade::NoCgroup, reason } if !reason.is_empty()
    )));
    let outcome = execute_bounded(plan, None);
    assert_eq!(outcome.reason, LaunchReason::Exited { code: 0 });
    assert!(outcome.cgroup_stats.is_none());
    assert_eq!(no_new_privs(), before);
}

#[test]
fn cgroup_payload() {
    let Some(case) = std::env::var_os(CASE) else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
    match case.to_str().unwrap() {
        "no-op" => assert_eq!(no_new_privs(), 1),
        "memory" => unsafe {
            // At most 128 MiB, even if the tested limit is broken. mmap avoids
            // an allocator abort hiding the kernel OOM classification.
            let length = 128 * 1024 * 1024;
            let memory = libc::mmap(
                std::ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(memory, libc::MAP_FAILED, "bounded anonymous mapping");
            for offset in (0..length).step_by(4096) {
                memory.cast::<u8>().add(offset).write_volatile(0xa5);
            }
            assert_eq!(libc::munmap(memory, length), 0);
            panic!("128 MiB payload escaped memory.max=64 MiB");
        },
        "pids" => pids_payload(&root),
        "orphan" => unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                loop {
                    libc::pause();
                }
            }
            fs::write(root.join("scratch/descendant"), pid.to_string()).unwrap();
        },
        "must-not-exec" => {
            fs::write(root.join("scratch/payload-executed"), "unexpected exec").unwrap();
            panic!("rejected cgroup plan executed its payload");
        }
        other => panic!("unknown cgroup payload {other}"),
    }
}

fn pids_payload(root: &Path) {
    struct Children(Vec<libc::pid_t>);
    impl Drop for Children {
        fn drop(&mut self) {
            for pid in &self.0 {
                assert_eq!(unsafe { libc::kill(*pid, libc::SIGKILL) }, 0);
            }
            for pid in &self.0 {
                let mut status = 0;
                loop {
                    let waited = unsafe { libc::waitpid(*pid, &mut status, 0) };
                    if waited == *pid {
                        break;
                    }
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::EINTR)
                    );
                }
            }
        }
    }
    let mut children = Children(Vec::with_capacity(32));
    let mut limit_errno = None;
    // A faulty implementation can create at most 32 children, never an
    // unbounded fork tree; every child pauses and never creates descendants.
    for _ in 0..32 {
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        if pid < 0 {
            limit_errno = std::io::Error::last_os_error().raw_os_error();
            break;
        }
        children.0.push(pid);
    }
    let count = children.0.len();
    drop(children);
    assert_eq!(
        limit_errno,
        Some(libc::EAGAIN),
        "bounded fork pressure must reach pids.max"
    );
    assert!(count < PIDS_LIMIT as usize);
    fs::write(
        root.join("scratch/pids-limit"),
        format!("{count} {}", limit_errno.unwrap()),
    )
    .unwrap();
}
