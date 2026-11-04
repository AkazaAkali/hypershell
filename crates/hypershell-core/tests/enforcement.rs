#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Real kernel confinement tests. Test-owned secrets avoid touching user keys;
//! the same static test executable is the untrusted payload after execve.

use hypershell_core::{
    capabilities::{self, ProbeReport, Readiness},
    enforcement::{CgroupTarget, LaunchPlan, LaunchReason, LaunchSpec, Launcher, TerminalIo},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    fs::{self, File},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
};

const CASE: &str = "HYPERSHELL_CONFINEMENT_CASE";
const ROOT: &str = "HYPERSHELL_CONFINEMENT_ROOT";
const PARENT: &str = "HYPERSHELL_CONFINEMENT_PARENT";

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe confinement test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_ENFORCEMENT_CGROUP").is_none()
                    || report.cgroup_writable,
                "required enforcement delegated run has no writable cgroup"
            );
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                    || (report.landlock_ok && report.nnp_ok && report.seccomp_ok),
                "required kernel enforcement is unavailable: {report:?}"
            );
            if !report.landlock_ok || !report.nnp_ok || !report.seccomp_ok {
                eprintln!("SKIP reason=Landlock/NNP/seccomp unavailable; report={report:?}");
                None
            } else {
                Some(report)
            }
        })
        .as_ref()
}

struct Fixture {
    root: PathBuf,
    context: CompileContext,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-enforcement-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["workspace", "scratch", "home/.ssh", "allowed-tree"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(root.join("home/.ssh/id_test"), "test-owned ssh secret").unwrap();
        fs::write(root.join("outside-secret"), "outside permission roots").unwrap();
        fs::write(root.join("workspace/readonly.txt"), "allowed read").unwrap();
        symlink(
            root.join("home/.ssh/id_test"),
            root.join("workspace/escape-link"),
        )
        .unwrap();
        Self {
            context: CompileContext {
                workspace: root.join("workspace"),
                job_scratch: root.join("scratch"),
                home: root.join("home"),
                uid: unsafe { libc::getuid() },
            },
            root,
        }
    }

    fn source(&self) -> String {
        format!(
            r#"schema = 1
name = "confinement-test"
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
[degrade]
allow = ["no_cgroup"]
"#,
            std::env::current_exe().unwrap(),
        )
    }

    fn snapshot(&self, source: &str) -> Arc<PolicySnapshot> {
        Arc::new(
            PolicyCompiler::new(None)
                .compile_source("confinement-test", source, &self.context, None)
                .unwrap(),
        )
    }

    fn plan(&self, source: &str, case: &str) -> LaunchPlan {
        let mut spec = LaunchSpec::new([
            std::env::current_exe().unwrap().into_os_string(),
            "--exact".into(),
            "confinement_payload".into(),
            "--nocapture".into(),
        ]);
        spec.env.insert(CASE.into(), case.into());
        spec.env
            .insert(ROOT.into(), self.root.clone().into_os_string());
        spec.env
            .insert(PARENT.into(), std::process::id().to_string().into());
        LaunchPlan::prepare(self.snapshot(source), spec).unwrap()
    }

    fn run(&self, source: &str, case: &str, probe: &ProbeReport) -> LaunchReason {
        let plan = self.plan(source, case).compile_enforcement(probe).unwrap();
        assert!(plan.enforcement_ready());
        let report = plan.enforcement_report().unwrap();
        assert_eq!(
            report.enforced_abi,
            report.observed_abi.min(probe.abi.unwrap()).min(3)
        );
        assert_eq!(
            report.assessment.status,
            if plan.cgroup_path().is_some() {
                Readiness::Ready
            } else {
                Readiness::Degraded
            }
        );
        assert!(report.seccomp_instructions > 0);
        assert_eq!(
            report.outer_listener_conflict,
            probe.listener_errno == Some(libc::EBUSY)
        );
        let launcher = Launcher::new().unwrap();
        let outcome = launcher.execute(plan);
        launcher.shutdown().unwrap();
        outcome.unwrap().reason
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn landlock_denies_test_ssh_secrets_symlink_and_magic_link_escapes() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    // Prove that host permissions allow the operations denied in the payload.
    for path in [
        "home/.ssh/id_test",
        "outside-secret",
        "workspace/escape-link",
    ] {
        assert!(fs::read(fixture.root.join(path)).is_ok());
    }
    assert_eq!(
        fixture.run(&fixture.source(), "filesystem", probe),
        LaunchReason::Exited { code: 0 }
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("scratch/created-by-payload")).unwrap(),
        "allowed write"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("workspace/readonly.txt")).unwrap(),
        "allowed read"
    );
}

#[test]
fn kernel_filter_denies_dangerous_syscalls_but_preserves_socketpair() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    assert_eq!(
        fixture.run(&fixture.source(), "syscalls", probe),
        LaunchReason::Exited { code: 0 }
    );
}

#[test]
fn lower_abi_compensation_denies_truncate_and_native_abi3_enforces_file_rights() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let target = fixture.root.join("scratch/truncate-target");
    for abi in [1, 2] {
        fs::write(&target, "keep all bytes").unwrap();
        let mut lower_abi = probe.clone();
        lower_abi.abi = Some(abi);
        assert_eq!(
            fixture.run(&fixture.source(), "truncate-compensation", &lower_abi),
            LaunchReason::Exited { code: 0 }
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep all bytes");
    }
    if probe.abi.is_some_and(|abi| abi >= 3) {
        assert_eq!(
            fixture.run(&fixture.source(), "truncate-abi3", probe),
            LaunchReason::Exited { code: 0 }
        );
        assert_eq!(fs::metadata(target).unwrap().len(), 2);
    } else {
        eprintln!("SKIP reason=ABI3 unavailable; kernel ABI={:?}", probe.abi);
    }
    assert_eq!(
        fs::read_to_string(fixture.root.join("workspace/readonly.txt")).unwrap(),
        "allowed read"
    );
}

#[test]
fn reporting_a_future_abi_does_not_compile_beyond_the_actual_abi3_contract() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let mut future_abi = probe.clone();
    future_abi.abi = Some(u32::MAX);
    assert_eq!(
        fixture.run(&fixture.source(), "filesystem", &future_abi),
        LaunchReason::Exited { code: 0 }
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x32_syscall_numbers_are_killed_instead_of_bypassing_the_deny_list() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    assert_eq!(
        fixture.run(&fixture.source(), "x32", probe),
        LaunchReason::Signaled {
            signal: libc::SIGSYS
        }
    );
}

#[test]
fn kernel_only_policy_tolerates_an_existing_listener_observation() {
    let Some(probe) = kernel() else { return };
    let mut existing_listener = probe.clone();
    existing_listener.listener_ok = false;
    existing_listener.listener_errno = Some(libc::EBUSY);
    let fixture = Fixture::new();
    assert_eq!(
        fixture.run(&fixture.source(), "filesystem", &existing_listener),
        LaunchReason::Exited { code: 0 }
    );
}

#[test]
fn an_actual_outer_listener_does_not_block_kernel_only_enforcement() {
    const OUTER_CHILD: &str = "HYPERSHELL_OUTER_LISTENER_CHILD";
    if std::env::var_os(OUTER_CHILD).is_none() {
        let Some(probe) = kernel() else { return };
        if !probe.listener_ok {
            eprintln!(
                "SKIP reason=outer listener unavailable; listener errno={:?}; issues={:?}",
                probe.listener_errno, probe.issues
            );
            return;
        }
        // NNP and the listener are irreversible: install them in a dedicated
        // process rather than restricting the parallel parent test harness.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "an_actual_outer_listener_does_not_block_kernel_only_enforcement",
                "--nocapture",
            ])
            .env(OUTER_CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "outer listener child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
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
            k: u32::MAX - 1,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fc0_0000,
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
    // USER_NOTIF is selected only for an unused syscall number, so this test
    // needs no notification responder and cannot stall the launcher handshake.
    let descriptor = unsafe { libc::syscall(libc::SYS_seccomp, 1, 8, &program) };
    assert!(
        descriptor >= 0,
        "outer listener installation failed: {}",
        std::io::Error::last_os_error()
    );
    let _listener = unsafe { OwnedFd::from_raw_fd(descriptor as i32) };
    let report = capabilities::probe().unwrap();
    assert_eq!(report.listener_errno, Some(libc::EBUSY));
    let fixture = Fixture::new();
    assert_eq!(
        fixture.run(&fixture.source(), "filesystem", &report),
        LaunchReason::Exited { code: 0 }
    );
}

#[test]
fn unsupported_runtime_obligations_are_rejected_before_payload_execution() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let source = fixture.source();
    let unsupported = [
        source.replace("mode = \"host\"", "mode = \"restricted\""),
        source.replace("supervisor_required = false", "supervisor_required = true"),
    ];
    for source in unsupported {
        let error = fixture
            .plan(&source, "must-not-exec")
            .compile_enforcement(probe)
            .expect_err("future Runtime obligations must not produce a partial sandbox");
        assert!(!error.to_string().is_empty());
    }
    let interactive = source.replace("interactive = false", "interactive = true");
    let executable = std::env::current_exe().unwrap().into_os_string();
    let missing_terminal = LaunchPlan::prepare(
        fixture.snapshot(&interactive),
        LaunchSpec::new([executable.clone()]),
    )
    .expect_err("an interactive policy must not execute with inherited stdio");
    assert!(missing_terminal.to_string().contains("PTY"));
    let mut spec = LaunchSpec::new([executable]);
    spec.terminal = Some(TerminalIo::new(24, 80).unwrap());
    let unrequested_terminal = LaunchPlan::prepare(fixture.snapshot(&source), spec)
        .expect_err("a terminal must not broaden a noninteractive policy");
    assert!(unrequested_terminal.to_string().contains("interactive"));
    assert!(!fixture.root.join("scratch/payload-executed").exists());
}

#[test]
fn a_probe_cgroup_claim_does_not_replace_a_target_or_explicit_degradation() {
    let Some(probe) = kernel() else { return };
    let mut claimed_delegation = probe.clone();
    claimed_delegation.cgroup_writable = true;
    claimed_delegation.cgroup_delegated_path = Some("/invented/delegation".into());
    let fixture = Fixture::new();
    let source = fixture
        .source()
        .replace("allow = [\"no_cgroup\"]", "allow = []");
    let result = fixture
        .plan(&source, "must-not-exec")
        .compile_enforcement(&claimed_delegation);
    if probe.cgroup_writable {
        let plan = result.unwrap();
        assert!(!plan.cgroup_path().unwrap().starts_with("/invented"));
    } else {
        assert!(result.is_err());
    }
    assert!(!fixture.root.join("scratch/payload-executed").exists());
}

#[test]
fn unavailable_observations_cannot_enable_a_plan() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    for field in ["landlock", "nnp", "seccomp", "abi"] {
        let mut unavailable = probe.clone();
        match field {
            "landlock" => unavailable.landlock_ok = false,
            "nnp" => unavailable.nnp_ok = false,
            "seccomp" => unavailable.seccomp_ok = false,
            "abi" => unavailable.abi = None,
            _ => unreachable!(),
        }
        assert!(
            fixture
                .plan(&fixture.source(), "must-not-exec")
                .compile_enforcement(&unavailable)
                .is_err(),
            "unavailable {field} must fail closed"
        );
    }
    assert!(!fixture.root.join("scratch/payload-executed").exists());
}

#[test]
fn preopened_extra_file_capabilities_cannot_bypass_landlock() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let secret = File::open(fixture.root.join("home/.ssh/id_test")).unwrap();
    let mut spec = LaunchSpec::new([std::env::current_exe().unwrap().into_os_string()]);
    spec.keep_fds.push(secret.into());
    let plan = LaunchPlan::prepare(fixture.snapshot(&fixture.source()), spec).unwrap();
    assert!(plan
        .compile_enforcement(probe)
        .unwrap_err()
        .to_string()
        .contains("fd"));
}

#[test]
fn delegated_cgroup_confines_the_payload_and_is_removed_after_reaping() {
    let Some(probe) = kernel() else { return };
    let Some(delegated) = probe
        .cgroup_delegated_path
        .as_deref()
        .filter(|_| probe.cgroup_writable)
    else {
        eprintln!(
            "SKIP reason=no writable user cgroup delegation for enforcement; issues={:?}",
            probe.issues
        );
        return;
    };
    let fixture = Fixture::new();
    let source = fixture
        .source()
        .replace("allow = [\"no_cgroup\"]", "allow = []");
    let plan = fixture
        .plan(&source, "filesystem")
        .compile_enforcement(probe)
        .unwrap();
    let path = plan.cgroup_path().unwrap().to_owned();
    assert_eq!(path.parent(), Some(Path::new(delegated)));
    assert_eq!(
        plan.enforcement_report().unwrap().assessment.status,
        Readiness::Ready
    );
    let launcher = Launcher::new().unwrap();
    let outcome = launcher.execute(plan).unwrap();
    launcher.shutdown().unwrap();
    assert!(!path.exists(), "private managed leaf must be removed");
    assert_eq!(outcome.reason, LaunchReason::Exited { code: 0 });
    assert_eq!(outcome.exit_code, 0);
    // A caller cannot swap a compiled private leaf for the shared delegation.
    let plan = fixture
        .plan(&source, "filesystem")
        .compile_enforcement(probe)
        .unwrap();
    let owned_path = plan.cgroup_path().unwrap().to_owned();
    let plan = plan.with_cgroup(CgroupTarget::open(delegated).unwrap());
    assert!(!plan.enforcement_ready());
    let launcher = Launcher::new().unwrap();
    assert!(launcher.execute(plan).is_err());
    launcher.shutdown().unwrap();
    assert!(!owned_path.exists());
    eprintln!(
        "delegated cgroup confinement completed: used_clone3={}",
        outcome.used_clone3
    );
}

#[test]
fn writable_cgroup_control_grants_cannot_disable_resource_limits() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    // A root grant is already refused by the compiler's default socket deny
    // exclusions. These narrower grants still exercise the cgroup mount guard.
    for writable in ["/sys", "/sys/fs/cgroup"] {
        let source = fixture.source().replace(
            "writable = [\"{job_scratch}\"]",
            &format!("writable = [{writable:?}]"),
        );
        let error = fixture
            .plan(&source, "must-not-exec")
            .compile_enforcement(probe)
            .unwrap_err();
        assert!(error.to_string().contains("cgroup2 controls"));
    }
}

#[test]
fn absent_or_replaced_allow_roots_fail_closed_during_parent_compilation() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let source = fixture.source().replace(
        "\"{workspace}\"]",
        &format!(
            "\"{{workspace}}\", {:?}]",
            fixture.root.join("allowed-tree")
        ),
    );
    let absent = fixture.plan(&source, "must-not-exec");
    let replaced = fixture.plan(&source, "must-not-exec");
    fs::remove_dir(fixture.root.join("allowed-tree")).unwrap();
    assert!(absent.compile_enforcement(probe).is_err());
    symlink(fixture.root.join("home"), fixture.root.join("allowed-tree")).unwrap();
    assert!(replaced.compile_enforcement(probe).is_err());
    assert!(!fixture.root.join("scratch/payload-executed").exists());
}

#[test]
fn confinement_payload() {
    let Some(case) = std::env::var_os(CASE) else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
    match case.to_str().unwrap() {
        "filesystem" => filesystem_payload(&root),
        "syscalls" => syscall_payload(),
        "truncate-compensation" => truncate_payload(&root, false),
        "truncate-abi3" => truncate_payload(&root, true),
        "must-not-exec" => {
            fs::write(root.join("scratch/payload-executed"), "unexpected exec").unwrap();
            panic!("a rejected plan reached its payload");
        }
        #[cfg(target_arch = "x86_64")]
        "x32" => unsafe {
            // This read-only syscall is harmless if a faulty filter allows it.
            libc::syscall(libc::SYS_getpid | 0x4000_0000);
            panic!("x32 syscall escaped the architecture guard");
        },
        other => panic!("unknown payload case {other}"),
    }
}

fn filesystem_payload(root: &Path) {
    assert_eq!(
        fs::read_to_string(root.join("workspace/readonly.txt")).unwrap(),
        "allowed read"
    );
    for path in [
        root.join("home/.ssh/id_test"),
        root.join("outside-secret"),
        root.join("workspace/escape-link"),
        Path::new("/proc/self/root")
            .join(root.strip_prefix("/").unwrap())
            .join("home/.ssh/id_test"),
    ] {
        assert_eq!(
            fs::read(&path).unwrap_err().raw_os_error(),
            Some(libc::EACCES),
            "unexpected access result for {}",
            path.display()
        );
    }
    assert_eq!(
        fs::write(root.join("workspace/readonly.txt"), "must be denied")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EACCES)
    );
    assert_eq!(
        fs::write(root.join("outside-secret"), "must be denied")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EACCES)
    );
    fs::write(root.join("scratch/created-by-payload"), "allowed write").unwrap();
    let device = std::ffi::CString::new(
        root.join("scratch/must-not-create-device")
            .as_os_str()
            .as_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(
        unsafe {
            libc::mknodat(
                libc::AT_FDCWD,
                device.as_ptr(),
                libc::S_IFCHR | 0o600,
                libc::makedev(1, 3),
            )
        },
        -1,
        "writable roots must not grant device-node creation"
    );
    assert!(matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EACCES) | Some(libc::EPERM)
    ));
}

fn truncate_payload(root: &Path, abi3: bool) {
    let target = root.join("scratch/truncate-target");
    let file = fs::OpenOptions::new().write(true).open(&target).unwrap();
    let path = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).unwrap();
    let readonly = std::ffi::CString::new(
        root.join("workspace/readonly.txt")
            .as_os_str()
            .as_encoded_bytes(),
    )
    .unwrap();
    unsafe {
        if abi3 {
            assert_eq!(libc::syscall(libc::SYS_truncate, path.as_ptr(), 4_i64), 0);
            assert_eq!(
                libc::syscall(libc::SYS_ftruncate, file.as_raw_fd(), 2_i64),
                0
            );
            assert_eq!(
                libc::syscall(libc::SYS_truncate, readonly.as_ptr(), 0_i64),
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EACCES)
            );
        } else {
            denied(
                libc::syscall(libc::SYS_truncate, path.as_ptr(), 0_i64),
                "ABI<3 truncate",
            );
            denied(
                libc::syscall(libc::SYS_ftruncate, file.as_raw_fd(), 0_i64),
                "ABI<3 ftruncate",
            );
            denied(
                libc::syscall(libc::SYS_truncate, readonly.as_ptr(), 0_i64),
                "ABI<3 readonly truncate",
            );
            #[cfg(target_arch = "x86_64")]
            denied(
                libc::syscall(
                    libc::SYS_open,
                    readonly.as_ptr(),
                    libc::O_RDONLY | libc::O_TRUNC,
                    0,
                ),
                "ABI<3 open(O_TRUNC)",
            );
            denied(
                libc::syscall(
                    libc::SYS_openat,
                    libc::AT_FDCWD,
                    readonly.as_ptr(),
                    libc::O_RDONLY | libc::O_TRUNC,
                    0,
                ),
                "ABI<3 openat(O_TRUNC)",
            );
            // cBPF cannot dereference open_how. The low-ABI compiler must
            // reject this interface rather than silently lose truncate control.
            let how = [(libc::O_RDONLY | libc::O_TRUNC) as u64, 0, 0];
            assert_eq!(
                libc::syscall(
                    libc::SYS_openat2,
                    libc::AT_FDCWD,
                    readonly.as_ptr(),
                    how.as_ptr(),
                    std::mem::size_of_val(&how)
                ),
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOSYS)
            );
        }
    }
}

fn denied(result: libc::c_long, name: &str) {
    assert_eq!(result, -1, "{name} unexpectedly succeeded");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM),
        "{name} did not reach the deny filter"
    );
}

fn syscall_payload() {
    let parent: libc::pid_t = std::env::var(PARENT).unwrap().parse().unwrap();
    unsafe {
        denied(
            libc::syscall(libc::SYS_io_uring_setup, 0, 0),
            "io_uring_setup",
        );
        denied(
            libc::syscall(libc::SYS_io_uring_enter, -1, 0, 0, 0, 0, 0),
            "io_uring_enter",
        );
        denied(
            libc::syscall(libc::SYS_io_uring_register, -1, 0, 0, 0),
            "io_uring_register",
        );
        denied(
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_ATTACH, -1, 0, 0),
            "ptrace",
        );
        denied(
            libc::syscall(libc::SYS_process_vm_readv, libc::getpid(), 0, 0, 0, 0, 0),
            "process_vm_readv",
        );
        denied(
            libc::syscall(libc::SYS_process_vm_writev, libc::getpid(), 0, 0, 0, 0, 0),
            "process_vm_writev",
        );
        denied(
            libc::syscall(libc::SYS_open_by_handle_at, -1, 0, 0),
            "open_by_handle_at",
        );
        denied(
            libc::syscall(libc::SYS_pidfd_getfd, -1, -1, 0),
            "pidfd_getfd",
        );
        denied(
            libc::syscall(libc::SYS_pidfd_send_signal, -1, 0, 0, 0),
            "pidfd_send_signal",
        );
        for pid in [parent as u64, (1_u64 << 32) | parent as u64] {
            denied(
                libc::syscall(libc::SYS_prlimit64, pid, libc::RLIMIT_NOFILE, 0, 0),
                "prlimit64 Runtime PID guard",
            );
        }
        let mut current_limit = [0_u64; 2];
        assert_eq!(
            libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                0,
                current_limit.as_mut_ptr()
            ),
            0,
            "self prlimit64 query remains available"
        );
        for command in [0x5412_u64, 0x541c, 0x1_0000_5412, 0x1_0000_541c] {
            denied(
                libc::syscall(libc::SYS_ioctl, -1, command, 0),
                "terminal injection ioctl",
            );
        }
        for command in [0x8901_u64, 0x8902, 0x1_0000_8901, 0x1_0000_8902] {
            denied(
                libc::syscall(libc::SYS_ioctl, -1, command, 0),
                "async signal owner ioctl",
            );
        }
        // Stable Linux UAPI values absent from libc's musl exports.
        for command in [
            libc::F_SETOWN,
            15, /* F_SETOWN_EX */
            10, /* F_SETSIG */
        ] {
            denied(
                libc::syscall(libc::SYS_fcntl, -1, command, 0),
                "async signal owner fcntl",
            );
        }
        let mut pipe = [-1; 2];
        assert_eq!(libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC), 0);
        let flags = libc::fcntl(pipe[0], libc::F_GETFL);
        assert!(flags >= 0);
        assert_eq!(
            libc::fcntl(pipe[0], libc::F_SETFL, flags | libc::O_NONBLOCK),
            0
        );
        denied(
            libc::syscall(
                libc::SYS_fcntl,
                pipe[0],
                libc::F_SETFL,
                flags | libc::O_NONBLOCK | libc::O_ASYNC,
            ),
            "fcntl(F_SETFL, O_ASYNC)",
        );
        let enable = 1_i32;
        for command in [0x5452_u64, 0x1_0000_5452] {
            denied(
                libc::syscall(libc::SYS_ioctl, pipe[0], command, &enable),
                "ioctl(FIOASYNC)",
            );
        }
        assert_eq!(libc::close(pipe[0]), 0);
        assert_eq!(libc::close(pipe[1]), 0);
        for pid in [-1_i64, 0, parent as i64, 0x1_ffff_ffff] {
            denied(
                libc::syscall(libc::SYS_kill, pid, 0),
                "signal broadcast/runtime guard",
            );
        }
        denied(
            libc::syscall(libc::SYS_tkill, libc::syscall(libc::SYS_gettid), 0),
            "tkill",
        );
        denied(
            libc::syscall(libc::SYS_tgkill, parent, parent, 0),
            "tgkill runtime guard",
        );
        denied(
            libc::syscall(libc::SYS_socket, libc::AF_UNIX, libc::SOCK_STREAM, 0),
            "socket(AF_UNIX)",
        );
        // The launcher handshake and local IPC remain usable without granting
        // AF_UNIX clients access to Docker or the user's bus.
        let mut pair = [-1; 2];
        assert_eq!(
            libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()),
            0
        );
        assert_eq!(libc::write(pair[0], b"x".as_ptr().cast(), 1), 1);
        let mut byte = 0_u8;
        assert_eq!(libc::read(pair[1], (&mut byte as *mut u8).cast(), 1), 1);
        assert_eq!(byte, b'x');
        assert_eq!(libc::close(pair[0]), 0);
        assert_eq!(libc::close(pair[1]), 0);
    }
}
