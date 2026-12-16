#![cfg(target_os = "linux")]

#[path = "support/fd_cleanup.rs"]
mod fd_cleanup;

use hypershell_backend_linux::{
    capabilities::{self, ProbeReport},
    enforcement::{LaunchControl, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
};
use hypershell_core::policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration};
use std::{
    fs::{self, File},
    io,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let root = std::env::temp_dir().join(format!(
            "hypershell-open-files-{}-{}",
            std::process::id(),
            stamp.as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("sample"), b"owned fixture").unwrap();
        Self(root)
    }

    fn plan(&self, limit: u64) -> LaunchPlan {
        let executable = std::env::current_exe().unwrap();
        let source = include_str!("../../../profiles/default.toml")
            .lines()
            .map(|line| {
                if let Some(readonly) = line.strip_prefix("read_only = [") {
                    format!("read_only = [{executable:?}, {readonly}")
                } else if line.starts_with("open_files_max = ") {
                    format!("open_files_max = {limit}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut spec = LaunchSpec::new([
            executable.clone().into_os_string(),
            "--exact".into(),
            "fd_limit_payload".into(),
            "--nocapture".into(),
        ]);
        spec.env
            .insert("HS_FD_LIMIT".into(), limit.to_string().into());
        spec.env
            .insert("HS_FD_TEST_EXECUTABLE".into(), executable.into_os_string());
        prepare_plan(&self.0, &source, spec)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn prepare_plan(workspace: &Path, source: &str, spec: LaunchSpec) -> LaunchPlan {
    let declaration = PolicyDeclaration::parse(source).unwrap();
    let context = CompileContext {
        workspace: workspace.into(),
        job_scratch: workspace.into(),
        agent_root: PathBuf::new(),
        uid: unsafe { libc::geteuid() },
    };
    let snapshot = PolicyCompiler::new(None)
        .prepare(
            "fd-limit",
            &declaration,
            &context,
            1,
            &JobRestrictions::default(),
        )
        .unwrap();
    LaunchPlan::prepare(Arc::new(snapshot), spec).unwrap()
}

fn delegated_probe() -> Option<ProbeReport> {
    let report = capabilities::probe().unwrap();
    if unsafe { libc::geteuid() } != 0
        && report.namespace_ok
        && report.cgroup_writable
        && report.namespaces.pid
    {
        return Some(report);
    }
    assert!(
        std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
        "need an ordinary delegated user with kernel isolation: {report:?}"
    );
    eprintln!("SKIP reason=requires ordinary-user namespace and cgroup delegation");
    None
}

fn nofile_limits() -> (u64, u64) {
    let mut limits = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                std::ptr::null::<libc::rlimit64>(),
                &mut limits,
            )
        },
        0
    );
    (limits.rlim_cur, limits.rlim_max)
}

#[test]
fn open_files_limit_is_per_process_and_preserved_across_exec() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let supervisor_limits = nofile_limits();
    for limit in [64, 96] {
        let plan = fixture.plan(limit).compile_enforcement(&probe).unwrap();
        assert_eq!(plan.enforcement_report().unwrap().open_files_max, limit);
        let report = serde_json::to_value(plan.enforcement_report().unwrap()).unwrap();
        assert_eq!(report["open_files_max"].as_u64(), Some(limit));
        let outcome = Launcher::new().unwrap().execute(plan).unwrap();
        assert_eq!(
            outcome.reason,
            LaunchReason::Exited { code: 0 },
            "stdout={} stderr={}",
            String::from_utf8_lossy(&outcome.stdout),
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert_eq!(nofile_limits(), supervisor_limits);
    }
    assert!(fixture.0.join("fd-limit-ran").is_file());
}

#[test]
fn inherited_pid_without_proc_grant_closes_unwanted_fds() {
    fd_cleanup::in_isolated_process(
        "inherited_pid_without_proc_grant_closes_unwanted_fds",
        |workspace, fd| {
            let Some(probe) = delegated_probe() else {
                return;
            };
            let base = include_str!("../../../profiles/default.toml");
            let inherited =
                base.replace("process_view = \"private\"", "process_view = \"inherit\"");
            let with_proc = inherited.replacen("read_only = [", "read_only = [\"/proc\", ", 1);
            let with_fd = |source: &str| {
                source
                    .replace("devices_default = \"allow\"", "devices_default = \"deny\"")
                    .replace(
                        "devices_allow = []",
                        "devices_allow = [\"/dev/null\", \"/dev/fd\"]",
                    )
            };
            let spec = LaunchSpec::new(["/usr/bin/python3", "-V"]);
            let err = prepare_plan(workspace, &with_fd(&inherited), spec)
                .compile_enforcement(&probe)
                .unwrap_err();
            assert!(err.to_string().contains("/dev/fd"), "{err}");
            let denied = with_fd(base).replacen("deny = []", "deny = [\"/proc/self/fd\"]", 1);
            let spec = LaunchSpec::new(["/usr/bin/python3", "-V"]);
            let err = prepare_plan(workspace, &denied, spec)
                .compile_enforcement(&probe)
                .unwrap_err();
            assert!(err.to_string().contains("/proc/self/fd"), "{err}");
            let launcher = Launcher::new().unwrap();
            for (source, proc_visible) in [
                (inherited.as_str(), false),
                (with_proc.as_str(), true),
                (base, true),
                (with_fd(&with_proc).as_str(), true),
                (with_fd(base).as_str(), true),
            ] {
                let payload = fd_cleanup::verify_descriptors(fd, proc_visible);
                let mut spec = LaunchSpec::new(["/usr/bin/python3", "-I", "-S", "-c", &payload]);
                spec.stdin = Some(Vec::new());
                let plan = prepare_plan(workspace, source, spec)
                    .compile_enforcement(&probe)
                    .unwrap();
                let result = launcher
                    .execute_controlled(plan, Arc::new(LaunchControl::new(None, None)))
                    .unwrap();
                assert_eq!(
                    result.reason,
                    LaunchReason::Exited { code: 0 },
                    "{result:?}"
                );
                assert_eq!(result.stdout, b"FD_CLEANUP_OK\n");
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(result.pid as i32, &mut status, libc::WNOHANG) },
                    -1
                );
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD)
                );
            }
        },
    );
}

#[test]
fn unsupported_open_files_limit_is_refused_before_payload() {
    let Some(probe) = delegated_probe() else {
        return;
    };
    let fixture = Fixture::new();
    let message = fixture
        .plan(i64::MAX as u64)
        .compile_enforcement(&probe)
        .unwrap_err()
        .to_string();
    assert!(message.contains("open_files_max"), "{message}");
    assert!(!fixture.0.join("fd-limit-ran").exists());
}

#[test]
fn fd_limit_payload() {
    let Ok(limit) = std::env::var("HS_FD_LIMIT") else {
        return;
    };
    let requested = limit.parse::<u64>().unwrap();
    assert_eq!(nofile_limits(), (requested, requested));

    let higher = libc::rlimit64 {
        rlim_cur: requested + 1,
        rlim_max: requested + 1,
    };
    assert_eq!(
        unsafe {
            libc::syscall(
                libc::SYS_prlimit64,
                0,
                libc::RLIMIT_NOFILE,
                &higher,
                std::ptr::null_mut::<libc::rlimit64>(),
            )
        },
        -1
    );
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));

    let mut files = Vec::new();
    loop {
        match File::open("sample") {
            Ok(file) => {
                assert!((file.as_raw_fd() as u64) < requested);
                files.push(file);
            }
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                break;
            }
        }
    }
    assert!(!files.is_empty());
    drop(files);

    if std::env::var_os("HS_FD_DESCENDANT").is_none() {
        let nested = Command::new(std::env::var_os("HS_FD_TEST_EXECUTABLE").unwrap())
            .args(["--exact", "fd_limit_payload", "--nocapture"])
            .env("HS_FD_DESCENDANT", "1")
            .status()
            .unwrap();
        assert!(nested.success(), "{nested}");
        fs::write("fd-limit-ran", b"passed").unwrap();
    }
}
