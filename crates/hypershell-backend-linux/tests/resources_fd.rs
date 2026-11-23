#![cfg(target_os = "linux")]

use hypershell_backend_linux::{
    capabilities::{self, ProbeReport},
    enforcement::{LaunchPlan, LaunchReason, LaunchSpec, Launcher},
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
        let read_only: Vec<_> = ["/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache"]
            .into_iter()
            .filter(|path| Path::new(path).exists())
            .chain([executable.to_str().unwrap()])
            .collect();
        let source = include_str!("../../../profiles/default.toml")
            .lines()
            .map(|line| {
                if line.starts_with("read_only = ") {
                    format!("read_only = {read_only:?}")
                } else if line.starts_with("open_files_max = ") {
                    format!("open_files_max = {limit}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let declaration = PolicyDeclaration::parse(&source).unwrap();
        let context = CompileContext {
            workspace: self.0.clone(),
            job_scratch: self.0.clone(),
            home: PathBuf::new(),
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
        LaunchPlan::prepare(Arc::new(snapshot), spec).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
