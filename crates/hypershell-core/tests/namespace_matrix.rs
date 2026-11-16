#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Exec and Zygote boundaries with Landlock off, auto, required, and real
//! syscall failures. Forged probe reports are not used as a substitute.

use hypershell_core::{
    capabilities::{self, ResidualRisk},
    enforcement::{LaunchControl, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
    execution::{JobSpec, PythonJob, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler},
};
use std::{
    env, fs,
    io::{self, ErrorKind},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

const CASE: &str = "HYPERSHELL_NS_CASE";
const ROOT: &str = "HYPERSHELL_NS_ROOT";
const STRICT: &str = "HYPERSHELL_NS_STRICT";
const FILTER: &str = "HYPERSHELL_NS_FILTER";

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    scratch: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = env::temp_dir().join(format!(
            "hypershell-ns-matrix-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let workspace = root.join("workspace");
        let scratch = root.join("scratch");
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        fs::write(workspace.join("readable.txt"), "readable").unwrap();
        fs::write(root.join("secret"), "do-not-leak").unwrap();
        Self {
            root,
            workspace,
            scratch,
        }
    }

    fn source(&self, mode: &str, abi: u32) -> String {
        format!(
            r#"schema = 1
name = "namespace-matrix"
abi_required = {abi}
landlock = "{mode}"
supervisor_required = false
[fs]
backend = "plain"
tmp = "host"
readonly = [{exe:?}, {workspace:?}]
writable = [{scratch:?}]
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
            exe = env::current_exe().unwrap(),
            workspace = self.workspace,
            scratch = self.scratch,
        )
    }

    fn context(&self) -> CompileContext {
        CompileContext {
            workspace: self.workspace.clone(),
            job_scratch: self.scratch.clone(),
            home: self.root.join("home"),
            uid: unsafe { libc::getuid() },
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn kernel() -> capabilities::ProbeReport {
    let report = capabilities::probe().expect("probe namespace matrix kernel");
    assert!(
        report.namespace_ok && report.nnp_ok && report.seccomp_ok,
        "namespace matrix requires a working namespace/NNP/seccomp kernel: {report:?}"
    );
    report
}

fn run_exec(fixture: &Fixture, mode: &str, abi: u32, strict: bool) -> io::Result<LaunchReason> {
    let snapshot = PolicyCompiler::new(None)
        .compile_source(
            "namespace-matrix",
            &fixture.source(mode, abi),
            &fixture.context(),
            None,
        )
        .map_err(|error| io::Error::new(ErrorKind::InvalidInput, error.to_string()))?;
    let mut spec = LaunchSpec::new([
        env::current_exe().unwrap().into_os_string(),
        "--exact".into(),
        "namespace_matrix_payload".into(),
        "--nocapture".into(),
    ]);
    spec.cwd = Some(fixture.scratch.clone());
    spec.env.insert(CASE.into(), "boundary".into());
    spec.env
        .insert(ROOT.into(), fixture.root.clone().into_os_string());
    if strict {
        spec.env.insert(STRICT.into(), "1".into());
    }
    let probe = capabilities::probe()?;
    let plan = LaunchPlan::prepare(std::sync::Arc::new(snapshot), spec)
        .and_then(|plan| plan.compile_enforcement(&probe))
        .map_err(|error| io::Error::new(ErrorKind::Other, error.to_string()))?;
    let report = plan.enforcement_report().unwrap().clone();
    eprintln!(
        "NS_EVIDENCE backend=exec mode={mode} abi_required={abi} filesystem={} landlock_enabled={} enforced_abi={} observed_abi={} reason={:?} risks={:?}",
        report.filesystem_isolation,
        report.landlock_enabled,
        report.enforced_abi,
        report.observed_abi,
        report.landlock_reason,
        report.assessment.residual_risks
    );
    assert_eq!(report.filesystem_isolation, "namespace");
    match mode {
        "off" => {
            assert!(!report.landlock_enabled);
            assert_eq!(report.enforced_abi, 0);
            assert!(report
                .assessment
                .residual_risks
                .contains(&ResidualRisk::LandlockDisabled));
        }
        "auto" | "required" => {
            let enabled = report.landlock_enabled;
            if enabled {
                assert_eq!(report.enforced_abi, report.observed_abi.min(3));
                assert!(report.enforced_abi >= 1);
            } else {
                assert_eq!(report.enforced_abi, 0);
                assert!(report
                    .assessment
                    .residual_risks
                    .contains(&ResidualRisk::LandlockUnavailable));
            }
            if mode == "required" {
                assert!(enabled, "required mode compiled without Landlock");
            }
        }
        _ => panic!("unknown mode {mode}"),
    }
    let launcher = Launcher::new()?;
    // Cargo's captured stdio is a Unix socket. unix=deny must not inherit it;
    // production execution captures output the same way.
    let outcome = launcher
        .execute_controlled(plan, Arc::new(LaunchControl::new(None, None)))
        .map_err(|error| io::Error::new(ErrorKind::Other, error.to_string()))?;
    launcher
        .shutdown()
        .map_err(|error| io::Error::new(ErrorKind::Other, error.to_string()))?;
    Ok(outcome.reason)
}

fn expect_success(mode: &str, abi: u32, strict: bool) {
    let _probe = kernel();
    let fixture = Fixture::new();
    assert_eq!(
        fs::read_to_string(fixture.root.join("secret")).unwrap(),
        "do-not-leak"
    );
    let reason = run_exec(&fixture, mode, abi, strict)
        .unwrap_or_else(|error| panic!("{mode}/{abi} failed before a successful payload: {error}"));
    assert_eq!(reason, LaunchReason::Exited { code: 0 }, "{mode}/{abi}");
    assert_eq!(
        fs::read_to_string(fixture.scratch.join("created")).unwrap(),
        "created"
    );
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("readable.txt")).unwrap(),
        "readable"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("secret")).unwrap(),
        "do-not-leak"
    );
    assert!(fixture.scratch.join("fifo-data").is_file());
}

fn expect_refusal(mode: &str, abi: u32) {
    let fixture = Fixture::new();
    let error = run_exec(&fixture, mode, abi, true).expect_err("user code must not start");
    let message = error.to_string();
    eprintln!("NS_EVIDENCE backend=exec refusal mode={mode} abi_required={abi} error={message}");
    assert!(
        message.contains("landlock")
            || message.contains("namespace")
            || message.contains("kernel enforcement refused"),
        "refusal did not name the failed boundary: {message}"
    );
    assert!(!fixture.scratch.join("payload-ran").exists(), "{message}");
    assert_eq!(
        fs::read_to_string(fixture.root.join("secret")).unwrap(),
        "do-not-leak"
    );
}

fn reexec(test_name: &str, filter: &str) {
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(FILTER, filter)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{test_name} filter child failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("NS_EVIDENCE"),
        "missing enforcement evidence:\n{stderr}"
    );
}

fn install_errno_filter(syscalls: &[u32], errno_value: i32) {
    let deny = 0x0005_0000u32 | (errno_value as u32 & 0xffff);
    let allow = 0x7fff_0000u32;
    let mut program = vec![
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 4,
        },
        libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: (syscalls.len() as u8) + 1,
            k: AUDIT_ARCH,
        },
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    for (index, number) in syscalls.iter().copied().enumerate() {
        program.push(libc::sock_filter {
            code: 0x15,
            jt: (syscalls.len() - index) as u8,
            jf: 0,
            k: number,
        });
    }
    program.push(libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: allow,
    });
    program.push(libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: deny,
    });
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        0,
        "NNP before seccomp: {}",
        io::Error::last_os_error()
    );
    let mut filter = program;
    let installed = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    let result = unsafe { libc::syscall(libc::SYS_seccomp, 1, 0, &installed) };
    assert_eq!(
        result,
        0,
        "seccomp errno filter: {}",
        io::Error::last_os_error()
    );
}

fn landlock_syscalls() -> [u32; 3] {
    [444, 445, 446]
}

fn filtered_or_parent(test_name: &str, filter: &str, body: impl FnOnce()) {
    if env::var_os(FILTER).is_none() {
        reexec(test_name, filter);
        return;
    }
    body();
}

#[test]
fn exec_off_keeps_namespace_boundary_without_landlock() {
    expect_success("off", 3, true);
}

#[test]
fn exec_auto_and_required_add_landlock_when_it_is_available() {
    expect_success("auto", 3, false);
    expect_success("required", 3, false);
}

#[test]
fn abi_above_implementation_ceiling_skips_auto_and_refuses_required() {
    expect_success("auto", 4, true);
    expect_refusal("required", 4);
}

#[test]
fn auto_keeps_namespace_when_landlock_returns_enosys() {
    filtered_or_parent(
        "auto_keeps_namespace_when_landlock_returns_enosys",
        "enosys",
        || {
            install_errno_filter(&landlock_syscalls(), libc::ENOSYS);
            expect_success("auto", 3, true);
        },
    );
}

#[test]
fn auto_keeps_namespace_when_landlock_returns_eperm_or_eopnotsupp() {
    let test_name = "auto_keeps_namespace_when_landlock_returns_eperm_or_eopnotsupp";
    match env::var(FILTER).ok().as_deref() {
        Some("eperm") => {
            install_errno_filter(&landlock_syscalls(), libc::EPERM);
            expect_success("auto", 3, true);
        }
        Some("eopnotsupp") => {
            install_errno_filter(&landlock_syscalls(), libc::EOPNOTSUPP);
            expect_success("auto", 3, true);
        }
        Some(other) => panic!("unexpected filter selector {other}"),
        None => {
            reexec(test_name, "eperm");
            reexec(test_name, "eopnotsupp");
        }
    }
}

#[test]
fn required_refuses_before_user_code_when_landlock_syscall_fails() {
    for (name, errno_value) in [
        ("enosys", libc::ENOSYS),
        ("eperm", libc::EPERM),
        ("eopnotsupp", libc::EOPNOTSUPP),
    ] {
        if env::var(FILTER).ok().as_deref() == Some(name) {
            install_errno_filter(&landlock_syscalls(), errno_value);
            expect_refusal("required", 3);
            return;
        }
    }
    if env::var_os(FILTER).is_some() {
        return;
    }
    for name in ["enosys", "eperm", "eopnotsupp"] {
        reexec(
            "required_refuses_before_user_code_when_landlock_syscall_fails",
            name,
        );
    }
}

#[test]
fn namespace_failure_refuses_every_landlock_mode() {
    for (name, mode) in [("off", "off"), ("auto", "auto"), ("required", "required")] {
        if env::var(FILTER).ok().as_deref() == Some(name) {
            install_errno_filter(&[libc::SYS_unshare as u32], libc::ENOSYS);
            let probe = capabilities::probe().unwrap();
            assert!(
                !probe.namespace_ok,
                "unshare denial did not fail the namespace probe: {probe:?}"
            );
            expect_refusal(mode, 1);
            return;
        }
    }
    if env::var_os(FILTER).is_some() {
        return;
    }
    for name in ["off", "auto", "required"] {
        reexec("namespace_failure_refuses_every_landlock_mode", name);
    }
}

#[test]
fn zygote_off_and_required_follow_the_selected_landlock_mode() {
    if env::var_os(FILTER).is_some() {
        return;
    }
    let probe = capabilities::probe().unwrap();
    if !(probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok && probe.cgroup_writable) {
        eprintln!("SKIP reason=zygote matrix needs namespace and a delegated cgroup: {probe:?}");
        return;
    }
    let libraries = if cfg!(target_arch = "x86_64") {
        "/usr/lib64"
    } else {
        "/usr/lib"
    };
    if !Path::new("/usr/bin/python3").is_file() || !Path::new(libraries).is_dir() {
        eprintln!("SKIP reason=system Python or its library directory is absent");
        return;
    }
    for (mode, abi) in [("off", 3u32), ("auto", 4), ("required", 3)] {
        let fixture = Fixture::new();
        let source = format!(
            r#"schema = 1
name = "zygote-matrix"
abi_required = {abi}
landlock = "{mode}"
supervisor_required = false
[fs]
backend = "plain"
tmp = "host"
readonly = ["/usr/bin", {libraries:?}, "/etc/ld.so.cache", {workspace:?}]
writable = [{scratch:?}, "/dev/null"]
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
"#,
            workspace = fixture.workspace,
            scratch = fixture.scratch,
        );
        let snapshot = PolicyCompiler::new(None)
            .compile_source("zygote-matrix", &source, &fixture.context(), None)
            .unwrap();
        let secret = fixture.root.join("secret");
        let code = format!(
            "import pathlib\nsecret = pathlib.Path({secret:?})\ntry:\n    secret.read_text()\nexcept FileNotFoundError:\n    pass\nelse:\n    raise SystemExit('secret visible')\npathlib.Path({scratch:?}, 'zygote-created').write_text('ok')\nprint('zygote-ok')\n",
            scratch = fixture.scratch,
        );
        let mut job = JobSpec::new(std::sync::Arc::new(snapshot), Vec::<String>::new());
        job.python = Some(PythonJob::Code { code });
        job.pool = Some(format!("ns-matrix-{mode}"));
        let runtime = Runtime::new(probe.clone()).unwrap();
        let result = runtime
            .run(job)
            .unwrap_or_else(|error| panic!("{mode} zygote: {error}"));
        eprintln!(
            "NS_EVIDENCE backend=zygote mode={mode} landlock_enabled={} enforced_abi={} risks={:?} stderr={}",
            result.enforcement.landlock_enabled,
            result.enforcement.enforced_abi,
            result.enforcement.assessment.residual_risks,
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            result.reason,
            TerminationReason::Exited { code: 0 },
            "{mode}"
        );
        assert_eq!(result.stdout, b"zygote-ok\n");
        assert_eq!(
            fs::read_to_string(fixture.scratch.join("zygote-created")).unwrap(),
            "ok"
        );
        assert_eq!(fs::read_to_string(&secret).unwrap(), "do-not-leak");
        if mode == "required" {
            assert!(result.enforcement.landlock_enabled);
            assert_eq!(result.enforcement.enforced_abi, 3);
        } else {
            assert!(!result.enforcement.landlock_enabled);
            assert_eq!(result.enforcement.enforced_abi, 0);
            let expected = if mode == "off" {
                ResidualRisk::LandlockDisabled
            } else {
                ResidualRisk::LandlockUnavailable
            };
            assert!(result
                .enforcement
                .assessment
                .residual_risks
                .contains(&expected));
        }
        runtime.shutdown().unwrap();
    }
}

#[test]
fn namespace_matrix_payload() {
    let Ok(root) = env::var(ROOT) else {
        return;
    };
    let root = PathBuf::from(root);
    fs::write(root.join("scratch/payload-ran"), "ran").unwrap();
    let readable = root.join("workspace/readable.txt");
    assert_eq!(fs::read_to_string(&readable).unwrap(), "readable");
    let secret = root.join("secret");
    assert_eq!(
        fs::read(&secret).unwrap_err().kind(),
        ErrorKind::NotFound,
        "host secret must be absent from the namespace"
    );
    let strict = env::var_os(STRICT).is_some();
    let write_error = fs::write(&readable, "changed").unwrap_err().raw_os_error();
    if strict {
        assert_eq!(write_error, Some(libc::EROFS), "readonly mount errno");
    } else {
        assert!(
            matches!(write_error, Some(libc::EROFS | libc::EACCES | libc::EPERM)),
            "readonly write errno {write_error:?}"
        );
    }
    assert_eq!(fs::read_to_string(&readable).unwrap(), "readable");
    fs::write(root.join("scratch/created"), "created").unwrap();
    let created = root.join("scratch/created");
    let file = fs::OpenOptions::new().write(true).open(&created).unwrap();
    let path = std::ffi::CString::new(created.as_os_str().as_encoded_bytes()).unwrap();
    unsafe {
        assert_eq!(libc::syscall(libc::SYS_truncate, path.as_ptr(), 4_i64), 0);
        assert_eq!(
            libc::syscall(libc::SYS_ftruncate, file.as_raw_fd(), 7_i64),
            0
        );
    }
    fs::write(&created, "created").unwrap();
    let fifo = std::ffi::CString::new(
        root.join("scratch/payload.fifo")
            .as_os_str()
            .as_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let fifo_fd = unsafe { libc::open(fifo.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(fifo_fd >= 0, "fifo open: {}", io::Error::last_os_error());
    let bytes = b"fifo";
    assert_eq!(
        unsafe { libc::write(fifo_fd, bytes.as_ptr().cast(), bytes.len()) },
        4
    );
    let mut got = [0u8; 4];
    assert_eq!(
        unsafe { libc::read(fifo_fd, got.as_mut_ptr().cast(), got.len()) },
        4
    );
    assert_eq!(&got, b"fifo");
    unsafe {
        libc::close(fifo_fd);
    }
    fs::write(root.join("scratch/fifo-data"), "fifo").unwrap();
    let device = std::ffi::CString::new(
        root.join("scratch/not-a-device")
            .as_os_str()
            .as_encoded_bytes(),
    )
    .unwrap();
    assert_eq!(
        unsafe { libc::mknod(device.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(1, 3)) },
        -1
    );
    assert!(
        matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM | libc::EACCES)
        ),
        "mknod errno {}",
        io::Error::last_os_error()
    );
    assert!(!root.join("scratch/not-a-device").exists());
}
