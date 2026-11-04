#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Runtime PTY contracts, exercised by a static payload before libtest starts.
use hypershell_core::{
    capabilities::{self, ProbeReport},
    enforcement::TerminalIo,
    execution::{ExecutionBackend, JobHandle, JobSpec, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    ffi::CStr,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().unwrap();
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                    || (report.landlock_ok && report.nnp_ok && report.seccomp_ok),
                "required kernel enforcement is unavailable: {report:?}"
            );
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_TERMINAL_CGROUP").is_none()
                    || report.cgroup_writable,
                "required terminal test delegation is unavailable"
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
            "hypershell-terminal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("workspace")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        Self { root }
    }
    fn scratch(&self, name: &str) -> PathBuf {
        self.root.join(format!("job-{name}"))
    }
    fn snapshot(&self, name: &str, interactive: bool, supervisor: bool) -> Arc<PolicySnapshot> {
        let source = format!(
            r#"schema=1
abi_required=1
supervisor_required={supervisor}
[fs]
backend="scratch"
tmp="private"
readonly=[{:?}, "/usr", "{{workspace}}"]
writable=["{{job_scratch}}"]
[net]
mode="none"
[unix]
mode="deny"
[process]
clean_env=true
no_new_privs=true
interactive={interactive}
[degrade]
allow=["no_cgroup"]
"#,
            std::env::current_exe().unwrap()
        );
        Arc::new(
            PolicyCompiler::new(None)
                .compile_source(
                    "terminal-test",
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
    fn job(&self, name: &str, case: &str) -> (JobSpec, TerminalIo) {
        let terminal = TerminalIo::new(24, 80).unwrap();
        let mut job = JobSpec::new(
            self.snapshot(name, true, false),
            [std::env::current_exe().unwrap().into_os_string()],
        );
        job.env
            .insert("HYPERSHELL_TERMINAL_CASE".into(), case.into());
        job.terminal = Some(terminal.clone());
        (job, terminal)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn until_output(terminal: &TerminalIo, handle: &JobHandle, output: &mut Vec<u8>, marker: &[u8]) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        output.extend(terminal.read_output(4096));
        if output.windows(marker.len()).any(|bytes| bytes == marker) {
            return;
        }
        assert!(
            !terminal.is_finished(),
            "terminal ended before marker {marker:?}: {:?}; result={:?}",
            output,
            handle.result()
        );
        assert!(
            Instant::now() < deadline,
            "terminal marker timed out: {output:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn assert_gone(pid: u32) {
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "job was not reaped"
    );
}

#[test]
fn terminal_preparation_discard_drop_failure_and_single_use() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for (name, explicit) in [("discard", true), ("drop", false)] {
        let (job, terminal) = fixture.job(name, "roundtrip");
        let prepared = runtime.prepare(&job).unwrap();
        assert!(fixture.scratch(name).is_dir());
        assert!(!terminal.is_finished());
        if explicit {
            prepared.discard().unwrap();
        } else {
            drop(prepared);
        }
        assert!(!fixture.scratch(name).exists());
        assert!(terminal.is_finished());
        assert_eq!(runtime.prepare(&job).unwrap_err().exit_code(), 126);
        assert!(!fixture.scratch(name).exists());
    }
    let (mut job, terminal) = fixture.job("unsupported", "roundtrip");
    job.snapshot = fixture.snapshot("unsupported", true, true);
    assert_eq!(runtime.prepare(&job).unwrap_err().exit_code(), 126);
    assert!(terminal.is_finished());
    assert!(!fixture.scratch("unsupported").exists());
    runtime.shutdown().unwrap();
}

#[test]
fn terminal_policy_mismatch_is_rejected_without_resources_or_claim() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let (mut job, terminal) = fixture.job("mismatch", "roundtrip");
    job.terminal = None;
    let error = runtime.prepare(&job).unwrap_err();
    assert_eq!(error.exit_code(), 126);
    assert!(error
        .to_string()
        .contains("requires an exclusively allocated PTY"));
    assert!(!fixture.scratch("mismatch").exists());
    job.snapshot = fixture.snapshot("mismatch", false, false);
    job.terminal = Some(terminal.clone());
    assert_eq!(runtime.prepare(&job).unwrap_err().exit_code(), 126);
    assert!(!terminal.is_finished());
    assert!(!fixture.scratch("mismatch").exists());
    runtime.shutdown().unwrap();
}

#[test]
fn runtime_terminal_roundtrip_has_private_session_and_merged_binary_output() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let (job, terminal) = fixture.job("roundtrip", "roundtrip");
    let handle = runtime.execute(runtime.prepare(&job).unwrap()).unwrap();
    let mut mirrored = Vec::new();
    until_output(&terminal, &handle, &mut mirrored, b"READY");
    assert_eq!(terminal.write_input(b"abc\0xyz").unwrap(), 7);
    let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
    mirrored.extend(terminal.read_output(4096));
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(result.stdout, b"READYOUT:abc\0xyzERR");
    assert_eq!(mirrored, result.stdout);
    assert!(result.stderr.is_empty());
    assert!(terminal.is_finished());
    assert!(result.reaped);
    assert_gone(result.pid.unwrap());
    assert!(!fixture.scratch("roundtrip").exists());
    runtime.shutdown().unwrap();
}

#[test]
fn runtime_forwards_supported_signals_and_rejects_foreign_handles() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let other = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let (job, terminal) = fixture.job("signals", "signals");
    let handle = runtime.execute(runtime.prepare(&job).unwrap()).unwrap();
    let mut mirrored = Vec::new();
    until_output(&terminal, &handle, &mut mirrored, b"READY");
    assert!(other.signal(&handle, libc::SIGINT).is_err());
    assert_eq!(handle.signal(libc::SIGKILL).unwrap_err().exit_code(), 126);
    for (signal, marker) in [
        (libc::SIGINT, b"INT".as_slice()),
        (libc::SIGTERM, b"TERM".as_slice()),
        (libc::SIGWINCH, b"WINCH".as_slice()),
    ] {
        runtime.signal(&handle, signal).unwrap();
        until_output(&terminal, &handle, &mut mirrored, marker);
    }
    let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
    mirrored.extend(terminal.read_output(4096));
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(result.stdout, b"READYINTTERMWINCH");
    assert_eq!(mirrored, result.stdout);
    assert!(result.reaped);
    runtime.shutdown().unwrap();
    other.shutdown().unwrap();
}

#[test]
fn runtime_terminal_signal_targets_foreground_child_group() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let (job, terminal) = fixture.job("foreground", "foreground");
    let handle = runtime.execute(runtime.prepare(&job).unwrap()).unwrap();
    let mut mirrored = Vec::new();
    until_output(&terminal, &handle, &mut mirrored, b"READY");
    handle.signal(libc::SIGINT).unwrap();
    let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(result.stdout, b"READYFOREGROUND");
    assert!(result.reaped);
    assert_gone(result.pid.unwrap());
    runtime.shutdown().unwrap();
}

#[test]
fn runtime_terminal_keeps_capture_and_timeout_limits() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let (mut job, terminal) = fixture.job("flood", "flood");
    job.max_output_bytes = Some(32);
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::OutputLimit);
    assert_eq!(result.exit_code, 125);
    assert_eq!(result.stdout.len(), 32);
    assert_eq!(terminal.read_output(1024), result.stdout);
    assert!(terminal.is_finished());
    let (mut job, terminal) = fixture.job("timeout", "wait");
    job.timeout = Some(Duration::from_millis(80));
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::Timeout);
    assert_eq!(result.exit_code, 124);
    assert!(result.reaped && terminal.is_finished());
    assert!(!fixture.scratch("flood").exists() && !fixture.scratch("timeout").exists());
    runtime.shutdown().unwrap();
}

#[test]
fn dropping_runtime_reaps_live_terminal_job_and_closes_transport() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let (job, terminal) = fixture.job("runtime-drop", "wait");
    let handle = runtime.execute(runtime.prepare(&job).unwrap()).unwrap();
    until_output(&terminal, &handle, &mut Vec::new(), b"READY");
    let pid = handle.pid().unwrap();
    drop(runtime);
    assert!(terminal.is_finished());
    assert!(handle.result().unwrap().reaped);
    assert!(!fixture.scratch("runtime-drop").exists());
    assert_gone(pid);
}

static SIGNALS: AtomicU32 = AtomicU32::new(0);
extern "C" fn record_signal(signal: i32) {
    let (bit, bytes): (u32, &[u8]) = match signal {
        libc::SIGINT => (1, b"INT"),
        libc::SIGTERM => (2, b"TERM"),
        libc::SIGWINCH => (4, b"WINCH"),
        _ => return,
    };
    unsafe {
        libc::write(1, bytes.as_ptr().cast(), bytes.len());
    }
    SIGNALS.fetch_or(bit, Ordering::Relaxed);
}
extern "C" fn foreground_interrupt(_: i32) {
    unsafe { libc::_exit(42) }
}
fn write_all(fd: i32, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let count = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if count < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if count <= 0 {
            unsafe { libc::_exit(120) }
        }
        bytes = &bytes[count as usize..];
    }
}
fn assert_payload(condition: bool) {
    if !condition {
        unsafe { libc::_exit(121) }
    }
}
fn install(signal: i32, handler: usize) {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    assert_payload(unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } == 0);
}
extern "C" fn payload_entry() {
    let case = unsafe { libc::getenv(c"HYPERSHELL_TERMINAL_CASE".as_ptr()) };
    if case.is_null() {
        return;
    }
    let case = unsafe { CStr::from_ptr(case) }.to_bytes();
    unsafe {
        libc::alarm(5);
    }
    let pid = unsafe { libc::getpid() };
    assert_payload(unsafe {
        libc::isatty(0) == 1
            && libc::isatty(1) == 1
            && libc::isatty(2) == 1
            && libc::getsid(0) == pid
            && libc::getpgrp() == pid
            && libc::tcgetpgrp(0) == pid
    });
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    assert_payload(
        unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut size) } == 0
            && size.ws_row == 24
            && size.ws_col == 80,
    );
    let mut mode: libc::termios = unsafe { std::mem::zeroed() };
    assert_payload(unsafe { libc::tcgetattr(0, &mut mode) } == 0);
    unsafe {
        libc::cfmakeraw(&mut mode);
    }
    assert_payload(unsafe { libc::tcsetattr(0, libc::TCSANOW, &mode) } == 0);
    match case {
        b"roundtrip" => {
            write_all(1, b"READY");
            let mut input = [0_u8; 7];
            let mut used = 0;
            while used < input.len() {
                let count =
                    unsafe { libc::read(0, input[used..].as_mut_ptr().cast(), input.len() - used) };
                if count < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                {
                    continue;
                }
                assert_payload(count > 0);
                used += count as usize;
            }
            write_all(1, b"OUT:");
            write_all(1, &input);
            write_all(2, b"ERR");
        }
        b"signals" => {
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGWINCH] {
                install(signal, record_signal as *const () as usize);
            }
            write_all(1, b"READY");
            while SIGNALS.load(Ordering::Relaxed) != 7 {
                unsafe {
                    libc::usleep(1000);
                }
            }
        }
        b"foreground" => {
            let mut pipe = [-1; 2];
            assert_payload(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } == 0);
            let child = unsafe { libc::fork() };
            assert_payload(child >= 0);
            if child == 0 {
                unsafe {
                    libc::close(pipe[0]);
                }
                assert_payload(
                    unsafe { libc::setsid() } == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
                );
                assert_payload(unsafe { libc::setpgid(0, 0) } == 0);
                install(libc::SIGINT, foreground_interrupt as *const () as usize);
                write_all(pipe[1], b"R");
                unsafe {
                    libc::close(pipe[1]);
                    loop {
                        libc::pause();
                    }
                }
            }
            unsafe {
                libc::close(pipe[1]);
            }
            let mut byte = 0_u8;
            assert_payload(unsafe { libc::read(pipe[0], (&mut byte as *mut u8).cast(), 1) } == 1);
            unsafe {
                libc::close(pipe[0]);
            }
            assert_payload(unsafe { libc::tcsetpgrp(0, child) } == 0);
            write_all(1, b"READY");
            let mut status = 0;
            assert_payload(unsafe { libc::waitpid(child, &mut status, 0) } == child);
            assert_payload(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42);
            write_all(1, b"FOREGROUND");
        }
        b"flood" => {
            for _ in 0..1024 {
                write_all(1, &[b'x'; 4096]);
            }
        }
        b"wait" => {
            write_all(1, b"READY");
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        _ => unsafe { libc::_exit(122) },
    }
    unsafe { libc::_exit(0) }
}
#[used]
#[link_section = ".init_array"]
static PAYLOAD: extern "C" fn() = payload_entry;
