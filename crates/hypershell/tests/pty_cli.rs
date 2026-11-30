#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Drive a real outer terminal. The CLI must relay to its own, separate PTY
//! without changing the caller's shared descriptor flags or leaving raw mode.

use hypershell_backend_linux::capabilities::{self, ProbeReport};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe PTY test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                    || (report.namespace_ok && report.nnp_ok && report.seccomp_ok),
                "required kernel enforcement is unavailable: {report:?}"
            );
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_PTY_CGROUP").is_none()
                    || report.cgroup_writable,
                "required PTY delegated run has no writable cgroup"
            );
            if unsafe { libc::geteuid() } != 0
                && report.cgroup_writable
                && report.namespace_ok
                && report.nnp_ok
                && report.seccomp_ok
            {
                Some(report)
            } else {
                eprintln!("SKIP reason=namespace/NNP/seccomp unavailable; report={report:?}");
                None
            }
        })
        .as_ref()
}

struct Fixture {
    root: PathBuf,
    profile: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-pty-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for name in ["home", "config", "automatic"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        let profile = root.join("interactive.toml");
        let fixture = Self { root, profile };
        fixture.write_profile(true);
        fixture
    }

    fn write_profile(&self, interactive: bool) {
        let source = include_str!("../../../profiles/python-code.toml");
        let source = if interactive {
            source.replace("[identity]", "[process]\ninteractive = true\n\n[identity]")
        } else {
            source.to_owned()
        };
        fs::write(&self.profile, source).unwrap();
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("TMPDIR", self.root.join("automatic"));
        command
    }

    fn no_scratch(&self) {
        // The CLI's default audit file lives under TMPDIR; it is test-owned
        // residue, not runtime scratch.
        for entry in fs::read_dir(self.root.join("automatic")).unwrap() {
            let entry = entry.unwrap();
            let residue = entry.path();
            let is_audit = entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("hypershell-audit-"));
            assert!(is_audit, "unexpected scratch residue: {residue:?}");
            fs::remove_file(&residue).unwrap();
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn assert_code(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

struct ManagedChild(std::process::Child);

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            // Even a failed assertion leaves Runtime time to reap the tree.
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(12);
            while self.0.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.0.try_wait().unwrap().is_none() {
                let _ = self.0.kill();
            }
        }
        let _ = self.0.wait();
    }
}

#[test]
fn interactive_profile_requires_a_terminal_instead_of_silently_capturing() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .arg("run")
        .arg("--profile")
        .arg(&fixture.profile)
        .args(["--", "/bin/echo", "must-not-execute"])
        .output()
        .unwrap();
    assert_code(&output, 126);
    assert!(output.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(diagnostic.contains("process") && diagnostic.contains("unknown"));
    fixture.no_scratch();
}

fn captured_signal(signal: i32, name: &str) {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    fixture.write_profile(false);
    let script = format!(
        "trap 'printf received > signal-marker; exit 0' {name}; printf ready > ready; while :; do /bin/sleep 0.05; done"
    );
    let mut child = ManagedChild(
        fixture
            .command()
            .arg("run")
            .arg("--workspace")
            .arg(&fixture.root)
            .arg("--profile")
            .arg(&fixture.profile)
            .args(["--", "/bin/sh", "-c", &script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fixture.root.join("ready").exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "payload did not start"
        );
        assert!(Instant::now() < deadline, "payload never became ready");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, signal) }, 0);
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            panic!("captured payload did not finish signal forwarding");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(128 + signal));
    assert_eq!(
        fs::read(fixture.root.join("signal-marker")).unwrap(),
        b"received"
    );
    fixture.no_scratch();
}

#[test]
fn non_tty_sigint_is_forwarded_to_a_real_payload_handler() {
    captured_signal(libc::SIGINT, "INT");
}

#[test]
fn non_tty_sigterm_is_forwarded_to_a_real_payload_handler() {
    captured_signal(libc::SIGTERM, "TERM");
}

#[test]
fn stdin_flag_is_refused_on_an_interactive_terminal() {
    // The CLI's three descriptors must all be a real tty for the interactive
    // detection; on that path --stdin would block until EOF and its bytes
    // would never reach the PTY payload, so the frontend refuses it up front.
    let fixture = Fixture::new();
    fixture.write_profile(false);
    let mut master: i32 = 0;
    let mut slave: i32 = 0;
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    let duplicate = |fd: i32| unsafe { libc::fcntl(fd, libc::F_DUPFD, 3) };
    let stdin_fd = duplicate(slave);
    let stdout_fd = duplicate(slave);
    let stderr_fd = duplicate(slave);
    unsafe { libc::close(slave) };
    let child = fixture
        .command()
        .arg("run")
        .arg("--profile")
        .arg(&fixture.profile)
        .arg("--stdin")
        .args(["--", "/bin/echo", "must-not-execute"])
        .stdin(unsafe { <Stdio as std::os::fd::FromRawFd>::from_raw_fd(stdin_fd) })
        .stdout(unsafe { <Stdio as std::os::fd::FromRawFd>::from_raw_fd(stdout_fd) })
        .stderr(unsafe { <Stdio as std::os::fd::FromRawFd>::from_raw_fd(stderr_fd) })
        .spawn()
        .unwrap();
    let mut child = ManagedChild(child);
    let status = child.0.wait().unwrap();
    // The child has exited: drain the merged terminal output.
    unsafe { libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK) };
    let mut seen = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let count = unsafe { libc::read(master, chunk.as_mut_ptr().cast(), chunk.len()) };
        if count <= 0 {
            break;
        }
        seen.extend_from_slice(&chunk[..count as usize]);
    }
    unsafe { libc::close(master) };
    let text = String::from_utf8_lossy(&seen).to_lowercase();
    assert_eq!(status.code(), Some(126), "terminal output: {text}");
    assert!(
        text.contains("--stdin") && text.contains("interactive"),
        "expected the --stdin refusal to name both sides: {text}"
    );
    assert!(!text.contains("must-not-execute"));
    fixture.no_scratch();
}
