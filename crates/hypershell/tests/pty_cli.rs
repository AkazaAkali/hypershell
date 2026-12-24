#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Drive a real outer terminal. The CLI must relay to its own, separate PTY
//! without changing the caller's shared descriptor flags or leaving raw mode.

use hypershell_backend_linux::capabilities::{self, ProbeReport};
use std::{
    fs,
    io::Read,
    os::fd::{AsRawFd, FromRawFd},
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
        assert_eq!(
            fs::read_dir(self.root.join("automatic")).unwrap().count(),
            0
        );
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

fn spawn_on_pty(command: &mut Command) -> (ManagedChild, fs::File) {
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
    // openpty returns two owned descriptors. Inheriting the master would
    // keep the caller's terminal alive across a simulated disconnect.
    let master = unsafe { fs::File::from_raw_fd(master) };
    let slave = unsafe { fs::File::from_raw_fd(slave) };
    assert_eq!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
        0
    );
    let child = command
        .stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave)
        .spawn()
        .unwrap();
    (ManagedChild(child), master)
}

fn run_on_pty(command: &mut Command) -> (Option<i32>, String) {
    let (mut child, mut master) = spawn_on_pty(command);
    let status = child.0.wait().unwrap();
    // Linux returns EIO when the last slave closes. Keep the bytes before EOF.
    unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    let mut seen = Vec::new();
    let _ = master.read_to_end(&mut seen);
    let text = String::from_utf8_lossy(&seen).to_lowercase();
    (status.code(), text)
}

#[test]
fn stdin_flag_is_refused_on_an_interactive_terminal() {
    // The CLI's three descriptors must all be a real tty for the interactive
    // detection; on that path --stdin would block until EOF and its bytes
    // would never reach the PTY payload, so the frontend refuses it up front.
    let fixture = Fixture::new();
    fixture.write_profile(false);
    let (code, text) = run_on_pty(
        fixture
            .command()
            .arg("run")
            .arg("--profile")
            .arg(&fixture.profile)
            .args(["--stdin", "--", "/bin/echo", "must-not-execute"]),
    );
    assert_eq!(code, Some(126), "terminal output: {text}");
    assert!(
        text.contains("--stdin") && text.contains("interactive"),
        "expected the --stdin refusal to name both sides: {text}"
    );
    assert!(!text.contains("must-not-execute"));
    fixture.no_scratch();
}

// Exercise the real CLI transport without requiring a delegated cgroup.
fn external_fixture(capture: bool) -> Option<Fixture> {
    let probe = capabilities::probe().unwrap();
    if !(probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok) {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none(),
            "{probe:?}"
        );
        eprintln!("SKIP: kernel cannot run private PID tasks");
        return None;
    }
    let fixture = Fixture::new();
    let source = include_str!("../../../profiles/python-code.toml");
    let mut policy = source.to_owned();
    policy.replace_range(
        source.find("[resources]").unwrap()..source.find("[execution]").unwrap(),
        "[resources]\nmode='external'\nwall_time='10s'\nstdout_max='1MiB'\nstderr_max='1MiB'\n",
    );
    if capture {
        policy.push_str(
            r#"
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true
[network.egress]
default = "deny"
allow = []
[network.tls]
mode = "passthrough"
[network.http]
rules = []
"#,
        );
    }
    fs::write(&fixture.profile, policy).unwrap();
    Some(fixture)
}

fn check_job_control(capture: bool) {
    let Some(fixture) = external_fixture(capture) else {
        return;
    };
    // The shell waits for its job, so sampling cannot race its exit.
    let script = r#"set -m
/usr/bin/python3 -c '
import os
print(int(all(os.isatty(i) for i in range(3))),os.getpid(),os.getpgrp(),os.getpgid(os.getppid()),file=open("groups","w"))
' &
wait $!"#;
    let (code, text) = run_on_pty(
        fixture
            .command()
            .arg("run")
            .arg("--profile")
            .arg(&fixture.profile)
            .args(["--", "/bin/bash", "-c", script]),
    );
    assert_eq!(code, Some(0), "{text}");
    let sample = fs::read_to_string(fixture.root.join("groups")).unwrap();
    let ids: Vec<i32> = sample
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(ids[0], i32::from(!capture), "{sample} {text}");
    assert_eq!(ids[1] == ids[2], !capture, "{sample} {text}");
    assert_eq!(ids[2] == ids[3], capture, "{sample} {text}");
    fixture.no_scratch();
}

#[test]
fn pty_background_job_has_own_process_group() {
    check_job_control(false);
}

#[test]
fn captured_job_keeps_noninteractive_rules() {
    check_job_control(true);
}

#[test]
fn disconnected_terminal_preserves_exit_audit() {
    let Some(fixture) = external_fixture(false) else {
        return;
    };
    let audit = fixture.root.join("audit.jsonl");
    let (mut child, master) = spawn_on_pty(
        fixture.command().current_dir(fixture.root.join("home"))
            .arg("run").arg("--profile").arg(&fixture.profile)
            .arg("--audit-log").arg(&audit)
            .args(["--", "/usr/bin/python3", "-c",
                "import time; print('ready',flush=True); time.sleep(.2); print('tail',flush=True); time.sleep(8)"]),
    );
    let mut poll = libc::pollfd {
        fd: master.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 5000) }, 1);
    drop(master);
    // This test uses no controlling terminal, so the mirror sees EIO without HUP.
    assert_eq!(child.0.wait().unwrap().code(), Some(125));
    let data = fs::read_to_string(audit).unwrap();
    let exit: serde_json::Value = serde_json::from_str(data.lines().last().unwrap()).unwrap();
    assert_eq!(exit["event"], "SandboxExited");
    assert_eq!(exit["reaped"], true);
    fixture.no_scratch();
}
