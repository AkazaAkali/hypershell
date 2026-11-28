#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Verify externally observable JSONL audit evidence, including failed launches.

use hypershell_backend_linux::capabilities::{self, ProbeReport};
use serde_json::Value;
use std::{
    fs,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{symlink, PermissionsExt},
            process::CommandExt,
        },
    },
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<ProbeReport> = OnceLock::new();
    let probe = PROBE.get_or_init(|| capabilities::probe().expect("probe audit test kernel"));
    assert!(
        std::env::var_os("HYPERSHELL_REQUIRE_AUDIT_CGROUP").is_none()
            || (probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok && probe.cgroup_writable),
        "required audit test lacks mandatory isolation or actual cgroup delegation: {probe:?}"
    );
    if unsafe { libc::geteuid() } != 0
        && probe.cgroup_writable
        && probe.namespace_ok
        && probe.nnp_ok
        && probe.seccomp_ok
    {
        Some(probe)
    } else {
        eprintln!("SKIP reason=namespace/NNP/seccomp unavailable; report={probe:?}");
        None
    }
}

struct Fixture {
    root: PathBuf,
    profile: PathBuf,
    limits: std::cell::Cell<(u64, u64)>,
    audit: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-audit-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        for directory in ["home", "config", "automatic"] {
            fs::create_dir(root.join(directory)).unwrap();
        }
        let fixture = Self {
            profile: root.join("audit.toml"),
            limits: std::cell::Cell::new((5000, 1048576)),
            audit: root.join("audit.jsonl"),
            root,
        };
        fixture.profile(5000, 1048576);
        fixture
    }

    fn profile(&self, timeout: u64, max_output_bytes: u64) {
        self.limits.set((timeout, max_output_bytes));
        let source = include_str!("../../../profiles/python-code.toml");
        fs::write(&self.profile, source).unwrap();
    }

    fn command(&self, subcommand: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("TMPDIR", self.root.join("automatic"))
            .arg(subcommand);
        if subcommand == "run" {
            command.arg("--workspace").arg(&self.root);
        }
        command
    }

    fn run(&self) -> Command {
        let mut command = self.command("run");
        command
            .arg("--profile")
            .arg(&self.profile)
            .arg("--audit-log")
            .arg(&self.audit);
        let (timeout, output) = self.limits.get();
        command
            .arg("--timeout-ms")
            .arg(timeout.to_string())
            .arg("--max-output-bytes")
            .arg(output.to_string());
        command
    }

    fn shell(&self, script: &str) -> Command {
        let mut command = self.run();
        command.args(["--", "/bin/sh", "-c", script]);
        command
    }

    fn events(&self) -> Vec<Value> {
        parse(&fs::read(&self.audit).expect("audit file exists"))
    }

    fn cleaned(&self) {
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

fn parse(bytes: &[u8]) -> Vec<Value> {
    assert!(
        bytes.ends_with(b"\n"),
        "audit requires complete JSONL records"
    );
    String::from_utf8_lossy(bytes)
        .lines()
        .map(|line| serde_json::from_str(line).expect("each audit line is a JSON object"))
        .collect()
}

fn code(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn named<'a>(events: &'a [Value], name: &str) -> &'a Value {
    let matches: Vec<_> = events
        .iter()
        .filter(|event| event["event"] == name)
        .collect();
    assert_eq!(matches.len(), 1, "expected one {name}: {events:#?}");
    matches[0]
}

fn absent(events: &[Value], name: &str) {
    assert!(
        events.iter().all(|event| event["event"] != name),
        "unexpected {name}: {events:#?}"
    );
}

fn envelope(events: &[Value], scope: &str) {
    assert!(!events.is_empty());
    let runtime_pid = events[0]["runtime_pid"].as_u64().expect("runtime PID");
    assert!(runtime_pid > 0);
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event["schema"], 1);
        assert_eq!(event["sequence"], (index + 1) as u64);
        assert_eq!(event["scope"], scope);
        let current = event["timestamp_ms"]
            .as_u64()
            .expect("wall-clock milliseconds");
        assert!(current > 0);
        assert_eq!(event["runtime_pid"], runtime_pid);
    }
}

fn launch_evidence(events: &[Value]) {
    envelope(events, "run");
    let policy = named(events, "PolicyApplied");
    let started = named(events, "SandboxStarted");
    let exited = named(events, "SandboxExited");
    let sequence = |event: &Value| event["sequence"].as_u64().unwrap();
    assert!(sequence(named(events, "ProbeResult")) < sequence(policy));
    assert!(sequence(policy) < sequence(started));
    assert!(sequence(started) < sequence(exited));
    for event in [policy, started, exited] {
        assert!(event["generation"].as_u64().is_some_and(|value| value >= 1));
        assert_eq!(event["generation"], policy["generation"]);
        assert!(event["policy_hash"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
        assert_eq!(event["policy_hash"], policy["policy_hash"]);
    }
    assert!(!started["job_id"].is_null());
    assert_eq!(started["job_id"], exited["job_id"]);
    assert!(started["pid"].as_u64().is_some_and(|value| value > 0));
}

#[test]
fn fast_success_has_ordered_correlated_audit_without_payload_or_secrets() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .shell("printf 'payload-out'; printf 'payload-err' >&2")
        .env("HYPERSHELL_PRIVATE_TOKEN", "unlogged-secret")
        .arg("unlogged-argv")
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"payload-out");
    assert_eq!(output.stderr, b"payload-err");
    let events = fixture.events();
    launch_evidence(&events);
    assert_eq!(named(&events, "SandboxExited")["exit_code"], 0);
    let text = fs::read_to_string(&fixture.audit).unwrap();
    for secret in [
        "payload-out",
        "payload-err",
        "unlogged-secret",
        "unlogged-argv",
        "HYPERSHELL_PRIVATE_TOKEN",
    ] {
        assert!(!text.contains(secret), "audit leaked {secret}");
    }
    assert_eq!(
        fs::metadata(&fixture.audit).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fixture.cleaned();
}

#[test]
fn audit_file_appends_instead_of_truncating_previous_invocations() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    code(
        &fixture.run().args(["--", "/bin/true"]).output().unwrap(),
        0,
    );
    let first = fs::read(&fixture.audit).unwrap();
    code(
        &fixture.run().args(["--", "/bin/false"]).output().unwrap(),
        1,
    );
    let both = fs::read(&fixture.audit).unwrap();
    assert!(both.starts_with(&first));
    let later = parse(&both[first.len()..]);
    launch_evidence(&later);
    assert_eq!(named(&later, "SandboxExited")["exit_code"], 1);
    fixture.cleaned();
}

#[test]
fn default_audit_is_a_private_temporary_file_pointed_at_by_stderr() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .command("run")
        .arg("--profile")
        .arg(&fixture.profile)
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    code(&output, 0);
    assert!(output.stdout.is_empty());
    // The terminal gets exactly one pointer line, never the JSONL events.
    let stderr = String::from_utf8_lossy(&output.stderr);
    let pointer = stderr
        .lines()
        .find_map(|line| line.strip_prefix("hypershell: audit: "))
        .expect("audit pointer line");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    let path = std::path::PathBuf::from(pointer);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    launch_evidence(&parse(&fs::read(&path).unwrap()));
    assert!(!fixture.audit.exists());
    fs::remove_file(&path).unwrap();
    fixture.cleaned();
}

#[test]
fn probe_only_emits_no_policy_or_workload_evidence() {
    let fixture = Fixture::new();
    let output = fixture
        .command("check")
        .args(["--probe-only", "--json", "--audit-log"])
        .arg(&fixture.audit)
        .output()
        .unwrap();
    code(&output, 0);
    let events = fixture.events();
    envelope(&events, "probe_only");
    named(&events, "ProbeResult");
    assert_eq!(events.len(), 1);
    assert!(output.stderr.is_empty());
    assert!(serde_json::from_slice::<Value>(&output.stdout)
        .unwrap()
        .is_object());
}

#[test]
fn check_records_compilation_without_claiming_enforcement_or_execution() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let scratch = fixture.root.join("check-job");
    let output = fixture
        .command("check")
        .arg("--workspace")
        .arg(&fixture.root)
        .arg("--profile")
        .arg(&fixture.profile)
        .arg("--audit-log")
        .arg(&fixture.audit)
        .arg("--json")
        .output()
        .unwrap();
    code(&output, 0);
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["enforcement_installed"], false);
    assert_eq!(report["workload_executed"], false);
    let events = fixture.events();
    envelope(&events, "policy_check");
    let policy = named(&events, "PolicyApplied");
    assert_eq!(policy["enforcement_installed"], false);
    assert_eq!(policy["workload_executed"], false);
    absent(&events, "SandboxStarted");
    absent(&events, "SandboxExited");
    assert!(!scratch.exists());
}

#[test]
fn check_preparation_failure_still_audits_the_logical_snapshot() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let profile = fs::read_to_string(&fixture.profile).unwrap();
    fs::write(
        &fixture.profile,
        profile.replace("preset = \"code-execution\"", "preset = \"strict\""),
    )
    .unwrap();
    let output = fixture
        .command("check")
        .arg("--workspace")
        .arg(&fixture.root)
        .arg("--profile")
        .arg(&fixture.profile)
        .arg("--audit-log")
        .arg(&fixture.audit)
        .arg("--json")
        .output()
        .unwrap();
    code(&output, 126);
    let events = fixture.events();
    envelope(&events, "policy_check");
    let policy = named(&events, "PolicyApplied");
    assert_eq!(policy["enforcement_installed"], false);
    assert_eq!(policy["workload_executed"], false);
    absent(&events, "SandboxStarted");
    absent(&events, "SandboxExited");
    absent(&events, "DegradeUsed");
    fixture.cleaned();
}

#[test]
fn unavailable_executable_is_never_audited_as_started() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .run()
        .args(["--", "/hypershell-absent-executable"])
        .output()
        .unwrap();
    code(&output, 127);
    let events = fixture.events();
    envelope(&events, "run");
    named(&events, "PolicyApplied");
    absent(&events, "SandboxStarted");
    assert_eq!(named(&events, "SandboxExited")["exit_code"], 127);
    fixture.cleaned();
}

#[test]
fn timeout_and_output_budget_emit_real_resource_limit_evidence() {
    let Some(_) = kernel() else { return };
    for (timeout, output_limit, script, expected, resource) in [
        (80, 1048576, "exec /bin/sleep 30", 124, "timeout"),
        (
            5000,
            32,
            "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done",
            125,
            "output",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.profile(timeout, output_limit);
        let output = fixture.shell(script).output().unwrap();
        code(&output, expected);
        let events = fixture.events();
        launch_evidence(&events);
        let limit = named(&events, "ResourceLimit");
        assert_eq!(limit["resource"], resource);
        assert_eq!(limit["job_id"], named(&events, "SandboxStarted")["job_id"]);
        assert!(limit["sequence"].as_u64() < named(&events, "SandboxExited")["sequence"].as_u64());
        fixture.cleaned();
    }
}

#[test]
fn audit_options_require_a_unique_nonempty_value_in_supported_commands() {
    let fixture = Fixture::new();
    for args in [
        vec!["run", "--audit-log"],
        vec!["run", "--audit-log", "", "--", "/bin/true"],
        vec![
            "run",
            "--audit-log",
            "a",
            "--audit-log",
            "b",
            "--",
            "/bin/true",
        ],
        vec!["check", "--audit-log"],
        vec!["check", "--audit-log", ""],
        vec!["check", "--audit-log", "a", "--audit-log", "b"],
        vec!["check", "--probe-only", "--audit-log", ""],
        vec!["profile", "list", "--audit-log", "a"],
        vec!["serve", "--stdio", "--audit-log", "a"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_hypershell"))
            .current_dir(&fixture.root)
            .args(&args)
            .output()
            .unwrap();
        code(&output, 2);
        assert!(output.stdout.is_empty(), "arguments={args:?}");
    }
    assert!(!fixture.root.join("a").exists());
    assert!(!fixture.root.join("b").exists());
}

#[test]
fn audit_flags_after_separator_are_literal_workload_arguments() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .shell("printf '%s\\n' \"$@\"")
        .args(["payload", "--audit-log", "untouched"])
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"--audit-log\nuntouched\n");
    launch_evidence(&fixture.events());
    assert!(!fixture.root.join("untouched").exists());
    fixture.cleaned();
}

#[test]
fn unsafe_or_unwritable_audit_paths_fail_before_execution_without_blocking() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let target = fixture.root.join("valuable");
    fs::write(&target, b"preserve").unwrap();
    let linked = fixture.root.join("linked");
    symlink(&target, &linked).unwrap();
    let fifo = fixture.root.join("fifo");
    let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    for audit in [
        linked,
        fifo,
        fixture.root.clone(),
        fixture.root.join("missing/child"),
        PathBuf::from("/dev/full"),
    ] {
        let scratch = fixture.root.join("refused-job");
        let mut command = fixture.command("run");
        command
            .arg("--profile")
            .arg(&fixture.profile)
            .arg("--audit-log")
            .arg(&audit)
            .args(["--", "/bin/sh", "-c", "printf executed > marker"]);
        let output = bounded_output(command);
        code(&output, 125);
        assert!(output.stdout.is_empty());
        assert!(!scratch.exists());
        fixture.cleaned();
    }
    let output = fixture
        .command("run")
        .arg("--profile")
        .arg(&fixture.profile)
        .arg("--audit-log")
        .arg(&target)
        .args(["--", "/bin/echo", "must-not-execute"])
        .stdout(fs::OpenOptions::new().append(true).open(&target).unwrap())
        .output()
        .unwrap();
    code(&output, 125);
    assert_eq!(fs::read(target).unwrap(), b"preserve");
}

#[test]
fn an_append_failure_prevents_execution_and_discards_prepared_resources() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    // A regular audit file opens successfully but the first write returns
    // EFBIG. This also exercises root callers, for whom chmod is not a useful
    // way to inject a permission failure.
    let scratch = fixture.root.join("failed-append-job");
    let mut command = fixture.run();
    command.args(["--", "/bin/sh", "-c", "printf executed > marker"]);
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::signal(libc::SIGXFSZ, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = bounded_output(command);
    code(&output, 125);
    assert!(output.stdout.is_empty());
    assert_eq!(fs::metadata(&fixture.audit).unwrap().len(), 0);
    assert!(!scratch.exists());
    fixture.cleaned();
}

fn bounded_output(mut command: Command) -> Output {
    let mut child = ManagedChild(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.0.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "audit path must never block opening or writing"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    use std::io::Read;
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    Output {
        status: child.0.wait().unwrap(),
        stdout,
        stderr,
    }
}

struct ManagedChild(Child);

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(6);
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
fn forwarded_termination_signals_leave_a_terminal_audit_and_no_descendants() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        let scratch = fixture.root.join("signal-job");
        let mut command = fixture.run();
        command.args(["--", "/bin/sh", "-c", "trap '' INT TERM; /bin/sleep 30 & child=$!; printf '%s\\n%s\\n' \"$$\" \"$child\" > ready; wait"]);
        let mut child = ManagedChild(
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = fs::read_to_string(fixture.root.join("ready")) {
                let pids: Vec<u32> = text.lines().filter_map(|line| line.parse().ok()).collect();
                if pids.len() == 2 {
                    break;
                }
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "CLI exited before readiness"
            );
            assert!(
                Instant::now() < deadline,
                "audit signal payload did not start"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let cli_pid = child.0.id();
        assert_eq!(unsafe { libc::kill(cli_pid as i32, signal) }, 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "CLI did not reap signaled workload"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(128 + signal));
        let events = fixture.events();
        launch_evidence(&events);
        absent(&events, "ResourceLimit");
        assert!(!scratch.exists());
        no_cgroup(probe, cli_pid);
        fixture.cleaned();
    }
}

#[test]
fn default_audit_file_does_not_prevent_sigterm_from_reaping_the_workload() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let automatic = fixture.root.join("automatic");
    let mut command = fixture.command("run");
    command.arg("--profile").arg(&fixture.profile).args(["--", "/bin/sh", "-c", "trap '' INT TERM; /bin/sleep 30 & child=$!; printf '%s\\n%s\\n' \"$$\" \"$child\" > ready; wait"]);
    let mut child = ManagedChild(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // The default sink is a private file under the CLI's temporary
    // directory; find it while the workload is still running.
    let deadline = Instant::now() + Duration::from_secs(5);
    let audit_path = loop {
        let found = fs::read_dir(&automatic)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("hypershell-audit-"))
            });
        if let Some(path) = found {
            break path;
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "CLI exited before creating the default audit file"
        );
        assert!(
            Instant::now() < deadline,
            "no default audit file was created"
        );
        std::thread::sleep(Duration::from_millis(2));
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = fs::read_to_string(fixture.root.join("ready")) {
            if text.lines().filter(|line| !line.is_empty()).count() == 2 {
                break;
            }
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "default audit file prevented execution"
        );
        assert!(Instant::now() < deadline, "workload did not run");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Audit records must never hold the runtime hostage: SIGTERM still
    // forwards and reclaims the trapped workload.
    let cli_pid = child.0.id();
    assert_eq!(unsafe { libc::kill(cli_pid as i32, libc::SIGTERM) }, 0);
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let remaining: Vec<_> = fs::read_dir(&automatic)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .collect();
        if remaining.len() == 1 && remaining[0] == audit_path {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "default audit file prevented resource cleanup"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    no_cgroup(probe, cli_pid);
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "CLI did not finish after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(143));
    let events = String::from_utf8_lossy(&fs::read(&audit_path).unwrap()).into_owned();
    assert!(events.contains("\"event\":\"PolicyApplied\""));
    assert!(events.contains("\"event\":\"SandboxExited\""));
    fs::remove_file(&audit_path).unwrap();
    fixture.cleaned();
}

#[test]
fn check_signals_interrupt_a_full_stdout_pipe_without_changing_shared_flags() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        let scratch = fixture.root.join("blocked-check-output");
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let _read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let flags = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let filler = [b'P'; 4096];
        for length in [4096, 512, 64, 1] {
            loop {
                let count =
                    unsafe { libc::write(write.as_raw_fd(), filler.as_ptr().cast(), length) };
                if count < 0 {
                    assert_eq!(
                        std::io::Error::last_os_error().raw_os_error(),
                        Some(libc::EAGAIN)
                    );
                    break;
                }
                assert!(count > 0);
            }
        }
        // This test owns the pipe's OFD. Restore its original blocking mode
        // before inheritance and retain a dup to detect accidental flag edits.
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, flags) },
            0
        );
        let mut command = fixture.command("check");
        command.arg("--workspace").arg(&fixture.root);
        command
            .arg("--profile")
            .arg(&fixture.profile)
            .arg("--audit-log")
            .arg(&fixture.audit)
            .arg("--json");
        let mut child = ManagedChild(
            command
                .stdout(Stdio::from(write.try_clone().unwrap()))
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let cli_pid = child.0.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if fs::read_to_string(&fixture.audit)
                .is_ok_and(|text| text.contains("\"event\":\"PolicyApplied\""))
            {
                assert!(
                    !scratch.exists(),
                    "check must discard prepared resources before output"
                );
                break;
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "check exited before its audit evidence"
            );
            assert!(
                Instant::now() < deadline,
                "check did not finish preparation"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(unsafe { libc::kill(cli_pid as i32, signal) }, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "check did not interrupt its blocked stdout"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(128 + signal));
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETFL) },
            flags
        );
        let events = fixture.events();
        envelope(&events, "policy_check");
        absent(&events, "SandboxStarted");
        absent(&events, "SandboxExited");
        assert!(!scratch.exists());
        no_cgroup(probe, cli_pid);
        fixture.cleaned();
    }
}

fn drain_pipe(read: &OwnedFd, bytes: &mut Vec<u8>) {
    let mut buffer = [0; 8192];
    loop {
        let count =
            unsafe { libc::read(read.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if count == 0 {
            break;
        }
        if count < 0 {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EAGAIN)
            );
            break;
        }
        bytes.extend_from_slice(&buffer[..count as usize]);
    }
}

fn no_cgroup(probe: &ProbeReport, cli_pid: u32) {
    if let Some(delegated) = probe.cgroup_delegated_path.as_deref() {
        let prefix = format!("hypershell.{cli_pid}.");
        assert!(
            !fs::read_dir(delegated).unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(&prefix)),
            "owned cgroup leaked"
        );
    }
}
