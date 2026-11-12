#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Exercise the shipped CLI, including its process-level cancellation boundary.

use std::{
    ffi::OsString,
    fs,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStringExt, fs::PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

use hypershell_core::capabilities::{self, ProbeReport};

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/support/time.rs"));

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe CLI test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                    || (report.namespace_ok && report.nnp_ok && report.seccomp_ok),
                "required kernel enforcement is unavailable: {report:?}"
            );
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_RUN_CGROUP").is_none()
                    || report.cgroup_writable,
                "required CLI delegated run has no writable cgroup"
            );
            if report.namespace_ok && report.nnp_ok && report.seccomp_ok {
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
            "hypershell-run-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        for name in ["home", "config", "automatic"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let profile = root.join("run.toml");
        let fixture = Self { root, profile };
        fixture.write_profile(1048576, 5000);
        fixture
    }

    fn write_profile(&self, max_output_bytes: u64, timeout: u64) {
        // Exact native paths for this caller-selected test profile.
        let libraries = if cfg!(target_arch = "x86_64") {
            r#""/usr/bin", "/usr/lib64""#
        } else {
            r#""/usr/bin", "/usr/lib""#
        };
        fs::write(
            &self.profile,
            format!(
                r#"schema = 1
name = "run-test"
abi_required = 3
supervisor_required = false
[fs]
backend = "scratch"
tmp = "private"
readonly = [{libraries}, "/etc/ld.so.cache", "/dev/null", {:?}]
writable = ["{{job_scratch}}"]
[net]
mode = "none"
[unix]
mode = "deny"
[limits]
timeout = {timeout}
max_output_bytes = {max_output_bytes}
[process]
clean_env = true
no_new_privs = true
interactive = false
[degrade]
allow = ["no_cgroup"]
"#,
                self.root.join("non-executable")
            ),
        )
        .unwrap();
        // The exact file grant exists before the launcher pins it. It is never
        // executable, and is useful for checking execve's distinct EPERM code.
        fs::write(self.root.join("non-executable"), b"not executable").unwrap();
        fs::set_permissions(
            self.root.join("non-executable"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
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

    fn run_command(&self) -> Command {
        let mut command = self.command();
        command.arg("run").arg("--profile").arg(&self.profile);
        command
    }

    fn shell(&self, script: &str) -> Command {
        let mut command = self.run_command();
        command.args(["--", "/bin/sh", "-c", script]);
        command
    }

    fn no_automatic_scratch(&self) {
        assert_eq!(
            fs::read_dir(self.root.join("automatic")).unwrap().count(),
            0,
            "CLI must remove all automatically allocated job directories"
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn code(output: &Output, expected: i32) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "stdout={:?}\nstderr={}",
        output.stdout,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn run_arguments_require_a_separator_command_and_unique_known_options() {
    let fixture = Fixture::new();
    for args in [
        vec!["run"],
        vec!["run", "--"],
        vec!["run", "/bin/echo", "ok"],
        vec!["run", "--profile"],
        vec!["run", "--cwd"],
        vec!["run", "--json", "--", "/bin/true"],
        vec![
            "run",
            "--profile",
            "default",
            "--profile",
            "python-code",
            "--",
            "/bin/true",
        ],
        vec!["run", "--cwd", "/tmp", "--cwd", "/tmp", "--", "/bin/true"],
        vec!["run", "--workspace", "", "--", "/bin/true"],
    ] {
        let output = fixture.command().args(&args).output().unwrap();
        code(&output, 2);
        assert!(output.stdout.is_empty(), "arguments={args:?}");
    }
    fixture.no_automatic_scratch();
}

#[test]
fn command_arguments_after_separator_and_non_utf8_bytes_are_unchanged() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let raw = OsString::from_vec(vec![b'a', 0xff, 0x80, b'z']);
    let output = fixture
        .shell("printf '%s\\n' \"$@\"")
        .arg("payload")
        .arg("--profile")
        .arg("--")
        .arg(&raw)
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"--profile\n--\na\xff\x80z\n");
    fixture.no_automatic_scratch();
}

#[test]
fn binary_streams_remain_separate_and_audit_never_enters_stdout() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .shell("printf '\\377\\000\\200\\177'; printf '\\000\\376\\201\\001' >&2")
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, [0xff, 0, 0x80, 0x7f]);
    assert!(
        output
            .stderr
            .windows(4)
            .any(|bytes| bytes == [0, 0xfe, 0x81, 1]),
        "binary stderr was changed: {:?}",
        output.stderr
    );
    if !probe.cgroup_writable {
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("DegradeUsed"),
            "explicit degradation must be visible on stderr: {:?}",
            output.stderr
        );
    }
    fixture.no_automatic_scratch();
}

#[test]
fn successful_and_nonzero_workload_exit_codes_are_preserved() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    for (program, expected) in [("/bin/true", 0), ("/bin/false", 1)] {
        let output = fixture
            .run_command()
            .args(["--", program])
            .output()
            .unwrap();
        code(&output, expected);
        assert!(output.stdout.is_empty());
    }
    fixture.no_automatic_scratch();
}

#[test]
fn missing_nonexecutable_and_bad_cwd_have_distinct_failure_codes() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let output = fixture
        .run_command()
        .args(["--", "/hypershell-no-such-program"])
        .output()
        .unwrap();
    code(&output, 127);
    let output = fixture
        .run_command()
        .arg("--")
        .arg(fixture.root.join("non-executable"))
        .output()
        .unwrap();
    code(&output, 126);
    let output = fixture
        .run_command()
        .arg("--cwd")
        .arg(fixture.root.join("missing-cwd"))
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    code(&output, 125);
    fixture.no_automatic_scratch();
}

#[test]
fn policy_timeout_is_enforced_and_automatic_storage_is_removed() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    fixture.write_profile(1048576, 80);
    let started = Instant::now();
    let output = fixture.shell("exec /bin/sleep 30").output().unwrap();
    code(&output, 124);
    assert!(started.elapsed() < Duration::from_secs(3));
    fixture.no_automatic_scratch();
}

#[test]
fn policy_output_limit_stops_flood_without_unbounded_retention() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    fixture.write_profile(32, 5000);
    let started = Instant::now();
    let output = fixture
        .shell("while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done")
        .output()
        .unwrap();
    code(&output, 125);
    assert_eq!(output.stdout, [b'x'; 32]);
    assert!(started.elapsed() < Duration::from_secs(3));
    fixture.no_automatic_scratch();
}

#[test]
fn automatic_scratch_and_private_tmp_are_unique_and_removed_after_exit() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let mut previous = None;
    for _ in 0..2 {
        let output = fixture.shell("printf '%s\\n%s\\n' \"$PWD\" \"$TMPDIR\"; printf data > output; printf temp > \"$TMPDIR/file\"").output().unwrap();
        code(&output, 0);
        let text = String::from_utf8(output.stdout).unwrap();
        let paths: Vec<_> = text.lines().map(PathBuf::from).collect();
        assert_eq!(paths.len(), 2);
        assert!(paths[0].starts_with(fixture.root.join("automatic")));
        assert_eq!(paths[1], paths[0].join("tmp"));
        assert!(!paths[0].exists() && !paths[1].exists());
        assert_ne!(previous.as_ref(), Some(&paths[0]));
        previous = Some(paths[0].clone());
    }
    fixture.no_automatic_scratch();
}

#[test]
fn existing_explicit_scratch_is_rejected_and_never_deleted() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let scratch = fixture.root.join("existing");
    fs::create_dir(&scratch).unwrap();
    fs::write(scratch.join("valuable"), b"preserve").unwrap();
    let output = fixture
        .run_command()
        .arg("--job-scratch")
        .arg(&scratch)
        .args(["--", "/bin/echo", "must-not-execute"])
        .output()
        .unwrap();
    code(&output, 126);
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(scratch.join("valuable")).unwrap(), b"preserve");
    fixture.no_automatic_scratch();
}

#[test]
fn project_overlay_cannot_broaden_policy_or_start_a_workload() {
    let fixture = Fixture::new();
    let overlay = fixture.root.join("project.toml");
    fs::write(&overlay, "schema=1\n[net]\nmode='host'\n").unwrap();
    let output = fixture
        .run_command()
        .arg("--project")
        .arg(&overlay)
        .args(["--", "/bin/echo", "must-not-execute"])
        .output()
        .unwrap();
    code(&output, 126);
    assert!(output.stdout.is_empty());
    // Placeholder certification warnings belong on the audit stream, including
    // when their interactive profile is refused before workload execution.
    let output = fixture
        .command()
        .args([
            "run",
            "--profile",
            "hermes",
            "--",
            "/bin/echo",
            "must-not-execute",
        ])
        .output()
        .unwrap();
    code(&output, 126);
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Uncertified placeholder"));
    fixture.no_automatic_scratch();
}

fn shipped_usr_has_nested_mount() -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .is_some_and(|mounts| {
            mounts.lines().any(|line| {
                line.split_whitespace()
                    .nth(4)
                    .is_some_and(|path| path.starts_with("/usr/"))
            })
        })
}

#[test]
fn default_profile_fails_closed_without_cgroup_and_runs_echo_with_delegation() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    for selection in [None, Some("default"), Some("python-code")] {
        let mut command = fixture.command();
        command.arg("run");
        if let Some(profile) = selection {
            command.args(["--profile", profile]);
        }
        let output = command.args(["--", "/bin/echo", "ok"]).output().unwrap();
        if probe.cgroup_writable && shipped_usr_has_nested_mount() {
            code(&output, 126);
            assert!(output.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("nested mount"),
                "stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
            eprintln!(
                "VERIFIED REFUSAL: shipped profile rejected before echo because /usr contains a nested mount"
            );
        } else if probe.cgroup_writable {
            code(&output, 0);
            assert_eq!(output.stdout, b"ok\n");
        } else {
            code(&output, 126);
            assert!(output.stdout.is_empty());
        }
    }
    if !probe.cgroup_writable {
        eprintln!("SKIP reason=default echo positive requires actual cgroup delegation; fail-closed path exercised");
    }
    fixture.no_automatic_scratch();
}

#[test]
fn default_python_profile_executes_python_in_real_delegation() {
    let Some(probe) = kernel() else { return };
    if !probe.cgroup_writable {
        eprintln!("SKIP reason=default Python positive requires actual cgroup delegation");
        return;
    }
    let fixture = Fixture::new();
    assert!(
        Path::new("/usr/bin/python3").is_file(),
        "delegated CLI test requires Python"
    );
    let output = fixture.command().args(["run", "--profile", "python-code", "--", "/usr/bin/python3", "-c", "import os,tempfile; p=tempfile.mkstemp()[1]; print('python-ok'); assert p.startswith(os.environ['TMPDIR'] + '/')"]).output().unwrap();
    if shipped_usr_has_nested_mount() {
        code(&output, 126);
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("nested mount"),
            "stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        eprintln!(
            "VERIFIED REFUSAL: shipped python-code profile rejected before Python because /usr contains a nested mount"
        );
        fixture.no_automatic_scratch();
        return;
    }
    code(&output, 0);
    assert_eq!(output.stdout, b"python-ok\n");
    fixture.no_automatic_scratch();
}

#[test]
fn explicit_profile_named_like_a_builtin_keeps_missing_paths_and_never_executes() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let source = fs::read_to_string(&fixture.profile).unwrap();
    let missing = fixture.root.with_extension("missing-system-library");
    let source = source.replace("readonly = [", &format!("readonly = [{missing:?}, "));
    let explicit = fixture.root.join("python-code.toml");
    fs::write(&explicit, &source).unwrap();
    let shown = fixture
        .command()
        .args(["profile", "show"])
        .arg(&explicit)
        .output()
        .unwrap();
    code(&shown, 0);
    assert_eq!(shown.stdout, source.as_bytes());
    let output = fixture
        .command()
        .args(["run", "--profile"])
        .arg(&explicit)
        .args(["--", "/bin/echo", "must-not-execute"])
        .output()
        .unwrap();
    code(&output, 126);
    assert!(output.stdout.is_empty());
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(
        diagnostic.contains("cannot pin namespace grant"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("missing-system-library"),
        "{diagnostic}"
    );
    fixture.no_automatic_scratch();
}

struct ManagedChild(Child);
impl Drop for ManagedChild {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            // Give Runtime a chance to reclaim its tree even if this test
            // assertion failed before sending its intended signal. The policy
            // also has a five-second deadline for this small, quiet payload.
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

fn cancellation(signal: i32) {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let scratch = fixture.root.join("signal-job");
    let mut command = fixture.run_command();
    command.arg("--job-scratch").arg(&scratch).args(["--", "/bin/sh", "-c", "trap '' INT TERM; /bin/sleep 30 & child=$!; printf '%s\\n%s\\n' \"$$\" \"$child\" > ready; wait"]);
    let mut child = ManagedChild(
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let cli_pid = child.0.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    let ready = loop {
        if let Ok(contents) = fs::read_to_string(scratch.join("ready")) {
            let pids: Vec<u32> = contents
                .lines()
                .filter_map(|line| line.parse().ok())
                .collect();
            if pids.len() == 2 {
                break pids;
            }
        }
        if child.0.try_wait().unwrap().is_some() {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            use std::io::Read;
            child
                .0
                .stdout
                .as_mut()
                .unwrap()
                .read_to_end(&mut stdout)
                .unwrap();
            child
                .0
                .stderr
                .as_mut()
                .unwrap()
                .read_to_end(&mut stderr)
                .unwrap();
            panic!(
                "CLI exited before workload readiness: stdout={stdout:?}, stderr={}",
                String::from_utf8_lossy(&stderr)
            );
        }
        assert!(
            Instant::now() < deadline,
            "signal workload did not become ready"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(unsafe { libc::kill(cli_pid as i32, signal) }, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "CLI did not finish cancellation");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(128 + signal));
    for pid in ready {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "CLI left workload PID {pid} behind"
        );
    }
    assert!(!scratch.exists(), "signal cancellation left scratch behind");
    if let Some(delegated) = probe.cgroup_delegated_path.as_deref() {
        let prefix = format!("hypershell.{cli_pid}.");
        assert!(
            !fs::read_dir(delegated).unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(&prefix)),
            "signal cancellation left owned cgroup behind"
        );
    }
    fixture.no_automatic_scratch();
}

#[test]
fn sigint_cancels_and_reaps_before_returning_130() {
    cancellation(libc::SIGINT);
}

#[test]
fn sigterm_cancels_and_reaps_before_returning_143() {
    cancellation(libc::SIGTERM);
}

fn pending_bytes(fd: i32) -> i32 {
    let mut count = 0_i32;
    assert_eq!(unsafe { libc::ioctl(fd, libc::FIONREAD, &mut count) }, 0);
    count
}

fn assert_no_job_cgroup(probe: &ProbeReport, cli_pid: u32) {
    if let Some(delegated) = probe.cgroup_delegated_path.as_deref() {
        let prefix = format!("hypershell.{cli_pid}.");
        assert!(
            !fs::read_dir(delegated).unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(&prefix)),
            "CLI left its owned cgroup behind"
        );
    }
}

fn interrupted_exit(child: &mut ManagedChild, signal: i32) {
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, signal) }, 0);
    let deadline = Instant::now() + test_timeout(2);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            // Both callers prove that no workload is running at this point.
            // Always reap the CLI before failing this regression assertion.
            child.0.kill().unwrap();
            child.0.wait().unwrap();
            panic!("CLI did not interrupt its blocked output within {:?}", test_timeout(2));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(128 + signal));
}

#[test]
fn signals_interrupt_stdout_replay_when_the_consumer_never_reads() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        fixture.write_profile(2 * 1024 * 1024, test_timeout(5).as_millis() as u64);
        let scratch = fixture.root.join("blocked-output-job");
        let mut command = fixture.run_command();
        // Exactly one MiB of ordinary bytes, below the policy budget. Runtime
        // finishes the workload before the CLI forwards them to this full pipe.
        command.arg("--job-scratch").arg(&scratch).args([
            "--", "/bin/sh", "-c",
            "i=0; while [ \"$i\" -lt 32768 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; i=$((i+1)); done",
        ]);
        let mut child = ManagedChild(
            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let cli_pid = child.0.id();
        let fd = child.0.stdout.as_ref().unwrap().as_raw_fd();
        let capacity = unsafe { libc::fcntl(fd, libc::F_GETPIPE_SZ) };
        assert!(capacity > 0 && capacity < 1024 * 1024);
        let deadline = Instant::now() + test_timeout(5);
        loop {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "CLI exited before filling its stdout pipe"
            );
            if pending_bytes(fd) == capacity && !scratch.exists() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "stdout replay did not fill the pipe after job cleanup"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_no_job_cgroup(probe, cli_pid);
        interrupted_exit(&mut child, signal);
        assert!(!scratch.exists());
        assert_no_job_cgroup(probe, cli_pid);
        fixture.no_automatic_scratch();
    }
}

#[test]
fn signals_interrupt_a_full_audit_pipe_before_exec_and_discard_prepared_resources() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        // Host networking contributes a residual-risk audit record even in a
        // delegated environment. This test makes no network requests.
        let source = fs::read_to_string(&fixture.profile).unwrap();
        fs::write(
            &fixture.profile,
            source.replace("mode = \"none\"", "mode = \"host\""),
        )
        .unwrap();
        let scratch = fixture.root.join("blocked-audit-job");
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let flags = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let filler = [b'p'; 4096];
        loop {
            let count =
                unsafe { libc::write(write.as_raw_fd(), filler.as_ptr().cast(), filler.len()) };
            if count < 0 {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EAGAIN)
                );
                break;
            }
            assert!(count > 0);
        }
        // Only this test-owned pipe is temporarily nonblocking while prefilled.
        // Restore it before it becomes inherited CLI stderr, and retain a dup
        // to verify that CLI cancellation does not change its shared OFD flags.
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, flags) },
            0
        );
        let mut command = fixture.run_command();
        command.arg("--job-scratch").arg(&scratch).args([
            "--",
            "/bin/sh",
            "-c",
            "printf executed > ready; printf must-not-execute; exec /bin/sleep 30",
        ]);
        let mut child = ManagedChild(
            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::from(write.try_clone().unwrap()))
                .spawn()
                .unwrap(),
        );
        drop(command);
        let cli_pid = child.0.id();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "CLI exited before preparing the audit-blocked job"
            );
            if scratch.join("tmp").is_dir() {
                // Wait through at least one cancellation poll period, proving
                // that the prepared job is held while audit output is blocked.
                std::thread::sleep(Duration::from_millis(75));
                break;
            }
            assert!(
                Instant::now() < deadline,
                "CLI never prepared private scratch"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !scratch.join("ready").exists(),
            "workload executed before the audit record was delivered"
        );
        assert_eq!(
            pending_bytes(child.0.stdout.as_ref().unwrap().as_raw_fd()),
            0
        );
        interrupted_exit(&mut child, signal);
        assert!(
            !scratch.exists(),
            "cancelled audit left prepared scratch behind"
        );
        assert_eq!(
            pending_bytes(child.0.stdout.as_ref().unwrap().as_raw_fd()),
            0
        );
        assert_eq!(
            unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETFL) },
            flags
        );
        assert_no_job_cgroup(probe, cli_pid);
        // Keep stderr unread until the CLI has exited, then close both ends.
        drop((read, write));
        fixture.no_automatic_scratch();
    }
}

#[test]
fn permanent_output_errors_fail_closed_and_release_job_resources() {
    let Some(probe) = kernel() else { return };
    for sink in ["audit", "stdout", "readonly"] {
        let fixture = Fixture::new();
        let source = fs::read_to_string(&fixture.profile).unwrap();
        // Guarantee an audit write in both ordinary and delegated executions.
        // The payload does not use networking.
        fs::write(
            &fixture.profile,
            source.replace("mode = \"none\"", "mode = \"host\""),
        )
        .unwrap();
        let scratch = fixture.root.join("failed-output-job");
        let mut command = fixture.run_command();
        command.arg("--job-scratch").arg(&scratch).args([
            "--",
            "/bin/sh",
            "-c",
            "printf executed > ready; printf payload-completed >&2; printf payload-output",
        ]);
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        match sink {
            "audit" => {
                command.stderr(
                    fs::OpenOptions::new()
                        .write(true)
                        .open("/dev/full")
                        .unwrap(),
                );
            }
            "stdout" => {
                command.stdout(
                    fs::OpenOptions::new()
                        .write(true)
                        .open("/dev/full")
                        .unwrap(),
                );
            }
            "readonly" => {
                // A rejected read-only inherited fd must never be reopened
                // with broader write authority, even by a privileged CLI.
                command.stdout(fs::File::open(fixture.root.join("non-executable")).unwrap());
            }
            _ => unreachable!(),
        }
        let mut child = ManagedChild(command.spawn().unwrap());
        let cli_pid = child.0.id();
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.0.kill().unwrap();
                child.0.wait().unwrap();
                panic!("permanent {sink} I/O error did not terminate the CLI");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(status.code(), Some(125), "failed sink: {sink}");
        use std::io::Read;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        if let Some(pipe) = child.0.stdout.as_mut() {
            pipe.read_to_end(&mut stdout).unwrap();
        }
        if let Some(pipe) = child.0.stderr.as_mut() {
            pipe.read_to_end(&mut stderr).unwrap();
        }
        assert!(stdout.is_empty());
        if sink == "stdout" {
            assert!(
                stderr
                    .windows(b"payload-completed".len())
                    .any(|bytes| bytes == b"payload-completed"),
                "the workload must have completed before its stdout replay failed"
            );
        } else {
            assert!(!stderr
                .windows(b"payload-completed".len())
                .any(|bytes| bytes == b"payload-completed"));
        }
        assert!(!scratch.join("ready").exists());
        assert!(!scratch.exists(), "{sink} failure left scratch behind");
        assert_eq!(
            fs::read(fixture.root.join("non-executable")).unwrap(),
            b"not executable"
        );
        assert_no_job_cgroup(probe, cli_pid);
        fixture.no_automatic_scratch();
    }
}
