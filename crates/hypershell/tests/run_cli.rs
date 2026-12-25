#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Exercise the shipped CLI, including its process-level cancellation boundary.

use std::{
    ffi::OsString,
    fs,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStringExt, fs::PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use hypershell_backend_linux::capabilities::{self, ProbeReport};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/support/time.rs"
));

const POLICY: &str = include_str!("../../../profiles/python-code.toml");

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE.get_or_init(|| {
        let probe = capabilities::probe().expect("probe CLI test kernel");
        let ordinary = unsafe { libc::geteuid() } != 0;
        let usable = ordinary && probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok
            && probe.namespaces.pid && probe.namespaces.network && probe.namespaces.ipc
            && probe.namespaces.uts && probe.cgroup_writable;
        assert!(
            (std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none()
                && std::env::var_os("HYPERSHELL_REQUIRE_RUN_CGROUP").is_none()) || usable,
            "required ordinary-user Linux execution is unavailable: uid_is_ordinary={ordinary}, {probe:?}"
        );
        if usable {
            Some(probe)
        } else {
            eprintln!("SKIP reason=ordinary-user namespace/seccomp/delegation unavailable: {probe:?}");
            None
        }
    }).as_ref()
}

struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    policy: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-run-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        let workspace = root.join("workspace");
        for path in [&workspace, &root.join("home"), &root.join("config")] {
            fs::create_dir(path).unwrap();
        }
        let policy = root.join("run.toml");
        let nonexec = root.join("non-executable");
        let source = POLICY.replace("read_only = [", &format!("read_only = [{nonexec:?}, "));
        fs::write(&policy, source).unwrap();
        fs::write(&nonexec, b"not executable").unwrap();
        fs::set_permissions(&nonexec, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            root,
            workspace,
            policy,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"));
        command
    }

    fn run_command(&self) -> Command {
        let mut command = self.command();
        command
            .arg("run")
            .arg("--profile")
            .arg(&self.policy)
            .arg("--workspace")
            .arg(&self.workspace);
        command
    }

    fn shell(&self, script: &str) -> Command {
        let mut command = self.run_command();
        command.args(["--", "/bin/sh", "-c", script]);
        command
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
        // `run /bin/echo ok` is now valid: the payload starts at the first
        // non-option token.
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
}

#[test]
fn agent_profile_grants_both_agent_root_and_the_launch_directory() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    // The agent shape: a read_write grant on a literal service tree plus
    // the runtime ${WORKSPACE} (the launch directory), script_launch
    // enabled, wrapper resolution via PATH. The payload proves both
    // grants: it reads a file from the agent tree and writes into the
    // workspace.
    let agent_root = fixture.root.join("agent-home");
    fs::create_dir_all(agent_root.join("bin")).unwrap();
    fs::write(agent_root.join("bin/key"), b"agent-key\n").unwrap();
    let source = fs::read_to_string(&fixture.policy)
        .unwrap()
        .replace(
            "process_model = \"fresh\"",
            "process_model = \"fresh\"\nscript_launch = \"interpret\"",
        )
        .replace(
            "read_write = [\"${WORKSPACE}\", \"${SANDBOX_TMP}\"]",
            "read_write = [\"PLACEHOLDER_AGENT\", \"${WORKSPACE}\", \"${SANDBOX_TMP}\"]",
        );
    fs::write(
        &fixture.policy,
        source.replace("PLACEHOLDER_AGENT", agent_root.to_str().unwrap()),
    )
    .unwrap();
    fs::write(
        &agent_root.join("bin/run.sh"),
        b"#!/bin/sh\ncat \"$1\" > marker.txt\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(
        agent_root.join("bin/run.sh"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let output = fixture
        .run_command()
        .args([
            "--",
            &agent_root.join("bin/run.sh").to_string_lossy(),
            &agent_root.join("bin/key").to_string_lossy(),
        ])
        .output()
        .unwrap();
    code(&output, 0);
    assert!(fixture.workspace.join("marker.txt").exists());
    assert_eq!(
        fs::read_to_string(fixture.workspace.join("marker.txt")).unwrap(),
        "agent-key\n"
    );
}

#[test]
fn policy_interpret_launches_scripts_through_their_interpreter() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    // [execution] script_launch = "interpret" opts in: a #! script as argv[0]
    // launches through its fd-verified shebang interpreter with the script as
    // an argument, matching a caller-written "/bin/sh SCRIPT".
    let source = fs::read_to_string(&fixture.policy).unwrap().replace(
        "process_model = \"fresh\"",
        "process_model = \"fresh\"\nscript_launch = \"interpret\"",
    );
    fs::write(&fixture.policy, source).unwrap();
    let script = fixture.workspace.join("task.sh");
    fs::write(&script, b"#!/bin/sh\necho \"interpreted $1 $2\"\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let output = fixture
        .run_command()
        .args(["--", "./task.sh", "alpha", "beta"])
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"interpreted alpha beta\n");
    // The default stays fail-closed: the same script without the opt-in is
    // still refused at the ScriptPath stage.
    let source = fs::read_to_string(&fixture.policy)
        .unwrap()
        .replace("script_launch = \"interpret\"\n", "");
    fs::write(&fixture.policy, source).unwrap();
    let output = fixture
        .run_command()
        .args(["--", "./task.sh", "alpha"])
        .output()
        .unwrap();
    code(&output, 126);
    assert!(String::from_utf8_lossy(&output.stderr).contains("ScriptPath"));
}

#[test]
fn command_arguments_after_separator_and_non_utf8_bytes_are_unchanged() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let raw = OsString::from_vec(vec![b'a', 0xff, 0x80, b'z']);
    let output = fixture
        .shell("printf '%s\\n' \"$@\"")
        .arg("payload")
        .arg("--policy")
        .arg("--")
        .arg(&raw)
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"--policy\n--\na\xff\x80z\n");
}

#[test]
fn binary_streams_remain_separate_and_audit_never_enters_stdout() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let audit = fixture.root.join("job.jsonl");
    let output = fixture
        .run_command()
        .arg("--audit-log")
        .arg(&audit)
        .args([
            "--",
            "/bin/sh",
            "-c",
            "printf '\\377\\000\\200\\177'; printf '\\000\\376\\201\\001' >&2",
        ])
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, [0xff, 0, 0x80, 0x7f]);
    assert_eq!(output.stderr, [0, 0xfe, 0x81, 1]);
    let text = fs::read_to_string(audit).unwrap();
    assert!(
        text.contains("SandboxStarted") && text.contains("SandboxExited"),
        "{text}"
    );
}

#[test]
fn successful_and_nonzero_workload_exit_codes_are_preserved() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let successful = fixture
        .run_command()
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    code(&successful, 0);
    assert!(successful.stdout.is_empty());

    let failed = fixture.shell("exit 7").output().unwrap();
    code(&failed, 7);
    assert!(failed.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line == "hypershell: child process exited with code 7"),
        "{stderr}"
    );
}

#[test]
fn exec_rules_reject_before_sandbox_and_preserve_diagnostics() {
    let fixture = Fixture::new();
    let mut source: toml::Table = fs::read_to_string(&fixture.policy)
        .unwrap()
        .parse()
        .unwrap();
    let exec_rules: toml::Table = r#"
default = "deny"
allowlist = [
    ['/usr/bin/python3', '-S', '-c', 'import sys; print(sys.argv[1])', 'one argument'],
    ['/usr/bin/python3', '-S', '-c', "import sys; print(open(sys.argv[1]).read(), end='')", '*'],
]
denylist = [['/bin/sh', '*']]
"#
    .parse()
    .unwrap();
    source.insert("exec_rules".into(), exec_rules.into());
    fs::write(&fixture.policy, toml::to_string(&source).unwrap()).unwrap();
    let audit = fixture.root.join("permission.jsonl");
    let denied = fixture
        .shell("printf unexpected > marker")
        .output()
        .unwrap();
    code(&denied, 126);
    assert!(String::from_utf8_lossy(&denied.stderr).contains("exec_rules.denylist[0]"));
    assert!(!fixture.workspace.join("marker").exists());

    let denied = fixture
        .run_command()
        .arg("--audit-log")
        .arg(&audit)
        .args([
            "--",
            "/usr/bin/python3",
            "-S",
            "-c",
            "import sys; print(sys.argv[1])",
            "one",
            "argument",
            "permission-test-secret",
        ])
        .output()
        .unwrap();
    code(&denied, 126);
    let records = fs::read_to_string(audit).unwrap();
    assert!(records.contains("exec_rules.default"), "{records}");
    assert!(!records.contains("SandboxStarted"), "{records}");
    assert!(!records.contains("permission-test-secret"), "{records}");

    let probe = fixture
        .command()
        .args(["check", "--probe-only", "--json"])
        .output()
        .unwrap();
    code(&probe, 0);
    let report: serde_json::Value = serde_json::from_slice(&probe.stdout).unwrap();
    let details = &report["probe"]["details"];
    if !["namespace_ok", "nnp_ok", "seccomp_ok", "cgroup_writable"]
        .iter()
        .all(|key| details[*key] == true)
    {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_RUN_CGROUP").is_none()
                && std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_ENFORCEMENT").is_none(),
            "native CLI prerequisites unavailable: {details}"
        );
        eprintln!("SKIP positive command permission and diagnostic cases: {details}");
        return;
    }
    let allowed = fixture
        .run_command()
        .args([
            "--",
            "/usr/bin/python3",
            "-S",
            "-c",
            "import sys; print(sys.argv[1])",
            "one argument",
        ])
        .output()
        .unwrap();
    code(&allowed, 0);
    assert_eq!(allowed.stdout, b"one argument\n");

    // Both reads match the same allowlist rule; filesystem grants still differ.
    let inside = fixture.workspace.join("readable.txt");
    let outside = fixture.root.join("private.txt");
    let contents = b"command-rule filesystem fixture\n";
    for path in [&inside, &outside] {
        fs::write(path, contents).unwrap();
        assert_eq!(fs::read(path).unwrap(), contents);
    }
    let read = |path: &Path| {
        fixture
            .run_command()
            .args([
                "--",
                "/usr/bin/python3",
                "-S",
                "-c",
                "import sys; print(open(sys.argv[1]).read(), end='')",
            ])
            .arg(path)
            .output()
            .unwrap()
    };
    let readable = read(&inside);
    code(&readable, 0);
    assert_eq!(readable.stdout, contents);
    let forbidden = read(&outside);
    code(&forbidden, 1);
    assert!(forbidden.stdout.is_empty(), "{forbidden:?}");
    let stderr = String::from_utf8_lossy(&forbidden.stderr);
    assert!(
        stderr.contains("PermissionError") || stderr.contains("FileNotFoundError"),
        "{stderr}"
    );

    let policy = fixture.policy.to_str().unwrap();
    for args in [
        ["check", "--profile", policy, "--json"],
        ["policy", "explain", policy, "--json"],
    ] {
        let output = fixture
            .command()
            .args(args)
            .arg("--workspace")
            .arg(&fixture.workspace)
            .output()
            .unwrap();
        code(&output, 0);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(report["policy_hash"].is_string(), "{report}");
        assert_eq!(report["enforcement_installed"], false, "{report}");
    }
}

#[test]
fn missing_and_nonexecutable_commands_have_distinct_failure_codes() {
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
}

#[test]
fn job_timeout_is_enforced() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let started = Instant::now();
    let output = fixture
        .run_command()
        .args(["--timeout-ms", "80", "--", "/bin/sleep", "30"])
        .output()
        .unwrap();
    code(&output, 124);
    assert!(started.elapsed() < test_timeout(5));
}

#[test]
fn run_stdin_flag_pipes_the_own_stdin_into_the_payload() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    use std::io::Write;
    use std::process::Stdio;
    let mut command = fixture.run_command();
    command.args(["--stdin", "--", "/bin/cat"]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"piped-payload")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"piped-payload");
}

#[test]
fn run_without_stdin_flag_leaves_the_payload_stdin_closed() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    use std::io::Write;
    use std::process::Stdio;
    let mut command = fixture.run_command();
    command.args(["--", "/bin/cat"]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"never-delivered")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"");
}

#[test]
fn run_without_workspace_defaults_to_the_current_directory() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    // No --workspace: the trusted workspace binds to the current directory
    // with identical validation, and the payload's working directory is that
    // same binding.
    let mut command = fixture.command();
    command
        .current_dir(&fixture.workspace)
        .arg("run")
        .arg("--profile")
        .arg(&fixture.policy)
        .args([
            "--",
            "/bin/sh",
            "-c",
            "echo written > marker.txt && cat marker.txt",
        ]);
    let output = command.output().unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"written\n");
    assert!(fixture.workspace.join("marker.txt").is_file());
}

#[test]
fn declared_stream_limit_truncates_output_and_reclaims() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let source = fs::read_to_string(&fixture.policy).unwrap();
    let source = source.replace("stdout_max = \"1MiB\"", "stdout_max = \"1B\"");
    fs::write(&fixture.policy, source).unwrap();
    let audit = fixture.root.join("job.jsonl");
    let output = fixture
        .run_command()
        .arg("--audit-log")
        .arg(&audit)
        .args(["--", "/bin/sh", "-c", "printf deferred"])
        .output()
        .unwrap();
    code(&output, 125);
    assert_eq!(output.stdout, b"d");
    // The event must report the enforced stream ceiling, not the job-level
    // max_output_bytes aggregate (16 MiB by default).
    let events = fs::read_to_string(audit).expect("explicit audit file exists");
    let limit = events
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|value| value["event"] == "ResourceLimit")
        .expect("ResourceLimit audit event");
    assert_eq!(limit["resource"], "output");
    assert_eq!(limit["limit"], 1);
    assert_eq!(limit["observed"], 1);
}

#[test]
fn job_output_limit_stops_flood_without_unbounded_retention() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let started = Instant::now();
    let output = fixture
        .run_command()
        .args([
            "--max-output-bytes",
            "32",
            "--",
            "/bin/sh",
            "-c",
            "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done",
        ])
        .output()
        .unwrap();
    code(&output, 125);
    assert_eq!(output.stdout, [b'x'; 32]);
    assert!(started.elapsed() < test_timeout(5));
}

#[test]
fn sandbox_tmp_is_unique_and_removed_and_workspace_output_keeps_host_owner() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let mut previous = None;
    for _ in 0..2 {
        let output = fixture.shell("printf '%s\\n%s\\n' \"$PWD\" \"$TMPDIR\"; printf data > output; printf temp > \"$TMPDIR/file\"")
            .output().unwrap();
        code(&output, 0);
        let text = String::from_utf8(output.stdout).unwrap();
        let paths: Vec<_> = text.lines().map(PathBuf::from).collect();
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0], fixture.workspace);
        assert!(paths[1].is_absolute() && !paths[1].exists(), "{paths:?}");
        assert_ne!(previous.as_ref(), Some(&paths[1]));
        previous = Some(paths[1].clone());
        assert_eq!(fs::read(fixture.workspace.join("output")).unwrap(), b"data");
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(fixture.workspace.join("output"))
                .unwrap()
                .uid(),
            unsafe { libc::geteuid() }
        );
    }
}

#[test]
fn old_scratch_and_overlay_options_fail_before_execution() {
    let fixture = Fixture::new();
    let valuable = fixture.root.join("valuable");
    fs::write(&valuable, b"preserve").unwrap();
    for flag in ["--job-scratch", "--project"] {
        let output = fixture
            .run_command()
            .arg(flag)
            .arg(&valuable)
            .args(["--", "/bin/sh", "-c", "printf ran > marker"])
            .output()
            .unwrap();
        code(&output, 2);
        assert!(!fixture.workspace.join("marker").exists());
        assert_eq!(fs::read(&valuable).unwrap(), b"preserve");
    }
}

#[test]
fn builtins_fail_closed_on_unusable_default_binding_and_unavailable_host() {
    let fixture = Fixture::new();
    // The workspace defaults to the current directory; a default the policy
    // cannot accept (a read-only grant conflict on /usr) still fails closed
    // before any payload runs.
    let rejected = fixture
        .command()
        .current_dir("/usr")
        .args(["run", "--", "/bin/true"])
        .output()
        .unwrap();
    code(&rejected, 126);
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("profile rejected"), "{stderr}");
    // The directory came from the current-directory default, so the
    // rejection must say so and name the override.
    assert!(
        stderr.contains("--workspace defaulted to the current directory"),
        "{stderr}"
    );

    // An explicitly passed workspace must not earn the default hint.
    let explicit = fixture
        .command()
        .arg("run")
        .arg("--profile")
        .arg("python-code")
        .arg("--workspace")
        .arg("/usr")
        .arg("--")
        .arg("/bin/true")
        .output()
        .unwrap();
    code(&explicit, 126);
    let stderr = String::from_utf8_lossy(&explicit.stderr);
    assert!(stderr.contains("profile rejected"), "{stderr}");
    assert!(!stderr.contains("defaulted"), "{stderr}");

    for selection in [None, Some("default"), Some("python-code")] {
        let mut command = fixture.command();
        command
            .arg("run")
            .arg("--workspace")
            .arg(&fixture.workspace);
        if let Some(name) = selection {
            command.args(["--profile", name]);
        }
        let output = command
            .args([
                "--",
                "/bin/sh",
                "-c",
                "test -c /dev/null && : > /dev/null && printf ok && printf ran > marker",
            ])
            .output()
            .unwrap();
        if kernel().is_some() {
            code(&output, 0);
            assert_eq!(output.stdout, b"ok");
            fs::remove_file(fixture.workspace.join("marker")).unwrap();
        } else {
            code(&output, 126);
            assert!(output.stdout.is_empty());
            assert!(!fixture.workspace.join("marker").exists());
        }
    }
}

#[test]
fn default_profile_blocks_deleting_a_host_file_outside_the_workspace() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let inside = fixture.workspace.join("disposable.txt");
    let outside = fixture.root.join("disposable.txt");
    fs::write(&inside, b"workspace fixture").unwrap();
    fs::write(&outside, b"host fixture").unwrap();
    let host_control = fixture.root.join("host-control.txt");
    fs::write(&host_control, b"host fixture").unwrap();
    assert!(
        Command::new("/bin/rm")
            .arg(&host_control)
            .status()
            .unwrap()
            .success()
    );

    let output = fixture
        .command()
        .args(["run", "--workspace"])
        .arg(&fixture.workspace)
        .args([
            "--",
            "/bin/sh",
            "-c",
            r#"rm -- "$1" || exit 1
error=$(LC_ALL=C rm -- "$2" 2>&1) && exit 1
case "$error" in
    *"Permission denied"*|*"Operation not permitted"*|*"No such file or directory"*) exit 0 ;;
    *) printf '%s\n' "$error" >&2; exit 1 ;;
esac"#,
            "sh",
        ])
        .arg(&inside)
        .arg(&outside)
        .output()
        .unwrap();
    code(&output, 0);
    assert!(!inside.exists());
    assert_eq!(fs::read(&outside).unwrap(), b"host fixture");
}

#[test]
fn profile_init_keeps_bound_environment_paths_literal_at_runtime() {
    let fixture = Fixture::new();
    let script = r#"printf "%s %s" "$JOB_DIR" "$ENCODED""#;
    let template = POLICY
        .replace("${WORKSPACE}", fixture.workspace.to_str().unwrap())
        .replace(
            "[identity.environment]",
            r#"[identity.environment]
JOB_DIR = '${WORKSPACE}:${AGENT_ROOT}'
ENCODED = "\u0024{WORKSPACE}:\u0024${AGENT_ROOT}""#,
        )
        .replace(
            "default = \"allow\"\nallowlist = []",
            &format!(
                r#"default = "deny"
allowlist = [["/bin/sh", "-c", '{script}', "sh", "\u0024{{WORKSPACE}}"]]"#
            ),
        );
    let workspace = r#"/tmp/a"b'c\dir${AGENT_ROOT}"#;
    let agent = "/tmp/agent-${WORKSPACE}";
    let args = ["--workspace", workspace, "--agent-root", agent];
    code(&init_env_profile(&fixture, &template, &args), 0);
    let check = fixture
        .command()
        .args(["policy", "check", "envtest", "--json"])
        .output()
        .unwrap();
    code(&check, 0);
    let report: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(report["missing_bindings"], serde_json::json!([]));

    let Some(_) = kernel() else { return };
    let run = |arg: &str| {
        fixture
            .command()
            .args(["run", "--profile", "envtest", "--"])
            .args(["/bin/sh", "-c", script, "sh", arg])
            .output()
            .unwrap()
    };
    // The encoded argument in the allowlist must remain literal.
    let denied = run(workspace);
    code(&denied, 126);
    assert!(String::from_utf8_lossy(&denied.stderr).contains("exec_rules.default"));
    let output = run("${WORKSPACE}");
    code(&output, 0);
    let expected = format!("{workspace}:{agent} {workspace}:${{AGENT_ROOT}}");
    assert_eq!(output.stdout, expected.as_bytes());
}

#[test]
fn profile_init_rejects_a_dollar_before_a_deferred_variable() {
    let fixture = Fixture::new();
    let template = POLICY.replace(
        "[identity.environment]",
        "[identity.environment]\nJOB_DIR = \"${AGENT_ROOT}${WORKSPACE}\"",
    );
    let output = init_env_profile(&fixture, &template, &["--agent-root", "/tmp/root$"]);
    code(&output, 126);
    assert!(String::from_utf8_lossy(&output.stderr).contains("${WORKSPACE}"));
    assert!(!fixture
        .root
        .join("config/hypershell/profiles/envtest.toml")
        .exists());
}

fn init_env_profile(fixture: &Fixture, template: &str, args: &[&str]) -> Output {
    fs::write(&fixture.policy, template).unwrap();
    fixture
        .command()
        .args(["profile", "init", "envtest", "--from"])
        .arg(&fixture.policy)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn builtin_python_profile_executes_python_on_a_delegated_host() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    assert!(
        Path::new("/usr/bin/python3").is_file(),
        "native delegated CLI test needs Python"
    );
    let output = fixture.command().args(["run", "--profile", "python-code", "--workspace"])
        .arg(&fixture.workspace)
        .args(["--", "/usr/bin/python3", "-c",
            "import os,tempfile; p=tempfile.mkstemp()[1]; print('python-ok'); assert p.startswith(os.environ['TMPDIR'] + '/')"])
        .output().unwrap();
    code(&output, 0);
    assert_eq!(output.stdout, b"python-ok\n");
}

#[test]
fn both_presets_run_python_and_code_execution_blocks_memfd() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let base = fs::read_to_string(&fixture.policy).unwrap();
    for (preset, expected) in [
        ("agent-default", b"allowed\n".as_slice()),
        ("code-execution", b"denied\n".as_slice()),
    ] {
        let source = base.replace(
            "preset = \"code-execution\"",
            &format!("preset = {preset:?}"),
        );
        fs::write(&fixture.policy, source).unwrap();
        let result = fixture
            .run_command()
            .args([
                "--",
                "/usr/bin/python3",
                "-c",
                "import errno, os
try:
    os.close(os.memfd_create('hypershell-fixture', os.MFD_CLOEXEC))
    print('allowed')
except OSError as error:
    assert error.errno == errno.EPERM, error
    print('denied')",
            ])
            .output()
            .unwrap();
        code(&result, 0);
        assert_eq!(result.stdout, expected, "{preset}");
    }
}

#[test]
fn explicitly_selected_file_named_like_builtin_is_not_shadowed() {
    let fixture = Fixture::new();
    let source = fs::read_to_string(&fixture.policy).unwrap();
    let missing = fixture.root.join("missing-system-library");
    let source = source.replace("read_only = [", &format!("read_only = [{missing:?}, "));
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
        .arg("--workspace")
        .arg(&fixture.workspace)
        .args(["--", "/bin/echo", "must-not-execute"])
        .output()
        .unwrap();
    assert!(
        matches!(output.status.code(), Some(125 | 126)),
        "{output:?}"
    );
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing-system-library"));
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
            panic!(
                "CLI did not interrupt its blocked output within {:?}",
                test_timeout(2)
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(128 + signal));
}

fn job_cgroup(probe: &ProbeReport, cli_pid: u32) -> Option<PathBuf> {
    let delegated = probe.cgroup_delegated_path.as_deref()?;
    let prefix = format!("hypershell.{cli_pid}.");
    fs::read_dir(delegated)
        .unwrap()
        .flatten()
        .find(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| entry.path())
}

fn kernel_identity(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields = stat.rsplit_once(") ")?.1;
    fields.split_whitespace().nth(19).map(str::to_owned)
}

fn owned_processes(probe: &ProbeReport, cli_pid: u32) -> (PathBuf, Vec<(u32, String)>) {
    let cgroup = job_cgroup(probe, cli_pid).expect("runtime's delegated Linux cgroup");
    let identities: Vec<_> = fs::read_to_string(cgroup.join("cgroup.procs"))
        .unwrap()
        .lines()
        .filter_map(|line| {
            let pid = line.parse().ok()?;
            Some((pid, kernel_identity(pid)?))
        })
        .collect();
    assert!(
        !identities.is_empty(),
        "kernel must report the live Job members"
    );
    (cgroup, identities)
}

fn assert_reaped(cgroup: &Path, identities: Vec<(u32, String)>) {
    assert!(!cgroup.exists(), "finished Job left its cgroup");
    for (pid, identity) in identities {
        assert_ne!(
            kernel_identity(pid).as_deref(),
            Some(identity.as_str()),
            "Job member {pid} was not reaped"
        );
    }
}

fn wait_ready(child: &mut ManagedChild, path: &Path) {
    let deadline = Instant::now() + test_timeout(5);
    while !path.exists() {
        if let Some(status) = child.0.try_wait().unwrap() {
            use std::io::Read;
            let mut stderr = Vec::new();
            if let Some(pipe) = &mut child.0.stderr {
                pipe.read_to_end(&mut stderr).unwrap();
            }
            panic!(
                "run ended before payload readiness: {status}: {}",
                String::from_utf8_lossy(&stderr)
            );
        }
        assert!(Instant::now() < deadline, "payload not ready");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn signals_cancel_and_reap_an_owned_job() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        let mut child = ManagedChild(fixture.shell(
            "trap '' INT TERM; /bin/sleep 30 & printf ready > ready; wait; printf escaped > escaped"
        ).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap());
        let cli_pid = child.0.id();
        wait_ready(&mut child, &fixture.workspace.join("ready"));
        let (cgroup, identities) = owned_processes(probe, cli_pid);
        interrupted_exit(&mut child, signal);
        assert!(!fixture.workspace.join("escaped").exists());
        assert_reaped(&cgroup, identities);
    }
}

#[test]
fn kill_process_from_one_thread_stops_the_whole_process_and_reaps_descendants() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let source = fs::read_to_string(&fixture.policy)
        .unwrap()
        .replace("action = \"errno\"", "action = \"kill_process\"");
    fs::write(&fixture.policy, source).unwrap();
    let script = "import ctypes, pathlib, subprocess, sys, threading, time
subprocess.Popen(['/bin/sleep', '30'])
libc = ctypes.CDLL(None)
pathlib.Path('ready').touch()
while not pathlib.Path('trigger').exists():
    time.sleep(0.005)
thread = threading.Thread(target=lambda: libc.syscall(int(sys.argv[1]), 0, 0, 0))
thread.start()
thread.join()
pathlib.Path('survived').touch()";
    let mut child = ManagedChild(
        fixture
            .run_command()
            .args([
                "--deny-syscall",
                "getcpu",
                "--timeout-ms",
                "6000",
                "--",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-c",
                script,
            ])
            .arg(libc::SYS_getcpu.to_string())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let cli_pid = child.0.id();
    wait_ready(&mut child, &fixture.workspace.join("ready"));
    let (cgroup, identities) = owned_processes(probe, cli_pid);
    assert!(
        identities.len() >= 2,
        "payload and its descendant must be alive"
    );
    fs::write(fixture.workspace.join("trigger"), []).unwrap();
    let deadline = Instant::now() + test_timeout(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "Job did not stop after the thread denial"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(status.code(), Some(128 + libc::SIGSYS));
    assert!(!fixture.workspace.join("survived").exists());
    assert_reaped(&cgroup, identities);
}
#[test]
fn signals_interrupt_stdout_replay_when_the_consumer_never_reads() {
    let Some(probe) = kernel() else { return };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let fixture = Fixture::new();
        let mut command = fixture.run_command();
        // Exactly one MiB of ordinary bytes, below the policy budget. Runtime
        // finishes the workload before the CLI forwards them to this full pipe.
        command.args(["--max-output-bytes", "2097152",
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
            if pending_bytes(fd) == capacity && job_cgroup(probe, cli_pid).is_none() {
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
        assert_no_job_cgroup(probe, cli_pid);
    }
}

#[test]
fn restrictions_add_grants_and_keep_nested_profile_readonly_paths() {
    let fixture = Fixture::new();
    let output = fixture
        .command()
        .args(["run", "--expand", "{}", "--", "/bin/true"])
        .output()
        .unwrap();
    code(&output, 2);
    let Some(_) = kernel() else {
        return;
    };
    let extra = fixture.root.join("extra");
    fs::create_dir_all(extra.join(".git")).unwrap();
    // The profile keeps extra/.git read-only; the job then adds extra writable.
    let source = fs::read_to_string(&fixture.policy).unwrap().replacen(
        "read_only = [",
        &format!("read_only = [{:?}, ", extra.join(".git")),
        1,
    );
    fs::write(&fixture.policy, source).unwrap();
    let script = format!(
        "echo ok > {0}/out && ! echo x > {0}/.git/head 2>/dev/null",
        extra.display()
    );

    // Without the addition the write outside the profile grants fails.
    let output = fixture
        .run_command()
        .args(["--", "/bin/sh", "-c", &script])
        .output()
        .unwrap();
    assert_ne!(output.status.code(), Some(0));
    assert!(!extra.join("out").exists());

    let restrictions = serde_json::json!({
        "filesystem": {"add_read_write": [extra.display().to_string()]}
    })
    .to_string();
    let output = fixture
        .run_command()
        .args(["--restrictions", &restrictions])
        .args(["--", "/bin/sh", "-c", &script])
        .output()
        .unwrap();
    code(&output, 0);
    assert_eq!(fs::read(extra.join("out")).unwrap(), b"ok\n");
    assert!(!extra.join(".git/head").exists());
}

#[test]
fn malformed_resource_limits_never_start_a_command() {
    let marker = std::env::temp_dir().join(format!("hypershell-limit-{}", std::process::id()));
    for flag in ["--max-memory-bytes", "--max-processes", "--max-cpu-percent"] {
        for invalid in [
            vec![],
            vec!["0"],
            vec!["-1"],
            vec!["bad"],
            vec!["1", flag, "1"],
        ] {
            let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
                .args(["run", flag])
                .args(invalid)
                .args(["--", "/usr/bin/touch"])
                .arg(&marker)
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(2));
            assert!(!marker.exists());
        }
    }
}
