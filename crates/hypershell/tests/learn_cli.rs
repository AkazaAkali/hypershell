#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Exercise the shipped collector and draft publication boundary, using real strace.

use std::{
    collections::BTreeSet,
    fs,
    os::unix::{
        fs::{symlink, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use serde_json::Value;

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/support/time.rs"
));

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-learn-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["home", "config", "temporary"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        Self { root }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("TMPDIR", self.root.join("temporary"));
        command
    }

    fn python(&self, name: &str, script: &str, timeout: u32) -> Command {
        let mut command = self.command();
        command
            .args(["learn", "--output"])
            .arg(self.root.join(name))
            .args(["--timeout", &timeout.to_string(), "--"])
            .args(["/usr/bin/python3", "-I", "-S", "-c", script]);
        command
    }

    fn validate(&self, selector: &Path) -> Value {
        let output = self
            .command()
            .args(["policy", "check"])
            .arg(selector)
            .arg("--json")
            .arg("--workspace")
            .arg(&self.root)
            .output()
            .unwrap();
        code(&output, 0);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn no_draft(&self, name: &str) {
        assert!(
            !self.root.join(name).exists(),
            "failed or interrupted learning must not publish a draft"
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn strace() -> bool {
    let present = Path::new("/usr/bin/strace").is_file();
    assert!(
        present || std::env::var_os("HYPERSHELL_REQUIRE_LEARN_TESTS").is_none(),
        "required learn integration tests need /usr/bin/strace"
    );
    if !present {
        eprintln!("SKIP reason=/usr/bin/strace unavailable for learn integration");
    }
    present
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

// Both JSON and the generated TOML use quoted strings for path observations.
// Decode the strings rather than asserting a particular Unicode escape spelling.
fn quoted_strings(text: &str) -> BTreeSet<String> {
    let bytes = text.as_bytes();
    let mut strings = BTreeSet::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'"' {
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        while index < bytes.len() {
            match bytes[index] {
                b'\\' => index += 2,
                b'"' => {
                    index += 1;
                    if let Ok(value) = serde_json::from_str::<String>(&text[start..index]) {
                        strings.insert(value);
                    }
                    break;
                }
                _ => index += 1,
            }
        }
    }
    strings
}

fn wait_for_file(child: &mut Child, path: &Path) {
    let deadline = Instant::now() + test_timeout(8);
    while !fs::read_to_string(path).is_ok_and(|value| {
        value.ends_with('\n')
            && value.split_whitespace().count() == 3
            && value
                .split_whitespace()
                .all(|pid| pid.parse::<u32>().is_ok_and(|pid| pid > 0))
    }) {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().unwrap();
            panic!(
                "collector did not publish complete tracee PIDs within {:?}: {status}",
                test_timeout(8)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn all_reaped(path: &Path) {
    let pids: Vec<u32> = fs::read_to_string(path)
        .unwrap()
        .split_whitespace()
        .map(|value| value.parse().unwrap())
        .collect();
    assert!(
        !pids.is_empty(),
        "tracee PID marker must contain actual PIDs"
    );
    let deadline = Instant::now() + test_timeout(5);
    loop {
        let remaining: Vec<_> = pids
            .iter()
            .filter(|pid| Path::new(&format!("/proc/{pid}")).exists())
            .collect();
        if remaining.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "unreaped tracees: {remaining:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn arguments_require_an_explicit_output_separator_command_and_bounded_unique_timeout() {
    let fixture = Fixture::new();
    for args in [
        vec!["learn"],
        vec!["learn", "--", "/bin/true"],
        vec!["learn", "--output", "draft.toml", "/bin/true"],
        vec!["learn", "--output", "draft.toml", "--"],
        vec![
            "learn",
            "--output",
            "draft.toml",
            "--timeout",
            "0",
            "--",
            "/bin/true",
        ],
        vec![
            "learn",
            "--output",
            "draft.toml",
            "--timeout",
            "301",
            "--",
            "/bin/true",
        ],
        vec![
            "learn",
            "--output",
            "draft.toml",
            "--timeout",
            "1.5",
            "--",
            "/bin/true",
        ],
        vec![
            "learn",
            "--output",
            "one",
            "--output",
            "two",
            "--",
            "/bin/true",
        ],
        vec![
            "learn",
            "--output",
            "draft.toml",
            "--unknown",
            "--",
            "/bin/true",
        ],
    ] {
        let result = fixture.command().args(args).output().unwrap();
        assert!(!result.status.success());
        fixture.no_draft("draft.toml");
    }
    let help = fixture.command().arg("--help").output().unwrap();
    code(&help, 0);
    assert!(String::from_utf8_lossy(&help.stdout).contains("learn"));
}

#[test]
fn an_existing_output_or_symlink_is_rejected_before_the_command_runs() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("existing.toml"), b"preserve").unwrap();
    symlink("existing.toml", fixture.root.join("link.toml")).unwrap();
    for name in ["existing.toml", "link.toml"] {
        let output = fixture
            .python(name, "open('should-not-run', 'w').write('unsafe')", 10)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!fixture.root.join("should-not-run").exists());
        assert_eq!(
            fs::read(fixture.root.join("existing.toml")).unwrap(),
            b"preserve"
        );
        assert!(fs::symlink_metadata(fixture.root.join("link.toml"))
            .unwrap()
            .file_type()
            .is_symlink());
    }
}

#[test]
fn real_file_observations_remain_comments_and_the_draft_retains_the_default_policy() {
    if !strace() {
        return;
    }
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("nested")).unwrap();
    let filename = "read,\"路径.txt";
    let read = fixture.root.join("nested").join(filename);
    fs::write(&read, b"measured input").unwrap();
    symlink(filename, fixture.root.join("nested/link")).unwrap();
    let output = fixture
        .python(
            "draft.toml",
            r#"import os, sys
os.chdir('nested')
d = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
f = os.open('link', os.O_RDONLY, dir_fd=d)
assert os.read(f, 100) == b'measured input'
os.close(f)
os.close(d)
with open('write,\"路径.txt', 'w') as f: f.write('measured output')
try: open('absent-path-should-not-be-granted', 'r')
except FileNotFoundError: pass
print('tracee-output')
"#,
            10,
        )
        .env("HYPERSHELL_LEARN_SENTINEL", "private-env-never-in-draft")
        .arg("private-argv-never-in-draft")
        .output()
        .unwrap();
    code(&output, 0);
    let path = fixture.root.join("draft.toml");
    let draft = fs::read_to_string(&path).unwrap();
    let upper = draft.to_ascii_uppercase();
    assert!(upper.contains("DRAFT") && upper.contains("WARNING"));
    assert!(upper.contains("UNCONFINED") && upper.contains("MANUAL"));
    assert!(String::from_utf8_lossy(&output.stderr)
        .to_ascii_uppercase()
        .contains("UNCONFINED"));
    assert!(!draft.contains("private-env-never-in-draft"));
    assert!(!draft.contains("private-argv-never-in-draft"));
    assert!(!draft.contains("absent-path-should-not-be-granted"));
    let observed = quoted_strings(&draft);
    for path in [read, fixture.root.join("nested/write,\"路径.txt")] {
        assert!(
            observed.contains(path.to_str().unwrap()),
            "missing resolved observation {path:?}: {draft}"
        );
    }
    let document: toml::Value = toml::from_str(&draft).unwrap();
    assert_eq!(document["version"].as_integer(), Some(1));
    assert_eq!(document["metadata"]["name"].as_str(), Some("learned-draft"));
    let baseline = include_str!("../../../profiles/python-code.toml");
    let baseline = if cfg!(target_arch = "aarch64") {
        baseline.replace(", \"/lib64\"", "")
    } else {
        baseline.to_owned()
    };
    let mut baseline_policy: toml::Value = toml::from_str(&baseline).unwrap();
    baseline_policy["metadata"]["name"] = toml::Value::String("learned-draft".into());
    assert_eq!(
        document, baseline_policy,
        "observations must not grant permissions"
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let baseline = fixture.validate(Path::new("python-code"));
    let generated = fixture.validate(&path);
    assert_eq!(baseline["schema_valid"], true);
    assert_eq!(generated["schema_valid"], true);
    assert_ne!(generated["document_hash"], baseline["document_hash"]);
    assert_eq!(
        fs::read_dir(fixture.root.join("config")).unwrap().count(),
        0
    );
    assert_eq!(
        fs::read_dir(fixture.root.join("temporary"))
            .unwrap()
            .count(),
        0
    );
    assert!(!fixture.root.join("hypershell.toml").exists());
}

#[test]
fn real_local_network_observations_do_not_enable_network_access() {
    if !strace() {
        return;
    }
    let fixture = Fixture::new();
    let output = fixture
        .python(
            "network.toml",
            r#"import socket
listener = socket.socket()
listener.bind(('127.0.0.1', 0))
listener.listen(1)
client = socket.socket()
client.connect(listener.getsockname())
peer, address = listener.accept()
peer.close()
client.close()
listener.close()
"#,
            10,
        )
        .output()
        .unwrap();
    code(&output, 0);
    let draft = fs::read_to_string(fixture.root.join("network.toml")).unwrap();
    assert!(
        draft.contains("connect") && draft.contains("bind"),
        "{draft}"
    );
    let report = fixture.validate(&fixture.root.join("network.toml"));
    assert_eq!(report["schema_valid"], true);
    let document: toml::Value = toml::from_str(&draft).unwrap();
    assert_eq!(
        document["isolation"]["network_view"].as_str(),
        Some("isolated")
    );
    assert_eq!(
        document["network"]["egress"]["default"].as_str(),
        Some("deny")
    );
    assert!(document["network"]["egress"]["allow"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn unsuccessful_or_missing_commands_do_not_publish_a_draft() {
    if !strace() {
        return;
    }
    let fixture = Fixture::new();
    let output = fixture
        .python("failed.toml", "raise SystemExit(42)", 10)
        .output()
        .unwrap();
    code(&output, 42);
    fixture.no_draft("failed.toml");
    let output = fixture
        .command()
        .args([
            "learn",
            "--output",
            "missing.toml",
            "--",
            "/no-such-hypershell-learn-executable",
        ])
        .output()
        .unwrap();
    code(&output, 127);
    fixture.no_draft("missing.toml");
    assert_eq!(
        fs::read_dir(fixture.root.join("temporary"))
            .unwrap()
            .count(),
        0
    );
}

const DETACHED: &str = r#"import os, sys, time
root = os.getpid()
child = os.fork()
if child == 0:
    os.setsid()
    grandchild = os.fork()
    if grandchild == 0:
        with open(sys.argv[1], 'w') as f: f.write(str(os.getpid()) + ' ' + str(os.getppid()) + ' ' + str(root) + '\n')
        while True: time.sleep(10)
    while True: time.sleep(10)
while True: time.sleep(10)
"#;

#[test]
fn timeout_kills_and_reaps_double_forked_tracees_that_leave_the_process_group() {
    if !strace() {
        return;
    }
    let fixture = Fixture::new();
    let marker = fixture.root.join("tracees");
    let started = Instant::now();
    // A one-second collection deadline could expire during Python/strace startup,
    // before any descendant existed. Reserve the readiness budget, then require
    // actual double-forked PIDs before checking timeout-driven cleanup.
    let mut child = fixture
        .python(
            "timeout.toml",
            DETACHED,
            test_timeout(8).as_secs() as u32 + 1,
        )
        .arg(&marker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_file(&mut child, &marker);
    let output = child.wait_with_output().unwrap();
    code(&output, 124);
    assert!(started.elapsed() < test_timeout(15));
    fixture.no_draft("timeout.toml");
    all_reaped(&marker);
}

#[test]
fn terminating_the_cli_cleans_up_detached_tracees_and_publishes_no_draft() {
    if !strace() {
        return;
    }
    let fixture = Fixture::new();
    let marker = fixture.root.join("tracees");
    let mut child = fixture
        .python(
            "interrupted.toml",
            DETACHED,
            test_timeout(30).as_secs() as u32,
        )
        .arg(&marker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_file(&mut child, &marker);
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    let output = child.wait_with_output().unwrap();
    code(&output, 143);
    fixture.no_draft("interrupted.toml");
    all_reaped(&marker);
}

#[test]
fn abrupt_cli_death_kills_the_tracer_and_double_forked_tracees() {
    if !strace() {
        return;
    }
    let fixture = Fixture::new();
    let marker = fixture.root.join("tracees");
    let mut child = fixture
        .python("abrupt.toml", DETACHED, test_timeout(30).as_secs() as u32)
        .arg(&marker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_file(&mut child, &marker);
    let tracer =
        fs::read_to_string(format!("/proc/{}/task/{}/children", child.id(), child.id())).unwrap();
    assert_eq!(tracer.split_whitespace().count(), 1);
    let tracees = fs::read_to_string(&marker).unwrap();
    fs::write(&marker, format!("{tracees} {tracer}")).unwrap();
    assert_eq!(
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGKILL) },
        0
    );
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.signal(), Some(libc::SIGKILL));
    all_reaped(&marker);
    // Fatal signals cannot run Python's unlink/finally handlers. A reserved
    // empty file is acceptable; an incomplete usable profile is not.
    let draft = fixture.root.join("abrupt.toml");
    if draft.exists() {
        assert!(fs::read(draft).unwrap().is_empty());
    }
}

#[test]
fn stdout_and_stderr_floods_are_bounded_and_never_publish_a_draft() {
    if !strace() {
        return;
    }
    let fixture = Fixture::new();
    for descriptor in [1, 2] {
        let output = fixture
            .python(
                "flood.toml",
                &format!("import os\nwhile True: os.write({descriptor}, b'x' * 65536)"),
                10,
            )
            .output()
            .unwrap();
        code(&output, 125);
        fixture.no_draft("flood.toml");
        assert!(
            output.stdout.len() + output.stderr.len() < 1_100_000,
            "collector must bound retained tracee output"
        );
    }
}
