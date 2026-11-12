#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

#[cfg(target_arch = "x86_64")]
const PROFILE: &str = "schema = 1\n\
                       name = 'check-test'\n\
                       abi_required = 1\n\
                       supervisor_required = false\n\
                       [fs]\n\
                       backend = 'plain'\n\
                       readonly = ['/usr/bin', '/usr/lib64']\n\
                       tmp = 'host'\n\
                       [net]\n\
                       mode = 'none'\n\
                       [degrade]\n\
                       allow = []\n";
#[cfg(not(target_arch = "x86_64"))]
const PROFILE: &str = "schema = 1\n\
                       name = 'check-test'\n\
                       abi_required = 1\n\
                       supervisor_required = false\n\
                       [fs]\n\
                       backend = 'plain'\n\
                       readonly = ['/usr/bin', '/usr/lib']\n\
                       tmp = 'host'\n\
                       [net]\n\
                       mode = 'none'\n\
                       [degrade]\n\
                       allow = []\n";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(args)
        .output()
        .expect("launch Hypershell CLI")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "expected JSON stdout ({error}): stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_no_degradation_audit(output: &Output) {
    let events: Vec<Value> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(|line| serde_json::from_str(line).expect("diagnostic audit is JSONL"))
        .collect();
    for name in ["ProbeResult", "PolicyApplied"] {
        assert_eq!(
            events.iter().filter(|event| event["event"] == name).count(),
            1
        );
    }
    assert!(events.iter().all(|event| !matches!(
        event["event"].as_str(),
        Some("DegradeUsed" | "SandboxStarted" | "SandboxExited")
    )));
}

struct ProfileFile {
    directory: PathBuf,
    path: PathBuf,
}

impl ProfileFile {
    fn new(contents: &str) -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "hypershell-check-cli-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).expect("create isolated test profile directory");
        let path = directory.join("capability.toml");
        std::fs::write(&path, contents).expect("write capability profile");
        Self { directory, path }
    }

    fn run(&self, json: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command.arg("check").arg("--profile").arg(&self.path);
        if json {
            command.arg("--json");
        }
        command.output().expect("check explicit capability profile")
    }
}

impl Drop for ProfileFile {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).expect("remove isolated test profile directory");
    }
}

#[test]
fn check_compiles_builtin_snapshot_then_assesses_capabilities() {
    for args in [
        vec!["check", "--json"],
        vec!["check", "--profile", "python-code", "--json"],
        vec!["check", "--json", "--profile", "python-code"],
    ] {
        let result = run(&args);
        let report = json(&result);
        assert_eq!(report["profile"], "python-code");
        assert_eq!(report["scope"], "policy_check");
        assert_eq!(report["enforcement_installed"], false);
        assert_eq!(report["workload_executed"], false);
        assert_eq!(report["policy_compiled"], true);
        assert!(report["snapshot"].is_object());
        assert!(report["snapshot"]["generation"]
            .as_u64()
            .is_some_and(|value| value >= 1));
        assert_eq!(report["requirements"]["abi_required"], 3);
        assert_eq!(report["requirements"]["net_mode"], "none");
        assert_eq!(report["requirements"]["supervisor_required"], false);
        assert_eq!(report["requirements"]["degrade_allow"], json!([]));
        assert!(report["probe"].is_object());
        let assessment = &report["assessment"];
        for key in [
            "required_compensations",
            "residual_risks",
            "blockers",
            "degradations",
            "audit_events",
        ] {
            assert!(assessment[key].is_array(), "missing assessment array {key}");
        }
        match assessment["status"].as_str().expect("assessment status") {
            "Ready" | "Degraded" => {
                assert_eq!(result.status.code(), Some(0));
                assert_eq!(report["execution_policy_compiled"], true);
                assert!(report["execution_enforcement"].is_object());
                assert!(report["execution_enforcement"]["enforced_abi"]
                    .as_u64()
                    .is_some_and(|abi| (1..=3).contains(&abi)));
                assert!(report["preparation_error"].is_null());
            }
            "FailClosed" => {
                assert!(matches!(result.status.code(), Some(125 | 126)));
                assert_eq!(report["execution_policy_compiled"], false);
            }
            status => panic!("unknown assessment status: {status}"),
        }
    }

    let result = run(&["check"]);
    let text = String::from_utf8(result.stdout).expect("text output is UTF-8");
    for field in [
        "profile: python-code",
        "Policy compiled; execution enforcement is not installed.",
        "execution_policy_compiled:",
        "enforcement_installed: false",
        "workload_executed: false",
        "execution_enforcement:",
        "snapshot:",
        "requirements:",
        "status:",
        "required_compensations:",
        "residual_risks:",
        "blockers:",
        "degradations:",
    ] {
        assert!(text.contains(field), "missing text field {field}");
    }
}

#[test]
fn check_without_delegation_fails_closed_and_names_cgroup() {
    let result = run(&["check", "--profile", "python-code", "--json"]);
    let report = json(&result);
    if report["probe"]["cgroup_writable"] == true {
        eprintln!("SKIP: cgroup refusal path needs a real environment without delegation");
        return;
    }
    assert_eq!(result.status.code(), Some(126));
    assert_eq!(report["assessment"]["status"], "FailClosed");
    assert!(report["assessment"]["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|blocker| blocker["stage"].as_str().unwrap().contains("cgroup")));
    assert!(report["assessment"]["degradations"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_no_degradation_audit(&result);

    let result = run(&["check", "--profile", "python-code"]);
    assert_eq!(result.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&result.stdout).contains("cgroup"));
}

#[test]
fn explicit_no_cgroup_degradation_emits_jsonl_audit_when_used() {
    let profile = ProfileFile::new(&PROFILE.replace("allow = []", "allow = ['no_cgroup']"));
    let result = profile.run(true);
    let report = json(&result);
    let assessment = &report["assessment"];

    // This is a real probe, not a synthetic product backdoor. Kernels missing
    // mandatory capabilities must still fail closed even with no_cgroup.
    if !assessment["blockers"].as_array().unwrap().is_empty() {
        assert_eq!(result.status.code(), Some(126));
        assert_eq!(assessment["status"], "FailClosed");
        assert_no_degradation_audit(&result);
        eprintln!(
            "SKIP: Degraded success needs working mandatory namespace/NNP/seccomp capabilities"
        );
        return;
    }

    assert_eq!(result.status.code(), Some(0));
    assert_eq!(report["execution_policy_compiled"], true);
    assert_eq!(report["enforcement_installed"], false);
    assert_eq!(report["workload_executed"], false);
    assert!(report["execution_enforcement"].is_object());
    assert!(report["preparation_error"].is_null());
    if report["probe"]["cgroup_writable"] == true {
        assert_eq!(assessment["status"], "Ready");
        assert_no_degradation_audit(&result);
        assert!(assessment["audit_events"].as_array().unwrap().is_empty());
        eprintln!("SKIP: no_cgroup audit path needs an environment without delegation");
        return;
    }

    assert_eq!(assessment["status"], "Degraded");
    assert_eq!(assessment["degradations"], json!(["no_cgroup"]));
    let stderr = String::from_utf8(result.stderr).expect("audit output is UTF-8");
    let events: Vec<Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr is structured JSONL audit"))
        .filter(|event: &Value| event["event"] == "DegradeUsed")
        .collect();
    assert_eq!(events.len(), 1, "one JSONL event per applied degradation");
    let event = &events[0];
    assert_eq!(event["event"], "DegradeUsed");
    assert_eq!(event["degradation"], "no_cgroup");
    assert_eq!(event["profile"], "check-test");
    assert_eq!(event["scope"], "policy_check");
    assert!(event["reason"]
        .as_str()
        .is_some_and(|reason| !reason.is_empty()));
    assert_eq!(assessment["audit_events"].as_array().unwrap().len(), 1);
}

fn supports_mandatory_kernel(report: &Value) -> bool {
    ["namespace_ok", "nnp_ok", "seccomp_ok"]
        .iter()
        .all(|field| report["probe"][field] == true)
}

fn no_cgroup_profile() -> String {
    PROFILE.replace("allow = []", "allow = ['no_cgroup']")
}

fn scratch_profile() -> String {
    no_cgroup_profile()
        .replace("backend = 'plain'", "backend = 'scratch'")
        .replace("tmp = 'host'", "tmp = 'private'")
        .replace(
            "tmp = 'private'",
            "writable = ['{job_scratch}']\ntmp = 'private'",
        )
}

#[test]
fn check_rejects_logically_valid_but_unimplemented_execution_contracts() {
    let baseline = ProfileFile::new(&no_cgroup_profile()).run(true);
    if !supports_mandatory_kernel(&json(&baseline)) {
        eprintln!("SKIP: execution preparation requires working Landlock/NNP/seccomp");
        return;
    }
    assert_eq!(baseline.status.code(), Some(0));
    for (contents, message) in [
        (
            format!("{}\n[unix]\nmode = 'host'\n", no_cgroup_profile()),
            "unix host",
        ),
        (
            no_cgroup_profile().replace("backend = 'plain'", "backend = 'workspace'"),
            "workspace",
        ),
        (
            no_cgroup_profile().replace("tmp = 'host'", "tmp = 'private'"),
            "private tmp",
        ),
    ] {
        let profile = ProfileFile::new(&contents);
        let result = profile.run(true);
        let report = json(&result);
        assert_eq!(result.status.code(), Some(126), "{contents}");
        assert_eq!(report["policy_compiled"], true);
        assert_eq!(report["execution_policy_compiled"], false);
        assert_eq!(report["enforcement_installed"], false);
        assert_eq!(report["workload_executed"], false);
        assert_eq!(report["assessment"]["status"], "FailClosed");
        assert!(report["assessment"]["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|blocker| blocker["stage"] == "execution_prepare"
                && blocker["error"].as_str().unwrap().contains(message)));
        assert_eq!(report["preparation_error"]["exit_code"], 126);
        assert_no_degradation_audit(&result);
    }
}

#[test]
fn check_prepares_an_interactive_profile_without_using_the_callers_terminal() {
    let profile = ProfileFile::new(&format!(
        "{}\n[process]\ninteractive = true\n",
        no_cgroup_profile()
    ));
    let result = profile.run(true);
    let report = json(&result);
    assert_eq!(report["policy_compiled"], true);
    assert_eq!(report["enforcement_installed"], false);
    assert_eq!(report["workload_executed"], false);
    if supports_mandatory_kernel(&report) {
        assert_eq!(result.status.code(), Some(0), "{report}");
        assert_eq!(report["execution_policy_compiled"], true);
        assert!(report["preparation_error"].is_null());
    } else {
        assert_eq!(result.status.code(), Some(126));
        eprintln!("SKIP: interactive preparation needs working Landlock/NNP/seccomp");
    }
}

#[test]
fn check_prepares_scratch_without_executing_and_discards_owned_resources() {
    let profile = ProfileFile::new(&scratch_profile());
    let scratch = profile.directory.join("diagnostic-job");
    let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .arg("check")
        .arg("--profile")
        .arg(&profile.path)
        .arg("--job-scratch")
        .arg(&scratch)
        .arg("--json")
        .output()
        .unwrap();
    let report = json(&result);
    assert!(!scratch.exists(), "check must discard its scratch resource");
    assert_eq!(report["enforcement_installed"], false);
    assert_eq!(report["workload_executed"], false);
    assert_eq!(report["snapshot"]["enforcement"], "pending");
    if !supports_mandatory_kernel(&report) {
        assert_eq!(result.status.code(), Some(126));
        eprintln!("SKIP: real preparation needs working Landlock/NNP/seccomp");
        return;
    }
    assert_eq!(result.status.code(), Some(0), "{report}");
    assert_eq!(report["execution_policy_compiled"], true);
    assert!(report["preparation_error"].is_null());
}

#[test]
fn check_refuses_existing_scratch_and_preserves_foreign_files() {
    let profile = ProfileFile::new(&scratch_profile());
    let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .arg("check")
        .arg("--profile")
        .arg(&profile.path)
        .arg("--job-scratch")
        .arg(&profile.directory)
        .arg("--json")
        .output()
        .unwrap();
    let report = json(&result);
    assert_eq!(
        std::fs::read_to_string(&profile.path).unwrap(),
        scratch_profile()
    );
    assert_eq!(result.status.code(), Some(126), "{report}");
    assert_eq!(report["assessment"]["status"], "FailClosed");
    assert_eq!(report["execution_policy_compiled"], false);
    if supports_mandatory_kernel(&report) {
        assert!(report["preparation_error"]["error"]
            .as_str()
            .is_some_and(|error| error.contains("exclusively create scratch root")));
    }
}

#[test]
fn check_reports_preparation_io_failure_as_structured_infrastructure_failure() {
    let profile = ProfileFile::new(&scratch_profile());
    let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .arg("check")
        .arg("--profile")
        .arg(&profile.path)
        .arg("--job-scratch")
        .arg(profile.directory.join("missing-parent/job"))
        .arg("--json")
        .output()
        .unwrap();
    let report = json(&result);
    if !supports_mandatory_kernel(&report) {
        assert_eq!(result.status.code(), Some(126));
        eprintln!("SKIP: prepare I/O path needs working Landlock/NNP/seccomp");
        return;
    }
    assert_eq!(result.status.code(), Some(125), "{report}");
    assert_eq!(report["preparation_error"]["stage"], "execution_prepare");
    assert_eq!(report["preparation_error"]["exit_code"], 125);
    assert_eq!(report["assessment"]["status"], "FailClosed");
    assert_eq!(report["execution_policy_compiled"], false);
    assert!(report["execution_enforcement"].is_null());
    assert_no_degradation_audit(&result);
}

#[test]
fn profiles_reject_unsupported_or_invalid_policy_fields() {
    for contents in [
        PROFILE.replace("schema = 1", "schema = 2"),
        PROFILE.replace("schema = 1", "schema = 0"),
        PROFILE.replace("abi_required = 1", "abi_required = 0"),
        PROFILE.replace("name = 'check-test'", "name = ''"),
        PROFILE.replace("allow = []", "allow = ['no_landlock']"),
        PROFILE.replace("mode = 'none'", "mode = 'offline'"),
        format!("extends = './project.toml'\n{PROFILE}"),
        format!("generation = 1\n{PROFILE}"),
        PROFILE.replace("backend = 'plain'", "backend = 'unimplemented'"),
        format!("{PROFILE}\nunknown = true\n"),
        PROFILE.replace("mode = 'none'", "mode = 'none'\nports = [443]"),
        "schema = 1\nname = 'incomplete'\n[process]\nno_new_privs = false\n".to_owned(),
        "not valid TOML [".to_owned(),
    ] {
        let profile = ProfileFile::new(&contents);
        let result = profile.run(true);
        assert_eq!(result.status.code(), Some(126), "profile: {contents}");
        assert!(result.stdout.is_empty(), "profile: {contents}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("profile rejected"));
    }
}

#[test]
fn missing_profile_is_refused_instead_of_using_builtin_requirements() {
    let profile = ProfileFile::new(PROFILE);
    std::fs::remove_file(&profile.path).unwrap();
    let result = profile.run(true);
    assert_eq!(result.status.code(), Some(125));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("diagnostic probe or output failed"));
}

#[test]
fn project_overlay_is_discovered_and_cannot_impersonate_builtin_profiles() {
    let directory = ProfileFile::new(PROFILE);
    std::fs::write(
        directory.directory.join("hypershell.toml"),
        "not valid TOML [",
    )
    .unwrap();
    std::fs::write(directory.directory.join("python-code"), "not valid TOML [").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(["check", "--json"])
        .current_dir(&directory.directory)
        .output()
        .expect("invalid discovered project overlay must be refused");
    assert_eq!(result.status.code(), Some(126));
    assert!(result.stdout.is_empty());
    std::fs::remove_file(directory.directory.join("hypershell.toml")).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(["check", "--json"])
        .current_dir(&directory.directory)
        .output()
        .expect("same-named cwd file cannot impersonate builtin");
    assert_eq!(json(&result)["profile"], "python-code");

    std::fs::write(directory.directory.join("unknown-agent"), PROFILE).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(["check", "--profile", "unknown-agent", "--json"])
        .current_dir(&directory.directory)
        .output()
        .expect("unknown builtin must not read a same-named local file");
    assert_eq!(result.status.code(), Some(126));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unknown profile"));

    let result = Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(["check", "--profile", "./unknown-agent", "--json"])
        .current_dir(&directory.directory)
        .output()
        .expect("explicit local capability profile path remains available");
    assert_eq!(json(&result)["profile"], "check-test");
}

#[test]
fn invalid_check_arguments_return_usage_errors() {
    for args in [
        vec!["check", "--profile"],
        vec!["check", "--profile", ""],
        vec!["check", "--profile", "--json"],
        vec![
            "check",
            "--profile",
            "python-code",
            "--profile",
            "python-code",
        ],
        vec!["check", "--profile", "python-code", "--probe-only"],
        vec!["check", "--probe-only", "--profile", "python-code"],
        vec!["check", "--json", "--json"],
        vec!["check", "--profile=python-code"],
        vec!["check", "python-code"],
    ] {
        let result = run(&args);
        assert_eq!(result.status.code(), Some(2), "arguments: {args:?}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("usage:"));
    }
}

#[test]
fn check_output_failures_override_readiness_exit_codes() {
    let profile = ProfileFile::new(PROFILE);
    let result = Command::new("/bin/sh")
        .args([
            "-c",
            "exec \"$1\" check --profile \"$2\" --json > /dev/full",
            "check-output-failure-test",
            env!("CARGO_BIN_EXE_hypershell"),
        ])
        .arg(&profile.path)
        .output()
        .expect("launch CLI with failing stdout");
    assert_eq!(result.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&result.stderr).contains("diagnostic probe or output failed"));

    let usage = Command::new("/bin/sh")
        .args([
            "-c",
            "exec \"$1\" check --unknown 2> /dev/full",
            "check-usage-output-failure-test",
            env!("CARGO_BIN_EXE_hypershell"),
        ])
        .output()
        .expect("launch CLI with failing usage diagnostic sink");
    assert_eq!(usage.status.code(), Some(125));
    assert!(usage.stdout.is_empty());
}

#[test]
fn failed_degradation_audit_is_an_infrastructure_failure() {
    let profile = ProfileFile::new(&PROFILE.replace("allow = []", "allow = ['no_cgroup']"));
    let observation = profile.run(true);
    if json(&observation)["assessment"]["status"] != "Degraded" {
        eprintln!("SKIP: audit sink failure needs an applied real no_cgroup degradation");
        return;
    }
    let result = Command::new("/bin/sh")
        .args([
            "-c",
            "exec \"$1\" check --profile \"$2\" --json 2> /dev/full",
            "check-audit-failure-test",
            env!("CARGO_BIN_EXE_hypershell"),
        ])
        .arg(&profile.path)
        .output()
        .expect("launch CLI with failing audit sink");
    assert_eq!(result.status.code(), Some(125));
    assert!(
        result.stdout.is_empty(),
        "audit must be written before reporting success"
    );
}
