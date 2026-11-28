#![cfg(target_os = "linux")]

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::Value;

const PROFILE: &str = include_str!("../../../profiles/python-code.toml");

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(args)
        .output()
        .expect("launch Hypershell CLI")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("invalid JSON: {error}: {output:?}");
    })
}

struct Fixture {
    root: PathBuf,
    policy: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-check-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("workspace")).unwrap();
        fs::create_dir(root.join("tmp")).unwrap();
        let policy = root.join("policy.toml");
        fs::write(&policy, PROFILE).unwrap();
        Self { root, policy }
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("TMPDIR", self.root.join("tmp"));
        command
    }

    fn check(&self, selector: Option<&str>) -> Output {
        let mut command = self.cli();
        command.args(["check", "--json", "--workspace"]);
        command.arg(self.root.join("workspace"));
        if let Some(selector) = selector {
            command.args(["--profile", selector]);
        }
        command.output().unwrap()
    }

    fn scratch_empty(&self) {
        // The CLI's default audit file lives under TMPDIR; it is test-owned
        // residue, not runtime scratch.
        for entry in fs::read_dir(self.root.join("tmp")).unwrap() {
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

#[test]
fn check_without_workspace_defaults_to_the_current_directory() {
    let fixture = Fixture::new();
    // No --workspace: the binding resolves to the current directory instead
    // of failing with a missing ${WORKSPACE} context.
    let mut command = fixture.cli();
    command
        .current_dir(fixture.root.join("workspace"))
        .args(["check", "--json"]);
    let result = command.output().unwrap();
    let report = json(&result);
    assert_eq!(report["scope"], "policy_check");
    fixture.scratch_empty();
}

#[test]
fn check_prepares_or_refuses_without_claiming_installation_or_execution() {
    let fixture = Fixture::new();
    let mut previous_document = None;
    for selection in [None, Some("python-code")] {
        let result = fixture.check(selection);
        let report = json(&result);
        assert_eq!(report["scope"], "policy_check");
        assert_eq!(report["backend"], "linux.process");
        assert_eq!(report["schema_valid"], true);
        assert_eq!(report["enforcement_installed"], false);
        assert_eq!(report["workload_executed"], false);
        assert_eq!(report["registration"], "unregistered");
        assert!(report["generation"].is_null());
        let document_hash = report["document_hash"].as_str().unwrap();
        assert_eq!(document_hash.len(), 64);
        if let Some(previous) = &previous_document {
            assert_eq!(document_hash, previous);
        }
        previous_document = Some(document_hash.to_owned());

        match result.status.code() {
            Some(0) => {
                assert_eq!(report["execution_policy_compiled"], true);
                assert!(report["execution_enforcement"].is_object());
                assert_eq!(report["policy_hash"].as_str().unwrap().len(), 64);
                assert!(report["preparation_error"].is_null());
            }
            Some(125 | 126) => {
                assert_eq!(report["execution_policy_compiled"], false);
                assert!(report["execution_enforcement"].is_null());
                assert!(report["policy_hash"].is_null());
                assert!(report["preparation_error"].is_string());
            }
            status => panic!("unexpected status {status:?}: {report}"),
        }
        assert!(report["probe"]["controls"].is_object());
        let stderr = String::from_utf8_lossy(&result.stderr);
        let pointer = stderr
            .lines()
            .find_map(|line| line.strip_prefix("hypershell: audit: "))
            .expect("audit pointer line");
        let events: Vec<Value> = fs::read_to_string(pointer)
            .expect("default audit file exists")
            .lines()
            .map(|line| serde_json::from_str(line).expect("check audit is JSONL"))
            .collect();
        for name in ["ProbeResult", "PolicyApplied"] {
            assert!(
                events.iter().any(|event| event["event"] == name),
                "{events:?}"
            );
        }
        assert!(events.iter().all(|event| !matches!(
            event["event"].as_str(),
            Some("SandboxStarted" | "SandboxExited")
        )));
        fixture.scratch_empty();
    }
}

#[test]
fn reasons_and_empty_hash_are_observable_when_no_backend_meets_guest_kernel_boundary() {
    let fixture = Fixture::new();
    let source = fs::read_to_string(&fixture.policy).unwrap().replace(
        "minimum_boundary = \"process\"",
        "minimum_boundary = \"guest_kernel\"",
    );
    fs::write(&fixture.policy, source).unwrap();
    let result = fixture.check(fixture.policy.to_str());
    let report = json(&result);
    assert_eq!(result.status.code(), Some(126), "{report}");
    assert!(report["policy_hash"].is_null());
    assert!(report["preparation_error"]
        .as_str()
        .unwrap()
        .contains("GuestKernel"));
    fixture.scratch_empty();
}

#[test]
fn schema_and_missing_binding_errors_precede_runtime_preparation() {
    let fixture = Fixture::new();
    // WORKSPACE now defaults to the current directory, so the missing-binding
    // leg uses an AGENT_STATE reference without --agent-state.
    let source = fs::read_to_string(&fixture.policy)
        .unwrap()
        .replace("${WORKSPACE}", "${AGENT_STATE}");
    fs::write(&fixture.policy, source).unwrap();
    let result = fixture.check(fixture.policy.to_str());
    assert_eq!(result.status.code(), Some(126), "{result:?}");
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("AGENT_STATE"));
    fs::write(&fixture.policy, PROFILE).unwrap();
    for source in [
        PROFILE.replace("version = 1", "version = 2"),
        format!("{PROFILE}\n[network]\ningress_default = 'deny'\n"),
        PROFILE.replace("[identity]\n", "[identity]\nno_new_privileges = true\n"),
        format!("extends = 'python-code'\n{PROFILE}"),
        String::from("not valid TOML ["),
    ] {
        fs::write(&fixture.policy, source).unwrap();
        let result = fixture.check(fixture.policy.to_str());
        assert_eq!(result.status.code(), Some(126), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("profile rejected"));
    }
    fixture.scratch_empty();
}

#[test]
fn missing_explicit_policy_is_an_infrastructure_failure() {
    let fixture = Fixture::new();
    fs::remove_file(&fixture.policy).unwrap();
    let result = fixture.check(fixture.policy.to_str());
    assert_eq!(result.status.code(), Some(125));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("diagnostic probe or output failed"));
}

#[test]
fn check_does_not_load_unselected_cwd_policy() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("hypershell.toml"), "invalid TOML [").unwrap();
    fs::write(fixture.root.join("python-code"), "invalid TOML [").unwrap();
    let builtin = fixture.check(Some("python-code"));
    assert_eq!(json(&builtin)["schema_valid"], true);
    fs::write(fixture.root.join("unknown-agent"), PROFILE).unwrap();
    let not_registered = fixture.check(Some("unknown-agent"));
    assert_eq!(not_registered.status.code(), Some(126));
    assert!(not_registered.stdout.is_empty());
    assert!(String::from_utf8_lossy(&not_registered.stderr).contains("unknown profile"));
    fixture.scratch_empty();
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
    let fixture = Fixture::new();
    let result = Command::new("/bin/sh")
        .args([
            "-c",
            "exec \"$1\" check --workspace \"$2\" --json > /dev/full",
            "check-output-failure",
            env!("CARGO_BIN_EXE_hypershell"),
        ])
        .arg(fixture.root.join("workspace"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(125), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("diagnostic probe or output failed"));

    let usage = Command::new("/bin/sh")
        .args([
            "-c",
            "exec \"$1\" check --unknown 2> /dev/full",
            "check-usage-output-failure",
            env!("CARGO_BIN_EXE_hypershell"),
        ])
        .output()
        .unwrap();
    assert_eq!(usage.status.code(), Some(125));
    assert!(usage.stdout.is_empty());
}

#[test]
fn help_works_for_every_subcommand_shape() {
    // A trailing --help routes to the owning subcommand's help; without a
    // subcommand it stays global.
    for (args, usage) in [
        ("check --help", "Usage: hypershell check"),
        ("check -h", "Usage: hypershell check"),
        ("profile list --help", "Usage: hypershell profile"),
        ("profile show name --help", "Usage: hypershell profile"),
        ("profile init name --help", "Usage: hypershell profile"),
        ("policy check name --help", "Usage: hypershell policy"),
        ("backend capabilities --help", "Usage: hypershell backend"),
        ("run --profile x --help", "Usage: hypershell run"),
        ("serve --help", "Usage: hypershell serve"),
        ("help", "Usage: hypershell COMMAND"),
        ("--help", "Usage: hypershell COMMAND"),
    ] {
        let output = run(&args.split(' ').collect::<Vec<_>>());
        assert_eq!(output.status.code(), Some(0), "args: {args}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains(usage), "args: {args}");
        // --policy was removed in favor of --profile: the help text must
        // never point users at a flag that is now a usage error.
        assert!(!text.contains("--policy"), "args: {args}");
    }

    // `--` starts the payload: a later --help belongs to the workload, not the CLI.
    let payload = run(&["--version", "--", "--help"]);
    assert_eq!(payload.status.code(), Some(2), "{payload:?}");
}
