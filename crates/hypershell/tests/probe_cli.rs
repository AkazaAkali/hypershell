#![cfg(target_os = "linux")]

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(args)
        .output()
        .expect("launch Hypershell CLI")
}

#[test]
fn json_probe_reports_capabilities_without_requiring_them() {
    for args in [
        ["check", "--probe-only", "--json"],
        ["check", "--json", "--probe-only"],
    ] {
        let result = run(&args);
        assert_eq!(
            result.status.code(),
            Some(0),
            "diagnostics must succeed even when capabilities are unavailable: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let report: serde_json::Value =
            serde_json::from_slice(&result.stdout).expect("stdout is one JSON document");
        let object = report.as_object().expect("probe report is an object");
        for key in [
            "abi",
            "landlock_ok",
            "nnp_ok",
            "seccomp_ok",
            "listener_ok",
            "listener_errno",
            "cgroup_writable",
            "cgroup_delegated_path",
            "wsl2",
            "ptrace_scope",
            "issues",
        ] {
            assert!(object.contains_key(key), "missing report field {key}");
        }
        for key in [
            "landlock_ok",
            "nnp_ok",
            "seccomp_ok",
            "listener_ok",
            "cgroup_writable",
            "wsl2",
        ] {
            assert!(report[key].is_boolean(), "{key} must be a boolean");
        }
        for key in ["abi", "ptrace_scope"] {
            assert!(
                report[key].is_null() || report[key].as_u64().is_some(),
                "{key} must be an integer or null"
            );
        }
        assert!(report["listener_errno"].is_null() || report["listener_errno"].as_i64().is_some());
        assert!(
            report["cgroup_delegated_path"].is_null()
                || report["cgroup_delegated_path"].is_string()
        );
        for issue in report["issues"].as_array().expect("issues is an array") {
            assert!(issue["stage"].is_string());
            assert!(issue["error"].is_string());
        }
    }
}

#[test]
fn text_probe_lists_fields_and_explains_exit_code_semantics() {
    let result = run(&["check", "--probe-only"]);
    assert_eq!(result.status.code(), Some(0));
    let text = String::from_utf8(result.stdout).expect("text output is UTF-8");
    for field in [
        "abi:",
        "landlock_ok:",
        "nnp_ok:",
        "seccomp_ok:",
        "listener_ok:",
        "listener_errno:",
        "cgroup_writable:",
        "cgroup_delegated_path:",
        "wsl2:",
        "ptrace_scope:",
        "issues:",
    ] {
        assert!(text.contains(field), "missing text field {field}");
    }
    assert!(text.contains("policy feasibility has not been evaluated"));
}

#[test]
fn invalid_or_ambiguous_arguments_are_usage_errors() {
    for args in [
        vec![],
        vec!["check", "--probe-only", "--unknown"],
        vec!["check", "--probe-only", "--probe-only"],
        vec!["check", "--probe-only", "--json", "--json"],
        vec!["check", "--probe-only", "payload"],
        vec!["check", "--probe-only", "--"],
        vec!["check", "--probe-only", "--json=true"],
        vec!["--version", "extra"],
        vec!["--help", "extra"],
        vec!["run", "--probe-only"],
    ] {
        let result = run(&args);
        assert_eq!(result.status.code(), Some(2), "arguments: {args:?}");
        assert!(result.stdout.is_empty(), "arguments: {args:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("usage:"),
            "arguments: {args:?}"
        );
    }
}

#[test]
fn version_and_help_remain_available_without_probing() {
    for flag in ["--version", "-V"] {
        let result = run(&[flag]);
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8(result.stdout).unwrap(),
            format!("hypershell {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
    for flag in ["--help", "-h"] {
        let result = run(&[flag]);
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(text.contains("check --probe-only [--json]"));
        assert!(text.contains("exit code 0 means diagnostics completed"));
    }
}

#[test]
fn probe_infrastructure_failure_exits_with_setup_error() {
    // At limit=3 the CLI cannot reopen independent interruptible stdio. At
    // limit=6 those writers fit, but the probe cannot create its reporting
    // pipe. The diagnostic is best-effort when no safe output fd can open.
    for limit in [3, 6] {
        let result = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("ulimit -n {limit}; exec \"$1\" check --probe-only --json"),
                "probe-failure-test",
                env!("CARGO_BIN_EXE_hypershell"),
            ])
            .output()
            .expect("launch CLI with exhausted file descriptors");
        assert_eq!(result.status.code(), Some(125));
        assert!(result.stdout.is_empty());
        if limit == 6 {
            assert!(String::from_utf8_lossy(&result.stderr)
                .contains("diagnostic probe or output failed"));
        }
    }
}
