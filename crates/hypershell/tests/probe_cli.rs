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
        assert_eq!(report["scope"], "probe_only");
        assert_eq!(report["backend"], "linux.process");
        assert_eq!(report["boundary"], "process");
        assert_eq!(report["cleanup_scope"], "process_tree");
        let probe = &report["probe"];
        assert!(probe["blockers"].is_array());
        for control in [
            "identity",
            "filesystem",
            "isolation",
            "capabilities.linux",
            "syscalls",
        ] {
            assert!(
                probe["controls"][control].is_string(),
                "missing control {control}"
            );
        }
        let details = &probe["details"];
        for key in [
            "landlock_ok",
            "nnp_ok",
            "seccomp_ok",
            "listener_ok",
            "cgroup_writable",
            "wsl2",
        ] {
            assert!(details[key].is_boolean(), "{key} must be a boolean");
        }
        for key in ["abi", "ptrace_scope"] {
            assert!(details[key].is_null() || details[key].as_u64().is_some());
        }
        for issue in details["issues"].as_array().expect("issues is an array") {
            assert!(issue["stage"].is_string());
            assert!(issue["error"].is_string());
        }
    }
}

#[test]
fn default_probe_output_is_readable_and_scoped_to_observation() {
    let result = run(&["check", "--probe-only"]);
    assert_eq!(result.status.code(), Some(0));
    let text = String::from_utf8(result.stdout).expect("text output is UTF-8");
    let report: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(
        text.lines().count() > 2,
        "default output should be formatted"
    );
    assert_eq!(report["scope"], "probe_only");
    assert!(report.get("policy_hash").is_none());
    assert!(report.get("execution_enforcement").is_none());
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
        let expected = match option_env!("HYPERSHELL_GIT_REV") {
            Some(rev) => format!("hypershell {} (git {rev})\n", env!("CARGO_PKG_VERSION")),
            None => format!("hypershell {}\n", env!("CARGO_PKG_VERSION")),
        };
        assert_eq!(String::from_utf8(result.stdout).unwrap(), expected);
    }
    for flag in ["--help", "-h"] {
        let result = run(&[flag]);
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(text.contains("Commands:"));
        assert!(
            text.contains("Documentation:"),
            "global help points at docs"
        );
    }
}

#[test]
fn probe_infrastructure_failure_exits_with_setup_error() {
    // Leave the dynamic loader room for one descriptor, then exhaust the
    // descriptors needed for safe stdio or the native reporting pipe.
    for limit in [4, 6] {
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
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(
                stderr.contains("diagnostic probe or output failed"),
                "{stderr}"
            );
            assert!(
                stderr.contains("native capability probe failed"),
                "{stderr}"
            );
        }
    }
}
