#![cfg(target_os = "macos")]

use serde_json::Value;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

const PROFILE: &str = include_str!("../../../profiles/macos/python-code.toml");

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "hypershell-macos-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("workspace")).unwrap();
        fs::create_dir(root.join("tmp")).unwrap();
        Self(root)
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.0)
            .env("TMPDIR", self.0.join("tmp"));
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("invalid JSON: {error}: {output:?}");
    })
}

#[test]
fn native_seatbelt_probe_reports_its_own_control_scope() {
    let fixture = Fixture::new();
    let output = fixture
        .cli()
        .args(["check", "--probe-only", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = json(&output);
    assert_eq!(report["backend"], "macos.seatbelt");
    let probe = &report["probe"];
    assert_eq!(probe["controls"]["isolation"], "partial");
    assert_eq!(probe["controls"]["capabilities.linux"], "not_applicable");
    assert_eq!(probe["controls"]["syscalls"], "unsupported");
    assert_eq!(probe["details"]["seatbelt"], true, "{report}");
    assert_eq!(probe["details"]["cleanup_scope"], "process_group");
}

#[test]
fn v1_check_validates_declaration_without_preparing_seatbelt() {
    let fixture = Fixture::new();
    let policy = fixture.0.join("seatbelt.toml");
    fs::write(&policy, PROFILE).unwrap();
    let checked = fixture
        .cli()
        .args(["policy", "check"])
        .arg(&policy)
        .arg("--json")
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    let report = json(&checked);
    assert_eq!(report["schema_valid"], true);
    assert_eq!(report["document_hash"].as_str().unwrap().len(), 64);
    assert!(report["policy_hash"].is_null());
    assert_eq!(report["enforcement_installed"], false);
    assert_eq!(fs::read_dir(fixture.0.join("tmp")).unwrap().count(), 0);
}

#[test]
fn unsupported_private_views_refuse_before_payload_and_scratch_even_without_required_controls() {
    let fixture = Fixture::new();
    let policy = fixture.0.join("seatbelt.toml");
    fs::write(
        &policy,
        PROFILE.replace(
            "required_controls = [\"identity\", \"filesystem\", \"isolation\", \"syscalls\"]",
            "required_controls = []",
        ),
    )
    .unwrap();
    let workspace = fixture.0.join("workspace");
    let output = fixture
        .cli()
        .args(["run", "--policy"])
        .arg(&policy)
        .arg("--workspace")
        .arg(&workspace)
        .args(["--", "/bin/sh", "-c", "printf executed > marker"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(126), "{output:?}");
    assert!(output.stdout.is_empty());
    let reason = String::from_utf8_lossy(&output.stderr);
    assert!(
        reason.contains("Seatbelt") && reason.contains("private"),
        "{reason}"
    );
    assert!(!workspace.join("marker").exists());
    assert_eq!(fs::read_dir(fixture.0.join("tmp")).unwrap().count(), 0);
}
