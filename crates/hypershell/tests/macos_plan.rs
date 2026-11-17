#![cfg(target_os = "macos")]
//! Prepared resources must obey the same ownership rules as Linux scratch plans.
use hypershell_core::{
    capabilities::ProbeReport,
    enforcement::{LaunchPlan, LaunchSpec},
    policy::{CompileContext, PolicyCompiler},
};
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "hypershell-mac-plan-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn plan(&self, source: &str) -> LaunchPlan {
        let context = CompileContext {
            workspace: self.0.clone(),
            job_scratch: self.0.join("scratch"),
            home: self.0.clone(),
            uid: unsafe { libc::geteuid() },
        };
        let snapshot = PolicyCompiler::new(None)
            .compile_source("test", source, &context, None)
            .unwrap();
        LaunchPlan::prepare(Arc::new(snapshot), LaunchSpec::new(["/usr/bin/true"])).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn probe() -> ProbeReport {
    // Spawn the CLI: the macOS probe helper dispatches through current_exe, so it
    // must run from the real hypershell binary, not the test process.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(["check", "--probe-only", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let issues: Vec<hypershell_core::capabilities::ProbeIssue> =
        serde_json::from_value(report["issues"].clone()).unwrap();
    // macOS --probe-only reports the same flat schema as Linux; Linux-only
    // observations are null (not applicable) rather than absent.
    ProbeReport {
        abi: None,
        namespace_ok: false,
        landlock_ok: false,
        nnp_ok: false,
        seccomp_ok: false,
        listener_ok: false,
        listener_errno: None,
        cgroup_writable: false,
        cgroup_delegated_path: None,
        wsl2: false,
        ptrace_scope: None,
        issues,
    }
}

#[test]
fn cli_probe_only_reports_backend_scoped_fields() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_hypershell"))
        .args(["check", "--probe-only", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["backend"], "macos-seatbelt");
    assert!(report["issues"].is_array());
    // Linux-only observations are reported as null (not applicable) here,
    // never as false, while keeping the cross-platform key set stable.
    assert!(report["landlock_ok"].is_null());
    assert!(report["seccomp_ok"].is_null());
}
const PROFILE: &str = include_str!("../../../profiles/macos/python-code.toml");
#[test]
fn prepared_drop_and_explicit_discard_remove_owned_resources() {
    let f = Fixture::new();
    let probe = probe();
    let plan = f.plan(PROFILE).compile_enforcement(&probe).unwrap();
    assert!(f.0.join("scratch/tmp").is_dir());
    drop(plan);
    assert!(!f.0.join("scratch").exists());
    f.plan(PROFILE)
        .compile_enforcement(&probe)
        .unwrap()
        .discard_prepared()
        .unwrap();
    assert!(!f.0.join("scratch").exists());
}
#[test]
fn preparation_failure_cleans_partial_scratch() {
    let f = Fixture::new();
    let probe = probe();
    let source = PROFILE.replace("\"/System\"", "\"/hypershell-absent-read-root\"");
    assert!(f.plan(&source).compile_enforcement(&probe).is_err());
    assert!(!f.0.join("scratch").exists());
}
#[test]
fn discard_refuses_replacement_and_preserves_foreign_files() {
    let f = Fixture::new();
    let probe = probe();
    let plan = f.plan(PROFILE).compile_enforcement(&probe).unwrap();
    fs::rename(f.0.join("scratch"), f.0.join("owned")).unwrap();
    fs::create_dir(f.0.join("scratch")).unwrap();
    fs::write(f.0.join("scratch/foreign"), "keep").unwrap();
    assert!(plan.discard_prepared().is_err());
    assert_eq!(
        fs::read_to_string(f.0.join("scratch/foreign")).unwrap(),
        "keep"
    );
}
