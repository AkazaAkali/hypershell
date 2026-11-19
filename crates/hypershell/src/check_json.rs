//! Shared, cross-platform JSON contract for `check` / `check --probe-only`.
//!
//! Linux and macOS must emit the exact same top-level schema so tooling can
//! consume capability diagnostics uniformly. Backend differences are expressed
//! through `backend`, `cleanup_scope` and `hard_resource_limits`, and through
//! `null` for Linux-only probe observations that are simply not applicable on
//! macOS (as opposed to `false`, which would read like a failed probe).
//!
//! This module also owns the one check preparation path (`prepare_check`) and
//! the assessment merge (`merge_assessment`) so both backends derive the report
//! from the same evidence (the prepared job's `KernelEnforcementReport`) instead
//! of re-assembling constants per platform.

use hypershell_core::{
    capabilities::{
        CapabilityAssessment, CapabilityRequirements, ProbeIssue, ProbeReport, Readiness,
        ResidualRisk,
    },
    enforcement::KernelEnforcementReport,
    execution::{ExecutionBackend, ExecutionError, JobSpec, Runtime},
    policy::PolicySnapshot,
};
use serde::Serialize;
use std::sync::Arc;

/// Backend-agnostic view of a probe. Linux-only observations are `Some` on
/// Linux and `None` on macOS so they serialize as `null` rather than `false`.
#[derive(Serialize)]
pub struct ProbeView<'a> {
    pub abi: Option<u32>,
    pub landlock_ok: Option<bool>,
    pub nnp_ok: Option<bool>,
    pub seccomp_ok: Option<bool>,
    pub listener_ok: Option<bool>,
    pub listener_errno: Option<i32>,
    pub cgroup_writable: Option<bool>,
    pub cgroup_delegated_path: Option<String>,
    pub wsl2: Option<bool>,
    pub ptrace_scope: Option<u32>,
    pub issues: &'a [ProbeIssue],
}

impl<'a> ProbeView<'a> {
    /// Linux reports every observation it actually tested.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn linux(report: &'a ProbeReport) -> Self {
        Self {
            abi: report.abi,
            landlock_ok: Some(report.landlock_ok),
            nnp_ok: Some(report.nnp_ok),
            seccomp_ok: Some(report.seccomp_ok),
            listener_ok: Some(report.listener_ok),
            listener_errno: report.listener_errno,
            cgroup_writable: Some(report.cgroup_writable),
            cgroup_delegated_path: report.cgroup_delegated_path.clone(),
            wsl2: Some(report.wsl2),
            ptrace_scope: report.ptrace_scope,
            issues: &report.issues,
        }
    }

    /// macOS Seatbelt has no Landlock/seccomp/cgroup/NNP observations: report
    /// them as `null` (not applicable) instead of always-false booleans.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn macos(report: &'a ProbeReport) -> Self {
        Self {
            abi: report.abi,
            landlock_ok: None,
            nnp_ok: None,
            seccomp_ok: None,
            listener_ok: None,
            listener_errno: report.listener_errno,
            cgroup_writable: None,
            cgroup_delegated_path: None,
            wsl2: None,
            ptrace_scope: None,
            issues: &report.issues,
        }
    }
}

/// `check --probe-only --json`: the probe observation fields at the top level
/// (preserving the historical flat shape) plus the shared backend descriptor
/// keys. Identical on every platform; the probe view and the descriptor travel
/// together in one struct so they cannot drift out of sync.
#[derive(Serialize)]
pub struct ProbeDocument<'a> {
    pub backend: &'a str,
    pub cleanup_scope: &'a str,
    pub hard_resource_limits: bool,
    #[serde(flatten)]
    pub probe: ProbeView<'a>,
}

/// Output of `check --json` (identical shape on every platform).
#[derive(Serialize)]
pub struct CheckReport<'a> {
    pub backend: &'a str,
    pub cleanup_scope: &'a str,
    pub hard_resource_limits: bool,
    pub profile: &'a str,
    pub scope: &'static str,
    pub execution_policy_compiled: bool,
    pub enforcement_installed: bool,
    pub workload_executed: bool,
    pub policy_compiled: bool,
    pub snapshot: &'a PolicySnapshot,
    pub warnings: Vec<&'static str>,
    pub requirements: &'a CapabilityRequirements,
    pub probe: ProbeView<'a>,
    pub assessment: &'a CapabilityAssessment,
    pub execution_enforcement: Option<&'a KernelEnforcementReport>,
    pub preparation_error: Option<&'a PreparationError>,
}

#[derive(Serialize)]
pub struct PreparationError {
    pub stage: &'static str,
    pub error: String,
    pub exit_code: i32,
}

pub fn preparation_failure(stage: &'static str, error: ExecutionError) -> PreparationError {
    PreparationError {
        stage,
        exit_code: error.exit_code(),
        error: error.to_string(),
    }
}

/// Compile and pin real resources through the same `Runtime` entry point as
/// `run`, without submitting a workload (`/bin/true` is only diagnostic input),
/// then discard and shut down while preserving cleanup failures. Shared by both
/// backends so the report is generated *after* cleanup, not before it.
pub fn prepare_check(
    profile: &PolicySnapshot,
    report: &ProbeReport,
) -> (Option<KernelEnforcementReport>, Option<PreparationError>) {
    let runtime = match Runtime::new(report.clone()) {
        Ok(runtime) => runtime,
        Err(error) => return (None, Some(preparation_failure("runtime_prepare", error))),
    };
    let mut job = JobSpec::new(Arc::new(profile.clone()), ["/bin/true"]);
    if profile.process().interactive() {
        #[cfg(target_os = "linux")]
        {
            match hypershell_core::enforcement::TerminalIo::new(24, 80) {
                Ok(terminal) => job.terminal = Some(terminal),
                Err(error) => {
                    let _ = runtime.shutdown();
                    return (
                        None,
                        Some(PreparationError {
                            stage: "terminal_prepare",
                            error: error.to_string(),
                            exit_code: 125,
                        }),
                    );
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // No PTY backend exists here; a selected interactive profile is a
            // preparation refusal rather than a silent non-interactive run.
            let _ = runtime.shutdown();
            return (
                None,
                Some(PreparationError {
                    stage: "terminal_prepare",
                    error: "interactive terminal is not supported on this backend".into(),
                    exit_code: 126,
                }),
            );
        }
    }
    let prepared = runtime.prepare(&job);
    let (enforcement, failure) = match prepared {
        Ok(prepared) => {
            let enforcement = prepared.enforcement_report().clone();
            // Explicitly release scratch/cgroup/ruleset ownership and preserve
            // cleanup failures rather than letting Drop hide them.
            let failure = prepared
                .discard()
                .err()
                .map(|error| preparation_failure("execution_cleanup", error));
            (Some(enforcement), failure)
        }
        Err(error) => (None, Some(preparation_failure("execution_prepare", error))),
    };
    match runtime.shutdown() {
        Ok(()) => (enforcement, failure),
        Err(error) => (
            enforcement,
            Some(preparation_failure("runtime_cleanup", error)),
        ),
    }
}

/// Fold fresh preparation evidence into the diagnostic assessment: a compiled
/// plan's own assessment is authoritative, and any preparation failure is a
/// fail-closed blocker with no applied degradation.
pub fn merge_assessment(
    mut assessment: CapabilityAssessment,
    execution_enforcement: Option<&KernelEnforcementReport>,
    preparation_error: Option<&PreparationError>,
) -> CapabilityAssessment {
    if let Some(enforcement) = execution_enforcement {
        // Fresh preparation can find a different ABI/delegation than the earlier
        // diagnostic probe. Only its compiled evidence claims Ready.
        assessment = enforcement.assessment.clone();
    }
    if let Some(error) = preparation_error {
        assessment.status = Readiness::FailClosed;
        assessment.blockers.push(ProbeIssue {
            stage: error.stage.into(),
            error: error.error.clone(),
        });
        // A refused preparation has applied no degradation to a runnable plan.
        assessment.degradations.clear();
        assessment.audit_events.clear();
        assessment
            .residual_risks
            .retain(|risk| *risk != ResidualRisk::NoCgroupResourceLimits);
    }
    assessment
}
