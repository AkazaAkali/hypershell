//! Pure capability gating for namespace isolation and optional Landlock.
//!
//! PolicySnapshot supplies this projection of its requirements. This
//! module neither selects profiles nor compiles/applies an execution policy.

use super::{ProbeIssue, ProbeReport};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetMode {
    None,
    Host,
    Restricted,
}

/// Only expressly supported relaxations may be selected. Unknown strings fail
/// deserialization instead of silently weakening a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Degrade {
    NoCgroup,
}

/// Optional defence in depth on top of the mandatory namespace sandbox.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockMode {
    #[default]
    Auto,
    Required,
    Off,
}

/// Minimum capabilities requested by a policy, not a complete PolicySnapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRequirements {
    /// Minimum ABI for the optional Landlock layer, not for namespace isolation.
    pub abi_required: u32,
    #[serde(default)]
    pub landlock: LandlockMode,
    pub net_mode: NetMode,
    pub supervisor_required: bool,
    pub degrade_allow: Vec<Degrade>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Readiness {
    Ready,
    FailClosed,
    Degraded,
}

/// Obligations for the later LaunchPlan/seccomp compiler, not applied filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Compensation {
    /// ABI1/2: deny truncate/ftruncate and O_TRUNC; refuse openat2 in seccomp.
    SeccompDenyTruncate,
    /// ABI<6: deny signal broadcasts and protect Runtime/template pids.
    SeccompSignalGuards,
    /// No listener is to be installed; only kernel BPF kill/EPERM is used.
    KernelOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResidualRisk {
    /// ABI<6 signal guards cannot isolate all sibling processes.
    SiblingSignals,
    ProcessGroupCleanupOnly,
    /// ABI<7 has no Landlock audit flags. Seccomp telemetry cannot turn
    /// predicted filesystem denials into observed facts.
    NoLandlockAudit,
    /// The optional Landlock layer was unavailable or below the requested ABI.
    LandlockUnavailable,
    /// The caller explicitly selected namespace isolation without Landlock.
    LandlockDisabled,
    /// Host networking can reach IMDS, localhost, and private networks.
    HostNetworkUnrestricted,
    /// Explicitly accepted absence of cgroup hard memory/pids limits.
    NoCgroupResourceLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event")]
pub enum AuditEvent {
    DegradeUsed {
        degradation: Degrade,
        reason: String,
    },
}

/// `Ready` / `Degraded` mean these requirements can be planned against the
/// observations. Execution still requires policy compilation and successful
/// confinement, including every `required_compensations` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityAssessment {
    pub status: Readiness,
    pub required_compensations: Vec<Compensation>,
    pub residual_risks: Vec<ResidualRisk>,
    pub blockers: Vec<ProbeIssue>,
    pub degradations: Vec<Degrade>,
    pub audit_events: Vec<AuditEvent>,
}

/// Evaluate requirements without mutating the probe or performing syscalls.
/// Hard failures take precedence over any allowed relaxation. In particular,
/// no_cgroup cannot bypass namespaces, NNP, seccomp, required Landlock,
/// network, or listener needs.
#[cfg(not(target_os = "macos"))]
pub fn assess(probe: &ProbeReport, policy: &CapabilityRequirements) -> CapabilityAssessment {
    let mut result = CapabilityAssessment {
        status: Readiness::Ready,
        required_compensations: Vec::new(),
        residual_risks: Vec::new(),
        blockers: Vec::new(),
        degradations: Vec::new(),
        audit_events: Vec::new(),
    };
    if policy.abi_required == 0 {
        result.blockers.push(blocker(
            probe,
            "abi_required",
            "policy abi_required must be at least 1",
        ));
    }
    if !probe.nnp_ok {
        result.blockers.push(blocker(
            probe,
            "no_new_privs",
            "PR_SET_NO_NEW_PRIVS could not be installed",
        ));
    }
    if !probe.namespace_ok {
        result.blockers.push(blocker(
            probe,
            "namespace",
            "user and mount namespace filesystem isolation is required",
        ));
    }
    if !probe.seccomp_ok {
        result.blockers.push(blocker(
            probe,
            "seccomp_filter",
            "a working kernel seccomp filter is required, including kernel-only mode",
        ));
    }
    let landlock_available = probe.landlock_ok
        && probe
            .abi
            .is_some_and(|abi| abi > 0 && abi.min(3) >= policy.abi_required);
    match policy.landlock {
        LandlockMode::Required if !landlock_available => {
            result.blockers.push(ProbeIssue {
                stage: "landlock".into(),
                error: format!(
                    "landlock=required needs ABI >= {} and successful restrict_self; observed ABI {:?}, available={}; implementation supports filesystem rules through ABI 3",
                    policy.abi_required, probe.abi, probe.landlock_ok
                ),
            });
        }
        LandlockMode::Auto if !landlock_available => {
            result
                .residual_risks
                .push(ResidualRisk::LandlockUnavailable);
        }
        LandlockMode::Off => result.residual_risks.push(ResidualRisk::LandlockDisabled),
        _ => {}
    }
    // Read-only mounts enforce truncation without the legacy ABI1/2 global
    // truncate ban. Signal guards remain mandatory: the current Landlock
    // compiler only installs filesystem rights through ABI3, irrespective of
    // the host's newer ABI. A higher probe ABI is not evidence of installed
    // scope or audit rules.
    result
        .required_compensations
        .push(Compensation::SeccompSignalGuards);
    result.residual_risks.push(ResidualRisk::SiblingSignals);
    result.residual_risks.push(ResidualRisk::NoLandlockAudit);
    if policy.net_mode == NetMode::Restricted {
        result.blockers.push(ProbeIssue {
            stage: "network".into(),
            error: "network=restricted enforcement is not implemented; optional Landlock filesystem rules cannot provide restricted egress".into(),
        });
    }
    if policy.net_mode == NetMode::Host {
        result
            .residual_risks
            .push(ResidualRisk::HostNetworkUnrestricted);
    }
    if policy.supervisor_required {
        if !probe.listener_ok {
            let message = if probe.listener_errno == Some(libc::EBUSY) {
                "required seccomp NEW_LISTENER refused: existing USER_NOTIF listener (EBUSY); select an explicit kernel-only profile or use the future broker"
            } else {
                "required seccomp NEW_LISTENER is unavailable; select an explicit kernel-only profile or use the future broker"
            };
            result
                .blockers
                .push(blocker(probe, "seccomp_new_listener", message));
        }
    } else {
        // A policy that never needs user notification loses no requested
        // permission/enforcement by staying kernel-only, even on EBUSY.
        result.required_compensations.push(Compensation::KernelOnly);
    }
    let no_cgroup = !probe.cgroup_writable && policy.degrade_allow.contains(&Degrade::NoCgroup);
    if !probe.cgroup_writable && !no_cgroup {
        result.blockers.push(blocker(
            probe,
            "cgroup",
            "cgroup user delegation is unavailable; [degrade] allow must explicitly include no_cgroup to accept missing hard resource limits",
        ));
    }
    if !result.blockers.is_empty() {
        result.status = Readiness::FailClosed;
    } else if no_cgroup {
        result.status = Readiness::Degraded;
        result.degradations.push(Degrade::NoCgroup);
        result
            .residual_risks
            .push(ResidualRisk::NoCgroupResourceLimits);
        result.audit_events.push(AuditEvent::DegradeUsed {
            degradation: Degrade::NoCgroup,
            reason: blocker(
                probe,
                "cgroup",
                "cgroup hard memory/pids limits unavailable",
            )
            .error,
        });
    }
    result
}

#[cfg(not(target_os = "macos"))]
fn blocker(probe: &ProbeReport, stage: &str, message: &str) -> ProbeIssue {
    let details: Vec<_> = probe
        .issues
        .iter()
        .filter(|issue| issue.stage.starts_with(stage))
        .map(|issue| issue.error.as_str())
        .collect();
    ProbeIssue {
        stage: stage.into(),
        error: if details.is_empty() {
            message.into()
        } else {
            format!("{message}: {}", details.join("; "))
        },
    }
}

#[cfg(target_os = "macos")]
pub fn assess(probe: &ProbeReport, policy: &CapabilityRequirements) -> CapabilityAssessment {
    let mut result = CapabilityAssessment {
        status: Readiness::Ready,
        required_compensations: vec![],
        residual_risks: vec![ResidualRisk::ProcessGroupCleanupOnly],
        blockers: vec![],
        degradations: vec![],
        audit_events: vec![],
    };
    if !probe.issues.is_empty() {
        result.blockers = probe.issues.clone();
    }
    if policy.abi_required != 1
        || policy.landlock != LandlockMode::Auto
        || policy.supervisor_required
        || policy.net_mode != NetMode::None
        || !policy.degrade_allow.is_empty()
    {
        result.blockers.push(ProbeIssue { stage: "policy".into(), error: "macOS supports only its native offline profile, without Linux ABI/supervisor/degradation requirements".into() });
    }
    if !result.blockers.is_empty() {
        result.status = Readiness::FailClosed;
    }
    result
}
