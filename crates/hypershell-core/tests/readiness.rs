#![cfg(target_os = "linux")]

//! Policy capability checks use synthetic observations so every supported ABI
//! and failure path runs on CI, independently of the runner's kernel or cgroup.

use hypershell_core::capabilities::{
    assess, AuditEvent, CapabilityAssessment, CapabilityRequirements, Compensation, Degrade,
    NetMode, ProbeIssue, ProbeReport, Readiness, ResidualRisk,
};

fn available(abi: u32) -> ProbeReport {
    ProbeReport {
        abi: Some(abi),
        landlock_ok: true,
        nnp_ok: true,
        seccomp_ok: true,
        listener_ok: true,
        listener_errno: None,
        cgroup_writable: true,
        cgroup_delegated_path: Some("/sys/fs/cgroup/delegated".into()),
        wsl2: false,
        ptrace_scope: Some(1),
        issues: Vec::new(),
    }
}

fn requirements() -> CapabilityRequirements {
    CapabilityRequirements {
        abi_required: 3,
        net_mode: NetMode::None,
        supervisor_required: false,
        degrade_allow: Vec::new(),
    }
}

fn assert_members<T: std::fmt::Debug + PartialEq>(actual: &[T], expected: &[T]) {
    assert_eq!(actual.len(), expected.len(), "actual={actual:?}");
    for value in expected {
        assert!(actual.contains(value), "missing {value:?} in {actual:?}");
    }
}

#[test]
fn abi_compensation_and_residual_risk_table() {
    for abi in [1, 2, 3, 4, 5, 6, 7, 8, 99] {
        for supervisor in [false, true] {
            let request = CapabilityRequirements {
                abi_required: 1,
                supervisor_required: supervisor,
                ..requirements()
            };
            let result = assess(&available(abi), &request);
            assert_eq!(result.status, Readiness::Ready, "ABI {abi}");
            assert!(result.blockers.is_empty(), "ABI {abi}: {result:?}");
            assert!(result.degradations.is_empty());
            assert!(result.audit_events.is_empty());

            let mut compensations = Vec::new();
            let mut risks = Vec::new();
            if abi < 3 {
                compensations.push(Compensation::SeccompDenyTruncate);
            }
            if abi < 6 {
                compensations.push(Compensation::SeccompSignalGuards);
                risks.push(ResidualRisk::SiblingSignals);
            }
            if abi < 7 {
                risks.push(ResidualRisk::NoLandlockAudit);
            }
            if !supervisor {
                compensations.push(Compensation::KernelOnly);
            }
            assert_members(&result.required_compensations, &compensations);
            assert_members(&result.residual_risks, &risks);
        }
    }
}

#[test]
fn network_listener_and_cgroup_matrix() {
    // The same no_cgroup permission must never authorize a weaker network mode
    // or silently discard a supervisor that the caller explicitly requested.
    for abi in [1, 2, 3, 4, 5, 6, 7, 8] {
        for network in [NetMode::None, NetMode::Host, NetMode::Restricted] {
            for supervisor in [false, true] {
                for listener in [false, true] {
                    for cgroup in [false, true] {
                        for allow_no_cgroup in [false, true] {
                            let mut report = available(abi);
                            report.listener_ok = listener;
                            report.listener_errno = (!listener).then_some(libc::ENOSYS);
                            report.cgroup_writable = cgroup;
                            let request = CapabilityRequirements {
                                abi_required: 1,
                                net_mode: network,
                                supervisor_required: supervisor,
                                degrade_allow: if allow_no_cgroup {
                                    vec![Degrade::NoCgroup]
                                } else {
                                    Vec::new()
                                },
                            };
                            let result = assess(&report, &request);
                            let hard_failure = (network == NetMode::Restricted && abi < 4)
                                || (supervisor && !listener)
                                || (!cgroup && !allow_no_cgroup);
                            let expected = if hard_failure {
                                Readiness::FailClosed
                            } else if !cgroup {
                                Readiness::Degraded
                            } else {
                                Readiness::Ready
                            };
                            assert_eq!(
                                result.status, expected,
                                "ABI={abi}, request={request:?}, report={report:?}, result={result:?}"
                            );
                            assert_eq!(
                                result
                                    .residual_risks
                                    .contains(&ResidualRisk::HostNetworkUnrestricted),
                                network == NetMode::Host,
                                "request={request:?}, result={result:?}"
                            );
                            if hard_failure {
                                assert!(!result.blockers.is_empty());
                                assert!(result.audit_events.is_empty());
                            } else {
                                assert!(result.blockers.is_empty());
                                assert_eq!(result.degradations.is_empty(), cgroup);
                                assert_eq!(result.audit_events.is_empty(), cgroup);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn hard_requirements_cannot_be_degraded() {
    for failure in ["abi_unknown", "abi_zero", "landlock", "nnp", "seccomp"] {
        let mut report = available(7);
        match failure {
            "abi_unknown" => report.abi = None,
            "abi_zero" => report.abi = Some(0),
            "landlock" => report.landlock_ok = false,
            "nnp" => report.nnp_ok = false,
            "seccomp" => report.seccomp_ok = false,
            _ => unreachable!(),
        }
        // Even inconsistent positive listener/Landlock observations cannot
        // override a failed prerequisite, or authorize an audit degradation.
        report.cgroup_writable = false;
        let request = CapabilityRequirements {
            degrade_allow: vec![Degrade::NoCgroup],
            ..requirements()
        };
        let result = assess(&report, &request);
        assert_eq!(result.status, Readiness::FailClosed, "{failure}");
        assert!(!result.blockers.is_empty(), "{failure}");
        assert!(result.audit_events.is_empty(), "{failure}: {result:?}");
    }
}

#[test]
fn required_abi_is_a_minimum_including_future_abis() {
    for (actual, required, expected) in [
        (1, 1, Readiness::Ready),
        (2, 3, Readiness::FailClosed),
        (3, 3, Readiness::Ready),
        (7, 0, Readiness::FailClosed),
        (7, 8, Readiness::FailClosed),
        (8, 8, Readiness::Ready),
        (99, 8, Readiness::Ready),
        (8, 99, Readiness::FailClosed),
    ] {
        let request = CapabilityRequirements {
            abi_required: required,
            ..requirements()
        };
        let result = assess(&available(actual), &request);
        assert_eq!(result.status, expected, "ABI {actual}, required {required}");
        assert_eq!(result.blockers.is_empty(), expected == Readiness::Ready);
    }
}

#[test]
fn no_cgroup_degradation_is_explicit_audited_and_deduplicated() {
    let mut report = available(3);
    report.cgroup_writable = false;
    report.cgroup_delegated_path = None;
    report.issues.push(ProbeIssue {
        stage: "cgroup".into(),
        error: "no writable cgroup delegation".into(),
    });

    let denied = assess(&report, &requirements());
    assert_eq!(denied.status, Readiness::FailClosed);
    assert!(denied.blockers.iter().any(|issue| {
        format!("{} {}", issue.stage, issue.error)
            .to_ascii_lowercase()
            .contains("cgroup")
    }));
    assert!(denied.audit_events.is_empty());

    let allowed = assess(
        &report,
        &CapabilityRequirements {
            degrade_allow: vec![Degrade::NoCgroup, Degrade::NoCgroup],
            ..requirements()
        },
    );
    assert_eq!(allowed.status, Readiness::Degraded);
    assert!(allowed.blockers.is_empty());
    assert_members(&allowed.degradations, &[Degrade::NoCgroup]);
    assert!(allowed
        .residual_risks
        .contains(&ResidualRisk::NoCgroupResourceLimits));
    assert_eq!(allowed.audit_events.len(), 1);
    let AuditEvent::DegradeUsed {
        degradation,
        reason,
    } = &allowed.audit_events[0];
    assert_eq!(*degradation, Degrade::NoCgroup);
    assert!(!reason.trim().is_empty());
    assert!(reason.to_ascii_lowercase().contains("cgroup"));

    // Permissions describe acceptable fallback, not a request to use it.
    report.cgroup_writable = true;
    let unused = assess(
        &report,
        &CapabilityRequirements {
            degrade_allow: vec![Degrade::NoCgroup],
            ..requirements()
        },
    );
    assert_eq!(unused.status, Readiness::Ready);
    assert!(unused.degradations.is_empty());
    assert!(unused.audit_events.is_empty());
    assert!(!unused
        .residual_risks
        .contains(&ResidualRisk::NoCgroupResourceLimits));
}

#[test]
fn listener_conflict_rejects_supervisor_and_explains_alternatives() {
    let mut report = available(3);
    report.listener_ok = false;
    report.listener_errno = Some(libc::EBUSY);
    let result = assess(
        &report,
        &CapabilityRequirements {
            supervisor_required: true,
            ..requirements()
        },
    );
    assert_eq!(result.status, Readiness::FailClosed);
    let diagnostics = result
        .blockers
        .iter()
        .map(|issue| format!("{} {}", issue.stage, issue.error))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(diagnostics.contains("EBUSY"), "{diagnostics}");
    assert!(diagnostics.contains("kernel-only"), "{diagnostics}");
    assert!(diagnostics.contains("broker"), "{diagnostics}");
    assert!(!result
        .required_compensations
        .contains(&Compensation::KernelOnly));

    // An unavailable listener is distinct from a failed ordinary seccomp
    // installation. A policy without a supervisor uses kernel-only execution.
    let kernel_only = assess(&report, &requirements());
    assert_eq!(kernel_only.status, Readiness::Ready);
    assert!(kernel_only
        .required_compensations
        .contains(&Compensation::KernelOnly));
    report.seccomp_ok = false;
    assert_eq!(
        assess(&report, &requirements()).status,
        Readiness::FailClosed
    );
}

#[test]
fn optional_probe_observations_are_not_security_prerequisites() {
    let mut report = available(3);
    report.wsl2 = true;
    report.ptrace_scope = None;
    report.issues = vec![ProbeIssue {
        stage: "ptrace_scope".into(),
        error: "Yama is not available".into(),
    }];
    assert_eq!(assess(&report, &requirements()).status, Readiness::Ready);
}

#[test]
fn assessment_serialization_preserves_decisions_compensations_and_audit() {
    let mut report = available(2);
    report.cgroup_writable = false;
    let result = assess(
        &report,
        &CapabilityRequirements {
            abi_required: 1,
            net_mode: NetMode::Host,
            degrade_allow: vec![Degrade::NoCgroup],
            ..requirements()
        },
    );
    let json = serde_json::to_value(&result).unwrap();
    for field in [
        "status",
        "required_compensations",
        "residual_risks",
        "blockers",
        "degradations",
        "audit_events",
    ] {
        assert!(json.get(field).is_some(), "missing field {field}");
    }
    assert_eq!(json["required_compensations"].as_array().unwrap().len(), 3);
    assert_eq!(json["residual_risks"].as_array().unwrap().len(), 4);
    assert_eq!(json["audit_events"].as_array().unwrap().len(), 1);
    assert_eq!(
        serde_json::from_value::<CapabilityAssessment>(json).unwrap(),
        result
    );
}

#[test]
fn unknown_degradation_names_cannot_authorize_a_fallback() {
    assert_eq!(
        serde_json::from_str::<Degrade>(r#""no_cgroup""#).unwrap(),
        Degrade::NoCgroup
    );
    for unknown in [
        "no_landlock",
        "no_seccomp",
        "no_supervisor",
        "host_network",
        "NO_CGROUP",
        "no_cgroup ",
        "",
    ] {
        assert!(
            serde_json::from_value::<Degrade>(serde_json::json!(unknown)).is_err(),
            "accepted unknown degradation {unknown:?}"
        );
    }
}

#[test]
fn requirements_deserialization_rejects_missing_unknown_and_invalid_fields() {
    let request = requirements();
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(
        serde_json::from_value::<CapabilityRequirements>(json.clone()).unwrap(),
        request
    );
    for field in [
        "abi_required",
        "net_mode",
        "supervisor_required",
        "degrade_allow",
    ] {
        let mut missing = json.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<CapabilityRequirements>(missing).is_err(),
            "missing requirement {field} must not gain an implicit default"
        );
    }
    for (field, invalid) in [
        ("abi_required", serde_json::json!(-1)),
        ("abi_required", serde_json::json!(u64::MAX)),
        ("net_mode", serde_json::json!("unrestricted")),
        ("supervisor_required", serde_json::json!(null)),
        ("degrade_allow", serde_json::json!(["no_landlock"])),
        ("allow_no_cgroup", serde_json::json!(true)),
    ] {
        let mut malformed = json.clone();
        malformed[field] = invalid;
        assert!(
            serde_json::from_value::<CapabilityRequirements>(malformed).is_err(),
            "invalid requirement {field} must be rejected"
        );
    }
}
