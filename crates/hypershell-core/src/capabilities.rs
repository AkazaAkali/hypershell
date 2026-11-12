//! Capability observations and policy requirement assessment.
//!
//! Irreversible namespace, NNP, Landlock, and seccomp operations run only in a short-lived
//! child. Missing kernel features are reported as observations, while failures
//! to fork, exchange a report, or reap the child are probe infrastructure errors.

use serde::{Deserialize, Serialize};
#[cfg(not(target_os = "macos"))]
use std::{fs, io};

mod assessment;
pub use assessment::{
    assess, AuditEvent, CapabilityAssessment, CapabilityRequirements, Compensation, Degrade,
    LandlockMode, NetMode, Readiness, ResidualRisk,
};

#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(target_os = "linux")]
pub(crate) mod kernel;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeIssue {
    pub stage: String,
    pub error: String,
}

/// `true` means the operation was actually tested in this invocation.
/// `None` means an observation is unavailable; see `issues` for its reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub abi: Option<u32>,
    /// A child successfully constructed and sealed a user/mount namespace.
    /// Old serialized reports have no such evidence and fail closed.
    #[serde(default)]
    pub namespace_ok: bool,
    pub landlock_ok: bool,
    pub nnp_ok: bool,
    pub seccomp_ok: bool,
    pub listener_ok: bool,
    /// Raw NEW_LISTENER errno, retained to distinguish conflicts such as EBUSY.
    /// `None` means the operation succeeded or was skipped after an NNP failure.
    pub listener_errno: Option<i32>,
    pub cgroup_writable: bool,
    pub cgroup_delegated_path: Option<String>,
    pub wsl2: bool,
    pub ptrace_scope: Option<u32>,
    pub issues: Vec<ProbeIssue>,
}

#[cfg(target_os = "linux")]
/// Run a bounded, synchronous probe without restricting the calling process.
///
/// As with `std::process::Child`, the caller must leave reaping of this function's
/// child to this function (no concurrent `waitpid(-1, ...)` / auto-reap handler).
pub fn probe() -> io::Result<ProbeReport> {
    let kernel = kernel::probe()?;
    let namespace = crate::enforcement::namespace::probe()?;
    let cgroup = cgroup::probe();
    let mut issues = kernel.issues;
    if let Err(errno) = namespace {
        issues.push(ProbeIssue {
            stage: "namespace".into(),
            error: io::Error::from_raw_os_error(errno).to_string(),
        });
    }
    if let Some(error) = cgroup.error {
        issues.push(ProbeIssue {
            stage: "cgroup".into(),
            error,
        });
    }
    let version = match fs::read_to_string("/proc/version") {
        Ok(version) => version,
        Err(error) => {
            issues.push(ProbeIssue {
                stage: "wsl2".into(),
                error: error.to_string(),
            });
            String::new()
        }
    };
    let wsl2 = detect_wsl2(
        fs::metadata("/proc/sys/fs/binfmt_misc/WSLInterop").is_ok(),
        &version,
    );
    let ptrace_scope = match fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(value) => match value.trim().parse() {
            Ok(scope) => Some(scope),
            Err(error) => {
                issues.push(ProbeIssue {
                    stage: "ptrace_scope".into(),
                    error: format!("invalid ptrace_scope: {error}"),
                });
                None
            }
        },
        Err(error) => {
            issues.push(ProbeIssue {
                stage: "ptrace_scope".into(),
                error: error.to_string(),
            });
            None
        }
    };
    Ok(ProbeReport {
        abi: kernel.abi,
        namespace_ok: namespace.is_ok(),
        landlock_ok: kernel.landlock_ok,
        nnp_ok: kernel.nnp_ok,
        seccomp_ok: kernel.seccomp_ok,
        listener_ok: kernel.listener_ok,
        listener_errno: kernel.listener_errno,
        cgroup_writable: cgroup.writable,
        cgroup_delegated_path: cgroup.delegated_path,
        wsl2,
        ptrace_scope,
        issues,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn probe() -> io::Result<ProbeReport> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Hypershell capability probing requires Linux",
    ))
}

// WSL1 may expose WSLInterop too. Require the kernel signature for WSL2.
#[cfg(any(target_os = "linux", test))]
fn detect_wsl2(interop: bool, version: &str) -> bool {
    let version = version.to_ascii_lowercase();
    version.contains("microsoft")
        && (version.contains("wsl2") || (interop && version.contains("microsoft-standard")))
}

#[cfg(target_os = "macos")]
pub use crate::enforcement::macos::probe::probe;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_serialization_includes_unavailable_observations() {
        let report = ProbeReport {
            abi: None,
            namespace_ok: false,
            landlock_ok: false,
            nnp_ok: false,
            seccomp_ok: false,
            listener_ok: false,
            listener_errno: None,
            cgroup_writable: false,
            cgroup_delegated_path: None,
            wsl2: true,
            ptrace_scope: None,
            issues: vec![ProbeIssue {
                stage: "landlock_abi".into(),
                error: "unavailable".into(),
            }],
        };
        let json = serde_json::to_value(&report).unwrap();
        let expected = [
            "abi",
            "namespace_ok",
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
        ];
        assert_eq!(json.as_object().unwrap().len(), expected.len());
        for field in expected {
            assert!(json.get(field).is_some(), "missing {field}");
        }
        assert!(json["abi"].is_null());
        assert!(json["listener_errno"].is_null());
        assert_eq!(serde_json::from_value::<ProbeReport>(json).unwrap(), report);
    }

    #[test]
    fn wsl2_uses_kernel_evidence() {
        assert!(detect_wsl2(false, "Linux 6.18-microsoft-standard-WSL2"));
        assert!(detect_wsl2(true, "Linux 6.6-microsoft-standard"));
        assert!(!detect_wsl2(false, "Linux 6.6-generic"));
        assert!(!detect_wsl2(false, "Linux 4.4-Microsoft"));
        assert!(!detect_wsl2(true, "Linux 4.4-Microsoft"));
        assert!(!detect_wsl2(true, "Linux 6.6-generic"));
    }
}
