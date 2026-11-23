//! Kernel and delegated cgroup observations for the Linux backend.

use std::{fs, io};

mod assessment;
mod cgroup;
pub(crate) mod kernel;
pub use assessment::{
    assess, AuditEvent, CapabilityAssessment, Compensation, Readiness, ResidualRisk,
};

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

impl CapabilityRequirements {
    pub(crate) fn for_task(task: &crate::policy::TaskPolicy) -> Self {
        Self {
            abi_required: 1,
            landlock: LandlockMode::Auto,
            net_mode: if task.net_private {
                NetMode::None
            } else {
                NetMode::Host
            },
            supervisor_required: false,
            degrade_allow: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeIssue {
    pub stage: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NamespaceObservations {
    pub user: bool,
    /// Includes constructing and sealing the private filesystem with a real grant.
    pub mount: bool,
    pub pid: bool,
    pub network: bool,
    pub ipc: bool,
    pub uts: bool,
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
    #[serde(default)]
    pub namespaces: NamespaceObservations,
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
    let mut view = |name: &str, flag| -> io::Result<bool> {
        match crate::enforcement::namespace::probe_view(flag)? {
            Ok(()) => Ok(true),
            Err(error) => {
                issues.push(ProbeIssue {
                    stage: format!("namespace.{name}"),
                    error: io::Error::from_raw_os_error(error).to_string(),
                });
                Ok(false)
            }
        }
    };
    let namespaces = NamespaceObservations {
        user: view("user", libc::CLONE_NEWUSER)?,
        mount: namespace.is_ok(),
        pid: view("pid", libc::CLONE_NEWPID)?,
        network: view("network", libc::CLONE_NEWNET)?,
        ipc: view("ipc", libc::CLONE_NEWIPC)?,
        uts: view("uts", libc::CLONE_NEWUTS)?,
    };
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
        namespaces,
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

fn detect_wsl2(interop: bool, version: &str) -> bool {
    let version = version.to_ascii_lowercase();
    version.contains("microsoft")
        && (version.contains("wsl2") || (interop && version.contains("microsoft-standard")))
}
