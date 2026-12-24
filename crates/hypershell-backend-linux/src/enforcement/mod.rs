//! Parent-built launch plans and a dedicated fork/exec launcher.
//!
//! Execution requires namespace/seccomp compilation, with optional Landlock. Unsupported
//! policy features fail closed until their work packages are implemented.

mod capture;
mod cgroup;
mod child;
mod command;
mod control;
pub(crate) mod denial_audit;
mod input;
pub use command::LaunchSpec;
pub(crate) use input::sealed_bytes;
mod landlock;
mod launcher;
pub(crate) mod namespace;
pub(crate) mod output;
mod pid_namespace;
mod plan;
pub(crate) mod reaper;
mod resource_budget;
mod seccomp;
mod supervisor;
mod terminal;

pub use cgroup::{CgroupEvents, CgroupResourceLimits};
pub use control::{LaunchControl, LaunchStopReason, DEFAULT_MAX_OUTPUT_BYTES};
pub use launcher::Launcher;
pub use plan::{
    CgroupTarget, DirectoryGrantReport, FilesystemAliasReport, KernelEnforcementReport,
    LandlockRuleSpec, LaunchPlan, OptionalReadOnlyReport,
};
pub use terminal::TerminalIo;

/// Stable identifier of the compiled isolation backend, reported verbatim in
/// `check` / `check --probe-only` output and in the prepared-job report. Defined
/// once per platform so the CLI and the enforcement report cannot drift.
pub const BACKEND: &str = "linux";

/// Cleanup guarantee the backend actually provides: Linux's subreaper always
/// reaps the whole process tree, while Seatbelt only guarantees the original
/// process group. This is a fixed backend property, not per-run evidence, so it
/// lives next to the backend definition rather than being re-assembled per call.
pub const CLEANUP_SCOPE: &str = "process_tree";

use serde::Serialize;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::{error::Error, fmt, io};

/// Keep internal descriptors out of stdio holes left by an embedding caller.
/// Called only in the parent, before descriptors become child inputs.
fn internal_fd(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }
    // SAFETY: fd is live; fcntl creates a fresh descriptor owned below.
    let duplicated = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[repr(u32)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum Stage {
    ParentDeathSignal = 1,
    ParentCheck,
    Chdir,
    NoNewPrivs,
    Landlock,
    Seccomp,
    Ready,
    Go,
    CloseFds,
    Exec,
    CgroupAttach,
    Protocol,
    Signals,
    ProcessGroup,
    Stdio,
    Namespace,
    ScriptPath,
    Credentials,
    Capabilities,
    ResourceLimits,
    /// Creating/mounting the private procfs view, before dropping capabilities.
    ProcfsMount,
}

impl Stage {
    pub(super) fn from_wire(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::ParentDeathSignal,
            2 => Self::ParentCheck,
            3 => Self::Chdir,
            4 => Self::NoNewPrivs,
            5 => Self::Landlock,
            6 => Self::Seccomp,
            7 => Self::Ready,
            8 => Self::Go,
            9 => Self::CloseFds,
            10 => Self::Exec,
            11 => Self::CgroupAttach,
            12 => Self::Protocol,
            13 => Self::Signals,
            14 => Self::ProcessGroup,
            15 => Self::Stdio,
            16 => Self::Namespace,
            17 => Self::ScriptPath,
            18 => Self::Credentials,
            19 => Self::Capabilities,
            20 => Self::ResourceLimits,
            21 => Self::ProcfsMount,
            _ => return None,
        })
    }
}

/// Child writes only this fixed-size record. Formatting is parent-only.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(super) struct ChildFailure {
    pub stage: u32,
    pub errno: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LaunchReason {
    Exited { code: i32 },
    Signaled { signal: i32 },
    SetupFailed { stage: Stage, errno: i32 },
    TimedOut,
    Oom,
    OutputLimit,
    Killed,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LaunchOutcome {
    pub pid: u32,
    pub generation: u64,
    pub reason: LaunchReason,
    pub exit_code: i32,
    pub used_clone3: bool,
    pub cgroup_stats: Option<CgroupEvents>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub elapsed: std::time::Duration,
    pub queue_duration: std::time::Duration,
}

impl LaunchOutcome {
    pub(super) fn unspawned(generation: u64, reason: LaunchReason) -> Self {
        Self {
            pid: 0,
            generation,
            exit_code: reason.exit_code(),
            reason,
            used_clone3: false,
            cgroup_stats: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            elapsed: std::time::Duration::ZERO,
            queue_duration: std::time::Duration::ZERO,
        }
    }
}

#[derive(Debug)]
pub enum LaunchError {
    InvalidPlan(String),
    Unsupported(&'static str),
    ExecutableNotFound,
    ExecutableDenied,
    Io(io::Error),
    WorkerStopped,
}

impl From<io::Error> for LaunchError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPlan(error) => write!(f, "invalid launch plan: {error}"),
            Self::Unsupported(error) => write!(f, "execution unavailable: {error}"),
            Self::ExecutableNotFound => f.write_str("executable not found in prepared PATH"),
            Self::ExecutableDenied => f.write_str("PATH candidates exist but are not executable"),
            Self::Io(error) => write!(f, "launch infrastructure: {error}"),
            Self::WorkerStopped => f.write_str("launcher thread has stopped"),
        }
    }
}

impl Error for LaunchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl LaunchReason {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Exited { code } => *code,
            Self::Signaled { signal } => 128 + signal,
            Self::TimedOut => 124,
            Self::Oom | Self::Killed | Self::Revoked => 128 + libc::SIGKILL,
            Self::SetupFailed {
                stage: Stage::Exec,
                errno: libc::ENOENT,
            } => 127,
            Self::SetupFailed {
                stage: Stage::Exec,
                errno: libc::EACCES | libc::EPERM,
            }
            | Self::SetupFailed {
                stage: Stage::ScriptPath,
                errno: libc::EOPNOTSUPP,
            } => 126,
            Self::SetupFailed { .. } | Self::OutputLimit => 125,
        }
    }
}
