//! Parent-built launch plans and a dedicated fork/exec launcher.
//!
//! Execution requires namespace/seccomp compilation, with optional Landlock. Unsupported
//! policy features fail closed until their work packages are implemented.

mod capture;
#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(target_os = "linux")]
mod child;
mod command;
mod control;
mod input;
pub use command::LaunchSpec;
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "linux")]
mod launcher;
#[cfg(target_os = "linux")]
pub(crate) mod namespace;
#[cfg(target_os = "linux")]
pub(crate) mod output;
#[cfg(target_os = "linux")]
mod plan;
#[cfg(target_os = "linux")]
pub(crate) mod reaper;
#[cfg(target_os = "linux")]
mod seccomp;
#[cfg(target_os = "linux")]
mod terminal;
#[cfg(target_os = "linux")]
mod zygote;

#[cfg(target_os = "linux")]
pub use cgroup::CgroupEvents;
pub use control::{LaunchControl, LaunchStopReason, DEFAULT_MAX_OUTPUT_BYTES};
#[cfg(target_os = "linux")]
pub use launcher::Launcher;
#[cfg(target_os = "linux")]
pub use plan::{
    CgroupTarget, DirectoryGrantReport, KernelEnforcementReport, LandlockRuleSpec, LaunchPlan,
};
#[cfg(target_os = "linux")]
pub use terminal::TerminalIo;
#[cfg(target_os = "linux")]
pub use zygote::ClonePolicy;

#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(target_os = "macos")]
pub use macos::{CgroupEvents, KernelEnforcementReport, LaunchPlan, Launcher, TerminalIo};

/// Stable identifier of the compiled isolation backend, reported verbatim in
/// `check` / `check --probe-only` output and in the prepared-job report. Defined
/// once per platform so the CLI and the enforcement report cannot drift.
#[cfg(target_os = "linux")]
pub const BACKEND: &str = "linux";
#[cfg(target_os = "macos")]
pub const BACKEND: &str = "macos-seatbelt";

/// Cleanup guarantee the backend actually provides: Linux's subreaper always
/// reaps the whole process tree, while Seatbelt only guarantees the original
/// process group. This is a fixed backend property, not per-run evidence, so it
/// lives next to the backend definition rather than being re-assembled per call.
#[cfg(target_os = "linux")]
pub const CLEANUP_SCOPE: &str = "process_tree";
#[cfg(target_os = "macos")]
pub const CLEANUP_SCOPE: &str = "process_group";

use serde::Serialize;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::{error::Error, fmt, io};

/// Keep internal descriptors out of stdio holes left by an embedding caller.
/// Called only in the parent, before descriptors become child inputs.
#[cfg(target_os = "linux")]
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
}

#[cfg(target_os = "linux")]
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
            _ => return None,
        })
    }
}

/// Child writes only this fixed-size record. Formatting is parent-only.
#[cfg(target_os = "linux")]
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
    /// Execution finished, but macOS cannot prove every descendant has exited.
    #[cfg(target_os = "macos")]
    CleanupUnconfirmed(Box<LaunchOutcome>),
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
            #[cfg(target_os = "macos")]
            Self::CleanupUnconfirmed(_) => {
                f.write_str("descendant cleanup unconfirmed on macOS; scratch retained")
            }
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
#[cfg(target_os = "macos")]
pub use macos::{exec_helper, probe_helper};
