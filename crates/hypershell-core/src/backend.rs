//! Contract between the controller and an injected native execution backend.

use crate::execution::{CleanupScope, ExecutionError, JobSpec, TerminationReason};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt::Debug,
    sync::{
        atomic::{AtomicU32, AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    Process,
    GuestKernel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BackendDescriptor {
    pub id: &'static str,
    pub boundary: Boundary,
    pub cleanup_scope: CleanupScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlSupport {
    Native,
    Equivalent,
    Partial,
    Unsupported,
    NotApplicable,
}

impl ControlSupport {
    pub(crate) fn satisfies(self) -> bool {
        matches!(self, Self::Native | Self::Equivalent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        descriptor: BackendDescriptor,
        filesystem: ControlSupport,
        blocked: bool,
    }

    impl Backend for Fake {
        fn descriptor(&self) -> BackendDescriptor {
            self.descriptor
        }

        fn probe(&self) -> Result<BackendProbe, ExecutionError> {
            Ok(BackendProbe {
                controls: [("filesystem".into(), self.filesystem)].into(),
                blockers: self
                    .blocked
                    .then(|| "mechanism unavailable".into())
                    .into_iter()
                    .collect(),
                details: Value::Null,
            })
        }

        fn prepare(&self, _: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
            unreachable!("candidate selection must not prepare an execution")
        }
    }

    fn backend(
        id: &'static str,
        boundary: Boundary,
        filesystem: ControlSupport,
    ) -> Arc<dyn Backend> {
        Arc::new(Fake {
            descriptor: BackendDescriptor {
                id,
                boundary,
                cleanup_scope: CleanupScope::ProcessTree,
            },
            filesystem,
            blocked: false,
        })
    }

    #[test]
    fn preferences_cannot_bypass_boundary_or_control_support() {
        let registry = BackendRegistry::new(vec![
            backend("first", Boundary::Process, ControlSupport::Native),
            backend("second", Boundary::GuestKernel, ControlSupport::Partial),
            backend("third", Boundary::GuestKernel, ControlSupport::Equivalent),
        ])
        .unwrap();
        let preferred = ["first".into(), "second".into()];
        let required = ["filesystem".into()];
        assert_eq!(
            registry
                .select("auto", &preferred, Boundary::GuestKernel, &required)
                .unwrap()
                .descriptor()
                .id,
            "third"
        );
        assert!(registry
            .select("second", &[], Boundary::Process, &required)
            .is_err());
        assert!(registry
            .select("missing", &[], Boundary::Process, &required)
            .is_err());
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendProbe {
    pub controls: BTreeMap<String, ControlSupport>,
    pub blockers: Vec<String>,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreparationReport {
    pub backend: &'static str,
    pub cleanup_scope: CleanupScope,
    pub controls: BTreeMap<String, ControlSupport>,
    pub details: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub enum Stage {
    ParentDeathSignal,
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
}

pub trait Backend: Send + Sync {
    fn descriptor(&self) -> BackendDescriptor;
    fn probe(&self) -> Result<BackendProbe, ExecutionError>;
    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError>;
}

/// A successful prepare returns a handle that owns the backend's native state.
/// It is consumed by launch or discarded with an observable cleanup result.
pub trait PreparedTask: Send + Debug {
    fn report(&self) -> &PreparationReport;
    fn effective_policy(&self) -> &Value;
    fn execute(self: Box<Self>, control: Arc<TaskControl>) -> Result<TaskOutcome, ExecutionError>;
    fn discard(self: Box<Self>) -> Result<(), ExecutionError>;
}

#[derive(Debug)]
pub struct TaskOutcome {
    pub pid: Option<u32>,
    pub reason: TerminationReason,
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub elapsed: Duration,
    pub queue_duration: Duration,
    pub cleanup_completed: bool,
    pub details: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskSignal {
    Interrupt,
    Terminate,
    WindowChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStop {
    Killed,
    Revoked,
}

/// Shared state for an opaque task, with semantic signals instead of native
/// integers or descriptors. The backend publishes the PID after installation.
#[derive(Debug)]
pub struct TaskControl {
    timeout: Option<Duration>,
    output_limit: usize,
    direct_stdio: bool,
    stop: AtomicU8,
    signals: AtomicU8,
    pid: AtomicU32,
}

impl TaskControl {
    pub fn new(timeout: Option<Duration>, output_limit: usize, direct_stdio: bool) -> Self {
        Self {
            timeout,
            output_limit,
            direct_stdio,
            stop: AtomicU8::new(0),
            signals: AtomicU8::new(0),
            pid: AtomicU32::new(0),
        }
    }

    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    pub fn output_limit(&self) -> usize {
        self.output_limit
    }

    /// The caller asked for its real stdio to reach the payload directly.
    pub fn direct_stdio(&self) -> bool {
        self.direct_stdio
    }

    pub fn request_stop(&self, reason: TaskStop) {
        let value = match reason {
            TaskStop::Killed => 1,
            TaskStop::Revoked => 2,
        };
        let _ = self
            .stop
            .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn stop_reason(&self) -> Option<TaskStop> {
        match self.stop.load(Ordering::Acquire) {
            1 => Some(TaskStop::Killed),
            2 => Some(TaskStop::Revoked),
            _ => None,
        }
    }

    pub fn request_signal(&self, signal: TaskSignal) {
        let bit = match signal {
            TaskSignal::Interrupt => 1,
            TaskSignal::Terminate => 2,
            TaskSignal::WindowChanged => 4,
        };
        self.signals.fetch_or(bit, Ordering::Release);
    }

    pub fn take_signals(&self) -> impl Iterator<Item = TaskSignal> {
        let pending = self.signals.swap(0, Ordering::AcqRel);
        [
            (1, TaskSignal::Interrupt),
            (2, TaskSignal::Terminate),
            (4, TaskSignal::WindowChanged),
        ]
        .into_iter()
        .filter_map(move |(bit, signal)| (pending & bit != 0).then_some(signal))
    }

    pub fn mark_started(&self, pid: u32) {
        self.pid.store(pid, Ordering::Release);
    }

    pub fn started_pid(&self) -> Option<u32> {
        let pid = self.pid.load(Ordering::Acquire);
        (pid != 0).then_some(pid)
    }
}

/// Only the application supplies concrete implementations. Candidate order is
/// stable and policy preferences never override the boundary or control gate.
#[derive(Default, Clone)]
pub struct BackendRegistry {
    backends: Vec<Arc<dyn Backend>>,
}

impl BackendRegistry {
    pub fn new(backends: Vec<Arc<dyn Backend>>) -> Result<Self, String> {
        for (index, backend) in backends.iter().enumerate() {
            let id = backend.descriptor().id;
            if backends[..index]
                .iter()
                .any(|entry| entry.descriptor().id == id)
            {
                return Err(format!("duplicate backend {id}"));
            }
        }
        Ok(Self { backends })
    }

    pub fn select(
        &self,
        requested: &str,
        preferences: &[String],
        boundary: Boundary,
        required_controls: &[String],
    ) -> Result<&dyn Backend, String> {
        let mut candidates: Vec<_> = self
            .backends
            .iter()
            .filter(|backend| requested == "auto" || backend.descriptor().id == requested)
            .collect();
        candidates.sort_by_key(|backend| {
            preferences
                .iter()
                .position(|id| id == backend.descriptor().id)
                .unwrap_or(usize::MAX)
        });
        let mut reasons = Vec::new();
        for backend in candidates {
            let descriptor = backend.descriptor();
            if descriptor.boundary < boundary {
                reasons.push(format!(
                    "{} cannot meet the {boundary:?} boundary",
                    descriptor.id
                ));
                continue;
            }
            let probe = match backend.probe() {
                Ok(probe) => probe,
                Err(error) => {
                    reasons.push(format!("{} probe failed: {error}", descriptor.id));
                    continue;
                }
            };
            if !probe.blockers.is_empty() {
                reasons.push(format!("{}: {}", descriptor.id, probe.blockers.join(", ")));
                continue;
            }
            let missing: Vec<_> = required_controls
                .iter()
                .filter(|name| {
                    !probe
                        .controls
                        .get(name.as_str())
                        .is_some_and(|state| state.satisfies())
                })
                .collect();
            if missing.is_empty() {
                return Ok(backend.as_ref());
            }
            reasons.push(format!("{} cannot enforce {missing:?}", descriptor.id));
        }
        if reasons.is_empty() {
            reasons.push(format!("backend {requested} is not available"));
        }
        Err(reasons.join("; "))
    }
}
