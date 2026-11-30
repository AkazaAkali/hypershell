use hypershell_core::backend::{TaskControl, TaskSignal, TaskStop};
use std::{
    sync::{
        atomic::{AtomicU32, AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchStopReason {
    Killed,
    Revoked,
}

/// Per-request control. It carries no pid-based authority to another job.
#[derive(Debug)]
pub struct LaunchControl {
    pub(super) timeout: Option<Duration>,
    pub(super) max_output_bytes: Option<u64>,
    pub(super) capture: bool,
    pub(super) interactive_stdio: bool,
    stop: AtomicU8,
    signals: AtomicU8,
    pid: AtomicU32,
    started: Mutex<Option<Instant>>,
    pub(super) task: Option<Arc<TaskControl>>,
}

impl LaunchControl {
    pub fn new(timeout: Option<Duration>, max_output_bytes: Option<u64>) -> Self {
        Self {
            timeout,
            max_output_bytes,
            capture: true,
            interactive_stdio: false,
            stop: AtomicU8::new(0),
            signals: AtomicU8::new(0),
            pid: AtomicU32::new(0),
            started: Mutex::new(None),
            task: None,
        }
    }
    pub(crate) fn for_task(task: Arc<TaskControl>) -> Self {
        Self {
            task: Some(Arc::clone(&task)),
            interactive_stdio: task.interactive_stdio(),
            ..Self::new(task.timeout(), Some(task.output_limit() as u64))
        }
    }

    pub(super) fn inherited() -> Self {
        Self {
            capture: false,
            ..Self::new(None, None)
        }
    }
    /// Managed capture with the caller's interactive request honored only
    /// where it is safe; see the launcher's capture decision.
    #[cfg(test)]
    pub(crate) fn interactive() -> Self {
        Self {
            capture: false,
            interactive_stdio: true,
            ..Self::new(None, None)
        }
    }
    pub(super) fn timeout(&self, limits: &crate::policy::Limits) -> Option<Duration> {
        let policy = limits.timeout_ms().map(Duration::from_millis);
        match (self.timeout, policy) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        }
    }
    pub(super) fn output_limit(
        &self,
        limits: &crate::policy::Limits,
    ) -> Result<usize, super::LaunchError> {
        let limit = match (self.max_output_bytes, limits.max_output_bytes()) {
            (Some(left), Some(right)) => left.min(right),
            (Some(limit), None) | (None, Some(limit)) => limit,
            (None, None) => DEFAULT_MAX_OUTPUT_BYTES,
        };
        usize::try_from(limit).map_err(|_| {
            super::LaunchError::InvalidPlan("output budget exceeds address space".into())
        })
    }
    pub fn request_stop(&self, reason: LaunchStopReason) {
        let value = match reason {
            LaunchStopReason::Killed => 1,
            LaunchStopReason::Revoked => 2,
        };
        let _ = self
            .stop
            .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire);
    }
    /// Queue only supported terminal control signals, including before exec.
    pub fn request_signal(&self, signal: i32) -> std::io::Result<()> {
        let bit = match signal {
            libc::SIGINT => 1,
            libc::SIGTERM => 2,
            libc::SIGWINCH => 4,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "only SIGINT, SIGTERM and SIGWINCH may be forwarded",
                ))
            }
        };
        self.signals.fetch_or(bit, Ordering::Release);
        Ok(())
    }
    pub(crate) fn take_signals(&self) -> impl Iterator<Item = i32> + '_ {
        let pending = self.signals.swap(0, Ordering::AcqRel);
        let forwarded = self
            .task
            .as_ref()
            .into_iter()
            .flat_map(|task| task.take_signals());
        [(1, libc::SIGINT), (2, libc::SIGTERM), (4, libc::SIGWINCH)]
            .into_iter()
            .filter_map(move |(bit, signal)| (pending & bit != 0).then_some(signal))
            .chain(forwarded.map(|signal| match signal {
                TaskSignal::Interrupt => libc::SIGINT,
                TaskSignal::Terminate => libc::SIGTERM,
                TaskSignal::WindowChanged => libc::SIGWINCH,
            }))
    }
    pub(crate) fn stop_reason(&self) -> Option<LaunchStopReason> {
        if let Some(reason) = self.task.as_ref().and_then(|task| task.stop_reason()) {
            return Some(match reason {
                TaskStop::Killed => LaunchStopReason::Killed,
                TaskStop::Revoked => LaunchStopReason::Revoked,
            });
        }
        match self.stop.load(Ordering::Acquire) {
            1 => Some(LaunchStopReason::Killed),
            2 => Some(LaunchStopReason::Revoked),
            _ => None,
        }
    }
    pub fn started_pid(&self) -> Option<u32> {
        match self.pid.load(Ordering::Acquire) {
            0 => None,
            pid => Some(pid),
        }
    }
    pub fn elapsed(&self) -> Option<Duration> {
        self.started
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .map(|at| at.elapsed())
    }
    pub(crate) fn mark_started(&self, pid: u32) {
        *self
            .started
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(Instant::now());
        self.pid.store(pid, Ordering::Release);
        if let Some(task) = self.task.as_ref() {
            task.mark_started(pid);
        }
    }
}

impl Default for LaunchControl {
    fn default() -> Self {
        Self::new(None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_signals_remain_pending_across_start_and_coalesce() {
        let control = LaunchControl::default();
        assert!(control.request_signal(libc::SIGKILL).is_err());
        control.request_signal(libc::SIGINT).unwrap();
        control.request_signal(libc::SIGINT).unwrap();
        control.request_signal(libc::SIGTERM).unwrap();
        control.request_signal(libc::SIGWINCH).unwrap();
        control.mark_started(123);
        assert_eq!(
            control.take_signals().collect::<Vec<_>>(),
            [libc::SIGINT, libc::SIGTERM, libc::SIGWINCH]
        );
        assert_eq!(control.take_signals().count(), 0);
    }
}
