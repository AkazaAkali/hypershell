//! Policy ceilings for supervised Linux jobs.
use super::LaunchError;
use hypershell_policy::v1::Resources;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub(super) struct ResourceBudget {
    pub(super) wall_time_ms: u64,
    pub(super) stdout_max: u64,
    pub(super) stderr_max: u64,
}

impl ResourceBudget {
    pub(super) fn new(declaration: &Resources) -> Result<Self, LaunchError> {
        let budget = Self {
            wall_time_ms: declaration.wall_time,
            stdout_max: declaration.stdout_max,
            stderr_max: declaration.stderr_max,
        };
        if Instant::now().checked_add(budget.wall_time()).is_none() {
            return Err(LaunchError::Unsupported(
                "resources.wall_time cannot be represented by the runtime's monotonic clock",
            ));
        }
        Ok(budget)
    }

    pub(super) fn wall_time(self) -> Duration {
        Duration::from_millis(self.wall_time_ms)
    }
}
