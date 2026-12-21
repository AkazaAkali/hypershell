//! Policy ceilings for supervised Linux jobs.
use super::LaunchError;
use hypershell_policy::v1::Resources;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub(super) struct ResourceBudget {
    pub(super) wall_time_ms: Option<u64>,
    pub(super) stdout_max: Option<u64>,
    pub(super) stderr_max: Option<u64>,
}

impl ResourceBudget {
    pub(super) fn new(declaration: &Resources) -> Result<Self, LaunchError> {
        let budget = Self {
            wall_time_ms: declaration.wall_time_ms(),
            stdout_max: (declaration.stdout_max != 0).then_some(declaration.stdout_max),
            stderr_max: (declaration.stderr_max != 0).then_some(declaration.stderr_max),
        };
        if budget
            .wall_time()
            .is_some_and(|limit| Instant::now().checked_add(limit).is_none())
        {
            return Err(LaunchError::Unsupported(
                "resources.wall_time cannot be represented by the runtime's monotonic clock",
            ));
        }
        Ok(budget)
    }

    pub(super) fn wall_time(self) -> Option<Duration> {
        self.wall_time_ms.map(Duration::from_millis)
    }
}
