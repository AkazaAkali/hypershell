//! Native Seatbelt backend. No cgroup or full descendant-reaping claim.
mod compiled;
mod launcher;
pub(crate) mod probe;
mod scratch;
mod seatbelt;
pub use launcher::Launcher;
pub use seatbelt::{KernelEnforcementReport, LaunchPlan};
#[derive(Debug, Clone)]
pub struct TerminalIo;
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CgroupEvents;
pub use launcher::exec_helper;
pub use probe::probe_helper;
