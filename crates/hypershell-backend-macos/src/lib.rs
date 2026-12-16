//! Native macOS Seatbelt installation and process-group lifecycle.
#![cfg(target_os = "macos")]

mod capture;
mod compiled;
mod input;
mod launcher;
mod probe;
mod scratch;
mod seatbelt;

pub use launcher::exec_helper;
pub use probe::probe_helper;

use hypershell_core::{
    backend::{Backend, BackendDescriptor, BackendProbe, Boundary, ControlSupport, PreparedTask},
    execution::{CleanupScope, ExecutionError, JobSpec},
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

pub const BACKEND: &str = "macos.seatbelt";
const CLEANUP_SCOPE: CleanupScope = CleanupScope::ProcessGroup;

/// A Seatbelt backend uses the application binary's dedicated helper entries.
pub struct MacosBackend {
    launcher: Arc<launcher::Launcher>,
    verification: OnceLock<Result<(), String>>,
}

impl MacosBackend {
    pub fn new() -> Result<Self, ExecutionError> {
        Ok(Self {
            launcher: Arc::new(launcher::Launcher::default()),
            verification: OnceLock::new(),
        })
    }

    fn verify(&self) -> Result<(), &str> {
        self.verification
            .get_or_init(|| probe::verify().map_err(|error| error.to_string()))
            .as_ref()
            .map(|_| ())
            .map_err(String::as_str)
    }
}

impl Backend for MacosBackend {
    fn supports_output_streaming(&self) -> bool {
        true
    }

    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: BACKEND,
            boundary: Boundary::Process,
            cleanup_scope: CLEANUP_SCOPE,
        }
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        let verification = self.verify();
        Ok(BackendProbe {
            controls: controls(true),
            blockers: verification
                .as_ref()
                .err()
                .map(|reason| (*reason).to_owned())
                .into_iter()
                .collect(),
            details: json!({
                "seatbelt": verification.is_ok(),
                "network_modes": ["offline", "localhost_tcp"],
                "default_network_mode": "host",
                "filesystem": "path_access",
                "cleanup_scope": CLEANUP_SCOPE,
                "descendant_cleanup": "unconfirmed",
                "isolation": {
                    "process_view": ControlSupport::Partial,
                    "ipc_scope": ControlSupport::Partial,
                    "hostname_scope": ControlSupport::Unsupported,
                },
            }),
        })
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        self.verify()
            .map_err(|reason| ExecutionError::Unsupported(reason.to_owned()))?;
        Ok(Box::new(seatbelt::LaunchPlan::prepare(
            job,
            Arc::clone(&self.launcher),
        )?))
    }
}

fn controls(native_rules: bool) -> BTreeMap<String, ControlSupport> {
    use ControlSupport::*;
    [
        ("identity", Native),
        ("filesystem", Equivalent),
        (hypershell_core::backend::EXPANSION_CONTROL, Equivalent),
        ("network", Equivalent),
        ("isolation", Partial),
        ("capabilities.linux", NotApplicable),
        ("syscalls", Unsupported),
        (
            hypershell_core::policy::v1::seatbelt::CONTROL,
            if native_rules { Native } else { NotApplicable },
        ),
    ]
    .into_iter()
    .map(|(control, support)| (control.to_owned(), support))
    .collect()
}
