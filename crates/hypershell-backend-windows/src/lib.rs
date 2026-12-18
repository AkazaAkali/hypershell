//! Windows process-container launch primitives for the trusted runtime.
#![cfg(windows)]

use hypershell_core::execution::ExecutionError;
use mxc_sdk::{mxc_common::cmdline, v1};
use std::io;

mod backend;
mod compatibility;
mod deny_glob;
mod job;
mod launcher;
mod legacy_account_secret;
mod legacy_acl;
#[cfg(feature = "legacy-dev-trial")]
mod legacy_boot;
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_file_plan;
mod legacy_identity;
mod legacy_installation;
mod legacy_journal;
mod legacy_journal_dir;
mod legacy_journal_io;
mod legacy_launch;
mod legacy_local_pipe;
mod legacy_network;
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_run_guard;
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_run_record;
// Kept disconnected from the status service until authorization and teardown are qualified.
#[cfg(feature = "legacy-dev-trial")]
mod legacy_namespace;
#[cfg(feature = "legacy-dev-trial")]
mod legacy_provision;
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_registration;
mod legacy_run_request;
mod legacy_service;
mod legacy_token;
#[cfg(feature = "legacy-dev-trial")]
mod legacy_trial;
mod python;
pub use backend::{WindowsBackend, WindowsLegacyBackend};
pub use launcher::run_helper;
#[cfg(feature = "cli")]
pub use legacy_service::run_service_dispatcher;
#[cfg(feature = "legacy-dev-trial")]
pub use legacy_provision::provision_legacy;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct LaunchRequest {
    pub argv: Vec<String>,
    pub cwd: String,
    pub environment: Vec<(String, String)>,
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
    pub deny: Vec<String>,
}

struct Capabilities {
    psec: bool,
    deny_paths: bool,
    blocker: Option<String>,
}

fn capabilities() -> io::Result<Capabilities> {
    let result = v1::probe(None).map_err(|error| io::Error::other(error.to_string()))?;
    let psec = result.probes.base_container_api_present;
    Ok(Capabilities {
        psec,
        deny_paths: result.probes.base_container_supports_deny_paths,
        blocker: compatibility::launch_blocker(psec, result.error.as_deref()),
    })
}

fn native_request(request: &LaunchRequest) -> io::Result<v1::ContainerRequest> {
    if request.argv.is_empty() || request.environment.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MXC requires explicit argv and an explicit environment",
        ));
    }
    let command = cmdline::cmdline_from_argv_for_context(
        &request.argv,
        cmdline::CommandLineContext::WindowsCreateProcess,
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MXC command line"))?;
    let mut native = v1::ContainerRequest::new(command);
    native.containment = v1::Containment::ProcessContainer(Default::default());
    // Windows PowerShell needs Win32k system calls during initialization.
    native.ui = Some(v1::UiPolicy {
        disable: false,
        ..Default::default()
    });
    native.working_directory = Some(request.cwd.clone());
    native.environment = Some(request.environment.clone());
    native.filesystem = Some(v1::FilesystemPolicy {
        readonly_paths: request.read_only.clone(),
        readwrite_paths: request.read_write.clone(),
        denied_paths: request.deny.clone(),
        ..Default::default()
    });
    native.network = Some(v1::NetworkPolicy {
        ingress: Some(v1::NetworkIngressPolicy {
            default: Some(v1::NetworkAction::Deny),
            host_loopback: Some(v1::NetworkAction::Deny),
        }),
        egress: Some(v1::NetworkEgressPolicy {
            default: Some(v1::NetworkAction::Deny),
            ..Default::default()
        }),
        ..Default::default()
    });
    Ok(native)
}

fn probe_request(request: &LaunchRequest) -> Result<(), ExecutionError> {
    let native =
        native_request(request).map_err(|error| ExecutionError::Unsupported(error.to_string()))?;
    let report = v1::probe(Some(&native)).map_err(|error| match error.code {
        v1::ErrorCode::MalformedRequest | v1::ErrorCode::PolicyValidation => {
            ExecutionError::Rejected(error.to_string())
        }
        _ => io::Error::other(format!("MXC request capability probe failed: {error}")).into(),
    })?;
    if let Some(reason) = report.error {
        return Err(ExecutionError::Unsupported(reason));
    }
    if !report.probes.base_container_api_present {
        return Err(ExecutionError::Unsupported("MXC PSEC unavailable".into()));
    }
    Ok(())
}

fn spawn(request: &LaunchRequest) -> io::Result<v1::MxcProcess> {
    v1::spawn_with_extended_options(
        native_request(request)?,
        v1::SpawnExtendedOptions::default(),
    )
    .map_err(|error| io::Error::other(format!("MXC process creation failed: {error}")))
}
