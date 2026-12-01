//! Windows process-container launch primitives for the trusted runtime.
#![cfg(windows)]

use mxc_sdk::{mxc_common::cmdline, v1};
use std::io;

mod backend;
mod job;
mod launcher;
mod python;
pub use backend::WindowsBackend;
pub use launcher::run_helper;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct LaunchRequest {
    pub argv: Vec<String>,
    pub cwd: String,
    pub environment: Vec<(String, String)>,
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Default)]
struct Capabilities {
    psec: bool,
    deny_paths: bool,
}

fn capabilities() -> Capabilities {
    match v1::probe(None) {
        Ok(result) if result.error.is_none() => Capabilities {
            psec: result.probes.base_container_api_present,
            deny_paths: result.probes.base_container_supports_deny_paths,
        },
        _ => Capabilities::default(),
    }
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

fn probe_request(request: &LaunchRequest) -> io::Result<()> {
    let native = native_request(request)?;
    let report = v1::probe(Some(&native))
        .map_err(|_| io::Error::other("MXC request capability probe failed"))?;
    if report.error.is_some() || !report.probes.base_container_api_present {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native MXC cannot serve the request",
        ));
    }
    Ok(())
}

fn spawn(request: &LaunchRequest) -> io::Result<v1::MxcProcess> {
    v1::spawn_with_extended_options(
        native_request(request)?,
        v1::SpawnExtendedOptions::default(),
    )
    .map_err(|_| io::Error::other("MXC process creation failed"))
}
