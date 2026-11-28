//! Windows process-container launch primitives for the trusted runtime.
#![cfg(windows)]

use mxc_sdk::{mxc_common::cmdline, v1};
use std::io;

mod backend;
mod job;
mod launcher;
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

fn spawn(request: LaunchRequest) -> io::Result<v1::MxcProcess> {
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
    native.working_directory = Some(request.cwd);
    native.environment = Some(request.environment);
    native.filesystem = Some(v1::FilesystemPolicy {
        readonly_paths: request.read_only,
        readwrite_paths: request.read_write,
        denied_paths: request.deny,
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
    v1::spawn_with_extended_options(native, v1::SpawnExtendedOptions::default())
        .map_err(|_| io::Error::other("MXC process creation failed"))
}
