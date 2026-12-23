//! Native dependency injection at the application entry point.

use hypershell_core::{
    backend::{Backend, BackendDescriptor, BackendProbe, BackendRegistry},
    execution::Runtime,
};
#[cfg(unix)]
use std::ffi::CString;
use std::{io, sync::Arc};

#[cfg(target_os = "linux")]
#[path = "learn.rs"]
mod collector;

#[cfg(target_os = "linux")]
pub use collector::run as learn;

#[cfg(any(target_os = "macos", windows))]
pub fn learn(
    _output: &std::path::Path,
    _timeout: u32,
    _argv: Vec<std::ffi::OsString>,
) -> io::Result<std::process::ExitCode> {
    eprintln!("hypershell: the current platform does not provide a policy learner");
    Ok(std::process::ExitCode::from(126))
}

#[cfg(target_os = "linux")]
fn native() -> io::Result<Arc<dyn Backend>> {
    linux_backend(None)
}

#[cfg(target_os = "linux")]
fn linux_backend(
    observer: Option<Arc<dyn hypershell_backend_linux::DenialObserver>>,
) -> io::Result<Arc<dyn Backend>> {
    let mut backend = hypershell_backend_linux::LinuxBackend::new().map_err(io::Error::other)?;
    if let Some(observer) = observer {
        backend = backend.with_denial_audit(observer);
    }
    Ok(Arc::new(backend))
}

#[cfg(target_os = "macos")]
fn native() -> io::Result<Arc<dyn Backend>> {
    use hypershell_backend_macos::MacosBackend;
    MacosBackend::new()
        .map(|backend| Arc::new(backend) as Arc<dyn Backend>)
        .map_err(io::Error::other)
}

#[cfg(windows)]
fn native() -> io::Result<Arc<dyn Backend>> {
    Ok(Arc::new(
        hypershell_backend_windows::WindowsBackend::default(),
    ))
}

fn probe_native(backend: &dyn Backend) -> io::Result<BackendProbe> {
    backend
        .probe()
        .map_err(|error| io::Error::other(format!("native capability probe failed: {error}")))
}

pub fn probe() -> io::Result<(BackendDescriptor, BackendProbe)> {
    let backend = native()?;
    let descriptor = backend.descriptor();
    Ok((descriptor, probe_native(backend.as_ref())?))
}

pub fn runtime_for(
    snapshot: &hypershell_core::policy::PolicySnapshot,
) -> io::Result<(Runtime, BackendDescriptor, BackendProbe)> {
    runtime_with_policy(Some(snapshot), native()?)
}

pub fn runtime() -> io::Result<(Runtime, BackendDescriptor, BackendProbe)> {
    runtime_with_policy(None, native()?)
}

#[cfg(target_os = "linux")]
pub fn runtime_with_observer(
    snapshot: &hypershell_core::policy::PolicySnapshot,
    observer: Option<Arc<dyn hypershell_backend_linux::DenialObserver>>,
) -> io::Result<(Runtime, BackendDescriptor, BackendProbe)> {
    runtime_with_policy(Some(snapshot), linux_backend(observer)?)
}

fn runtime_with_policy(
    snapshot: Option<&hypershell_core::policy::PolicySnapshot>,
    backend: Arc<dyn Backend>,
) -> io::Result<(Runtime, BackendDescriptor, BackendProbe)> {
    #[cfg(windows)]
    let (backends, observation) = {
        let legacy: Arc<dyn Backend> = Arc::new(hypershell_backend_windows::WindowsLegacyBackend);
        let observation = if snapshot
            .is_some_and(|policy| policy.declaration().runtime.backend == legacy.descriptor().id)
        {
            Arc::clone(&legacy)
        } else {
            Arc::clone(&backend)
        };
        (vec![backend, legacy], observation)
    };
    #[cfg(not(windows))]
    let (backends, observation) = (vec![Arc::clone(&backend)], backend);
    let descriptor = observation.descriptor();
    let probe = match snapshot {
        Some(policy) => observation
            .probe_for_policy(policy)
            .map_err(io::Error::other)?,
        None => probe_native(observation.as_ref())?,
    };
    let registry = BackendRegistry::new(backends).map_err(io::Error::other)?;
    Ok((
        Runtime::new(registry).map_err(io::Error::other)?,
        descriptor,
        probe,
    ))
}

#[cfg(target_os = "linux")]
pub fn is_path_descriptor(flags: libc::c_int) -> bool {
    flags & libc::O_PATH != 0
}

#[cfg(target_os = "macos")]
pub fn is_path_descriptor(_flags: libc::c_int) -> bool {
    false
}

#[cfg(target_os = "linux")]
pub fn stdio_reopen_path(fd: libc::c_int) -> Option<CString> {
    Some(CString::new(format!("/proc/self/fd/{fd}")).expect("numeric descriptor"))
}

#[cfg(target_os = "macos")]
pub fn stdio_reopen_path(_fd: libc::c_int) -> Option<CString> {
    None
}

#[cfg(target_os = "linux")]
pub fn handle_native_helper() -> Option<io::Result<()>> {
    None
}

#[cfg(target_os = "macos")]
pub fn handle_native_helper() -> Option<io::Result<()>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let selector = args.first()?.to_str()?;
    match selector {
        "__seatbelt_exec" => hypershell_backend_macos::exec_helper(&args[1..]),
        "__seatbelt_probe" => Some(hypershell_backend_macos::probe_helper()),
        _ => None,
    }
}

#[cfg(windows)]
pub fn handle_native_helper() -> Option<io::Result<()>> {
    #[cfg(feature = "legacy-dev-trial")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__legacy-provision")) {
        return Some(hypershell_backend_windows::provision_legacy(
            &std::env::args_os().skip(2).collect::<Vec<_>>(),
        ));
    }
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("__legacy-service")])
    {
        return Some(hypershell_backend_windows::run_service_dispatcher());
    }
    (std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--__hypershell-mxc")))
        .then(|| hypershell_backend_windows::run_helper())
}
