//! Process-shared mitmdump backend for the Linux managed network gateway.
//!
//! One standard `mitmdump` process is started lazily per Hypershell process and
//! reused by every managed job. Each job has its own policy and audit files.
//! The trusted launcher bridge registers the upstream socket's source port
//! before connecting; the gateway addon uses that port to select the job
//! context for every flow.

mod policy;
pub(crate) use policy::{policy_json, PolicyError};

use crate::{audit::AuditCapture, model::AuditLogEntry};
use hypershell_policy::v1::Network;
use serde_json::Value;
use std::{
    env,
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;

const READY_TIMEOUT: Duration = Duration::from_secs(20);
const STOP_GRACE: Duration = Duration::from_secs(2);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(20);
const POLICY_ADDON: &str = include_str!("../../resources/mitmdump/policy_addon.py");
const STATE_DIR_ENV: &str = "HYPERSHELL_MITM_STATE_DIR";
const CLEANUP_DIR_ENV: &str = "HYPERSHELL_MITM_CLEANUP_DIR";

static SERVICE: Mutex<Option<Arc<MitmdumpService>>> = Mutex::new(None);
static JOB_SEQUENCE: AtomicU64 = AtomicU64::new(1);
static FILE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Resolve the standard `mitmdump` executable without starting it.
pub(crate) fn is_available() -> bool {
    resolve_binary().is_ok() && resolve_addon_override().is_ok()
}

fn shared_service() -> Result<Arc<MitmdumpService>, PolicyError> {
    let mut slot = SERVICE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(service) = slot.as_ref() {
        if service.is_alive() {
            return Ok(Arc::clone(service));
        }
        *slot = None;
    }
    let service = Arc::new(
        MitmdumpService::start().map_err(|error| PolicyError::Startup(error.to_string()))?,
    );
    *slot = Some(Arc::clone(&service));
    Ok(service)
}

/// Stop the process-shared mitmdump service once no job retains it.
///
/// The service is cleared from the process slot immediately. If a job still
/// owns an [`Arc`] to it, shutdown is deferred until that job drops.
pub(crate) fn shutdown_shared() {
    let service = SERVICE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    drop(service);
}

pub(crate) fn prepare_job(
    network: &Network,
    record_allowed: bool,
    container_id: &str,
) -> Result<MitmdumpJob, PolicyError> {
    let policy = policy_json(network, record_allowed, container_id)?;
    shared_service()?.prepare_job(policy)
}

fn resolve_binary() -> io::Result<PathBuf> {
    let configured = env::var_os("HYPERSHELL_MITMDPUMP_BIN").filter(|value| !value.is_empty());
    let executable = env::current_exe().ok();
    resolve_binary_from(configured.as_deref(), executable.as_deref())
}

fn resolve_binary_from(
    configured: Option<&OsStr>,
    current_exe: Option<&Path>,
) -> io::Result<PathBuf> {
    if let Some(configured) = configured {
        let path = PathBuf::from(configured);
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "HYPERSHELL_MITMDPUMP_BIN must be an absolute path: {}",
                    path.display()
                ),
            ));
        }
        if is_executable_file(&path) {
            return Ok(path);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "HYPERSHELL_MITMDPUMP_BIN must name an executable file: {}",
                path.display()
            ),
        ));
    }
    if let Some(candidate) = current_exe
        .and_then(Path::parent)
        .map(|parent| parent.join("mitmdump"))
        .filter(|candidate| is_executable_file(candidate))
    {
        return Ok(candidate);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "set HYPERSHELL_MITMDPUMP_BIN to an absolute executable path or install mitmdump next to hypershell",
    ))
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

fn resolve_addon_override() -> io::Result<Option<PathBuf>> {
    let Some(path) = env::var_os("HYPERSHELL_MITMDPUMP_ADDON").filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    let path = PathBuf::from(path);
    if !path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "HYPERSHELL_MITMDPUMP_ADDON must name a file: {}",
                path.display()
            ),
        ));
    }
    Ok(Some(path))
}

pub(crate) struct MitmdumpService {
    endpoint: SocketAddr,
    runtime_dir: Arc<PathBuf>,
    policies_dir: PathBuf,
    audits_dir: PathBuf,
    finish_dir: PathBuf,
    acks_dir: PathBuf,
    builtin_addon: bool,
    public_ca_dir: crate::ca_bundle::PublicCaDirectory,
    public_ca: PathBuf,
    public_ca_bundle: PathBuf,
    alive: Arc<AtomicBool>,
    shutdown: Mutex<Option<mpsc::Sender<()>>>,
    owner: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for MitmdumpService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MitmdumpService")
            .field("endpoint", &self.endpoint)
            .field("runtime_dir", &self.runtime_dir)
            .field("alive", &self.alive.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl MitmdumpService {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn start() -> io::Result<Self> {
        let runtime_dir = create_runtime_dir()?;
        let result = Self::start_in(&runtime_dir);
        if result.is_err() {
            let _ = fs::remove_dir_all(&runtime_dir);
        }
        result
    }

    fn start_in(runtime_dir: &Path) -> io::Result<Self> {
        let binary = resolve_binary()?;
        let conf_dir = runtime_dir.join("conf");
        let sources_dir = runtime_dir.join("sources");
        let policies_dir = runtime_dir.join("policies");
        let audits_dir = runtime_dir.join("audits");
        let finish_dir = runtime_dir.join("finish");
        let acks_dir = runtime_dir.join("acks");
        for directory in [
            &conf_dir,
            &sources_dir,
            &policies_dir,
            &audits_dir,
            &finish_dir,
            &acks_dir,
        ] {
            create_private_dir(directory)?;
        }

        let (addon, builtin_addon) = match resolve_addon_override()? {
            Some(path) => (path, false),
            None => {
                let path = runtime_dir.join("policy_addon.py");
                write_private_file(&path, POLICY_ADDON.as_bytes())?;
                (path, true)
            }
        };
        let process_log = runtime_dir.join("mitmdump.log");
        let upstream_ca = runtime_dir.join("upstream-ca.pem");
        let upstream_ca_bundle = crate::ca_bundle::upstream_ca_bundle()?;
        write_private_file(&upstream_ca, &upstream_ca_bundle)?;
        let listen_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let endpoint = SocketAddr::new(listen_ip, free_loopback_port(listen_ip)?);
        let ca_path = conf_dir.join("mitmproxy-ca-cert.pem");
        let expected_parent = unsafe { libc::getpid() };
        let alive = Arc::new(AtomicBool::new(true));
        let worker_alive = Arc::clone(&alive);
        let worker_runtime_dir = runtime_dir.to_path_buf();
        let worker_conf_dir = conf_dir.clone();
        let worker_binary = binary.clone();
        let worker_addon = addon.clone();
        let worker_process_log = process_log.clone();
        let worker_ca_path = ca_path.clone();
        let worker_upstream_ca = upstream_ca.clone();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (shutdown_tx, shutdown_rx) = mpsc::channel();

        let owner = thread::Builder::new()
            .name("hypershell-gateway-mitmdump".into())
            .spawn(move || {
                let result = spawn_mitmdump(
                    &worker_binary,
                    &worker_addon,
                    &worker_runtime_dir,
                    &worker_conf_dir,
                    &worker_process_log,
                    endpoint,
                    &worker_upstream_ca,
                    expected_parent,
                    &worker_ca_path,
                );
                match result {
                    Ok(mut child) => {
                        let ca_pem = fs::read(&worker_ca_path);
                        let ready = ca_pem.map(|ca_pem| (endpoint, ca_pem));
                        if ready.is_err() {
                            let _ = stop_child(&mut child);
                        }
                        let ready_ok = ready.is_ok();
                        let _ = ready_tx.send(ready);
                        if ready_ok && worker_alive.load(Ordering::Acquire) {
                            wait_for_shutdown(&mut child, shutdown_rx);
                        }
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                    }
                }
                worker_alive.store(false, Ordering::Release);
                let _ = fs::remove_dir_all(&worker_runtime_dir);
            })?;

        let ready = ready_rx.recv_timeout(READY_TIMEOUT + STOP_GRACE);
        let (endpoint, ca_pem) = match ready {
            Ok(Ok(ready)) => ready,
            Ok(Err(error)) => {
                let _ = owner.join();
                return Err(error);
            }
            Err(_) => {
                let _ = shutdown_tx.send(());
                let _ = owner.join();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mitmdump did not become ready",
                ));
            }
        };
        let (public_ca_dir, public_ca, public_ca_bundle) = match (|| {
            let directory = crate::ca_bundle::PublicCaDirectory::create()?;
            let (certificate, bundle) =
                crate::ca_bundle::write_public_ca_files(directory.path(), &ca_pem)?;
            Ok::<_, io::Error>((directory, certificate, bundle))
        })() {
            Ok(public) => public,
            Err(error) => {
                let _ = shutdown_tx.send(());
                let _ = owner.join();
                return Err(error);
            }
        };

        Ok(Self {
            endpoint,
            runtime_dir: Arc::new(runtime_dir.to_path_buf()),
            policies_dir,
            audits_dir,
            finish_dir,
            acks_dir,
            builtin_addon,
            public_ca_dir,
            public_ca,
            public_ca_bundle,
            alive,
            shutdown: Mutex::new(Some(shutdown_tx)),
            owner: Mutex::new(Some(owner)),
        })
    }

    pub(crate) fn prepare_job(self: &Arc<Self>, policy: Value) -> Result<MitmdumpJob, PolicyError> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(PolicyError::Startup(
                "shared mitmdump process is not running".into(),
            ));
        }
        let sequence = JOB_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("job-{sequence}");
        let policy_path = self.policies_dir.join(format!("{job_id}.json"));
        let audit_path = self.audits_dir.join(format!("{job_id}.jsonl"));
        let bytes = serde_json::to_vec_pretty(&policy).map_err(io::Error::other)?;
        if let Err(error) = write_private_file(&policy_path, &bytes) {
            return Err(PolicyError::Io(error));
        }
        Ok(MitmdumpJob {
            service: Arc::clone(self),
            job_id,
            policy_path,
            audit_path,
            finished: false,
        })
    }
}

impl Drop for MitmdumpService {
    fn drop(&mut self) {
        if let Ok(mut shutdown) = self.shutdown.lock() {
            if let Some(sender) = shutdown.take() {
                let _ = sender.send(());
            }
        }
        if let Ok(mut owner) = self.owner.lock() {
            if let Some(handle) = owner.take() {
                let _ = handle.join();
            }
        }
        if let Err(error) = self.public_ca_dir.cleanup() {
            crate::log_warn!("gateway", "shared mitmdump CA cleanup failed: {error}");
        }
    }
}

fn create_runtime_dir() -> io::Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = env::temp_dir().join(format!(
        "hypershell-gateway-mitmdump-{}-{stamp}",
        std::process::id()
    ));
    DirBuilder::new().mode(0o700).create(&root)?;
    Ok(root)
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

fn free_loopback_port(ip: IpAddr) -> io::Result<u16> {
    let listener = TcpListener::bind(SocketAddr::new(ip, 0))?;
    Ok(listener.local_addr()?.port())
}

fn open_log(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.flush()
}

fn child_path(binary: &Path) -> OsString {
    let mut path = OsString::new();
    if let Some(parent) = binary.parent() {
        path.push(parent);
        path.push(":");
    }
    if let Some(inherited) = env::var_os("PATH") {
        path.push(inherited);
    } else {
        path.push("/usr/bin:/bin");
    }
    path
}

#[allow(clippy::too_many_arguments)]
fn spawn_mitmdump(
    binary: &Path,
    addon: &Path,
    runtime_dir: &Path,
    conf_dir: &Path,
    process_log: &Path,
    endpoint: SocketAddr,
    upstream_ca: &Path,
    expected_parent: libc::pid_t,
    ca_path: &Path,
) -> io::Result<Child> {
    let log = open_log(process_log)?;
    let stderr = log.try_clone()?;
    let mut command = Command::new(binary);
    command
        .arg("--listen-host")
        .arg(endpoint.ip().to_string())
        .arg("--listen-port")
        .arg(endpoint.port().to_string())
        .arg("--set")
        .arg(format!("confdir={}", conf_dir.display()))
        .arg("--set")
        .arg("flow_detail=0")
        .arg("--set")
        .arg("ssl_insecure=false")
        .arg("-s")
        .arg(addon)
        .env_clear()
        .env("HOME", runtime_dir)
        .env("TMPDIR", runtime_dir)
        .env("PATH", child_path(binary))
        .env("PYTHONUNBUFFERED", "1")
        .env(STATE_DIR_ENV, runtime_dir)
        .env(CLEANUP_DIR_ENV, runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr));
    let mut trusted_ca = OsString::from("ssl_verify_upstream_trusted_ca=");
    trusted_ca.push(upstream_ca);
    command.arg("--set").arg(trusted_ca);
    #[cfg(target_os = "linux")]
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = expected_parent;

    let mut child = command.spawn()?;
    if let Err(error) = wait_ready(&mut child, endpoint, ca_path, READY_TIMEOUT) {
        let _ = stop_child(&mut child);
        return Err(error);
    }
    Ok(child)
}

fn wait_for_shutdown(child: &mut Child, shutdown: mpsc::Receiver<()>) {
    loop {
        match shutdown.recv_timeout(Duration::from_millis(50)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = stop_child(child);
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => {}
            },
        }
    }
}

fn wait_ready(
    child: &mut Child,
    endpoint: SocketAddr,
    ca_path: &Path,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!(
                "mitmdump exited before readiness: status={status:?} signal={:?}",
                status.signal()
            )));
        }
        if ca_ready(ca_path)
            && TcpStream::connect_timeout(&endpoint, Duration::from_millis(50)).is_ok()
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("mitmdump did not listen on {endpoint} within {timeout:?}"),
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn ca_ready(path: &Path) -> bool {
    fs::read(path).is_ok_and(|bytes| {
        bytes
            .windows(b"-----BEGIN CERTIFICATE-----".len())
            .any(|window| window == b"-----BEGIN CERTIFICATE-----")
            && bytes
                .windows(b"-----END CERTIFICATE-----".len())
                .any(|window| window == b"-----END CERTIFICATE-----")
    })
}

fn stop_child(child: &mut Child) -> io::Result<ExitStatus> {
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + STOP_GRACE;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    child.wait()
}

/// A prepared per-job policy/audit pair using the process-shared mitmdump.
pub(crate) struct MitmdumpJob {
    service: Arc<MitmdumpService>,
    job_id: String,
    policy_path: PathBuf,
    audit_path: PathBuf,
    finished: bool,
}

impl fmt::Debug for MitmdumpJob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MitmdumpJob")
            .field("endpoint", &self.service.endpoint)
            .field("job_id", &self.job_id)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl MitmdumpJob {
    pub(crate) fn endpoint(&self) -> SocketAddr {
        self.service.endpoint
    }

    pub(crate) fn ca_paths(&self) -> (&Path, &Path) {
        (
            self.service.public_ca.as_path(),
            self.service.public_ca_bundle.as_path(),
        )
    }

    pub(crate) fn attribution(&self) -> JobAttribution {
        JobAttribution {
            runtime_dir: Arc::clone(&self.service.runtime_dir),
            job_id: self.job_id.clone(),
        }
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn audit_path(&self) -> &Path {
        &self.audit_path
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn runtime_dir(&self) -> &Path {
        self.service.runtime_dir.as_path()
    }

    pub(crate) fn take_audit(&mut self) -> AuditCapture {
        if self.finished {
            return AuditCapture::default();
        }
        self.finished = true;
        let _ = fs::remove_file(&self.policy_path);
        let mut capture = AuditCapture::default();
        if self.service.builtin_addon {
            if let Err(error) = self.wait_for_drain() {
                capture
                    .errors
                    .push(format!("mitmdump in-flight request drain failed: {error}"));
            }
        }
        let audit = read_audit_file(&self.audit_path);
        capture.entries.extend(audit.entries);
        capture.errors.extend(audit.errors);
        self.cleanup();
        capture
    }

    fn wait_for_drain(&self) -> io::Result<()> {
        let finish_path = self.service.finish_dir.join(&self.job_id);
        let ack_path = self.service.acks_dir.join(&self.job_id);
        write_private_file(&finish_path, b"finish\n")?;
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        loop {
            match fs::read_to_string(&ack_path) {
                Ok(text) if text.trim() == "settled" => return Ok(()),
                Ok(text) if text.trim() == "audit-error" => {
                    return Err(io::Error::other("audit delivery failed"));
                }
                Ok(text) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("mitmdump returned invalid drain acknowledgement: {text:?}"),
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mitmdump did not acknowledge request drain before the deadline",
                ));
            }
            thread::sleep(DRAIN_POLL_INTERVAL);
        }
    }

    fn cleanup(&self) {
        let _ = fs::remove_file(&self.policy_path);
        let _ = fs::remove_file(&self.audit_path);
        let _ = fs::remove_file(self.service.finish_dir.join(&self.job_id));
        let _ = fs::remove_file(self.service.acks_dir.join(&self.job_id));
    }
}

fn read_audit_file(path: &Path) -> AuditCapture {
    let mut capture = AuditCapture::default();
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return capture,
        Err(error) => {
            capture
                .errors
                .push(format!("failed to read mitmdump audit file: {error}"));
            return capture;
        }
    };
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            capture
                .errors
                .push(format!("mitmdump audit file is not valid UTF-8: {error}"));
            return capture;
        }
    };
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditLogEntry>(line) {
            Ok(entry) => capture.entries.push(entry),
            Err(error) => capture.errors.push(format!(
                "failed to parse mitmdump audit record at line {}: {error}",
                index + 1
            )),
        }
    }
    capture
}

impl Drop for MitmdumpJob {
    fn drop(&mut self) {
        if !self.finished {
            self.cleanup();
        }
    }
}

/// Connection-level source-port attribution for the shared mitmdump service.
#[derive(Debug, Clone)]
pub(crate) struct JobAttribution {
    runtime_dir: Arc<PathBuf>,
    job_id: String,
}

impl JobAttribution {
    pub(crate) fn register_source(&self, port: u16) -> io::Result<SourceRegistration> {
        write_source_mapping(&self.runtime_dir, port, &self.job_id)?;
        Ok(SourceRegistration {
            runtime_dir: Arc::clone(&self.runtime_dir),
            job_id: self.job_id.clone(),
            port,
        })
    }
}

/// Removes one bridge source-port mapping when its TCP connection ends.
#[derive(Debug)]
pub(crate) struct SourceRegistration {
    runtime_dir: Arc<PathBuf>,
    job_id: String,
    port: u16,
}

impl Drop for SourceRegistration {
    fn drop(&mut self) {
        remove_source_mapping(&self.runtime_dir, self.port, &self.job_id);
    }
}

fn source_path(runtime_dir: &Path, port: u16) -> PathBuf {
    runtime_dir.join("sources").join(port.to_string())
}

fn write_source_mapping(runtime_dir: &Path, port: u16, job_id: &str) -> io::Result<()> {
    let sequence = FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = runtime_dir
        .join("sources")
        .join(format!(".{port}-{sequence}.tmp"));
    write_private_file(&temporary, format!("{job_id}\n").as_bytes())?;
    if let Err(error) = fs::rename(&temporary, source_path(runtime_dir, port)) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

fn remove_source_mapping(runtime_dir: &Path, port: u16, job_id: &str) {
    let path = source_path(runtime_dir, port);
    if fs::read_to_string(&path).is_ok_and(|current| current.trim() == job_id) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn executable_file(path: &Path) {
        fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn binary_resolution_requires_an_absolute_override() {
        let error = resolve_binary_from(Some(OsStr::new("bin/mitmdump")), None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("absolute path"));
    }

    #[test]
    fn binary_resolution_accepts_an_absolute_override() {
        let root = crate::test_support::TempDir::new().unwrap();
        let binary = root.path().join("mitmdump");
        executable_file(&binary);
        assert_eq!(
            resolve_binary_from(Some(binary.as_os_str()), None).unwrap(),
            binary
        );

        fs::set_permissions(&binary, fs::Permissions::from_mode(0o600)).unwrap();
        let error = resolve_binary_from(Some(binary.as_os_str()), None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn binary_resolution_only_uses_the_executable_sibling() {
        let root = crate::test_support::TempDir::new().unwrap();
        let executable = root.path().join("hypershell");
        let sibling = root.path().join("mitmdump");
        fs::write(&executable, b"hypershell").unwrap();
        executable_file(&sibling);
        assert_eq!(
            resolve_binary_from(None, Some(&executable)).unwrap(),
            sibling
        );

        fs::remove_file(root.path().join("mitmdump")).unwrap();
        let error = resolve_binary_from(None, Some(&executable)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn private_files_and_source_mappings_are_cleaned_up() {
        let root = crate::test_support::TempDir::new().unwrap();
        create_private_dir(&root.path().join("sources")).unwrap();
        let first = JobAttribution {
            runtime_dir: Arc::new(root.path().to_path_buf()),
            job_id: "job-1".into(),
        };
        let second = JobAttribution {
            runtime_dir: Arc::new(root.path().to_path_buf()),
            job_id: "job-2".into(),
        };

        let first_registration = first.register_source(41234).unwrap();
        let mapping = source_path(root.path(), 41234);
        assert_eq!(fs::read_to_string(&mapping).unwrap().trim(), "job-1");
        assert_eq!(
            fs::metadata(&mapping).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let second_registration = second.register_source(41234).unwrap();
        drop(first_registration);
        assert_eq!(fs::read_to_string(&mapping).unwrap().trim(), "job-2");
        drop(second_registration);
        assert!(!mapping.exists());
    }

    #[test]
    fn audit_reader_surfaces_malformed_records_and_keeps_valid_ones() {
        let root = crate::test_support::TempDir::new().unwrap();
        let path = root.path().join("audit.jsonl");
        let valid = serde_json::to_string(&AuditLogEntry {
            timestamp: 1,
            container_id: "job-1".into(),
            scenario: crate::SCENARIO_GATEWAY.into(),
            domain: "example.com".into(),
            url_path: "/".into(),
            method: "GET".into(),
            status_code: 200,
            action: crate::model::Action::Allow,
            reason: crate::model::Reason::WhitelistMatch,
            source_ip: None,
            target_ip: None,
            entry_type: crate::model::AuditEntryType::Audit,
            rule_id: None,
        })
        .unwrap();
        fs::write(&path, format!("{valid}\nnot-json\n{valid}\n")).unwrap();

        let capture = read_audit_file(&path);
        assert_eq!(capture.entries.len(), 2);
        assert_eq!(capture.errors.len(), 1);
        assert!(capture.errors[0].contains("line 2"));
    }

    #[test]
    fn audit_reader_reports_non_utf8_and_missing_files() {
        let root = crate::test_support::TempDir::new().unwrap();
        let missing = read_audit_file(&root.path().join("missing.jsonl"));
        assert!(missing.entries.is_empty());
        assert!(missing.errors.is_empty());

        let invalid = root.path().join("invalid.jsonl");
        fs::write(&invalid, [0xff, 0xfe, 0xfd]).unwrap();
        let capture = read_audit_file(&invalid);
        assert!(capture.entries.is_empty());
        assert_eq!(capture.errors.len(), 1);
        assert!(capture.errors[0].contains("UTF-8"));
    }
}
