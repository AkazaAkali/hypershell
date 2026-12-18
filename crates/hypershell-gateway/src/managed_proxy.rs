//! Backend-neutral coordination layer for managed network proxies.
//!
//! The backend prepares one [`ManagedProxyJob`] per task. It selects the
//! configured engine (`rust` or `mitmdump`) and exposes only the common
//! contract needed by the launcher, bridge, and result reporting: CA material,
//! proxy environment, bridge target, audit capture, and cleanup. Rust jobs use
//! the process-wide in-process gateway; mitmdump jobs share one standard
//! `mitmdump` process per Hypershell process and receive per-job policy and
//! audit state.

#[cfg(windows)]
pub use crate::ca_bundle::UpstreamCaBundle;
#[cfg(unix)]
use crate::mitmdump;
use crate::{
    adapter::{self, RustProxyJob},
    audit::AuditCapture,
    model::Action,
};
use hypershell_policy::v1::{Network, NetworkProxyBackend};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

pub use crate::adapter::{NetworkError, SANDBOX_PROXY_ADDR, SANDBOX_PROXY_PORT};

pub type AuditHandle = Arc<Mutex<AuditCapture>>;

static ACTIVE_PROCESS_OWNERS: AtomicUsize = AtomicUsize::new(0);

/// Keeps process-scoped proxy services alive for one backend/runtime owner.
///
/// Dropping the last lease stops the process-shared mitmdump sidecar. The
/// in-process Rust gateway remains reusable for the process lifetime because
/// it owns no external child process.
#[derive(Debug)]
pub struct ProxyProcessLease {
    _private: (),
}

impl ProxyProcessLease {
    pub fn acquire() -> Self {
        ACTIVE_PROCESS_OWNERS.fetch_add(1, Ordering::AcqRel);
        Self { _private: () }
    }
}

impl Drop for ProxyProcessLease {
    fn drop(&mut self) {
        if ACTIVE_PROCESS_OWNERS.fetch_sub(1, Ordering::AcqRel) == 1 {
            #[cfg(unix)]
            mitmdump::shutdown_shared();
        }
    }
}

#[derive(Debug)]
pub struct ManagedProxyJob {
    inner: BackendJob,
    container_id: String,
    backend: NetworkProxyBackend,
    endpoint: SocketAddr,
    ca_material: Option<ManagedCaMaterial>,
    env: Vec<(OsString, OsString)>,
    record_allowed: bool,
    audit: AuditHandle,
    finished: bool,
    dedicated: bool,
}

#[derive(Debug)]
struct ManagedCaMaterial {
    certificate: PathBuf,
    bundle: PathBuf,
    #[cfg(windows)]
    pem: Vec<u8>,
    #[cfg(unix)]
    lease: Option<crate::ca_bundle::PublicCaDirectory>,
}

#[derive(Debug)]
enum BackendJob {
    Rust(RustProxyJob),
    #[cfg(unix)]
    Mitmdump(mitmdump::MitmdumpJob),
}

impl ManagedProxyJob {
    pub fn prepare(
        network: &Network,
        container_id: impl Into<String>,
        record_allowed: bool,
    ) -> Result<Self, NetworkError> {
        Self::prepare_inner(network, container_id.into(), record_allowed, false)
    }

    pub fn prepare_dedicated(
        network: &Network,
        container_id: impl Into<String>,
        record_allowed: bool,
    ) -> Result<Self, NetworkError> {
        Self::prepare_inner(network, container_id.into(), record_allowed, true)
    }

    fn prepare_inner(
        network: &Network,
        container_id: String,
        record_allowed: bool,
        dedicated: bool,
    ) -> Result<Self, NetworkError> {
        if network.proxy_backend == NetworkProxyBackend::Mitmdump
            && (dedicated || network.tls_passthrough_allowlist())
        {
            return Err(NetworkError::Unsupported(
                "dedicated listeners and passthrough require rust".into(),
            ));
        }
        if container_id.is_empty() {
            return Err(NetworkError::Config(
                "container identity must not be empty".into(),
            ));
        }
        if network.is_offline() {
            return Err(NetworkError::OfflinePolicy);
        }
        crate::ca_bundle::validate_upstream_ca_config()
            .map_err(|error| NetworkError::Config(format!("upstream CA configuration: {error}")))?;
        let (inner, endpoint, ca_material) = match network.proxy_backend {
            #[cfg(not(unix))]
            NetworkProxyBackend::Mitmdump => {
                return Err(NetworkError::Unsupported("mitmdump requires Unix".into()))
            }
            NetworkProxyBackend::Rust => {
                let mut job = if dedicated {
                    RustProxyJob::prepare_with_dedicated_listener(
                        network,
                        container_id.clone(),
                        record_allowed,
                    )?
                } else {
                    RustProxyJob::prepare(network, container_id.clone(), record_allowed)?
                };
                let endpoint = job.endpoint();
                let ca_material = job
                    .take_ca_pem()
                    .as_deref()
                    .map(ManagedCaMaterial::create)
                    .transpose()?;
                (BackendJob::Rust(job), endpoint, ca_material)
            }
            #[cfg(unix)]
            NetworkProxyBackend::Mitmdump => {
                let job = mitmdump::prepare_job(network, record_allowed, &container_id)
                    .map_err(map_mitmdump_error)?;
                let endpoint = job.endpoint();
                let (certificate, bundle) = job.ca_paths();
                let material = ManagedCaMaterial {
                    certificate: certificate.to_owned(),
                    bundle: bundle.to_owned(),
                    lease: None,
                };
                (BackendJob::Mitmdump(job), endpoint, Some(material))
            }
        };
        let env = proxy_environment_pair(
            ca_material
                .as_ref()
                .map(|m| (m.certificate.as_path(), m.bundle.as_path())),
            if dedicated {
                endpoint
            } else {
                SANDBOX_PROXY_ADDR
            },
        );
        Ok(Self {
            inner,
            container_id,
            backend: network.proxy_backend,
            endpoint,
            ca_material,
            env,
            record_allowed,
            audit: Arc::new(Mutex::new(AuditCapture::default())),
            dedicated,
            finished: false,
        })
    }

    #[cfg(windows)]
    pub fn ca_bundle(&self) -> Option<&[u8]> {
        self.ca_material.as_ref().map(|m| m.pem.as_slice())
    }
    pub fn env(&self) -> impl Iterator<Item = (&OsString, &OsString)> {
        self.env.iter().map(|(key, value)| (key, value))
    }

    pub fn ca_paths(&self) -> Option<(&Path, &Path)> {
        self.ca_material
            .as_ref()
            .map(|material| (material.certificate.as_path(), material.bundle.as_path()))
    }

    pub fn ca_runtime_root(&self) -> Option<&Path> {
        self.ca_material
            .as_ref()
            .and_then(|material| material.certificate.parent())
    }
    pub fn terminates_tls(&self) -> bool {
        self.ca_material.is_some()
    }

    pub fn tls_mode(&self) -> &'static str {
        if self.terminates_tls() {
            "authorized_termination"
        } else {
            "passthrough"
        }
    }

    pub fn container_id(&self) -> &str {
        &self.container_id
    }

    pub fn backend(&self) -> NetworkProxyBackend {
        self.backend
    }

    #[cfg(all(unix, feature = "test-util"))]
    #[doc(hidden)]
    pub fn mitmdump_audit_path_for_test(&self) -> Option<&Path> {
        match &self.inner {
            BackendJob::Mitmdump(job) => Some(job.audit_path()),
            BackendJob::Rust(_) => None,
        }
    }

    #[cfg(all(unix, feature = "test-util"))]
    #[doc(hidden)]
    pub fn mitmdump_runtime_dir_for_test(&self) -> Option<&Path> {
        match &self.inner {
            BackendJob::Mitmdump(job) => Some(job.runtime_dir()),
            BackendJob::Rust(_) => None,
        }
    }
    pub fn proxy_url(&self) -> String {
        format!(
            "http://{}",
            if self.dedicated {
                self.endpoint
            } else {
                SANDBOX_PROXY_ADDR
            }
        )
    }

    pub fn detach_listener(&mut self) -> Option<crate::facade::ListenerHandle> {
        match &mut self.inner {
            BackendJob::Rust(job) => job.detach_listener(),
            #[cfg(unix)]
            BackendJob::Mitmdump(_) => None,
        }
    }

    pub fn report(&self) -> Value {
        let (ca_certificate, ca_bundle) = self
            .ca_paths()
            .map(|(certificate, bundle)| {
                (
                    Some(certificate.display().to_string()),
                    Some(bundle.display().to_string()),
                )
            })
            .unwrap_or_default();
        let mut report = json!({
            "mode": "explicit_http_proxy",
            "backend": self.backend.as_str(),
            "sandbox_endpoint": if self.dedicated {self.endpoint} else {SANDBOX_PROXY_ADDR},
            "attribution": if self.dedicated {"dedicated_listener"} else {"bridge_source"},
            "host_endpoint": self.endpoint.to_string(),
            "ca_certificate": ca_certificate,
            "ca_bundle": ca_bundle,
            "tls": self.tls_mode(),
            "policy_configured": true,
            "container_id": self.container_id,
        });
        if self.dedicated {
            report["gateway"] = json!("shared");
            report["gateway_instance"] = json!(std::process::id());
        }
        report
    }

    pub fn bridge_target(&self) -> BridgeTarget {
        BridgeTarget {
            endpoint: self.endpoint,
            attribution: match &self.inner {
                BackendJob::Rust(_) => SourceAttribution::Rust(self.container_id.clone()),
                #[cfg(unix)]
                BackendJob::Mitmdump(job) => SourceAttribution::Mitmdump(job.attribution()),
            },
        }
    }

    pub fn audit_handle(&self) -> AuditHandle {
        Arc::clone(&self.audit)
    }

    /// Finalize backend-owned per-job state and collect the job audit before
    /// the launcher returns the result to the backend. The shared mitmdump
    /// process outlives individual jobs and is stopped when the last
    /// backend/runtime lease is released or the Hypershell process exits.
    pub fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let capture = match &mut self.inner {
            BackendJob::Rust(job) => job.take_audit(),
            #[cfg(unix)]
            BackendJob::Mitmdump(job) => job.take_audit(),
        };
        let mut entries = capture.entries;
        if !self.record_allowed {
            entries.retain(|entry| entry.action != Action::Allow);
        }
        let mut current = self
            .audit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        current.entries.extend(entries);
        current.errors.extend(capture.errors);
        drop(current);
        self.cleanup_ca();
    }

    fn cleanup_ca(&mut self) {
        #[cfg(windows)]
        drop(self.ca_material.take());
        #[cfg(unix)]
        let Some(mut material) = self.ca_material.take() else {
            return;
        };
        #[cfg(unix)]
        if let Some(mut lease) = material.lease.take() {
            if let Err(error) = lease.cleanup() {
                crate::log_warn!("gateway", "managed proxy CA cleanup failed: {error}");
            }
        }
    }
}

impl ManagedCaMaterial {
    #[cfg(windows)]
    fn create(pem: &[u8]) -> Result<Self, NetworkError> {
        let certificate = PathBuf::from("${SANDBOX_TMP}/hypershell-gateway/proxy-ca.pem");
        Ok(Self {
            bundle: certificate.clone(),
            certificate,
            pem: pem.to_vec(),
        })
    }
    #[cfg(unix)]
    fn create(proxy_ca_pem: &[u8]) -> Result<Self, NetworkError> {
        let lease = crate::ca_bundle::PublicCaDirectory::create()?;
        let (certificate, bundle) =
            crate::ca_bundle::write_public_ca_files(lease.path(), proxy_ca_pem)?;
        Ok(Self {
            certificate,
            bundle,
            lease: Some(lease),
        })
    }
}

impl Drop for ManagedProxyJob {
    fn drop(&mut self) {
        self.cleanup_ca();
    }
}

/// Connection-time routing target for the sandbox bridge.
#[derive(Debug, Clone)]
pub struct BridgeTarget {
    endpoint: SocketAddr,
    attribution: SourceAttribution,
}

impl BridgeTarget {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    /// Register the bridge connection's source port before connecting. The
    /// returned guard removes the association when the connection closes.
    pub fn register_source(&self, port: u16) -> io::Result<BridgeRegistration> {
        match &self.attribution {
            SourceAttribution::Rust(container_id) => {
                adapter::register_bridge_source(port, container_id)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                Ok(BridgeRegistration {
                    rust_source_port: Some(port),
                    #[cfg(unix)]
                    _mitmdump: None,
                })
            }
            #[cfg(unix)]
            SourceAttribution::Mitmdump(attribution) => Ok(BridgeRegistration {
                rust_source_port: None,
                _mitmdump: Some(attribution.register_source(port)?),
            }),
        }
    }
}

#[derive(Debug)]
pub struct BridgeRegistration {
    rust_source_port: Option<u16>,
    #[cfg(unix)]
    _mitmdump: Option<mitmdump::SourceRegistration>,
}

impl Drop for BridgeRegistration {
    fn drop(&mut self) {
        if let Some(port) = self.rust_source_port {
            adapter::unregister_bridge_source(port);
        }
    }
}

#[derive(Debug, Clone)]
enum SourceAttribution {
    Rust(String),
    #[cfg(unix)]
    Mitmdump(mitmdump::JobAttribution),
}

pub fn available_backends() -> Vec<&'static str> {
    #[cfg(not(unix))]
    let backends = vec![NetworkProxyBackend::Rust.as_str()];
    #[cfg(unix)]
    let mut backends = vec![NetworkProxyBackend::Rust.as_str()];
    #[cfg(unix)]
    if mitmdump::is_available() {
        backends.push(NetworkProxyBackend::Mitmdump.as_str());
    }
    backends
}

#[cfg(unix)]
fn map_mitmdump_error(error: mitmdump::PolicyError) -> NetworkError {
    match error {
        mitmdump::PolicyError::Unsupported(message) => {
            NetworkError::Unsupported(message.to_string())
        }
        mitmdump::PolicyError::Startup(message) => NetworkError::Startup(message),
        mitmdump::PolicyError::Io(error) if error.kind() == io::ErrorKind::NotFound => {
            NetworkError::Startup(error.to_string())
        }
        mitmdump::PolicyError::Io(error) => NetworkError::Io(error),
    }
}

pub fn proxy_environment(ca_path: Option<&Path>, addr: SocketAddr) -> Vec<(OsString, OsString)> {
    proxy_environment_pair(ca_path.map(|p| (p, p)), addr)
}
fn proxy_environment_pair(
    paths: Option<(&Path, &Path)>,
    addr: SocketAddr,
) -> Vec<(OsString, OsString)> {
    let proxy_url = format!("http://{addr}");
    let mut env = Vec::new();
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "WS_PROXY",
        "WSS_PROXY",
        "ALL_PROXY",
        "YARN_HTTP_PROXY",
        "YARN_HTTPS_PROXY",
        "NPM_CONFIG_HTTP_PROXY",
        "NPM_CONFIG_HTTPS_PROXY",
        "NPM_CONFIG_PROXY",
        "BUNDLE_HTTP_PROXY",
        "BUNDLE_HTTPS_PROXY",
        "PIP_PROXY",
        "DOCKER_HTTP_PROXY",
        "DOCKER_HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ws_proxy",
        "wss_proxy",
        "all_proxy",
        "yarn_http_proxy",
        "yarn_https_proxy",
        "npm_config_http_proxy",
        "npm_config_https_proxy",
        "npm_config_proxy",
        "bundle_http_proxy",
        "bundle_https_proxy",
        "pip_proxy",
        "docker_http_proxy",
        "docker_https_proxy",
    ] {
        env.push((OsString::from(key), OsString::from(&proxy_url)));
    }
    for key in [
        "NO_PROXY",
        "no_proxy",
        "NPM_CONFIG_NOPROXY",
        "npm_config_noproxy",
        "YARN_NO_PROXY",
        "BUNDLE_NO_PROXY",
    ] {
        env.push((OsString::from(key), OsString::new()));
    }
    env.push((
        OsString::from("ELECTRON_GET_USE_PROXY"),
        OsString::from("true"),
    ));
    env.push((OsString::from("NODE_USE_ENV_PROXY"), OsString::from("1")));
    let Some((ca_certificate, ca_bundle)) = paths else {
        return env;
    };
    for key in ["NODE_EXTRA_CA_CERTS", "DENO_CERT"] {
        env.push((
            OsString::from(key),
            ca_certificate.as_os_str().to_os_string(),
        ));
    }
    for key in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "AWS_CA_BUNDLE",
        "CARGO_HTTP_CAINFO",
        "PIP_CERT",
        "BUNDLE_SSL_CA_CERT",
        "npm_config_cafile",
        "NPM_CONFIG_CAFILE",
    ] {
        env.push((OsString::from(key), ca_bundle.as_os_str().to_os_string()));
    }
    env
}

pub fn materialize_ca_file(ca_path: &Path, ca_pem: &[u8]) -> Result<(), NetworkError> {
    use std::{fs, io::Write};
    let directory = ca_path
        .parent()
        .ok_or_else(|| NetworkError::Config("proxy CA path has no parent".into()))?;
    fs::create_dir(directory)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o444);
        fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
    }
    let mut file = options.open(ca_path)?;
    if let Err(error) = file.write_all(ca_pem).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(ca_path);
        return Err(NetworkError::Io(error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AuditLogEntry;
    use hypershell_policy::v1::PolicyDocumentV1;
    use std::collections::HashMap;

    const PROFILE: &str = include_str!("../../../tests/linux-network-proxy-local.toml");

    #[test]
    fn default_backend_prepares_shared_environment_and_ca() {
        let _serial = crate::logging::testing::serial_guard();
        let document = PolicyDocumentV1::parse(PROFILE).unwrap();
        let job = ManagedProxyJob::prepare(
            document.network.as_ref().unwrap(),
            "managed-proxy-test",
            false,
        )
        .unwrap();
        assert_eq!(job.backend(), NetworkProxyBackend::Rust);
        let (host_ca, host_bundle) = job.ca_paths().unwrap();
        #[cfg(unix)]
        {
            assert!(host_ca.is_file());
            assert!(host_bundle.is_file());
        }
        #[cfg(windows)]
        {
            assert_eq!(
                host_ca,
                Path::new("${SANDBOX_TMP}/hypershell-gateway/proxy-ca.pem")
            );
            assert_eq!(host_ca, host_bundle);
            let mut pem = job.ca_bundle().unwrap();
            let cert = rustls_pemfile::certs(&mut pem).next().unwrap().unwrap();
            rustls::RootCertStore::empty().add(cert).unwrap();
        }
        let env: HashMap<_, _> = job
            .env()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        assert_eq!(
            env.get(&OsString::from("HTTPS_PROXY")),
            Some(&OsString::from("http://127.0.0.1:3128"))
        );
        assert_eq!(
            env.get(&OsString::from("DOCKER_HTTPS_PROXY")),
            Some(&OsString::from("http://127.0.0.1:3128"))
        );
        assert_eq!(
            env.get(&OsString::from("ELECTRON_GET_USE_PROXY")),
            Some(&OsString::from("true"))
        );
        for key in [
            "NO_PROXY",
            "no_proxy",
            "NPM_CONFIG_NOPROXY",
            "npm_config_noproxy",
            "YARN_NO_PROXY",
            "BUNDLE_NO_PROXY",
        ] {
            assert_eq!(
                env.get(&OsString::from(key)),
                Some(&OsString::new()),
                "{key}"
            );
        }
        assert_eq!(
            env.get(&OsString::from("SSL_CERT_FILE")),
            Some(&host_bundle.as_os_str().to_os_string())
        );
        assert_eq!(
            env.get(&OsString::from("NODE_EXTRA_CA_CERTS")),
            Some(&host_ca.as_os_str().to_os_string())
        );
        assert_eq!(
            env.get(&OsString::from("DENO_CERT")),
            Some(&host_ca.as_os_str().to_os_string())
        );
        for key in [
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
            "AWS_CA_BUNDLE",
            "CARGO_HTTP_CAINFO",
            "PIP_CERT",
            "BUNDLE_SSL_CA_CERT",
            "npm_config_cafile",
            "NPM_CONFIG_CAFILE",
        ] {
            assert_eq!(
                env.get(&OsString::from(key)),
                Some(&host_bundle.as_os_str().to_os_string()),
                "{key}"
            );
        }
        let report = job.report();
        assert_eq!(report["tls"], "authorized_termination");
        assert!(report["ca_bundle"].is_string());
        assert_eq!(report["mode"], "explicit_http_proxy");
        assert_eq!(report["backend"], "rust");
        assert_eq!(report["sandbox_endpoint"], "127.0.0.1:3128");
        assert_eq!(report["ca_certificate"], host_ca.display().to_string());
        assert_eq!(report["ca_bundle"], host_bundle.display().to_string());
        assert_eq!(job.ca_runtime_root(), host_ca.parent());
    }

    #[cfg(windows)]
    #[test]
    fn ca_material_is_released_on_finish() {
        let _serial = crate::logging::testing::serial_guard();
        let document = PolicyDocumentV1::parse(PROFILE).unwrap();
        let mut job =
            ManagedProxyJob::prepare(document.network.as_ref().unwrap(), "cleanup", false).unwrap();
        assert!(job.ca_bundle().is_some());
        job.finish();
        assert!(job.ca_bundle().is_none());
        assert!(job.ca_paths().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn private_ca_runtime_directory_is_removed_on_finish() {
        let _serial = crate::logging::testing::serial_guard();
        let document = PolicyDocumentV1::parse(PROFILE).unwrap();
        let mut job = ManagedProxyJob::prepare(
            document.network.as_ref().unwrap(),
            "managed-proxy-cleanup-test",
            false,
        )
        .unwrap();
        let (certificate, bundle) = job.ca_paths().unwrap();
        let certificate = certificate.to_path_buf();
        let bundle = bundle.to_path_buf();
        let directory = certificate.parent().unwrap().to_path_buf();
        assert!(certificate.is_file());
        assert!(bundle.is_file());
        job.finish();
        assert!(!certificate.exists());
        assert!(!bundle.exists());
        assert!(!directory.exists());
    }

    #[test]
    fn mitmdump_audit_entries_deserialize_to_gateway_schema() {
        let entry: AuditLogEntry = serde_json::from_value(json!({
            "timestamp": 1797250311000_u64,
            "container_id": "job-1",
            "scenario": "hypershell",
            "domain": "127.0.0.1",
            "url_path": "/admin",
            "method": "GET",
            "status_code": 0,
            "action": "deny",
            "reason": "blacklist_match",
            "source_ip": "127.0.0.1",
            "target_ip": "127.0.0.1",
            "type": 0,
            "rule_id": "local-http"
        }))
        .unwrap();
        assert_eq!(entry.container_id, "job-1");
        assert_eq!(entry.domain, "127.0.0.1");
        assert_eq!(entry.url_path, "/admin");
        assert_eq!(entry.action, Action::Deny);
    }
}
