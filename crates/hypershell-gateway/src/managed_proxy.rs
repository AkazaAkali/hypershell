//! Backend-neutral coordination layer for managed Linux network proxies.
//!
//! The Linux backend prepares one [`ManagedProxyJob`] per task. It selects the
//! configured engine (`rust` or `mitmdump`) and exposes only the common
//! contract needed by the launcher, bridge, and result reporting: CA material,
//! proxy environment, bridge target, audit capture, and cleanup. Rust jobs use
//! the process-wide in-process gateway; mitmdump jobs share one standard
//! `mitmdump` process per Hypershell process and receive per-job policy and
//! audit state.

use crate::{
    adapter::{self, RustProxyJob},
    audit::AuditCapture,
    mitmdump,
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
}

#[derive(Debug)]
struct ManagedCaMaterial {
    certificate: PathBuf,
    bundle: PathBuf,
    lease: Option<crate::ca_bundle::PublicCaDirectory>,
}

#[derive(Debug)]
enum BackendJob {
    Rust(RustProxyJob),
    Mitmdump(mitmdump::MitmdumpJob),
}

impl ManagedProxyJob {
    pub fn prepare(
        network: &Network,
        container_id: impl Into<String>,
        record_allowed: bool,
    ) -> Result<Self, NetworkError> {
        let container_id = container_id.into();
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
            NetworkProxyBackend::Rust => {
                let job = RustProxyJob::prepare(network, container_id.clone(), record_allowed)?;
                let endpoint = job.endpoint();
                let material = ManagedCaMaterial::create(job.ca_pem())?;
                (BackendJob::Rust(job), endpoint, material)
            }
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
                (BackendJob::Mitmdump(job), endpoint, material)
            }
        };
        let env = proxy_environment(&ca_material.certificate, &ca_material.bundle);
        Ok(Self {
            inner,
            container_id,
            backend: network.proxy_backend,
            endpoint,
            ca_material: Some(ca_material),
            env,
            record_allowed,
            audit: Arc::new(Mutex::new(AuditCapture::default())),
            finished: false,
        })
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

    pub fn container_id(&self) -> &str {
        &self.container_id
    }

    pub fn backend(&self) -> NetworkProxyBackend {
        self.backend
    }

    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn mitmdump_audit_path_for_test(&self) -> Option<&Path> {
        match &self.inner {
            BackendJob::Mitmdump(job) => Some(job.audit_path()),
            BackendJob::Rust(_) => None,
        }
    }

    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn mitmdump_runtime_dir_for_test(&self) -> Option<&Path> {
        match &self.inner {
            BackendJob::Mitmdump(job) => Some(job.runtime_dir()),
            BackendJob::Rust(_) => None,
        }
    }

    pub fn report(&self) -> Value {
        let (ca_certificate, ca_bundle) = self
            .ca_paths()
            .map(|(certificate, bundle)| {
                (
                    certificate.display().to_string(),
                    bundle.display().to_string(),
                )
            })
            .unwrap_or_default();
        json!({
            "mode": "explicit_http_proxy",
            "backend": self.backend.as_str(),
            "sandbox_endpoint": format!("127.0.0.1:{SANDBOX_PROXY_PORT}"),
            "host_endpoint": self.endpoint.to_string(),
            "ca_certificate": ca_certificate,
            "ca_bundle": ca_bundle,
            "policy_configured": true,
            "container_id": self.container_id,
        })
    }

    pub fn bridge_target(&self) -> BridgeTarget {
        BridgeTarget {
            endpoint: self.endpoint,
            attribution: match &self.inner {
                BackendJob::Rust(_) => SourceAttribution::Rust(self.container_id.clone()),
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
        let Some(mut material) = self.ca_material.take() else {
            return;
        };
        if let Some(mut lease) = material.lease.take() {
            if let Err(error) = lease.cleanup() {
                crate::log_warn!("gateway", "managed proxy CA cleanup failed: {error}");
            }
        }
    }
}

impl ManagedCaMaterial {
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
        let (rust_source_port, mitmdump) = match &self.attribution {
            SourceAttribution::Rust(container_id) => {
                adapter::register_bridge_source(port, container_id)
                    .map_err(|error| io::Error::other(error.to_string()))?;
                (Some(port), None)
            }
            SourceAttribution::Mitmdump(attribution) => {
                (None, Some(attribution.register_source(port)?))
            }
        };
        Ok(BridgeRegistration {
            rust_source_port,
            _mitmdump: mitmdump,
        })
    }
}

#[derive(Debug)]
pub struct BridgeRegistration {
    rust_source_port: Option<u16>,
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
    Mitmdump(mitmdump::JobAttribution),
}

pub fn available_backends() -> Vec<&'static str> {
    let mut backends = vec![NetworkProxyBackend::Rust.as_str()];
    if mitmdump::is_available() {
        backends.push(NetworkProxyBackend::Mitmdump.as_str());
    }
    backends
}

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

fn proxy_environment(ca_certificate: &Path, ca_bundle: &Path) -> Vec<(OsString, OsString)> {
    let proxy_url = format!("http://127.0.0.1:{SANDBOX_PROXY_PORT}");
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
        assert!(host_ca.is_file());
        assert!(host_bundle.is_file());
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
        assert_eq!(report["mode"], "explicit_http_proxy");
        assert_eq!(report["backend"], "rust");
        assert_eq!(report["sandbox_endpoint"], "127.0.0.1:3128");
        assert_eq!(report["ca_certificate"], host_ca.display().to_string());
        assert_eq!(report["ca_bundle"], host_bundle.display().to_string());
        assert_eq!(job.ca_runtime_root(), host_ca.parent());
    }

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
