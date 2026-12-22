//! Network-policy adapter for the Hypershell gateway.
//!
//! The sandbox keeps a private network namespace.  A TCP listener inside that
//! namespace is transferred to the trusted launcher, which bridges connections
//! to the proxy running in the host namespace.  Proxy-aware applications use
//! the listener through the standard proxy environment variables.

use crate::{
    audit::{AuditCapture, SCENARIO_GATEWAY},
    Action, AuditLogEntry, CaCert, ContainerEndpoint, FilterConfig, GatewayConfig, HostRule,
    HostType, LogKind, LogLevel, LogSinkError, Policy, ResolverOutput, RuleAction, RuleSet,
    TargetRule,
};
use hypershell_policy::v1::Network;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};
use thiserror::Error;

/// The fixed loopback endpoint used inside every private sandbox netns.
pub const SANDBOX_PROXY_PORT: u16 = 3128;
pub const SANDBOX_PROXY_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), SANDBOX_PROXY_PORT);

const AUDIT_LIMIT: usize = 4096;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("managed proxy requires an explicit network policy")]
    MissingPolicy,
    #[error("offline network policy does not use the managed proxy")]
    OfflinePolicy,
    #[error("managed proxy requires authorized termination or L4 passthrough")]
    TlsMode,
    #[error("managed proxy cannot enforce UDP egress rules")]
    Udp,
    #[error("managed proxy only enforces on the host, not a DPU")]
    Dpu,
    #[error("managed proxy has no executable egress rules")]
    EmptyEgress,
    #[error("managed proxy backend does not support this policy: {0}")]
    Unsupported(String),
    #[error("managed proxy configuration is invalid: {0}")]
    Config(String),
    #[error("managed proxy CA generation failed: {0}")]
    Ca(String),
    #[error("managed proxy I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("managed proxy startup failed: {0}")]
    Startup(String),
}

struct Service {
    _runtime: tokio::runtime::Runtime,
    endpoint: SocketAddr,
    listeners: Arc<Mutex<HashMap<u16, String>>>,
    sources: Arc<Mutex<HashMap<u16, String>>>,
    audits: Arc<Mutex<HashMap<String, AuditState>>>,
}

static SERVICE: OnceLock<Service> = OnceLock::new();
static SERVICE_START: Mutex<()> = Mutex::new(());

struct AuditState {
    record_allowed: bool,
    entries: VecDeque<AuditLogEntry>,
    allowed: usize,
    denied: usize,
    rejected: u64,
}

impl AuditState {
    fn new(record_allowed: bool) -> Self {
        Self {
            record_allowed,
            entries: VecDeque::new(),
            allowed: 0,
            denied: 0,
            rejected: 0,
        }
    }

    fn push(&mut self, entry: AuditLogEntry) -> Result<(), LogSinkError> {
        if entry.action == Action::Allow && !self.record_allowed {
            return Ok(());
        }
        let count = match entry.action {
            Action::Allow => &mut self.allowed,
            Action::Deny => &mut self.denied,
        };
        if *count >= AUDIT_LIMIT {
            self.rejected = self.rejected.saturating_add(1);
            return Err(LogSinkError::Sink);
        }
        *count += 1;
        self.entries.push_back(entry);
        Ok(())
    }

    fn take(self) -> AuditCapture {
        let errors = (self.rejected > 0)
            .then(|| {
                format!(
                    "{} audit entries were rejected after reaching the per-action capacity of {}",
                    self.rejected, AUDIT_LIMIT
                )
            })
            .into_iter()
            .collect();
        AuditCapture {
            entries: self.entries.into_iter().collect(),
            errors,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn normalize_audit_entry(mut entry: AuditLogEntry) -> AuditLogEntry {
    entry.scenario = SCENARIO_GATEWAY.to_string();
    entry
}

fn service() -> Result<&'static Service, NetworkError> {
    if let Some(service) = SERVICE.get() {
        return Ok(service);
    }
    let _start = lock(&SERVICE_START);
    if let Some(service) = SERVICE.get() {
        return Ok(service);
    }
    let service = start_service().map_err(NetworkError::Startup)?;
    let _ = SERVICE.set(service);
    SERVICE
        .get()
        .ok_or_else(|| NetworkError::Startup("gateway initialization was not committed".into()))
}

fn start_service() -> Result<Service, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| format!("tokio runtime: {error}"))?;
    let sources = Arc::new(Mutex::new(HashMap::<u16, String>::new()));
    let audits = Arc::new(Mutex::new(HashMap::<String, AuditState>::new()));
    let startup_errors = Arc::new(Mutex::new(VecDeque::<String>::new()));

    let listeners = Arc::new(Mutex::new(HashMap::<u16, String>::new()));
    let resolver_listeners = listeners.clone();
    let resolver_sources = Arc::clone(&sources);
    crate::register_binary_resolver(Arc::new(move |source, local, _| {
        // A Windows owner-PID verifier can check (source, local, id) here.
        let container_id = lock(&resolver_listeners)
            .get(&local.port())
            .cloned()
            .or_else(|| {
                if crate::forwarding_addr() != Some(local) {
                    return None;
                }
                lock(&resolver_sources).get(&source.port()).cloned()
            })?;
        Some(ResolverOutput {
            container_id,
            binary_path: String::new(),
        })
    }));

    let sink_audits = Arc::clone(&audits);
    let sink_startup_errors = Arc::clone(&startup_errors);
    crate::register_log_sink(Arc::new(move |event| {
        if event.kind == LogKind::Audit {
            if let Some(entry) = event.audit.clone() {
                let entry = normalize_audit_entry(entry);
                let mut audits = lock(&sink_audits);
                let Some(state) = audits.get_mut(&entry.container_id) else {
                    return Err(LogSinkError::Sink);
                };
                state.push(entry)?;
            }
        } else if event.level == LogLevel::Error {
            let mut errors = lock(&sink_startup_errors);
            if errors.len() == 16 {
                errors.pop_front();
            }
            errors.push_back(event.message.clone());
        }
        Ok(())
    }));

    if let Err(error) = runtime.block_on(async {
        crate::gateway_init(&GatewayConfig {
            forwarding: ContainerEndpoint {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
            },
        })
        .map_err(|error| format!("{error:?}"))
    }) {
        let detail = lock(&startup_errors)
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        return Err(if detail.is_empty() {
            error
        } else {
            format!("{error}: {detail}")
        });
    }

    let endpoint = crate::forwarding_addr()
        .ok_or_else(|| "proxy did not report its forwarding address".to_string())?;
    Ok(Service {
        _runtime: runtime,
        endpoint,
        sources,
        listeners,
        audits,
    })
}

/// One prepared network policy.  Dropping the job removes its proxy policy so
/// missing identity or configuration fails closed for any later connection.
#[derive(Debug)]
pub struct RustProxyJob {
    container_id: String,
    endpoint: SocketAddr,
    ca_pem: Option<Vec<u8>>,
    listener: Option<crate::facade::ListenerHandle>,
}

impl RustProxyJob {
    pub fn prepare_with_dedicated_listener(
        network: &Network,
        container_id: impl Into<String>,
        record_allowed: bool,
    ) -> Result<Self, NetworkError> {
        let mut job = Self::prepare(network, container_id, record_allowed)?;
        let service = service()?;
        let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        job.endpoint = socket.local_addr()?;
        let mut listeners = lock(&service.listeners);
        job.listener = Some(crate::facade::spawn_listener(socket)?);
        listeners.insert(job.endpoint.port(), job.container_id.clone());
        Ok(job)
    }

    pub(crate) fn detach_listener(&mut self) -> Option<crate::facade::ListenerHandle> {
        let handle = self.listener.take()?;
        if let Some(service) = SERVICE.get() {
            lock(&service.listeners).remove(&self.endpoint.port());
        }
        Some(handle)
    }

    fn stop_listener(&mut self) {
        drop(self.detach_listener());
    }

    pub(crate) fn prepare(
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
        let filter = filter_config(network)?;
        let ca = (filter.tls == crate::TlsMode::Terminate)
            .then(generate_ca)
            .transpose()?;
        let service = service()?;
        crate::set_container_config(&container_id, filter)
            .map_err(|error| NetworkError::Config(format!("{error:?}")))?;
        if let Some((cert_pem, key_pem)) = &ca {
            if let Err(error) = crate::set_container_ca(
                &container_id,
                CaCert {
                    cert_pem: cert_pem.as_bytes().to_vec(),
                    key_pem: key_pem.as_bytes().to_vec(),
                },
            ) {
                let _ = crate::remove_container_policy(&container_id);
                return Err(NetworkError::Config(format!("{error:?}")));
            }
        }
        lock(&service.audits).insert(container_id.clone(), AuditState::new(record_allowed));
        Ok(Self {
            listener: None,
            container_id,
            endpoint: service.endpoint,
            ca_pem: ca.map(|(cert, _)| cert.into_bytes()),
        })
    }

    pub(crate) fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub(crate) fn take_ca_pem(&mut self) -> Option<Vec<u8>> {
        self.ca_pem.take()
    }

    pub(crate) fn take_audit(&mut self) -> AuditCapture {
        let _ = crate::remove_container_policy(&mut self.container_id);
        self.stop_listener();
        let drained = crate::facade::finish_container_requests(&mut self.container_id);
        let mut capture = take_rust_audit(&mut self.container_id);
        if !drained {
            capture
                .errors
                .push("in-flight proxy requests did not drain before the audit snapshot".into());
        }
        capture
    }
}

impl Drop for RustProxyJob {
    fn drop(&mut self) {
        let _ = self.take_audit();
        let _ = crate::remove_container_policy(&self.container_id);
        let _ = crate::remove_container_ca(&self.container_id);
        crate::facade::forget_container_requests(&self.container_id);
    }
}

/// Associate the bridge socket's source port with the policy identity.  The
/// proxy resolver uses this connection-level attribution to select a policy.
pub(crate) fn register_bridge_source(port: u16, container_id: &str) -> Result<(), NetworkError> {
    let service = service()?;
    lock(&service.sources).insert(port, container_id.to_string());
    Ok(())
}

pub(crate) fn unregister_bridge_source(port: u16) {
    if let Ok(service) = service() {
        lock(&service.sources).remove(&port);
    }
}

fn take_rust_audit(container_id: &str) -> AuditCapture {
    let Ok(service) = service() else {
        return AuditCapture::default();
    };
    lock(&service.audits)
        .remove(container_id)
        .map(AuditState::take)
        .unwrap_or_default()
}

/// Translate the public v1 network policy into gateway rulesets.
pub fn filter_config(network: &Network) -> Result<FilterConfig, NetworkError> {
    if network.is_offline() {
        return Err(NetworkError::OfflinePolicy);
    }
    if network.tls.mode != "authorized_termination" && !network.tls_passthrough_allowlist() {
        return Err(NetworkError::TlsMode);
    }
    if network.egress.allow.is_empty() {
        return Err(NetworkError::EmptyEgress);
    }

    let mut rules = Vec::new();
    if !network.allow_private_destinations {
        for cidr in [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "fc00::/7",
            "fe80::/10",
            "2001:db8::/32",
            "ff00::/8",
        ] {
            rules.push(deny_ip(cidr, "private-destination"));
        }
    }
    if network.block_cloud_metadata {
        for cidr in [
            "169.254.169.254/32",
            "100.100.100.200/32",
            "fd00:ec2::254/128",
        ] {
            rules.push(deny_ip(cidr, "cloud-metadata"));
        }
    }

    for egress in &network.egress.allow {
        if egress.enforcement != "host" {
            return Err(NetworkError::Dpu);
        }
        if !network.tls_passthrough_allowlist() && egress.inspection != "l7" {
            return Err(NetworkError::Unsupported(format!(
                "egress rule {} requires inspection = \"l7\" for TLS termination",
                egress.id
            )));
        }
        if egress.protocols.iter().any(|protocol| protocol == "udp") {
            return Err(NetworkError::Udp);
        }
        let allow_targets: Vec<TargetRule> = network
            .http
            .rules
            .iter()
            .filter(|rule| rule.endpoint == egress.id)
            .flat_map(|rule| {
                rule.methods.iter().flat_map(move |method| {
                    rule.paths.iter().map(move |path| TargetRule {
                        method: method.clone(),
                        path: path.clone(),
                        action: match rule.action.as_str() {
                            "allow" => RuleAction::Allow,
                            _ => RuleAction::Deny,
                        },
                    })
                })
            })
            .collect();
        let targets = if allow_targets.is_empty() {
            vec![TargetRule {
                method: "*".into(),
                path: "*".into(),
                action: RuleAction::Allow,
            }]
        } else {
            allow_targets
        };

        for port in &egress.ports {
            for host in &egress.hosts {
                rules.push(RuleSet {
                    name: format!("allow-{}-{host}-{port}", egress.id),
                    rule_id: Some(egress.id.clone()),
                    host: HostRule {
                        host_type: HostType::Host,
                        addr: None,
                        context: Some(host.trim_end_matches('.').to_ascii_lowercase()),
                        prio: 100,
                    },
                    targetrules: targets.clone(),
                    binaryrules: Vec::new(),
                    port: Some(*port),
                });
            }
            for cidr in &egress.cidrs {
                rules.push(RuleSet {
                    name: format!("allow-{}-{cidr}-{port}", egress.id),
                    rule_id: Some(egress.id.clone()),
                    host: HostRule {
                        host_type: HostType::Ip,
                        addr: Some(cidr.clone()),
                        context: None,
                        prio: 100,
                    },
                    targetrules: targets.clone(),
                    binaryrules: Vec::new(),
                    port: Some(*port),
                });
            }
        }
    }

    Ok(FilterConfig {
        tls: if network.tls_passthrough_allowlist() {
            crate::TlsMode::Passthrough
        } else {
            crate::TlsMode::Terminate
        },
        default_policy: Policy::Deny,
        rule_list: rules,
    })
}

fn deny_ip(cidr: &str, name: &str) -> RuleSet {
    RuleSet {
        name: name.into(),
        rule_id: Some(name.into()),
        host: HostRule {
            host_type: HostType::Ip,
            addr: Some(cidr.into()),
            context: None,
            prio: 10_000,
        },
        targetrules: vec![TargetRule {
            method: "*".into(),
            path: "*".into(),
            action: RuleAction::Deny,
        }],
        binaryrules: Vec::new(),
        port: None,
    }
}

fn generate_ca() -> Result<(String, String), NetworkError> {
    let key = KeyPair::generate().map_err(|error| NetworkError::Ca(error.to_string()))?;
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, "Hypershell Managed Network Proxy");
    distinguished_name.push(DnType::OrganizationName, "Hypershell");
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|error| NetworkError::Ca(error.to_string()))?;
    params.distinguished_name = distinguished_name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let certificate = params
        .self_signed(&key)
        .map_err(|error| NetworkError::Ca(error.to_string()))?;
    Ok((certificate.pem(), key.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypershell_policy::{
        v1::{Egress, EgressRule, Http, NetworkProxyBackend, Tls},
        PolicyDocumentV1,
    };
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    const PYTHON: &str = include_str!("../../../../profiles/python-code.toml");
    const NETWORK: &str = r#"
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true

[network.egress]
default = "allowlist"

[[network.egress.allow]]
id = "api"
hosts = ["api.example.com"]
cidrs = []
ports = [443]
protocols = ["tcp"]
inspection = "l7"
enforcement = "host"

[network.tls]
mode = "authorized_termination"

[network.http]
rules = [
  { id = "chat", endpoint = "api", methods = ["POST"], paths = ["/v1/chat"], action = "allow" },
  { id = "admin", endpoint = "api", methods = ["GET"], paths = ["/admin"], action = "deny" },
]
"#;

    #[test]
    fn translates_allowlist_and_metadata_guards() {
        let document = PolicyDocumentV1::parse(&format!("{PYTHON}\n{NETWORK}")).unwrap();
        let config = filter_config(document.network.as_ref().unwrap()).unwrap();
        assert_eq!(config.default_policy, Policy::Deny);
        assert!(config.rule_list.iter().any(|rule| {
            rule.name == "cloud-metadata" && rule.host.addr.as_deref() == Some("169.254.169.254/32")
        }));
        let api = config
            .rule_list
            .iter()
            .find(|rule| rule.rule_id.as_deref() == Some("api"))
            .unwrap();
        assert_eq!(api.host.context.as_deref(), Some("api.example.com"));
        assert_eq!(api.port, Some(443));
        assert!(api.targetrules.iter().any(|rule| {
            rule.method == "POST" && rule.path == "/v1/chat" && rule.action == RuleAction::Allow
        }));
    }

    #[test]
    fn metadata_guard_covers_ipv4_mapped_ipv6_targets() {
        let source = format!(
            "{PYTHON}\n{}",
            NETWORK.replace(
                "allow_private_destinations = false",
                "allow_private_destinations = true",
            )
        );
        let document = PolicyDocumentV1::parse(&source).unwrap();
        let config = filter_config(document.network.as_ref().unwrap()).unwrap();
        let mapped: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let decision = crate::filter::evaluate(
            "test",
            "api.example.com",
            "POST",
            "/v1/chat",
            None,
            &[mapped],
            443,
            &config,
        );
        assert_eq!(decision.action, Action::Deny);
        assert_eq!(decision.reason, crate::model::Reason::BlacklistMatch);
    }

    #[test]
    fn rejects_udp_and_dpu_execution() {
        let document = PolicyDocumentV1::parse(&format!("{PYTHON}\n{NETWORK}")).unwrap();
        let mut network = document.network.unwrap();
        network.egress.allow[0].protocols = vec!["udp".into()];
        assert!(matches!(filter_config(&network), Err(NetworkError::Udp)));
        network.egress.allow[0].protocols = vec!["tcp".into()];
        network.egress.allow[0].enforcement = "dpu".into();
        assert!(matches!(filter_config(&network), Err(NetworkError::Dpu)));
    }

    #[test]
    fn rejects_l4_inspection_instead_of_silently_terminating_tls() {
        let document = PolicyDocumentV1::parse(&format!("{PYTHON}\n{NETWORK}")).unwrap();
        let mut network = document.network.unwrap();
        network.egress.allow[0].inspection = "l4".into();
        let error = filter_config(&network).unwrap_err();
        assert!(matches!(error, NetworkError::Unsupported(_)));
        assert!(error.to_string().contains("inspection = \"l7\""));
    }

    #[test]
    fn prepares_rust_proxy_ca_and_endpoint() {
        let _serial = crate::logging::testing::serial_guard();
        let document = PolicyDocumentV1::parse(&format!("{PYTHON}\n{NETWORK}")).unwrap();
        {
            let job =
                RustProxyJob::prepare(document.network.as_ref().unwrap(), "hypershell-test", true)
                    .unwrap();
            assert!(job
                .ca_pem
                .as_ref()
                .unwrap()
                .starts_with(b"-----BEGIN CERTIFICATE-----"));
            assert_ne!(job.endpoint().port(), 0);
        }
        assert!(!crate::remove_container_ca("hypershell-test"));
    }

    #[test]
    fn plain_http_proxy_path_applies_managed_policy() {
        let _serial = crate::logging::testing::serial_guard();
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_thread = std::thread::spawn(move || {
            let (mut stream, _) = target.accept().unwrap();
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmanaged",
                )
                .unwrap();
        });

        let network = Network {
            ingress_default: "deny".into(),
            dns: "deny".into(),
            allow_private_destinations: true,
            block_cloud_metadata: true,
            proxy_backend: NetworkProxyBackend::Rust,
            unix_socket_clients: "deny".into(),
            egress: Egress {
                default: "allowlist".into(),
                allow: vec![EgressRule {
                    id: "local".into(),
                    hosts: vec!["localhost".into()],
                    cidrs: Vec::new(),
                    ports: vec![target_port],
                    protocols: vec!["tcp".into()],
                    inspection: "l7".into(),
                    enforcement: "host".into(),
                }],
            },
            tls: Tls {
                mode: "authorized_termination".into(),
            },
            http: Http { rules: Vec::new() },
        };
        let job = RustProxyJob::prepare(&network, "plain-http-test", true).unwrap();
        let endpoint = job.endpoint();
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        socket
            .bind(&SockAddr::from(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .unwrap();
        register_bridge_source(
            socket.local_addr().unwrap().as_socket().unwrap().port(),
            "plain-http-test",
        )
        .unwrap();
        socket.connect(&SockAddr::from(endpoint)).unwrap();
        let mut proxy: std::net::TcpStream = socket.into();
        proxy
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            proxy,
            "GET http://localhost:{target_port}/ HTTP/1.1\r\nHost: localhost:{target_port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        proxy.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("managed"), "{response}");
        target_thread.join().unwrap();
    }

    #[test]
    fn plain_http_proxy_path_denies_unlisted_host() {
        let _serial = crate::logging::testing::serial_guard();
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_port = target.local_addr().unwrap().port();
        let network = Network {
            ingress_default: "deny".into(),
            dns: "deny".into(),
            allow_private_destinations: true,
            block_cloud_metadata: true,
            proxy_backend: NetworkProxyBackend::Rust,
            unix_socket_clients: "deny".into(),
            egress: Egress {
                default: "allowlist".into(),
                allow: vec![EgressRule {
                    id: "allowed".into(),
                    hosts: vec!["allowed.example".into()],
                    cidrs: Vec::new(),
                    ports: vec![target_port],
                    protocols: vec!["tcp".into()],
                    inspection: "l7".into(),
                    enforcement: "host".into(),
                }],
            },
            tls: Tls {
                mode: "authorized_termination".into(),
            },
            http: Http { rules: Vec::new() },
        };
        let mut job = RustProxyJob::prepare(&network, "deny-test", true).unwrap();
        let endpoint = job.endpoint();
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        socket
            .bind(&SockAddr::from(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .unwrap();
        register_bridge_source(
            socket.local_addr().unwrap().as_socket().unwrap().port(),
            "deny-test",
        )
        .unwrap();
        socket.connect(&SockAddr::from(endpoint)).unwrap();
        let mut proxy: std::net::TcpStream = socket.into();
        proxy
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            proxy,
            "GET http://localhost:{target_port}/ HTTP/1.1\r\nHost: localhost:{target_port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        proxy.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        let capture = job.take_audit();
        assert!(capture.errors.is_empty());
        assert!(capture
            .entries
            .iter()
            .any(|entry| { entry.scenario == SCENARIO_GATEWAY && entry.action == Action::Deny }));
    }

    #[test]
    fn private_destination_guard_blocks_resolved_loopback() {
        let _serial = crate::logging::testing::serial_guard();
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_port = target.local_addr().unwrap().port();
        let network = Network {
            ingress_default: "deny".into(),
            dns: "deny".into(),
            allow_private_destinations: false,
            block_cloud_metadata: true,
            proxy_backend: NetworkProxyBackend::Rust,
            unix_socket_clients: "deny".into(),
            egress: Egress {
                default: "allowlist".into(),
                allow: vec![EgressRule {
                    id: "host-rule".into(),
                    hosts: vec!["localhost".into()],
                    cidrs: Vec::new(),
                    ports: vec![target_port],
                    protocols: vec!["tcp".into()],
                    inspection: "l7".into(),
                    enforcement: "host".into(),
                }],
            },
            tls: Tls {
                mode: "authorized_termination".into(),
            },
            http: Http { rules: Vec::new() },
        };
        let job = RustProxyJob::prepare(&network, "private-deny-test", true).unwrap();
        let endpoint = job.endpoint();
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        socket
            .bind(&SockAddr::from(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .unwrap();
        register_bridge_source(
            socket.local_addr().unwrap().as_socket().unwrap().port(),
            "private-deny-test",
        )
        .unwrap();
        socket.connect(&SockAddr::from(endpoint)).unwrap();
        let mut proxy: std::net::TcpStream = socket.into();
        proxy
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            proxy,
            "GET http://localhost:{target_port}/ HTTP/1.1\r\nHost: localhost:{target_port}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        proxy.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }

    fn audit_entry(action: Action, reason: crate::model::Reason, index: u64) -> AuditLogEntry {
        AuditLogEntry {
            timestamp: index,
            container_id: "audit-state-test".into(),
            scenario: SCENARIO_GATEWAY.into(),
            domain: "example.com".into(),
            url_path: "/".into(),
            method: "GET".into(),
            status_code: 0,
            action,
            reason,
            source_ip: None,
            target_ip: None,
            entry_type: crate::model::AuditEntryType::Audit,
            rule_id: None,
        }
    }

    #[test]
    fn audit_queue_never_evicts_denied_entries() {
        let mut state = AuditState::new(true);
        for index in 0..AUDIT_LIMIT as u64 {
            state
                .push(audit_entry(
                    Action::Allow,
                    crate::model::Reason::WhitelistMatch,
                    index,
                ))
                .unwrap();
        }
        state
            .push(audit_entry(
                Action::Deny,
                crate::model::Reason::BlacklistMatch,
                AUDIT_LIMIT as u64,
            ))
            .unwrap();
        let overflow = state.push(audit_entry(
            Action::Allow,
            crate::model::Reason::WhitelistMatch,
            AUDIT_LIMIT as u64 + 1,
        ));
        assert_eq!(overflow, Err(LogSinkError::Sink));

        let capture = state.take();
        assert_eq!(capture.entries.len(), AUDIT_LIMIT + 1);
        assert!(capture
            .entries
            .iter()
            .any(|entry| entry.action == Action::Deny));
        assert_eq!(capture.errors.len(), 1);
    }

    #[test]
    fn filtered_allow_entries_do_not_consume_audit_capacity() {
        let mut state = AuditState::new(false);
        state
            .push(audit_entry(
                Action::Deny,
                crate::model::Reason::BlacklistMatch,
                0,
            ))
            .unwrap();
        for index in 1..=AUDIT_LIMIT as u64 {
            state
                .push(audit_entry(
                    Action::Allow,
                    crate::model::Reason::WhitelistMatch,
                    index,
                ))
                .unwrap();
        }
        let capture = state.take();
        assert_eq!(capture.entries.len(), 1);
        assert_eq!(capture.entries[0].action, Action::Deny);
        assert!(capture.errors.is_empty());
    }

    #[test]
    fn adapter_normalizes_proxy_audit_scenario() {
        let mut entry = audit_entry(Action::Deny, crate::model::Reason::BlacklistMatch, 0);
        entry.scenario = crate::model::SCENARIO_LIB.into();
        let normalized = normalize_audit_entry(entry);
        assert_eq!(normalized.scenario, SCENARIO_GATEWAY);
    }

    #[test]
    fn dedicated_ports_isolate_jobs_and_close_on_drop() {
        use std::net::TcpStream;
        let policy = hypershell_policy::v1::PolicyDocumentV1::parse(include_str!(
            "../../../../profiles/windows/network-proxy.toml"
        ))
        .unwrap();
        let network = policy.network.unwrap();
        let a =
            RustProxyJob::prepare_with_dedicated_listener(&network, "dedicated-a", true).unwrap();
        let mut b =
            RustProxyJob::prepare_with_dedicated_listener(&network, "dedicated-b", true).unwrap();
        let endpoint = a.endpoint();
        let request = |endpoint: SocketAddr| {
            let mut tcp = TcpStream::connect(endpoint).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            tcp.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
                .unwrap();
            let mut buf = [0; 128];
            let n = tcp.read(&mut buf).unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        };
        assert!(request(service().unwrap().endpoint).starts_with("HTTP/1.1 503"));
        assert!(request(endpoint).starts_with("HTTP/1.1 403"));
        assert_eq!(take_rust_audit("dedicated-a").entries[0].method, "CONNECT");
        assert!(take_rust_audit("dedicated-b").entries.is_empty());
        let mut held: Vec<_> = (0..16)
            .map(|_| TcpStream::connect(endpoint).unwrap())
            .collect();
        let mut waiting = TcpStream::connect(endpoint).unwrap();
        waiting
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        waiting
            .write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        assert!(waiting.read(&mut [0]).is_err());
        assert!(request(b.endpoint()).starts_with("HTTP/1.1 403"));
        let retired = b.endpoint();
        let _quarantine = b.detach_listener().unwrap();
        drop(b);
        assert!(request(retired).starts_with("HTTP/1.1 503"));
        drop(a);
        held[0]
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert!(!matches!(held[0].read(&mut [0]), Ok(1)));
        for _ in 0..100 {
            if TcpStream::connect(endpoint).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("dedicated listener still open");
    }
}
