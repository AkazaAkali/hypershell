#![cfg(target_os = "linux")]

mod common;

use common::{proxy_https, refused_target_port, EnvGuard, TempDir, TestPki, TlsTarget};
use hypershell_gateway::managed_proxy::{available_backends, ManagedProxyJob, ProxyProcessLease};
use hypershell_policy::v1::{
    Egress, EgressRule, Http, HttpRule, Network, NetworkProxyBackend, Tls,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::Duration,
};

fn network(port: u16) -> Network {
    Network {
        ingress_default: "deny".into(),
        dns: "deny".into(),
        allow_private_destinations: true,
        block_cloud_metadata: true,
        proxy_backend: NetworkProxyBackend::Mitmdump,
        unix_socket_clients: "deny".into(),
        egress: Egress {
            default: "allowlist".into(),
            allow: vec![EgressRule {
                id: format!("local-{port}"),
                hosts: Vec::new(),
                cidrs: vec!["127.0.0.1/32".into()],
                ports: vec![port],
                protocols: vec!["tcp".into()],
                inspection: "l7".into(),
                enforcement: "host".into(),
            }],
        },
        tls: Tls {
            mode: "authorized_termination".into(),
        },
        http: Http { rules: Vec::new() },
    }
}

fn network_with_http_rules(port: u16) -> Network {
    let mut network = network(port);
    let endpoint = format!("local-{port}");
    network.http.rules = vec![
        HttpRule {
            id: "allow-public".into(),
            endpoint: endpoint.clone(),
            methods: vec!["GET".into()],
            paths: vec!["/public".into()],
            action: "allow".into(),
        },
        HttpRule {
            id: "deny-admin".into(),
            endpoint,
            methods: vec!["GET".into()],
            paths: vec!["/admin".into()],
            action: "deny".into(),
        },
    ];
    network
}

fn start_target() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });
    (port, handle)
}

fn start_closing_target() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request).unwrap();
    });
    (port, handle)
}

struct HangingTarget {
    port: u16,
    received: mpsc::Receiver<()>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl HangingTarget {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (received_tx, received) = mpsc::channel();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = std::sync::Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).unwrap();
            let _ = received_tx.send(());
            while !worker_stop.load(std::sync::atomic::Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
            drop(stream);
        });
        Self {
            port,
            received,
            stop,
            worker: Some(worker),
        }
    }

    fn wait_received(&self) {
        self.received
            .recv_timeout(Duration::from_secs(5))
            .expect("target did not receive request");
    }
}

impl Drop for HangingTarget {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn proxy_get(job: &ManagedProxyJob, target_port: u16) -> String {
    proxy_request(job, target_port, "GET", "/")
}

fn proxy_request(job: &ManagedProxyJob, target_port: u16, method: &str, path: &str) -> String {
    let target = job.bridge_target();
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    socket
        .bind(&SockAddr::from(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
        )))
        .unwrap();
    let source_port = socket.local_addr().unwrap().as_socket().unwrap().port();
    let _registration = target.register_source(source_port).unwrap();
    socket.connect(&SockAddr::from(target.endpoint())).unwrap();
    let mut stream: TcpStream = socket.into();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "{method} http://127.0.0.1:{target_port}{path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{target_port}\r\n\
         Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
#[ignore = "requires HYPERSHELL_MITMDPUMP_BIN as an absolute path or a mitmdump sibling binary"]
fn jobs_share_one_mitmdump_process_with_isolated_policies_and_audits() {
    assert!(
        available_backends().contains(&"mitmdump"),
        "mitmdump executable is unavailable"
    );

    let pki = TestPki::new();
    let upstream_ca_dir = TempDir::new().unwrap();
    let upstream_ca = upstream_ca_dir.path().join("upstream-ca.pem");
    fs::write(&upstream_ca, pki.ca_pem()).unwrap();
    let _upstream_ca_guard =
        EnvGuard::set("HYPERSHELL_MITM_UPSTREAM_CA", upstream_ca.into_os_string());
    let inherited_pki = TestPki::new();
    let inherited_ca_dir = TempDir::new().unwrap();
    let inherited_ca = inherited_ca_dir.path().join("inherited-ca.pem");
    fs::write(&inherited_ca, inherited_pki.ca_pem()).unwrap();
    let _inherited_ca_guard = EnvGuard::set("SSL_CERT_FILE", inherited_ca.into_os_string());

    let lease = ProxyProcessLease::acquire();
    let (port_a, target_a) = start_target();
    let (port_b, target_b) = start_target();
    let mut job_a = ManagedProxyJob::prepare(&network(port_a), "shared-mitmdump-a", true).unwrap();
    let mut job_b = ManagedProxyJob::prepare(&network(port_b), "shared-mitmdump-b", true).unwrap();
    assert_eq!(job_a.ca_paths(), job_b.ca_paths());

    assert_eq!(
        job_a.bridge_target().endpoint(),
        job_b.bridge_target().endpoint(),
        "jobs must share one mitmdump listener"
    );

    let allowed_a = proxy_get(&job_a, port_a);
    assert!(allowed_a.starts_with("HTTP/1.1 200"), "{allowed_a}");
    let denied_b_from_a = proxy_get(&job_a, port_b);
    assert!(
        denied_b_from_a.starts_with("HTTP/1.1 403"),
        "{denied_b_from_a}"
    );
    let allowed_b = proxy_get(&job_b, port_b);
    assert!(allowed_b.starts_with("HTTP/1.1 200"), "{allowed_b}");
    let denied_a_from_b = proxy_get(&job_b, port_a);
    assert!(
        denied_a_from_b.starts_with("HTTP/1.1 403"),
        "{denied_a_from_b}"
    );

    let tls_target = TlsTarget::start(&pki, "localhost");
    let mut job_tls =
        ManagedProxyJob::prepare(&network(tls_target.port), "shared-mitmdump-tls", true).unwrap();
    let allowed_tls = proxy_https(
        &job_tls,
        "localhost",
        tls_target.port,
        "localhost",
        &format!("localhost:{}", tls_target.port),
    );
    if !allowed_tls.starts_with("HTTP/1.1 200") {
        let log = fs::read_to_string(
            job_tls
                .mitmdump_runtime_dir_for_test()
                .unwrap()
                .join("mitmdump.log"),
        )
        .unwrap_or_default();
        panic!("{allowed_tls}\nmitmdump log:\n{log}");
    }
    let sni_mismatch = proxy_https(
        &job_tls,
        "localhost",
        tls_target.port,
        "wrong.test",
        &format!("localhost:{}", tls_target.port),
    );
    assert!(sni_mismatch.starts_with("HTTP/1.1 403"), "{sni_mismatch}");
    let host_mismatch = proxy_https(
        &job_tls,
        "localhost",
        tls_target.port,
        "localhost",
        &format!("evil.test:{}", tls_target.port),
    );
    assert!(host_mismatch.starts_with("HTTP/1.1 403"), "{host_mismatch}");
    drop(tls_target);

    let inherited_tls_target = TlsTarget::start(&inherited_pki, "localhost");
    let mut job_inherited = ManagedProxyJob::prepare(
        &network(inherited_tls_target.port),
        "shared-mitmdump-inherited-ca",
        true,
    )
    .unwrap();
    let inherited_tls = proxy_https(
        &job_inherited,
        "localhost",
        inherited_tls_target.port,
        "localhost",
        &format!("localhost:{}", inherited_tls_target.port),
    );
    assert!(inherited_tls.starts_with("HTTP/1.1 200"), "{inherited_tls}");
    drop(inherited_tls_target);
    job_inherited.finish();
    drop(job_inherited);

    let (http_port, http_target) = start_target();
    let mut http_job = ManagedProxyJob::prepare(
        &network_with_http_rules(http_port),
        "shared-mitmdump-http",
        true,
    )
    .unwrap();
    let allowed_http = proxy_request(&http_job, http_port, "GET", "/public");
    assert!(allowed_http.starts_with("HTTP/1.1 200"), "{allowed_http}");
    let denied_http = proxy_request(&http_job, http_port, "GET", "/admin");
    assert!(denied_http.starts_with("HTTP/1.1 403"), "{denied_http}");
    http_target.join().unwrap();
    http_job.finish();
    drop(http_job);

    let denied_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    denied_target.set_nonblocking(true).unwrap();
    let denied_port = denied_target.local_addr().unwrap().port();
    let mut audit_deny_job = ManagedProxyJob::prepare(
        &network_with_http_rules(denied_port),
        "shared-mitmdump-audit-deny-failure",
        true,
    )
    .unwrap();
    fs::create_dir(audit_deny_job.mitmdump_audit_path_for_test().unwrap()).unwrap();
    let denied_without_audit = proxy_request(&audit_deny_job, denied_port, "GET", "/admin");
    assert!(
        denied_without_audit.starts_with("HTTP/1.1 403"),
        "{denied_without_audit}"
    );
    let target_error = denied_target.accept().unwrap_err();
    assert_eq!(target_error.kind(), std::io::ErrorKind::WouldBlock);
    let forbidden_port = refused_target_port();
    let connect_without_audit = proxy_https(&audit_deny_job, "127.0.0.1", forbidden_port, "", "");
    assert!(
        connect_without_audit.starts_with("HTTP/1.1 403"),
        "{connect_without_audit}"
    );
    audit_deny_job.finish();
    drop(audit_deny_job);

    let (audit_allow_port, audit_allow_target) = start_target();
    let mut audit_allow_job = ManagedProxyJob::prepare(
        &network(audit_allow_port),
        "shared-mitmdump-audit-allow-failure",
        true,
    )
    .unwrap();
    fs::create_dir(audit_allow_job.mitmdump_audit_path_for_test().unwrap()).unwrap();
    let allowed_without_audit = proxy_get(&audit_allow_job, audit_allow_port);
    assert!(
        allowed_without_audit.starts_with("HTTP/1.1 503"),
        "{allowed_without_audit}"
    );
    audit_allow_target.join().unwrap();
    audit_allow_job.finish();
    drop(audit_allow_job);

    let (closing_port, closing_target) = start_closing_target();
    let mut error_job = ManagedProxyJob::prepare(
        &network(closing_port),
        "shared-mitmdump-http-io-error",
        true,
    )
    .unwrap();
    let failed_response = proxy_get(&error_job, closing_port);
    assert!(
        failed_response.starts_with("HTTP/1.1 502"),
        "{failed_response}"
    );
    closing_target.join().unwrap();
    error_job.finish();
    let error_audit = error_job.audit_handle().lock().unwrap().clone();
    assert!(
        error_audit.entries.iter().any(|entry| {
            entry.action == hypershell_gateway::Action::Deny
                && entry.reason == hypershell_gateway::model::Reason::TargetIoError
                && entry.url_path == "/"
        }),
        "entries={:?} errors={:?}",
        error_audit.entries,
        error_audit.errors
    );
    drop(error_job);

    let hanging_target = HangingTarget::start();
    let mut aborted_job = ManagedProxyJob::prepare(
        &network(hanging_target.port),
        "shared-mitmdump-request-aborted",
        true,
    )
    .unwrap();
    let target = aborted_job.bridge_target();
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    socket
        .bind(&SockAddr::from(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
        )))
        .unwrap();
    let source_port = socket.local_addr().unwrap().as_socket().unwrap().port();
    let registration = target.register_source(source_port).unwrap();
    socket.connect(&SockAddr::from(target.endpoint())).unwrap();
    let mut stream: TcpStream = socket.into();
    write!(
        stream,
        "GET http://127.0.0.1:{}/abort HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        hanging_target.port, hanging_target.port
    )
    .unwrap();
    hanging_target.wait_received();
    drop(stream);
    drop(registration);
    aborted_job.finish();
    let aborted_audit = aborted_job.audit_handle().lock().unwrap().clone();
    let aborted_entries: Vec<_> = aborted_audit
        .entries
        .iter()
        .filter(|entry| {
            entry.action == hypershell_gateway::Action::Deny
                && entry.reason == hypershell_gateway::model::Reason::RequestAborted
                && entry.url_path == "/abort"
        })
        .collect();
    assert_eq!(
        aborted_entries.len(),
        1,
        "entries={:?} errors={:?}",
        aborted_audit.entries,
        aborted_audit.errors
    );
    assert!(
        aborted_audit.errors.is_empty(),
        "{:?}",
        aborted_audit.errors
    );
    drop(aborted_job);
    drop(hanging_target);

    let audit_failure_target = HangingTarget::start();
    let mut audit_failure_job = ManagedProxyJob::prepare(
        &network(audit_failure_target.port),
        "shared-mitmdump-drain-audit-failure",
        true,
    )
    .unwrap();
    fs::create_dir(audit_failure_job.mitmdump_audit_path_for_test().unwrap()).unwrap();
    let target = audit_failure_job.bridge_target();
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    socket
        .bind(&SockAddr::from(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
        )))
        .unwrap();
    let source_port = socket.local_addr().unwrap().as_socket().unwrap().port();
    let registration = target.register_source(source_port).unwrap();
    socket.connect(&SockAddr::from(target.endpoint())).unwrap();
    let mut stream: TcpStream = socket.into();
    write!(
        stream,
        "GET http://127.0.0.1:{}/audit-failure HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        audit_failure_target.port, audit_failure_target.port
    )
    .unwrap();
    audit_failure_target.wait_received();
    drop(stream);
    drop(registration);
    audit_failure_job.finish();
    let audit_failure_capture = audit_failure_job.audit_handle().lock().unwrap().clone();
    assert!(
        audit_failure_capture
            .errors
            .iter()
            .any(|error| error.contains("audit delivery failed")),
        "errors={:?}",
        audit_failure_capture.errors
    );
    drop(audit_failure_job);
    drop(audit_failure_target);

    target_a.join().unwrap();
    target_b.join().unwrap();

    let (public_ca, _) = job_tls.ca_paths().expect("shared mitmdump CA paths");
    let public_ca_dir = public_ca.parent().unwrap().to_path_buf();
    assert!(public_ca_dir.is_dir());
    job_a.finish();
    job_b.finish();
    job_tls.finish();
    let audit_a = job_a.audit_handle().lock().unwrap().clone();
    let audit_b = job_b.audit_handle().lock().unwrap().clone();
    let audit_tls = job_tls.audit_handle().lock().unwrap().clone();
    assert!(audit_a
        .entries
        .iter()
        .all(|entry| entry.container_id == "shared-mitmdump-a"));
    assert!(audit_b
        .entries
        .iter()
        .all(|entry| entry.container_id == "shared-mitmdump-b"));
    assert!(audit_a
        .entries
        .iter()
        .any(|entry| entry.action == hypershell_gateway::Action::Allow));
    assert!(audit_a
        .entries
        .iter()
        .any(|entry| entry.action == hypershell_gateway::Action::Deny));
    assert!(audit_b
        .entries
        .iter()
        .any(|entry| entry.action == hypershell_gateway::Action::Allow));
    assert!(
        audit_tls
            .entries
            .iter()
            .any(|entry| entry.action == hypershell_gateway::Action::Allow),
        "entries={:?} errors={:?}",
        audit_tls.entries,
        audit_tls.errors
    );
    assert_eq!(
        audit_tls
            .entries
            .iter()
            .filter(|entry| {
                entry.action == hypershell_gateway::Action::Deny
                    && entry.reason == hypershell_gateway::model::Reason::AuthorityMismatch
            })
            .count(),
        2
    );
    assert!(audit_b
        .entries
        .iter()
        .any(|entry| entry.action == hypershell_gateway::Action::Deny));
    assert!(audit_a.errors.is_empty());
    assert!(audit_b.errors.is_empty());
    assert!(audit_tls.errors.is_empty(), "{:?}", audit_tls.errors);

    let shared_endpoint = job_a.bridge_target().endpoint();
    drop(job_a);
    drop(job_b);
    drop(job_tls);
    drop(lease);
    assert!(
        TcpStream::connect_timeout(&shared_endpoint, Duration::from_millis(200)).is_err(),
        "the shared mitmdump listener must stop with its last backend lease"
    );
    assert!(
        !public_ca_dir.exists(),
        "shared mitmdump public CA directory was not cleaned up"
    );

    let restarted_lease = ProxyProcessLease::acquire();
    let (port_c, target_c) = start_target();
    let mut job_c = ManagedProxyJob::prepare(&network(port_c), "shared-mitmdump-c", true).unwrap();
    let allowed_c = proxy_get(&job_c, port_c);
    assert!(allowed_c.starts_with("HTTP/1.1 200"), "{allowed_c}");
    target_c.join().unwrap();
    job_c.finish();
    drop(job_c);
    drop(restarted_lease);
}
