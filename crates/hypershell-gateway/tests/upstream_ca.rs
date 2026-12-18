#![cfg(unix)]

mod common;

use common::{proxy_https, EnvGuard, TempDir, TestPki, TlsTarget};
use hypershell_gateway::managed_proxy::{ManagedProxyJob, ProxyProcessLease};
use hypershell_policy::v1::{Egress, EgressRule, Http, Network, NetworkProxyBackend, Tls};
use std::fs;

fn network(port: u16) -> Network {
    Network {
        ingress_default: "deny".into(),
        dns: "deny".into(),
        allow_private_destinations: true,
        block_cloud_metadata: true,
        proxy_backend: NetworkProxyBackend::Rust,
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

#[test]
fn rust_backend_uses_inherited_upstream_ca() {
    let pki = TestPki::new();
    let ca_directory = TempDir::new().unwrap();
    let ca_path = ca_directory.path().join("inherited-ca.pem");
    fs::write(&ca_path, pki.ca_pem()).unwrap();
    let _ca_guard = EnvGuard::set("SSL_CERT_FILE", ca_path.into_os_string());
    let _lease = ProxyProcessLease::acquire();

    let target = TlsTarget::start(&pki, "localhost");
    let target_port = target.port;
    let mut job =
        ManagedProxyJob::prepare(&network(target_port), "rust-inherited-ca", true).unwrap();
    let response = proxy_https(
        &job,
        "localhost",
        target.port,
        "localhost",
        &format!("localhost:{target_port}"),
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    job.finish();
    drop(job);
    drop(target);

    let invalid = ca_directory.path().join("invalid-upstream.pem");
    fs::write(&invalid, b"not a certificate\n").unwrap();
    let missing = ca_directory.path().join("missing-upstream.pem");
    for (label, path) in [("invalid", invalid), ("missing", missing)] {
        let _upstream_guard = EnvGuard::set("HYPERSHELL_UPSTREAM_CA", path.into_os_string());
        for backend in [NetworkProxyBackend::Rust, NetworkProxyBackend::Mitmdump] {
            let mut invalid_network = network(target_port);
            invalid_network.proxy_backend = backend;
            let error = ManagedProxyJob::prepare(&invalid_network, label, true).unwrap_err();
            assert!(
                error.to_string().contains("upstream CA configuration"),
                "{label}/{backend:?}: {error}"
            );
        }
    }
}
