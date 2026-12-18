#![cfg(target_os = "linux")]

use hypershell_backend_linux::{capabilities, LinuxBackend};
use hypershell_core::{
    backend::BackendRegistry,
    execution::{JobSpec, Runtime, TerminationReason},
    policy::{
        CompileContext, JobFilesystemRestrictions, JobRestrictions, PolicyCompiler,
        PolicyDeclaration,
    },
};
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self::in_base(&std::env::temp_dir())
    }

    fn in_base(base: &Path) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = base.join(format!(
            "hypershell-managed-network-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(root.join("work")).unwrap();
        fs::create_dir_all(root.join("scratch")).unwrap();
        Self(root)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HttpTarget {
    port: u16,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<VecDeque<String>>>,
    worker: Option<JoinHandle<()>>,
}

impl HttpTarget {
    fn start() -> Self {
        Self::start_on(0)
    }

    fn start_on(port: u16) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let requests = Arc::new(Mutex::new(VecDeque::new()));
        let worker_requests = Arc::clone(&requests);
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_request(stream, &worker_requests);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => panic!("HTTP target accept failed: {error}"),
                }
            }
        });
        Self {
            port,
            stop,
            requests,
            worker: Some(worker),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}

impl Drop for HttpTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct HangingHttpTarget {
    port: u16,
    requests: Arc<Mutex<VecDeque<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl HangingHttpTarget {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(VecDeque::new()));
        let worker_requests = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let mut held = None;
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let mut stream = stream;
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut chunk = [0_u8; 1024];
                        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(read) => request.extend_from_slice(&chunk[..read]),
                            }
                        }
                        let first_line = String::from_utf8_lossy(&request)
                            .lines()
                            .next()
                            .unwrap_or_default()
                            .to_string();
                        worker_requests
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push_back(first_line);
                        held = Some(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => panic!("hanging HTTP target accept failed: {error}"),
                }
            }
            drop(held);
        });
        Self {
            port,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}

impl Drop for HangingHttpTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn handle_request(mut stream: TcpStream, requests: &Mutex<VecDeque<String>>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut request = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => request.extend_from_slice(&chunk[..read]),
            Err(_) => return,
        }
        if request.len() > 64 * 1024 {
            return;
        }
    }
    let first_line = String::from_utf8_lossy(&request)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    let body = if first_line.contains(" /public ") {
        "public-ok"
    } else if first_line.contains(" /v1/chat ") {
        "chat-post-ok"
    } else {
        "ok"
    };
    requests
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push_back(first_line);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

fn runtime() -> Option<Runtime> {
    let probe = capabilities::probe().unwrap();
    if unsafe { libc::geteuid() } == 0
        || !probe.namespace_ok
        || !probe.nnp_ok
        || !probe.seccomp_ok
        || !probe.namespaces.network
    {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "required ordinary-user kernel sandbox unavailable: {probe:?}"
        );
        eprintln!("SKIP reason=requires ordinary-user kernel and network namespace");
        return None;
    }
    let backend = Arc::new(LinuxBackend::new().unwrap());
    let registry = BackendRegistry::new(vec![backend]).unwrap();
    Some(Runtime::new(registry).unwrap())
}

fn managed_profile(port: u16) -> String {
    let profile = include_str!("../../../tests/linux-network-proxy-local.toml")
        .replace("ports = [19080]", &format!("ports = [{port}]"))
        .replace("record_allowed = false", "record_allowed = true");
    external_resources(&profile)
}

fn managed_profile_with_mitmdump(port: u16) -> String {
    managed_profile(port).replace(
        "block_cloud_metadata = true\n",
        "block_cloud_metadata = true\nproxy_backend = \"mitmdump\"\n",
    )
}

fn external_resources(profile: &str) -> String {
    let (before, rest) = profile.split_once("[resources]").unwrap();
    let (_, after) = rest.split_once("[execution]").unwrap();
    format!(
        "{before}[resources]\n\
         mode = \"external\"\n\
         open_files_max = 256\n\
         wall_time = \"2m\"\n\
         stdout_max = \"1MiB\"\n\
         stderr_max = \"1MiB\"\n\n\
         [execution]{after}"
    )
}

fn managed_profile_without_scratch(port: u16) -> String {
    let profile = managed_profile(port)
        .replace("TMPDIR = \"${SANDBOX_TMP}\"\n", "")
        .replace(
            "read_write = [\"${WORKSPACE}\", \"${SANDBOX_TMP}\"]",
            "read_write = [\"${WORKSPACE}\"]",
        );
    assert!(
        !profile.contains("${SANDBOX_TMP}"),
        "test profile must not reference a scratch path"
    );
    profile
}

fn snapshot_with_profile(
    root: &Path,
    profile: &str,
    restrictions: Option<&JobRestrictions>,
) -> Arc<hypershell_core::policy::PolicySnapshot> {
    snapshot_with_agent_root(root, Path::new(""), profile, restrictions)
}

fn snapshot_with_agent_root(
    root: &Path,
    agent_root: &Path,
    profile: &str,
    restrictions: Option<&JobRestrictions>,
) -> Arc<hypershell_core::policy::PolicySnapshot> {
    let workspace = root.join("work");
    let scratch = root.join("scratch");
    let context = CompileContext {
        workspace,
        job_scratch: scratch,
        agent_root: agent_root.to_path_buf(),
        uid: unsafe { libc::geteuid() },
    };
    let declaration = PolicyDeclaration::parse(profile).unwrap();
    let default_restrictions = JobRestrictions::default();
    Arc::new(
        PolicyCompiler::new(None)
            .prepare(
                "managed-network",
                &declaration,
                &context,
                1,
                restrictions.unwrap_or(&default_restrictions),
            )
            .unwrap(),
    )
}

fn snapshot(root: &Path, port: u16) -> Arc<hypershell_core::policy::PolicySnapshot> {
    snapshot_with_profile(root, &managed_profile(port), None)
}

const PROBE: &str = r#"
import json
import os
import socket
import sys

target_port = int(sys.argv[1])
proxy = os.environ["HTTP_PROXY"]
assert proxy.startswith("http://127.0.0.1:"), proxy
proxy_host, proxy_port = proxy[len("http://"):].rsplit(":", 1)
ca_certificate = os.environ["NODE_EXTRA_CA_CERTS"]
ca_bundle = os.environ["SSL_CERT_FILE"]
assert os.path.isabs(ca_certificate), ca_certificate
assert os.path.isabs(ca_bundle), ca_bundle
assert ca_certificate != ca_bundle
ca_directory = os.path.dirname(ca_certificate)
assert os.path.dirname(ca_bundle) == ca_directory
assert not ca_certificate.startswith(os.getcwd() + os.sep)

with open(ca_certificate, "r", encoding="utf-8") as handle:
    certificate_pem = handle.read()
with open(ca_bundle, "r", encoding="utf-8") as handle:
    bundle_pem = handle.read()

def writable(path):
    try:
        with open(path, "a", encoding="utf-8"):
            return True
    except OSError:
        return False

def writable_directory(path):
    try:
        with open(os.path.join(path, "unexpected-write"), "w", encoding="utf-8"):
            return True
    except OSError:
        return False

def renamable(path):
    try:
        os.rename(path, path + ".moved")
        return True
    except OSError:
        return False

def request(path):
    stream = socket.create_connection((proxy_host, int(proxy_port)), 5)
    stream.sendall(
        f"GET http://127.0.0.1:{target_port}{path} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{target_port}\r\n"
        "Connection: close\r\n\r\n".encode()
    )
    response = b""
    while True:
        chunk = stream.recv(65536)
        if not chunk:
            break
        response += chunk
    stream.close()
    return int(response.split(b" ", 2)[1])

try:
    direct = socket.create_connection(("127.0.0.1", target_port), 1)
except OSError:
    direct_blocked = True
else:
    direct.close()
    direct_blocked = False

print(json.dumps({
    "allow": request("/public"),
    "deny": request("/admin"),
    "direct_blocked": direct_blocked,
    "ca_certificate": ca_certificate,
    "ca_bundle": ca_bundle,
    "ca_directory": ca_directory,
    "ca_directory_listable": bool(os.listdir(ca_directory)),
    "ca_directory_writable": writable_directory(ca_directory),
    "ca_directory_renamable": renamable(ca_directory),
    "ca_certificate_readable": "-----BEGIN CERTIFICATE-----" in certificate_pem,
    "ca_bundle_readable": "-----BEGIN CERTIFICATE-----" in bundle_pem,
    "ca_bundle_contains_proxy_ca": certificate_pem.strip() in bundle_pem,
    "ca_certificate_writable": writable(ca_certificate),
    "ca_bundle_writable": writable(ca_bundle),
}))
"#;

fn assert_ca_runtime(observed: &Value, details: &Value) {
    let certificate = observed["ca_certificate"].as_str().unwrap();
    let bundle = observed["ca_bundle"].as_str().unwrap();
    assert!(
        certificate.starts_with("/tmp/hypershell-gateway-ca-"),
        "{certificate}"
    );
    assert!(bundle.ends_with("/proxy-ca-bundle.pem"), "{bundle}");
    assert_eq!(Path::new(certificate).parent(), Path::new(bundle).parent());
    assert_eq!(observed["ca_directory_listable"], true);
    assert_eq!(observed["ca_directory_writable"], false);
    assert_eq!(observed["ca_directory_renamable"], false);
    assert_eq!(observed["ca_certificate_readable"], true);
    assert_eq!(observed["ca_bundle_readable"], true);
    assert_eq!(observed["ca_bundle_contains_proxy_ca"], true);
    assert_eq!(observed["ca_certificate_writable"], false);
    assert_eq!(observed["ca_bundle_writable"], false);
    assert_eq!(
        details["network_proxy"]["ca_certificate"],
        observed["ca_certificate"]
    );
    assert_eq!(details["network_proxy"]["ca_bundle"], observed["ca_bundle"]);
}

#[test]
fn managed_proxy_enforces_policy_across_netns_listener_handoff() {
    let Some(runtime) = runtime() else {
        return;
    };
    let fixture = Fixture::new();
    let target = HttpTarget::start();
    let snapshot = snapshot(&fixture.0, target.port);
    let target_port = target.port.to_string();
    let job = JobSpec::new(
        snapshot,
        [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            PROBE,
            target_port.as_str(),
        ],
    );
    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "exit_code={} stdout={} stderr={}",
        result.exit_code,
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
    assert!(result.workload_executed && result.reaped);

    let observed: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(observed["allow"], 200);
    assert_eq!(observed["deny"], 403);
    assert_eq!(observed["direct_blocked"], true);
    assert_ca_runtime(&observed, &result.enforcement.details);

    let requests = target.requests();
    assert_eq!(
        requests.len(),
        1,
        "denied request reached target: {requests:?}"
    );
    assert!(
        requests[0].starts_with("GET /public HTTP/1.1"),
        "{requests:?}"
    );

    let audit = result.execution["network_proxy_audit"]
        .as_array()
        .expect("network_proxy_audit must be an array");
    assert!(audit.iter().any(|entry| {
        entry["scenario"] == "hypershell"
            && entry["domain"] == "127.0.0.1"
            && entry["url_path"] == "/public"
            && entry["method"] == "GET"
            && entry["action"] == "allow"
            && entry["status_code"] == 200
    }));
    assert!(audit.iter().any(|entry| {
        entry["scenario"] == "hypershell"
            && entry["domain"] == "127.0.0.1"
            && entry["url_path"] == "/admin"
            && entry["method"] == "GET"
            && entry["action"] == "deny"
    }));
    assert_eq!(
        result.execution["network_proxy_audit_errors"],
        serde_json::json!([])
    );

    runtime.shutdown().unwrap();
}

#[test]
fn managed_proxy_enforces_policy_for_agent_process_tree() {
    let Some(runtime) = runtime() else {
        return;
    };
    let fixture = Fixture::new();
    let agent_root = fixture.0.join("agent-root");
    fs::create_dir_all(&agent_root).unwrap();
    let probe = agent_root.join("agent_network_probe.py");
    fs::write(
        &probe,
        include_str!("../../../tests/agent_network_probe.py"),
    )
    .unwrap();

    let allowed_target = HttpTarget::start_on(19080);
    let denied_port_target = HttpTarget::start_on(19081);
    let profile = external_resources(
        &include_str!("../../../tests/linux-agent-network-proxy.toml")
            .replace("record_allowed = false", "record_allowed = true"),
    );
    let snapshot = snapshot_with_agent_root(&fixture.0, &agent_root, &profile, None);
    let report_path = fixture.0.join("work").join("agent-network-report.json");
    let socket_path = fixture.0.join("work").join("agent-gateway.sock");
    let job = JobSpec::new(
        snapshot,
        [
            "/usr/bin/python3",
            "-I",
            "-S",
            probe.to_str().unwrap(),
            "--report",
            report_path.to_str().unwrap(),
            "--uds",
            socket_path.to_str().unwrap(),
        ],
    );

    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "exit_code={} stdout={} stderr={}",
        result.exit_code,
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );

    let report: Value = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report["results"]["agent-allowed-public"]["status"], 200);
    assert_eq!(report["results"]["agent-allowed-chat"]["status"], 200);
    for denied in [
        "agent-deny-admin",
        "agent-deny-chat-get",
        "agent-deny-port",
        "agent-deny-metadata",
    ] {
        assert_eq!(report["results"][denied]["status"], 403, "{denied}");
    }
    assert!(report["results"]["agent-direct-bypass"]["status"].is_null());

    let allowed_requests = allowed_target.requests();
    assert_eq!(
        allowed_requests.len(),
        2,
        "unexpected allowed target requests: {allowed_requests:?}"
    );
    assert!(allowed_requests[0].starts_with("GET /public HTTP/1.1"));
    assert!(allowed_requests[1].starts_with("POST /v1/chat HTTP/1.1"));
    assert!(
        denied_port_target.requests().is_empty(),
        "denied-port request reached target"
    );

    let audit = result.execution["network_proxy_audit"]
        .as_array()
        .expect("network_proxy_audit must be an array");
    for path in ["/public", "/v1/chat"] {
        assert!(
            audit
                .iter()
                .any(|entry| entry["action"] == "allow" && entry["url_path"] == path),
            "missing allow audit for {path}: {audit:?}"
        );
    }
    for path in ["/admin", "/v1/chat"] {
        assert!(
            audit
                .iter()
                .any(|entry| entry["action"] == "deny" && entry["url_path"] == path),
            "missing deny audit for {path}: {audit:?}"
        );
    }
    assert_eq!(
        result.execution["network_proxy_audit_errors"],
        serde_json::json!([])
    );
    runtime.shutdown().unwrap();
}

#[test]
fn managed_proxy_audits_request_aborted_during_job_timeout() {
    let Some(runtime) = runtime() else {
        return;
    };
    let fixture = Fixture::new();
    let target = HangingHttpTarget::start();
    let snapshot = snapshot(&fixture.0, target.port);
    let target_port = target.port.to_string();
    let mut job = JobSpec::new(
        snapshot,
        [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            PROBE,
            target_port.as_str(),
        ],
    );
    job.timeout = Some(Duration::from_secs(2));

    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::Timeout);
    assert_eq!(target.requests(), vec!["GET /public HTTP/1.1".to_string()]);

    let audit = result.execution["network_proxy_audit"]
        .as_array()
        .expect("network_proxy_audit must be an array");
    assert!(
        audit.iter().any(|entry| {
            entry["action"] == "deny"
                && entry["reason"] == "request_aborted"
                && entry["url_path"] == "/public"
        }),
        "missing aborted request audit: {audit:?}"
    );
    assert_eq!(
        result.execution["network_proxy_audit_errors"],
        serde_json::json!([])
    );
    runtime.shutdown().unwrap();
}

#[test]
fn managed_proxy_mitmdump_audits_request_aborted_during_job_timeout() {
    if std::env::var_os("HYPERSHELL_MITMDPUMP_BIN").is_none() {
        eprintln!("SKIP reason=HYPERSHELL_MITMDPUMP_BIN not set");
        return;
    }
    let Some(runtime) = runtime() else {
        return;
    };
    let fixture = Fixture::new();
    let target = HangingHttpTarget::start();
    let snapshot = snapshot_with_profile(
        &fixture.0,
        &managed_profile_with_mitmdump(target.port),
        None,
    );
    let target_port = target.port.to_string();
    let mut job = JobSpec::new(
        snapshot,
        [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            PROBE,
            target_port.as_str(),
        ],
    );
    job.timeout = Some(Duration::from_secs(2));

    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::Timeout);
    assert_eq!(target.requests(), vec!["GET /public HTTP/1.1".to_string()]);

    let audit = result.execution["network_proxy_audit"]
        .as_array()
        .expect("network_proxy_audit must be an array");
    assert!(
        audit.iter().any(|entry| {
            entry["action"] == "deny"
                && entry["reason"] == "request_aborted"
                && entry["url_path"] == "/public"
        }),
        "missing aborted request audit: {audit:?}"
    );
    assert_eq!(
        result.execution["network_proxy_audit_errors"],
        serde_json::json!([]),
        "audit={audit:?}"
    );
    runtime.shutdown().unwrap();
}

#[test]
fn managed_proxy_ca_projection_does_not_depend_on_scratch_or_policy_grant() {
    let Some(runtime) = runtime() else {
        return;
    };
    let fixture = Fixture::new();
    let target = HttpTarget::start();
    let restrictions = JobRestrictions {
        filesystem: Some(JobFilesystemRestrictions {
            read_write: Some(vec![fixture.0.join("work").to_string_lossy().into_owned()]),
            ..JobFilesystemRestrictions::default()
        }),
        ..JobRestrictions::default()
    };
    let snapshot = snapshot_with_profile(
        &fixture.0,
        &managed_profile_without_scratch(target.port),
        Some(&restrictions),
    );
    let target_port = target.port.to_string();

    let mut policy_hash = None;
    for _ in 0..2 {
        let job = JobSpec::new(
            Arc::clone(&snapshot),
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-c",
                PROBE,
                target_port.as_str(),
            ],
        );
        let result = runtime.run(job).unwrap();
        assert_eq!(
            result.reason,
            TerminationReason::Exited { code: 0 },
            "exit_code={} stdout={} stderr={}",
            result.exit_code,
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr),
        );
        let observed: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(observed["allow"], 200);
        assert_ca_runtime(&observed, &result.enforcement.details);
        if let Some(expected) = &policy_hash {
            assert_eq!(*expected, result.profile_hash);
        } else {
            policy_hash = Some(result.profile_hash.clone());
        }
        let execution = result.execution.to_string();
        assert!(
            !execution.contains("hypershell-gateway-ca-"),
            "host CA runtime path leaked into execution metadata: {execution}"
        );
    }

    runtime.shutdown().unwrap();
}

#[test]
fn managed_proxy_ca_carveout_survives_writable_tmp_grant() {
    let Some(runtime) = runtime() else {
        return;
    };
    let fixture = Fixture::new();
    let target = HttpTarget::start();
    let profile = managed_profile_without_scratch(target.port).replace(
        "read_write = [\"${WORKSPACE}\"]",
        "read_write = [\"${WORKSPACE}\", \"/tmp\"]",
    );
    let snapshot = snapshot_with_profile(&fixture.0, &profile, None);
    let target_port = target.port.to_string();
    let job = JobSpec::new(
        snapshot,
        [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            PROBE,
            target_port.as_str(),
        ],
    );
    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "exit_code={} stdout={} stderr={}",
        result.exit_code,
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
    let observed: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(observed["allow"], 200);
    assert_ca_runtime(&observed, &result.enforcement.details);
    runtime.shutdown().unwrap();
}

#[test]
fn managed_proxy_ca_carveout_survives_tmp_deny_without_parent_grant() {
    let Some(runtime) = runtime() else {
        return;
    };
    let fixture = Fixture::in_base(Path::new("/var/tmp"));
    let target = HttpTarget::start();
    let profile = managed_profile_without_scratch(target.port)
        .replace("\ndeny = []\n", "\ndeny = [\"/tmp\"]\n");
    let snapshot = snapshot_with_profile(&fixture.0, &profile, None);
    let target_port = target.port.to_string();
    let job = JobSpec::new(
        snapshot,
        [
            "/usr/bin/python3",
            "-I",
            "-S",
            "-c",
            PROBE,
            target_port.as_str(),
        ],
    );
    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "exit_code={} stdout={} stderr={}",
        result.exit_code,
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
    let observed: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(observed["allow"], 200);
    assert_ca_runtime(&observed, &result.enforcement.details);
    runtime.shutdown().unwrap();
}
