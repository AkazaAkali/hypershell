use hypershell_gateway::{
    forwarding_addr, gateway_init, register_binary_resolver, register_log_sink, set_container_ca,
    set_container_config, CaCert, ContainerEndpoint, FilterConfig, GatewayConfig, HostRule,
    HostType, LogSinkError, Policy, ResolverOutput, RuleAction, RuleSet, TargetRule,
};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

const CONTAINER_ID: &str = "gateway-memory-test";

#[derive(Clone, Copy)]
struct MemorySample {
    rss_kib: u64,
    hwm_kib: u64,
    pss_kib: u64,
}

fn proc_status_kib(field: &str) -> u64 {
    let status = fs::read_to_string("/proc/self/status").expect("read status");
    for line in status.lines() {
        if let Some(value) = line.strip_prefix(field) {
            return value
                .trim()
                .strip_suffix(" kB")
                .expect("status unit")
                .parse()
                .expect("status value");
        }
    }
    0
}

fn pss_kib() -> u64 {
    let rollup = fs::read_to_string("/proc/self/smaps_rollup").expect("read smaps_rollup");
    for line in rollup.lines() {
        if let Some(value) = line.strip_prefix("Pss:") {
            return value
                .trim()
                .strip_suffix(" kB")
                .expect("Pss unit")
                .parse()
                .expect("Pss value");
        }
    }
    0
}

fn sample() -> MemorySample {
    MemorySample {
        rss_kib: proc_status_kib("VmRSS:"),
        hwm_kib: proc_status_kib("VmHWM:"),
        pss_kib: pss_kib(),
    }
}

fn sample_json(label: &str, sample: MemorySample) -> serde_json::Value {
    json!({
        "label": label,
        "vmrss_kib": sample.rss_kib,
        "vmhwm_kib": sample.hwm_kib,
        "pss_kib": sample.pss_kib,
    })
}

fn target_main() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind target");
    println!("{}", listener.local_addr().expect("target address").port());
    std::io::stdout().flush().expect("flush target port");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    }
}

fn client_main(proxy_port: u16, target_port: u16, count: usize) {
    for _ in 0..count {
        request(proxy_port, target_port);
    }
}

fn initialize_gateway() -> tokio::runtime::Runtime {
    register_log_sink(Arc::new(|_| Ok::<(), LogSinkError>(())));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("gateway runtime");
    runtime.block_on(async {
        gateway_init(&GatewayConfig {
            forwarding: ContainerEndpoint {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 0,
            },
        })
        .expect("initialize gateway");
    });
    register_binary_resolver(Arc::new(|_, _, _| {
        Some(ResolverOutput {
            container_id: CONTAINER_ID.to_string(),
            binary_path: String::new(),
        })
    }));
    runtime
}

fn configure_container(target_port: u16) {
    set_container_config(
        CONTAINER_ID,
        FilterConfig {
            tls: Default::default(),
            default_policy: Policy::Deny,
            rule_list: vec![RuleSet {
                name: "memory-test-target".into(),
                rule_id: Some("memory-test-target".into()),
                host: HostRule {
                    host_type: HostType::Ip,
                    addr: Some("127.0.0.1/32".into()),
                    context: None,
                    prio: 100,
                },
                targetrules: vec![TargetRule {
                    method: "*".into(),
                    path: "*".into(),
                    action: RuleAction::Allow,
                }],
                binaryrules: Vec::new(),
                port: Some(target_port),
            }],
        },
    )
    .expect("set policy");

    let key = KeyPair::generate().expect("CA key");
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "Hypershell Gateway Memory Test CA");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let certificate = params.self_signed(&key).expect("CA certificate");
    set_container_ca(
        CONTAINER_ID,
        CaCert {
            cert_pem: certificate.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        },
    )
    .expect("set CA");
}

fn request(proxy_port: u16, target_port: u16) {
    let mut stream =
        TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).expect("connect gateway");
    write!(
        stream,
        "GET http://127.0.0.1:{target_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
    )
    .expect("write request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response)
    );
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    if mode.as_deref() == Some("--target") {
        target_main();
        return;
    }
    if mode.as_deref() == Some("--client") {
        let proxy_port = args.next().expect("proxy port").parse().expect("proxy u16");
        let target_port = args
            .next()
            .expect("target port")
            .parse()
            .expect("target u16");
        let count = args.next().expect("request count").parse().expect("count");
        client_main(proxy_port, target_port, count);
        return;
    }

    let baseline = sample();
    let executable = std::env::current_exe().expect("current executable");
    let mut target = Command::new(&executable)
        .arg("--target")
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn target");
    let target_port = {
        let stdout = target.stdout.take().expect("target stdout");
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .expect("read target port");
        line.trim().parse().expect("target port")
    };
    let harness_ready = sample();
    let _gateway_runtime = initialize_gateway();
    let initialized = sample();
    configure_container(target_port);
    let configured = sample();
    let proxy_port = forwarding_addr().expect("gateway endpoint").port();

    let warmup = Command::new(&executable)
        .args([
            "--client",
            &proxy_port.to_string(),
            &target_port.to_string(),
            "32",
        ])
        .status()
        .expect("warmup client");
    assert!(warmup.success(), "warmup failed");

    let stop = Arc::new(AtomicBool::new(false));
    let peak = Arc::new(AtomicU64::new(sample().rss_kib));
    let sampler_stop = Arc::clone(&stop);
    let sampler_peak = Arc::clone(&peak);
    let sampler = thread::spawn(move || {
        while !sampler_stop.load(Ordering::Acquire) {
            sampler_peak.fetch_max(sample().rss_kib, Ordering::AcqRel);
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut clients = Vec::new();
    for _ in 0..8 {
        clients.push(
            Command::new(&executable)
                .args([
                    "--client",
                    &proxy_port.to_string(),
                    &target_port.to_string(),
                    "100",
                ])
                .spawn()
                .expect("spawn client"),
        );
    }
    for client in clients {
        let status = client.wait_with_output().expect("wait client");
        assert!(status.status.success(), "client failed");
    }
    let load_done = sample();
    stop.store(true, Ordering::Release);
    sampler.join().expect("memory sampler");
    thread::sleep(Duration::from_secs(1));
    let settled = sample();
    let peak_rss_kib = peak.load(Ordering::Acquire);
    target.kill().expect("stop target");
    target.wait().expect("reap target");

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "target_port": target_port,
            "proxy_port": proxy_port,
            "requests": 832,
            "samples": [
                sample_json("process_baseline", baseline),
                sample_json("harness_ready", harness_ready),
                sample_json("gateway_initialized", initialized),
                sample_json("policy_and_ca_configured", configured),
                sample_json("load_done", load_done),
                sample_json("settled_after_1s", settled),
            ],
            "peak_rss_during_load_kib": peak_rss_kib,
            "deltas_kib": {
                "gateway_init_rss": initialized.rss_kib.saturating_sub(harness_ready.rss_kib),
                "gateway_init_pss": initialized.pss_kib.saturating_sub(harness_ready.pss_kib),
                "policy_and_ca_rss": configured.rss_kib.saturating_sub(initialized.rss_kib),
                "policy_and_ca_pss": configured.pss_kib.saturating_sub(initialized.pss_kib),
                "load_peak_over_configured_rss": peak_rss_kib.saturating_sub(configured.rss_kib),
                "settled_over_configured_rss": settled.rss_kib.saturating_sub(configured.rss_kib),
            }
        }))
        .expect("serialize report")
    );
}
