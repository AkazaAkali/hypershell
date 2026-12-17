//! 集成测试共享基建：测试 PKI（目标信任锚 + fake 目标服务端证书）与三类失败目标。

#![allow(dead_code)]

use std::{
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

use hypershell_gateway::cert::{parse_ca, CertIssuer, ParsedCa};
use hypershell_gateway::managed_proxy::ManagedProxyJob;
use rustls::{pki_types::ServerName, RootCertStore};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);
static PKI_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// 集成测试使用的独立临时目录。
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "hypershell-gateway-it-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// fake 目标域名（连接器 SNI 与服务端证书 SAN 一致）。
pub const TEST_DOMAIN: &str = "api.example.com";

/// 测试 PKI：自签 CA（经 crate parse_ca 校验）→ 目标信任锚 + fake 目标证书签发。
pub struct TestPki {
    ca: ParsedCa,
    ca_pem: Vec<u8>,
    /// 目标侧信任锚（注入 TargetConnector 的 RootCertStore）。
    pub roots: Arc<RootCertStore>,
}

impl TestPki {
    pub fn new() -> Self {
        // 具备 CA 扩展（BasicConstraints/KeyCertSign）的自签根，供签发与验证。
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            format!(
                "Hypershell Gateway Test CA {}",
                PKI_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ),
        );
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = params.self_signed(&key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        // 复用生产解析路径（PEM → ParsedCa），保证 fake 目标证书与真实签发链同构。
        let parsed = parse_ca(&ca_pem, key.serialize_pem().as_bytes()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        Self {
            ca: parsed,
            ca_pem,
            roots: Arc::new(roots),
        }
    }

    pub fn ca_pem(&self) -> &[u8] {
        &self.ca_pem
    }

    pub fn server_config(&self, domain: &str) -> Arc<rustls::ServerConfig> {
        let issued = CertIssuer::new(self.ca.clone()).issue(domain).unwrap();
        Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(issued.chain, issued.key)
                .unwrap(),
        )
    }

    /// fake 目标 TLS 接受器（SAN=domain 叶子证书，测试 CA 签发，链含原始 CA DER）。
    pub fn tls_acceptor(&self, domain: &str) -> tokio_rustls::TlsAcceptor {
        tokio_rustls::TlsAcceptor::from(self.server_config(domain))
    }
}

pub struct EnvGuard {
    key: &'static str,
    previous: Option<OsString>,
}

impl EnvGuard {
    pub fn set(key: &'static str, value: OsString) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, previous }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(value) => std::env::set_var(self.key, value),
            None => std::env::remove_var(self.key),
        }
    }
}

pub struct TlsTarget {
    pub port: u16,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl TlsTarget {
    pub fn start(pki: &TestPki, domain: &str) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let config = pki.server_config(domain);
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let connection =
                            rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                        let mut tls = rustls::StreamOwned::new(connection, stream);
                        let mut request = Vec::new();
                        let mut byte = [0_u8; 1];
                        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                            match tls.read(&mut byte) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => request.push(byte[0]),
                            }
                        }
                        if !request.is_empty() {
                            let _ = tls.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            );
                            let _ = tls.flush();
                            tls.conn.send_close_notify();
                            let _ = tls.flush();
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => panic!("TLS target accept failed: {error}"),
                }
            }
        });
        Self {
            port,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for TlsTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn read_http_head(stream: &mut impl Read) -> String {
    let mut response = Vec::new();
    let mut byte = [0_u8; 1];
    while !response.windows(4).any(|window| window == b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        response.push(byte[0]);
    }
    String::from_utf8_lossy(&response).into_owned()
}

pub fn proxy_https(
    job: &ManagedProxyJob,
    connect_host: &str,
    target_port: u16,
    sni: &str,
    host_header: &str,
) -> String {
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
        "CONNECT {connect_host}:{target_port} HTTP/1.1\r\n\
         Host: {connect_host}:{target_port}\r\n\r\n"
    )
    .unwrap();
    let connect_response = read_http_head(&mut stream);
    if !connect_response.starts_with("HTTP/1.1 200") {
        return connect_response;
    }

    let (ca_path, _) = job.ca_paths().expect("managed proxy CA paths");
    let mut roots = RootCertStore::empty();
    for certificate in
        rustls_pemfile::certs(&mut std::io::Cursor::new(fs::read(ca_path).unwrap())).flatten()
    {
        roots.add(certificate).unwrap();
    }
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(sni.to_string()).unwrap();
    let connection = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut tls = rustls::StreamOwned::new(connection, stream);
    write!(
        tls,
        "GET / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    tls.flush().unwrap();
    let response = read_http_head(&mut tls);
    let mut body = Vec::new();
    if let Err(error) = tls.read_to_end(&mut body) {
        assert_eq!(
            error.kind(),
            io::ErrorKind::UnexpectedEof,
            "read HTTPS response body: {error}"
        );
    }
    response
}

/// 拒绝目标端口：取得空闲端口后立即关闭监听（连接该端口 → ECONNREFUSED）。
pub fn refused_target_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

/// 握手失败目标：接受 TCP 后发送非 TLS 字节并关闭（客户端握手失败 → target_tls_error）。
pub fn handshake_fail_target() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = std::io::Write::write_all(&mut s, b"not-a-tls-record");
            drop(s);
        }
    });
    port
}

/// 超时目标：接受 TCP 后静默不响应（客户端握手等待至 deadline → connection_timeout）。
pub fn silent_target() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        // 持有已接受连接不读写、不关闭（保持 ESTABLISHED 静默直到测试结束）。
        let mut held = Vec::new();
        held.extend(listener.incoming().flatten());
    });
    port
}
