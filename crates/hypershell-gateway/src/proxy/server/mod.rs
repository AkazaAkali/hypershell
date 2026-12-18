//! accept 循环与 hyper 服务模型。
//!
//! 双协议首字节嗅探：每连接 peek 1 字节
//! 分流——`0x16`（TLS ClientHello record type）→ MITM TLS 路径；
//! ASCII 大写字母（HTTP 方法名首字符）→ 明文 HTTP 路径（TCP 流直接交
//! hyper，domain 取请求级 Host 头，目标同协议透传 :80）；其余关闭
//! （fail-closed）。peek 不消费缓冲——嗅探后字节流完整交给对应协议层。
//!
//! 统一服务路径：
//!
//! ```text
//! accept（Semaphore(16) 并发上限）→ 连接身份解析（resolver 回调：
//!   source/target/protocol → container_id + binary_path，连接级缓存）
//!   → 首字节嗅探 → MITM TLS 终止（SNI 捕获/动态证书/ALPN[h2,http/1.1]）
//!   → hyper auto server → 每请求/每流：
//!   域名解析（TLS=SNI / 明文=Host 头）
//!     └─ 容器配置快照（热更新天然生效）
//!        ├─ 配置缺失 → 503 + 审计 config_not_found
//!        ├─ [规则含 binary 条件] binary_path 未解析 → 403 binary_not_found
//!        ├─ evaluate()（黑>白>默认，多维 AND 短路）
//!        │    └─ deny → 403/503 阻断响应 + 审计
//!        ├─ allow → 懒建目标连接（按协商 ALPN）→ hyper client 转发
//!        │    → 响应头到达记 allow；目标失败/超时或请求中止记对应 deny
//!        └─ Upgrade(h1) → on_upgrade 双向流 → relay_with_idle_timeout 隧道
//! ```
//!
//! 身份解析失败（未注册回调/None/container_id 空）：container_id 占位
//! "-"——下游查表 miss fail-closed（配置 503 / TLS CA 拒握手）；规则含
//! binary 条件且 binary_path 未解析 → binary_not_found。
//!
//! 关键语义：
//! - **逐请求/逐流求值**：hyper service 每请求/每流回调一次；
//! - **真实 status_code**：目标响应状态码可观测；审计先于响应
//!   回传发起方（fail-closed 排序保留：审计 Err 时无流量通过）；
//!   已允许请求由待完成审计 guard 覆盖，异常或中止也会在清理前结算；
//! - **阻断响应**：403（策略）/502（目标失败）/503（配置缺失），
//!   `Connection: close`；
//! - **连接级超时**：初始请求头读取、目标出站（单一 deadline）与隧道
//!   空闲均受 connection_timeout 约束。

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

use http::{Method, Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::block_response::block_response;
use crate::filter::{engine::evaluate_pinned, matcher::RequestMeta};
use crate::forward::{relay_with_idle_timeout, AsyncReadWrite, TargetConnector};
use crate::logging;
use crate::mitm::{self, SniResolvingCert};
use crate::model::{Action, AuditEntryType, AuditLogEntry, Protocol, Reason, SCENARIO_LIB};
use crate::registry::Registry;

/// 阻断响应体类型（服务层统一 body 形态：Full 或目标流式 body 装箱）。
type B = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// 转发请求体类型（出站统一 body 形态）。
type ReqBody = http_body_util::combinators::BoxBody<bytes::Bytes, std::io::Error>;

/// Full body → 服务层统一 body 形态装箱。
fn box_body(resp: Response<Full<bytes::Bytes>>) -> Response<B> {
    resp.map(|b| b.map_err(|never| match never {}).boxed())
}

/// serve 运行上下文（进程内共享单份；构造于 facade/runtime 装配层）。
pub struct ServeContext {
    /// 注册面（容器键控配置 / CA / 身份解析回调取用）。
    pub registry: Arc<Registry>,
    /// 容器键控证书服务持有器（MITM 动态供证——按连接容器取）。
    pub cert_services: Arc<crate::cert::ContainerCertServices>,
    /// 目标出站连接器（ALPN 按连接传入）。
    pub connector: Arc<TargetConnector>,
    /// 审计条目 scenario 标签。
    pub scenario: &'static str,
    /// 目标端口覆盖（测试注入本地 fake 目标；生产 None = 443）。
    pub target_port_override: Option<u16>,
    /// 目标主机覆盖（测试注入本地 fake 目标地址；生产 None = SNI 域名）。
    pub target_host_override: Option<String>,
    /// 在途转发请求表：任务收尾时用于停止新请求并等待审计结算。
    container_requests: Arc<ContainerRequests>,
}

impl ServeContext {
    /// 以默认参数构造（target timeout 30s）。
    pub fn new(
        registry: Arc<Registry>,
        cert_services: Arc<crate::cert::ContainerCertServices>,
        connector: Arc<TargetConnector>,
    ) -> Self {
        Self {
            registry,
            cert_services,
            connector,
            scenario: SCENARIO_LIB,
            target_port_override: None,
            target_host_override: None,
            container_requests: Arc::new(ContainerRequests::default()),
        }
    }

    pub(crate) fn finish_container_requests(&self, container_id: &str) -> bool {
        self.container_requests.finish(container_id)
    }

    pub(crate) fn forget_container_requests(&self, container_id: &str) {
        self.container_requests.forget(container_id);
    }

    /// 目标主机（覆盖或 SNI 域名；SNI 校验名恒为 SNI）。
    fn target_host(&self, sni: &str) -> std::borrow::Cow<'_, str> {
        self.target_host_override
            .as_deref()
            .map(std::borrow::Cow::Borrowed)
            .unwrap_or_else(|| std::borrow::Cow::Owned(sni.to_string()))
    }

    /// 解析目标端口（连接逻辑与转发日志共用）。
    ///
    /// 优先级：测试注入 override > 请求级端口（h1 Host 头 / h2 authority）
    /// > 协议默认（明文 80 / TLS 443）。
    fn resolved_target_port(&self, conn: &ConnContext, host_port: Option<u16>) -> u16 {
        if let Some(port) = conn.connect_port {
            return self.target_port_override.unwrap_or(port);
        }
        if conn.plaintext {
            self.target_port_override.or(host_port).unwrap_or(80)
        } else {
            self.target_port_override.or(host_port).unwrap_or(443)
        }
    }
}

#[derive(Default)]
struct ContainerRequests {
    gates: Mutex<HashMap<String, Arc<ContainerGate>>>,
}

struct ContainerGate {
    state: Mutex<ContainerRequestState>,
    done: Condvar,
    cancel: watch::Sender<bool>,
}

#[derive(Default)]
struct ContainerRequestState {
    active: usize,
    closing: bool,
}

struct ContainerRequestGuard {
    gate: Arc<ContainerGate>,
}

impl ContainerGate {
    fn new() -> Self {
        let (cancel, _) = watch::channel(false);
        Self {
            state: Mutex::new(ContainerRequestState::default()),
            done: Condvar::new(),
            cancel,
        }
    }
}

impl ContainerRequests {
    fn begin(&self, container_id: &str) -> Option<(ContainerRequestGuard, watch::Receiver<bool>)> {
        let gate = {
            let mut gates = crate::lock_util::recovered(self.gates.lock(), "container requests");
            Arc::clone(
                gates
                    .entry(container_id.to_string())
                    .or_insert_with(|| Arc::new(ContainerGate::new())),
            )
        };
        {
            let mut state =
                crate::lock_util::recovered(gate.state.lock(), "container request state");
            if state.closing {
                return None;
            }
            state.active += 1;
        }
        let cancel = gate.cancel.subscribe();
        Some((ContainerRequestGuard { gate }, cancel))
    }

    fn finish(&self, container_id: &str) -> bool {
        let gate = {
            let mut gates = crate::lock_util::recovered(self.gates.lock(), "container requests");
            Arc::clone(
                gates
                    .entry(container_id.to_string())
                    .or_insert_with(|| Arc::new(ContainerGate::new())),
            )
        };
        {
            let mut state =
                crate::lock_util::recovered(gate.state.lock(), "container request state");
            state.closing = true;
            gate.cancel.send_replace(true);
        }

        const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        let mut timed_out = false;
        {
            let mut state =
                crate::lock_util::recovered(gate.state.lock(), "container request state");
            while state.active > 0 {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    timed_out = true;
                    break;
                }
                let (next, timeout) = crate::lock_util::recovered(
                    gate.done.wait_timeout(state, remaining),
                    "container request drain",
                );
                state = next;
                if timeout.timed_out() {
                    timed_out = true;
                    break;
                }
            }
        }
        if timed_out {
            crate::log_warn!(
                "server",
                "container request drain timed out: container={container_id}"
            );
        }
        !timed_out
    }

    fn forget(&self, container_id: &str) {
        let mut gates = crate::lock_util::recovered(self.gates.lock(), "container requests");
        if gates.get(container_id).is_some_and(|gate| {
            let state = crate::lock_util::recovered(gate.state.lock(), "container request state");
            state.closing && state.active == 0
        }) {
            gates.remove(container_id);
        }
    }
}

impl Drop for ContainerRequestGuard {
    fn drop(&mut self) {
        let mut state =
            crate::lock_util::recovered(self.gate.state.lock(), "container request state");
        state.active = state.active.saturating_sub(1);
        if state.active == 0 {
            self.gate.done.notify_all();
        }
    }
}

async fn wait_for_cancellation(mut receiver: watch::Receiver<bool>) {
    if *receiver.borrow() {
        return;
    }
    while receiver.changed().await.is_ok() {
        if *receiver.borrow() {
            return;
        }
    }
}

/// accept 循环：并发上限 16，每连接身份解析 + MITM + hyper 服务。
///
/// 由 [`crate::facade`] 的 proxy_init 自动 spawn。返回 ()——serve 循环
/// 仅因 listener 关闭/致命错误退出。
pub async fn serve(listener: TcpListener, ctx: Arc<ServeContext>) {
    static GLOBAL: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);
    let mut connections = tokio::task::JoinSet::new();
    let (_lifetime, shutdown) = tokio::sync::watch::channel(());
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let accepted = tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        let (tcp, peer) = match accepted {
            Ok(x) => x,
            Err(e) => {
                crate::log_warn!("server", "accept failed: {e}");
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        // 本地地址（身份解析 target 入参）。
        let Ok(local) = tcp.local_addr() else {
            continue;
        };
        let permit = match permits.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let ctx = ctx.clone();
        let Ok(global) = GLOBAL.acquire().await else {
            return;
        };
        connections.spawn(LISTENER.scope(shutdown.clone(), async move {
            let _permit = (permit, global);
            serve_connection(tcp, peer, local, ctx).await;
        }));
    }
}

/// 连接身份解析（resolver 回调：source/target/protocol → 容器 + 二进制
/// 路径；**每连接一次**，结果连接级缓存）。
///
/// 未注册回调 / 返回 None / container_id 空串 → 未解析占位
/// （container_id `"-"`、binary_path None）——fail-closed 由下游查表
/// miss 承接：配置 503 / TLS CA 缺失拒握手 / binary_not_found。
fn resolve_identity(
    ctx: &ServeContext,
    peer: SocketAddr,
    local: SocketAddr,
) -> (String, Option<String>) {
    let Some(resolver) = ctx.registry.binary_resolver() else {
        return (group_id_stub(), None);
    };
    match resolver(peer, local, Protocol::Tcp) {
        Some(out) if !out.container_id.is_empty() => {
            let binary_path = if out.binary_path.is_empty() {
                None
            } else {
                Some(out.binary_path)
            };
            (out.container_id, binary_path)
        }
        _ => (group_id_stub(), None),
    }
}

/// 连接协议判定（首字节嗅探）。
///
/// 与 [`crate::model::Protocol`]（传输层协议，resolver 入参）区分：
/// 本枚举为嗅探出的应用层承载形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SniffedProtocol {
    /// TLS（首字节 0x16——ClientHello record type，TLS 1.0-1.3 恒定）。
    Tls,
    /// 明文 HTTP（首字节为 ASCII 大写字母——HTTP 方法名首字符）。
    Http,
}

/// 首字节嗅探：peek 1 字节判定协议（**peek 不消费缓冲**——嗅探后流
/// 完整交给对应协议层，对下游透明）。EOF/超时/未知首字节 → None（关闭）。
async fn sniff_protocol(tcp: &tokio::net::TcpStream, timeout: Duration) -> Option<SniffedProtocol> {
    let mut probe = [0u8; 1];
    match tokio::time::timeout(timeout, tcp.peek(&mut probe)).await {
        Ok(Ok(1)) => match probe[0] {
            0x16 => Some(SniffedProtocol::Tls),
            b if b.is_ascii_uppercase() => Some(SniffedProtocol::Http),
            _ => None,
        },
        _ => None,
    }
}

/// 单连接服务：连接级身份解析 → 首字节嗅探分流 → TLS 走 MITM 终止 /
/// 明文直连 hyper。
///
/// TLS 层失败（CA 缺失/无 SNI/签发失败/握手失败）发生在 HTTP 之前——
/// 关闭连接（经日志观测，无 HTTP 响应可发）。
async fn serve_connection(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    ctx: Arc<ServeContext>,
) {
    let timeout = ctx.connector.timeout();
    // 连接级身份解析（resolver 回调一次；结果连接级缓存）。
    let (container_id, binary_path) = resolve_identity(&ctx, peer, local);
    if container_id == group_id_stub() {
        crate::log_warn!(
            "server",
            "connection identity unresolved; fail-closed downstream"
        );
    }
    // 首字节嗅探分流（peek 不消费；未知/超时 → 关闭，fail-closed）。
    match sniff_protocol(&tcp, timeout).await {
        Some(SniffedProtocol::Http) => {
            if is_connect_request(&tcp, timeout).await {
                serve_connect(tcp, peer, container_id, binary_path, ctx).await;
                return;
            }
            // 明文 HTTP：CA 仅 MITM 需要——未注入也可正常服务；
            // TCP 流直接交 hyper（无 ALPN → h1）。
            serve_plaintext(tcp, peer, container_id, binary_path, ctx).await;
            return;
        }
        Some(SniffedProtocol::Tls) => { /* 落入下方 TLS 路径 */ }
        None => {
            crate::log_debug!("server", "connection closed: unknown protocol/timeout");
            return;
        }
    }
    serve_tls(tcp, peer, container_id, binary_path, None, ctx).await;
}

async fn is_connect_request(tcp: &tokio::net::TcpStream, timeout: Duration) -> bool {
    let mut prefix = [0_u8; 8];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        match tokio::time::timeout(remaining, tcp.peek(&mut prefix)).await {
            Ok(Ok(count)) if count >= prefix.len() => return &prefix == b"CONNECT ",
            Ok(Ok(_)) => tokio::time::sleep(Duration::from_millis(1)).await,
            Ok(Err(_)) | Err(_) => return false,
        }
    }
}

/// Dispatch CONNECT to the configured opaque tunnel or TLS termination path.
async fn serve_connect(
    mut tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    container_id: String,
    binary_path: Option<String>,
    ctx: Arc<ServeContext>,
) {
    let timeout = ctx.connector.timeout();
    let headers = match tokio::time::timeout(timeout, read_connect_headers(&mut tcp)).await {
        Ok(Ok(headers)) => headers,
        _ => return,
    };
    let Some((host, port)) = parse_connect_authority(&headers) else {
        crate::log_warn!(
            "server",
            "rejected malformed explicit proxy CONNECT request"
        );
        return;
    };
    if let Some(fc) = ctx.registry.config_for(&container_id) {
        if fc.tls == crate::TlsMode::Passthrough {
            let domain = host.trim_end_matches('.').to_ascii_lowercase();
            return tunnel(
                tcp,
                peer,
                &container_id,
                binary_path.as_deref(),
                &ctx,
                (&domain, port),
                &fc,
            )
            .await;
        }
    } else {
        reject_connect(&mut tcp, Reason::ConfigNotFound, timeout).await;
        return;
    }
    if !acknowledge_connect(&mut tcp, timeout).await {
        return;
    }
    serve_tls(
        tcp,
        peer,
        container_id,
        binary_path,
        Some((host, port)),
        ctx,
    )
    .await;
}

async fn acknowledge_connect(tcp: &mut tokio::net::TcpStream, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(
            timeout,
            tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        )
        .await,
        Ok(Ok(()))
    )
}

async fn reject_connect(tcp: &mut tokio::net::TcpStream, reason: Reason, timeout: Duration) {
    let status = crate::block_response::block_status(reason);
    let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = tokio::time::timeout(timeout, tcp.write_all(response.as_bytes())).await;
}

fn audit_addresses(ips: &[std::net::IpAddr]) -> Option<String> {
    (!ips.is_empty()).then(|| {
        ips.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    })
}

async fn tunnel(
    mut tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    id: &str,
    binary: Option<&str>,
    ctx: &ServeContext,
    authority: (&str, u16),
    fc: &crate::FilterConfig,
) {
    let (host, port) = authority;
    let timeout = ctx.connector.timeout();
    let mut entry = build_entry(
        ctx.scenario,
        id,
        host,
        &Method::CONNECT,
        &Uri::default(),
        Action::Deny,
        Reason::DefaultPolicy,
        0,
        Some(&peer.ip().to_string()),
        None,
        crate::AuditEntryType::Audit,
        None,
    );
    entry.url_path.clear();
    let mut pinned = Vec::new();
    if fc.has_binary_condition() && binary.is_none() {
        entry.reason = Reason::BinaryNotFound;
    } else if let Some(ips) = resolve_target_ips(host, timeout).await {
        let (decision, addresses) = evaluate_pinned(
            &RequestMeta {
                domain: host,
                method: "CONNECT",
                url_path: "/",
                binary_path: binary,
                target_ips: &ips,
                target_port: port,
            },
            fc,
        );
        entry.rule_id = decision.rule_id;
        entry.target_ip = audit_addresses(&ips);
        if decision.action == Action::Deny {
            entry.reason = decision.reason;
        } else if !addresses.is_empty() {
            pinned = addresses;
            entry.reason = decision.reason;
            if decision.alert {
                entry.entry_type = crate::AuditEntryType::Alert;
            }
        }
    } else {
        entry.reason = Reason::DnsResolveError;
    }

    // Never pass an empty list to the connector: that requests a fresh DNS lookup.
    if pinned.is_empty() {
        deliver_audit(&entry);
        reject_connect(&mut tcp, entry.reason, timeout).await;
        return;
    }
    if !acknowledge_connect(&mut tcp, timeout).await {
        return;
    }

    // After the 200 response the wire carries opaque data. Record errors and
    // close the stream without attempting to send another HTTP response.
    entry.target_ip = audit_addresses(&pinned);
    let prefix = match tokio::time::timeout(timeout, crate::sni::checked_prefix(&mut tcp, host))
        .await
        .unwrap_or(Err(Reason::ConnectionTimeout))
    {
        Ok(bytes) => bytes,
        Err(reason) => {
            entry.reason = reason;
            deliver_audit(&entry);
            return;
        }
    };
    let mut upstream = match connect_plain_addresses(ctx, host, port, timeout, &pinned).await {
        Ok(stream) => stream,
        Err(error) => {
            entry.reason = error.reason();
            deliver_audit(&entry);
            return;
        }
    };
    entry.target_ip = upstream.peer_addr().ok().map(|a| a.ip().to_string());
    entry.action = Action::Allow;
    entry.status_code = 200;
    if !deliver_audit(&entry) {
        return;
    }
    if matches!(
        tokio::time::timeout(timeout, upstream.write_all(&prefix)).await,
        Ok(Ok(()))
    ) {
        relay_with_idle_timeout(tcp, upstream, timeout).await;
    }
}

async fn read_connect_headers(tcp: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    const MAX_CONNECT_HEADER: usize = 16 * 1024;
    let mut headers = Vec::with_capacity(1024);
    while headers.len() < MAX_CONNECT_HEADER {
        let byte = tcp.read_u8().await?;
        headers.push(byte);
        if headers.ends_with(b"\r\n\r\n") {
            return Ok(headers);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "CONNECT header exceeds limit",
    ))
}

fn parse_connect_authority(headers: &[u8]) -> Option<(String, u16)> {
    let text = std::str::from_utf8(headers).ok()?;
    let line = text.lines().next()?.trim_end_matches('\r');
    let mut parts = line.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let authority = parts.next()?;
    let version = parts.next()?;
    if !version.eq_ignore_ascii_case("HTTP/1.0") && !version.eq_ignore_ascii_case("HTTP/1.1") {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once("]:")?;
        (host, tail)
    } else {
        let (host, port) = authority.rsplit_once(':')?;
        (host, port)
    };
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// 明文 HTTP 连接服务：TCP 流直接交 hyper auto（h1；h2c 不支持——
/// 解析失败即关闭）+ 复用统一 service 闭包（求值/审计/阻断/转发全链）。
async fn serve_plaintext(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    container_id: String,
    binary_path: Option<String>,
    ctx: Arc<ServeContext>,
) {
    crate::log_info!(
        "server",
        "plaintext http connection: container={container_id}"
    );
    let conn_ctx = Arc::new(ConnContext {
        container_id,
        binary_path,
        sni: None,
        plaintext: true,
        connect_port: None,
        peer,
    });
    serve_hyper(TokioIo::new(tcp), conn_ctx, ctx).await;
}

/// TLS 连接服务：CA 前置 → MITM 终止（SNI 捕获/动态证书/ALPN）→ hyper。
async fn serve_tls<I>(
    tcp: I,
    peer: SocketAddr,
    container_id: String,
    binary_path: Option<String>,
    connect: Option<(String, u16)>,
    ctx: Arc<ServeContext>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let timeout = ctx.connector.timeout();
    // 前置：该容器 CA 未设置 → TLS 流量 fail-closed（ca_error）。
    let Some(cert_service) = ctx.cert_services.service_for(&container_id) else {
        crate::log_error!(
            "server",
            "connection rejected: ca_error (container={container_id})"
        );
        return;
    };
    // MITM TLS 终止（含 deadline：慢握手客户端不得无限占用连接任务）。
    let resolver = Arc::new(SniResolvingCert::new(cert_service));
    let tls_config = mitm::server_config(resolver.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let tls = match tokio::time::timeout(timeout, acceptor.accept(tcp)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(_)) => {
            // 握手失败：无 SNI（config_not_found 语义）/ 签发失败（cert_error）
            // / 客户端中止——无法返回 HTTP（TLS 未建立），仅日志。
            crate::log_debug!(
                "server",
                "mitm handshake rejected (no sni / cert_error / aborted)"
            );
            return;
        }
        Err(_) => {
            crate::log_debug!("server", "mitm handshake timeout");
            return;
        }
    };
    // SNI + ALPN（协商协议分发依据）。
    let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let Ok(handshake) = mitm::handshake_context(&resolver, alpn.as_deref()) else {
        return;
    };
    let sni = handshake.sni;
    let (connect_host, connect_port) = connect
        .map(|(host, port)| (Some(host), Some(port)))
        .unwrap_or((None, None));
    if let Some(connect_host) = &connect_host {
        if !connect_host
            .trim_end_matches('.')
            .eq_ignore_ascii_case(sni.trim_end_matches('.'))
        {
            crate::log_warn!(
                "server",
                "CONNECT authority does not match TLS SNI; blocked"
            );
            return;
        }
    }
    crate::log_info!(
        "server",
        "mitm established: sni={sni} alpn={:?}",
        alpn.as_deref()
    );

    // 连接级上下文（每请求共享：SNI/对端/本地地址/身份缓存）。
    let conn_ctx = Arc::new(ConnContext {
        container_id,
        binary_path,
        sni: Some(sni.clone()),
        plaintext: false,
        connect_port,
        peer,
    });

    serve_hyper(TokioIo::new(tls), conn_ctx, ctx).await;
}

/// hyper 服务装配（TLS/明文共用）：service 闭包 + auto Builder
/// （按 ALPN 协商 h2/h1；明文无 ALPN → h1）。
async fn serve_hyper<I>(io: TokioIo<I>, conn_ctx: Arc<ConnContext>, ctx: Arc<ServeContext>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service_ctx = ctx.clone();
    let conn_ctx_ref = conn_ctx.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = service_ctx.clone();
        let conn = conn_ctx_ref.clone();
        async move { handle_request(req, ctx, conn).await }
    });

    // hyper auto：按 ALPN 协商协议（h2/h1）分发达层；with_upgrades 启用
    // h1 升级流交付（Upgrade 隧道必需——否则 on_upgrade 报
    // "upgrade expected but low level API in use"）。
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor);
    let serve_result = builder.serve_connection_with_upgrades(io, service).await;
    match serve_result {
        Ok(()) => {}
        Err(e) => {
            // 常见：客户端在 Upgrade 前中断/非 HTTP 字节——debug 级观测。
            crate::log_debug!("server", "connection closed: {e}");
        }
    }
}

struct TargetConnectionGuard {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl TargetConnectionGuard {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    fn detach(&mut self) {
        let _ = self.handle.take();
    }
}

impl Drop for TargetConnectionGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

struct PendingAudit {
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    container_id: String,
    domain: String,
    method: Method,
    uri: Uri,
    reason: Reason,
    alert: bool,
    rule_id: Option<String>,
    target_ips: Option<String>,
    active: bool,
    _request_guard: ContainerRequestGuard,
}

impl PendingAudit {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ctx: Arc<ServeContext>,
        conn: Arc<ConnContext>,
        container_id: String,
        domain: String,
        method: Method,
        uri: Uri,
        reason: Reason,
        alert: bool,
        rule_id: Option<String>,
        target_ips: Option<String>,
        request_guard: ContainerRequestGuard,
    ) -> Self {
        Self {
            ctx,
            conn,
            container_id,
            domain,
            method,
            uri,
            reason,
            alert,
            rule_id,
            target_ips,
            active: true,
            _request_guard: request_guard,
        }
    }

    fn meta(&self) -> ReqMeta<'_> {
        ReqMeta {
            container_id: &self.container_id,
            domain: &self.domain,
            method: &self.method,
            uri: &self.uri,
            target_ips: &self.target_ips,
        }
    }

    fn commit_allow(mut self, status: u16) -> Result<(), crate::logging::LogSinkError> {
        let meta = self.meta();
        let entry = allow_entry(
            &self.ctx,
            &self.conn,
            &meta,
            self.reason,
            status,
            self.alert,
            self.rule_id.as_deref(),
        );
        let result = logging::audit(&entry);
        if let Err(error) = &result {
            crate::log_error!("server", "audit delivery failed: {error}");
        }
        self.active = false;
        result
    }

    fn commit_deny(mut self, reason: Reason) -> Result<(), crate::logging::LogSinkError> {
        let meta = self.meta();
        let entry = deny_entry(
            &self.ctx,
            &self.conn,
            &meta,
            reason,
            self.rule_id.as_deref(),
        );
        let result = logging::audit(&entry);
        if let Err(error) = &result {
            crate::log_error!("server", "audit delivery failed: {error}");
        }
        self.active = false;
        result
    }
}

impl Drop for PendingAudit {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let meta = self.meta();
        let entry = deny_entry(
            &self.ctx,
            &self.conn,
            &meta,
            Reason::RequestAborted,
            self.rule_id.as_deref(),
        );
        if let Err(error) = logging::audit(&entry) {
            crate::log_error!("server", "audit delivery failed: {error}");
        }
        self.active = false;
    }
}

/// 每连接共享上下文（身份/SNI 按连接缓存——resolver 一次解析全连接
/// 复用）。
struct ConnContext {
    /// 容器标识（连接级 resolver 解析；未解析占位 "-"——下游查表 miss
    /// fail-closed）。
    container_id: String,
    /// 进程二进制路径（连接级 resolver 解析；None = 未解析——规则含
    /// binary 条件时 binary_not_found fail-closed）。
    binary_path: Option<String>,
    /// MITM 捕获的 SNI 域名（TLS 路径必有；明文路径为 None——domain
    /// 降级为请求级 Host 头，见 [`resolve_domain`]）。
    sni: Option<String>,
    /// 是否明文 HTTP 连接（目标透传协议与端口依据：明文→TCP :80）。
    plaintext: bool,
    /// CONNECT authority port, when this connection entered through the
    /// explicit HTTP proxy interface.
    connect_port: Option<u16>,
    /// 发起方对端地址。
    peer: SocketAddr,
}

// Hyper streams and upgraded tunnels can outlive the HTTP connection task.
// Propagate the listener lifetime to every detached child.
tokio::task_local! {
    static LISTENER: tokio::sync::watch::Receiver<()>;
}
fn spawn_scoped(
    task: impl std::future::Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    let Ok(mut shutdown) = LISTENER.try_with(Clone::clone) else {
        return tokio::spawn(task);
    };
    tokio::spawn(LISTENER.scope(shutdown.clone(), async move {
        tokio::select! {
            biased;
            _ = shutdown.changed() => (),
            _ = task => (),
        }
    }))
}

/// hyper executor（tokio 任务的薄包装）。
#[derive(Clone, Copy)]
struct TokioExecutor;

impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        spawn_scoped(async move {
            drop(fut.await);
        });
    }
}

/// 单请求处理（hyper service 每请求/每流回调一次）。
///
/// 返回 `Err` 仅用于 hyper 内部错误（连接层）；业务阻断统一为 `Ok(响应)`。
async fn handle_request(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
) -> Result<Response<B>, std::convert::Infallible> {
    // 0. 域名与端口解析（TLS=SNI 连接级、端口恒 443；明文=Host 头请求级
    //    ——缺失即 503，与无 SNI 对齐 fail-closed；Host 头可带端口——
    //    作为目标端口维度输入与明文转发端口依据）。
    let Some((domain, host_port)) = resolve_host(&conn, &req) else {
        return Ok(config_missing_response(&ctx, &conn, &req, "-"));
    };
    // 目标端口：明文 = Host 显式端口缺省 80；TLS = 请求级端口（h1 Host
    // 头 / h2 authority——非默认端口客户端必携带）缺省 443。
    let target_port = ctx.resolved_target_port(&conn, host_port);

    // 1. 容器配置快照（连接级解析 container_id；热更新天然生效：
    //    每请求实时查表；未注册容器 → 503 拒绝——fail-closed）。
    let container_id = conn.container_id.clone();
    let Some(fc) = ctx.registry.config_for(&container_id) else {
        return Ok(config_missing_response(&ctx, &conn, &req, &domain));
    };

    // 2. binary 维度（连接级已解析——resolver 一次解析全连接复用；
    //    规则含 binary 条件且未解析 → binary_not_found fail-closed）。
    if fc.has_binary_condition() && conn.binary_path.is_none() {
        let meta = ReqMeta {
            container_id: &container_id,
            domain: &domain,
            method: req.method(),
            uri: req.uri(),
            target_ips: &None,
        };
        let entry = deny_entry(&ctx, &conn, &meta, Reason::BinaryNotFound, None);
        return Ok(audit_deny(&entry, Reason::BinaryNotFound));
    }

    // 2.5 目标 IP 预解析（条件性激活——仅含 IP 条件的配置
    //     触发 DNS 解析，带缓存；失败 → dns_resolve_error fail-closed）。
    let target_ips: Arc<Vec<std::net::IpAddr>> = if fc.has_ip_condition() {
        match resolve_target_ips(&domain, ctx.connector.timeout()).await {
            Some(ips) => ips,
            None => {
                crate::log_warn!("server", "dns resolve failed; blocked (fail-closed)");
                let meta = ReqMeta {
                    container_id: &container_id,
                    domain: &domain,
                    method: req.method(),
                    uri: req.uri(),
                    target_ips: &None,
                };
                let entry = deny_entry(&ctx, &conn, &meta, Reason::DnsResolveError, None);
                return Ok(audit_deny(&entry, Reason::DnsResolveError));
            }
        }
    } else {
        Arc::new(Vec::new())
    };
    let target_ip_str = audit_addresses(&target_ips);

    // 3. 求值（Decision 返回：ruleset 链式——prio 降序
    //    host 匹配 → binaryrules（deny/alert 即决策）→ targetrules
    //    （首中即决策）→ default_policy；alert 标记随 Decision 携带）。
    let (decision, pinned) = evaluate_pinned(
        &RequestMeta {
            domain: &domain,
            method: req.method().as_str(),
            url_path: req.uri().path(),
            binary_path: conn.binary_path.as_deref(),
            target_ips: &target_ips,
            target_port,
        },
        &fc,
    );
    let (action, reason, alert) = (decision.action, decision.reason, decision.alert);
    // 命中规则集标识（规则命中决策携带——随审计/告警条目输出）。
    let rule_id = decision.rule_id.as_deref();
    if action == Action::Deny {
        // 策略拒绝观测（info 级，release 构建可见）。
        crate::log_info!(
            "server",
            "deny: host={} method={} path={} reason={:?} container={}",
            domain,
            req.method(),
            req.uri().path(),
            reason,
            container_id
        );
        let meta = ReqMeta {
            container_id: &container_id,
            domain: &domain,
            method: req.method(),
            uri: req.uri(),
            target_ips: &target_ip_str,
        };
        let entry = deny_entry(&ctx, &conn, &meta, reason, rule_id);
        return Ok(audit_deny(&entry, reason));
    }

    let target_ips = Arc::new(pinned);

    // 4. Upgrade（h1）：101 升级后转纯隧道（本函数在 upgrade 前返回
    //    101 响应骨架——隧道由 on_upgrade 任务承接）。
    if is_upgrade_request(&req) {
        return handle_upgrade(
            req,
            ctx,
            conn,
            domain,
            container_id,
            reason,
            alert,
            rule_id,
            host_port,
            target_ip_str,
            target_ips,
        )
        .await;
    }

    // 5. allow：目标连接 + 转发 + 流式回传 + 审计（记录真实 status_code）。
    //    body 装箱为统一出站形态（流式透传——零缓冲）。
    let req = req.map(|b| b.map_err(std::io::Error::other).boxed());
    forward_request(
        req,
        ctx,
        conn,
        domain,
        container_id,
        reason,
        alert,
        rule_id,
        host_port,
        target_ip_str,
        target_ips,
    )
    .await
}

/// Upgrade 请求判定（h1：GET + 非空 Upgrade 头——隧道分支判别器）。
fn is_upgrade_request(req: &Request<Incoming>) -> bool {
    req.method() == Method::GET
        && req
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty())
}

/// 目标连接/转发：懒建 h1 目标连接（按 MITM ALPN——h2 目标连接暂以 h1
/// 承载出站，见 doc 尾注）→ 转发请求 → 流式回传响应 → 审计。
///
/// 请求体为统一出站形态 [`ReqBody`]（流式 Incoming 包装零缓冲）。
///
/// `alert`：default_policy=alert 的放行——审计条目标记告警（type=1）。
#[allow(clippy::too_many_arguments)] // 转发管道上下文（请求/连接/决策/维度产物传递）。
async fn forward_request(
    mut req: Request<ReqBody>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    container_id: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
    target_ips: Arc<Vec<std::net::IpAddr>>,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = ctx.connector.timeout();
    let (method, uri) = (req.method().clone(), req.uri().clone());
    // 转发观测辅助：host/port 与连接逻辑同源
    //（resolved_target_port——测试 override > 请求级端口 > 协议默认）。
    let fwd_port = ctx.resolved_target_port(&conn, host_port);
    let fwd_host = ctx.target_host(&domain).into_owned();
    normalize_forward_request(&mut req, &domain, fwd_port, conn.plaintext);

    let Some((request_guard, cancel)) = ctx.container_requests.begin(&container_id) else {
        let meta = ReqMeta {
            container_id: &container_id,
            domain: &domain,
            method: &method,
            uri: &uri,
            target_ips: &target_ip_str,
        };
        let entry = deny_entry(&ctx, &conn, &meta, Reason::RequestAborted, rule_id);
        return Ok(audit_deny(&entry, Reason::RequestAborted));
    };
    let pending = PendingAudit::new(
        Arc::clone(&ctx),
        Arc::clone(&conn),
        container_id.clone(),
        domain.clone(),
        method.clone(),
        uri.clone(),
        reason,
        alert,
        rule_id.map(str::to_owned),
        target_ip_str.clone(),
        request_guard,
    );
    let attempt = forward_target_request(
        Arc::clone(&ctx),
        Arc::clone(&conn),
        req,
        domain.clone(),
        host_port,
        timeout,
        Arc::clone(&target_ips),
        fwd_host.clone(),
        fwd_port,
        container_id.clone(),
    );
    tokio::pin!(attempt);
    let result = tokio::select! {
        biased;
        _ = wait_for_cancellation(cancel) => Err(Reason::RequestAborted),
        result = &mut attempt => result,
    };
    match result {
        Ok((response, mut target_connection)) => {
            let status = response.status();
            if pending.commit_allow(status.as_u16()).is_err() {
                return Ok(box_body(block_response(Reason::LogWriteError)));
            }
            target_connection.detach();
            crate::log_info!(
                "server",
                "forward: host={} port={} method={} path={} status={} reason={:?} container={}",
                fwd_host,
                fwd_port,
                method,
                uri.path(),
                status.as_u16(),
                reason,
                container_id
            );
            Ok(passthrough_response(response))
        }
        Err(reason) => {
            let _ = pending.commit_deny(reason);
            Ok(box_body(block_response(reason)))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_target_request(
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    req: Request<ReqBody>,
    domain: String,
    host_port: Option<u16>,
    timeout: Duration,
    target_ips: Arc<Vec<std::net::IpAddr>>,
    fwd_host: String,
    fwd_port: u16,
    container_id: String,
) -> Result<(Response<Incoming>, TargetConnectionGuard), Reason> {
    let (sender, handle) =
        match connect_target(&ctx, &conn, &domain, host_port, timeout, &target_ips).await {
            Ok(connection) => connection,
            Err(error) => {
                let reason = error.reason();
                crate::log_warn!(
                    "server",
                    "target connect failed: host={} port={} reason={:?} container={}",
                    fwd_host,
                    fwd_port,
                    reason,
                    container_id
                );
                return Err(reason);
            }
        };
    let target_connection = TargetConnectionGuard::new(handle);
    let mut sender = sender;
    match send_forwarded(&mut sender, req, timeout).await {
        Ok(response) => Ok((response, target_connection)),
        Err(reason) => {
            crate::log_warn!(
                "server",
                "target send failed: host={} port={} reason={:?} container={}",
                fwd_host,
                fwd_port,
                reason,
                container_id
            );
            Err(reason)
        }
    }
}

/// 重建并发送转发请求：头部逐条复制 + body 透传 → 目标 → 接收响应
/// （deadline 约束；超时与目标流 I/O 失败分开归类）。
async fn send_forwarded(
    sender: &mut hyper::client::conn::http1::SendRequest<ReqBody>,
    req: Request<ReqBody>,
    timeout: Duration,
) -> Result<Response<Incoming>, Reason> {
    let mut fwd = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().to_string());
    for (name, value) in req.headers().iter() {
        fwd = fwd.header(name, value);
    }
    let fwd = fwd
        .body(req.into_body())
        .map_err(|_| Reason::TargetIoError)?;
    match tokio::time::timeout(timeout, sender.send_request(fwd)).await {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(_)) => Err(Reason::TargetIoError),
        Err(_) => Err(Reason::ConnectionTimeout),
    }
}

fn origin_form_uri(uri: &Uri) -> Uri {
    uri.path_and_query()
        .map(|path| path.as_str().to_string())
        .unwrap_or_else(|| "/".to_string())
        .parse()
        .unwrap_or_else(|_| Uri::from_static("/"))
}

fn normalized_host(domain: &str, port: u16, plaintext: bool) -> Option<http::HeaderValue> {
    let host = if domain.starts_with('[') {
        domain.to_string()
    } else if domain.contains(':') {
        format!("[{domain}]")
    } else {
        domain.trim_end_matches('.').to_string()
    };
    if host.is_empty() {
        return None;
    }
    let default_port = if plaintext { 80 } else { 443 };
    let authority = if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    };
    http::HeaderValue::from_str(&authority).ok()
}

fn normalize_forward_request(req: &mut Request<ReqBody>, domain: &str, port: u16, plaintext: bool) {
    *req.uri_mut() = origin_form_uri(req.uri());
    strip_proxy_headers(req.headers_mut());
    if let Some(host) = normalized_host(domain, port, plaintext) {
        req.headers_mut().insert(http::header::HOST, host);
    }
}

fn strip_proxy_headers(headers: &mut http::HeaderMap) {
    headers.remove(http::header::PROXY_AUTHORIZATION);
    for name in ["proxy-connection", "proxy-authenticate"] {
        if let Ok(name) = http::HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(name);
        }
    }
}

fn rewrite_host_header(
    headers: &mut Vec<(http::HeaderName, http::HeaderValue)>,
    domain: &str,
    port: u16,
    plaintext: bool,
) {
    let Some(host) = normalized_host(domain, port, plaintext) else {
        return;
    };
    headers.retain(|(name, _)| {
        name != http::header::HOST
            && name != http::header::PROXY_AUTHORIZATION
            && name.as_str() != "proxy-connection"
            && name.as_str() != "proxy-authenticate"
    });
    headers.push((http::header::HOST, host));
}

async fn connect_plain_addresses(
    ctx: &ServeContext,
    domain: &str,
    port: u16,
    timeout: Duration,
    target_ips: &[std::net::IpAddr],
) -> Result<tokio::net::TcpStream, crate::forward::TargetConnectError> {
    if target_ips.is_empty() {
        return tokio::time::timeout(
            timeout,
            tokio::net::TcpStream::connect((ctx.target_host(domain).as_ref(), port)),
        )
        .await
        .map_err(|_| crate::forward::TargetConnectError::Timeout)?
        .map_err(map_plain_connect_error);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_error = crate::forward::TargetConnectError::TargetIo;
    for address in target_ips {
        let target = SocketAddr::new(*address, port);
        match tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(target)).await {
            Err(_) => return Err(crate::forward::TargetConnectError::Timeout),
            Ok(Err(error)) => {
                last_error = map_plain_connect_error(error);
                continue;
            }
            Ok(Ok(tcp)) => return Ok(tcp),
        }
    }
    Err(last_error)
}

/// 建立目标连接（h1；按连接协议分流——TLS 走 MITM 协商 ALPN 与 :443，
/// 明文走纯 TCP :80 同协议透传）。
async fn connect_target(
    ctx: &ServeContext,
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
    target_ips: &[std::net::IpAddr],
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<ReqBody>,
        tokio::task::JoinHandle<()>,
    ),
    crate::forward::TargetConnectError,
> {
    let stream = if conn.plaintext {
        // 明文：纯 TCP 连接目标（端口优先级见 resolved_target_port）。
        let port = ctx.resolved_target_port(conn, host_port);
        let tcp = connect_plain_addresses(ctx, domain, port, timeout, target_ips).await?;
        let _ = tcp.set_nodelay(true);
        TargetStream::Plain(tcp)
    } else {
        // TLS：经 TargetConnector（连接错误映射 + 单一 deadline）；
        // 端口优先级见 resolved_target_port。
        let port = ctx.resolved_target_port(conn, host_port);
        let alpn = if ctx.connector_alpn_h2() {
            vec!["h2".to_string(), "http/1.1".to_string()]
        } else {
            vec!["http/1.1".to_string()]
        };
        let tls = if target_ips.is_empty() {
            ctx.connector
                .connect(&ctx.target_host(domain), port, domain, &alpn)
                .await?
        } else {
            ctx.connector
                .connect_addresses(target_ips, port, domain, &alpn)
                .await?
        };
        TargetStream::Tls(Box::new(tls))
    };
    hyper_handshake(TokioIo::new(stream), timeout).await
}

/// 目标连接流双形态（协议分流：TLS rustls 流 / 明文 TCP 流）。
///
/// 经 [`TokioIo`] 桥接为 hyper 的 Read/Write；poll 委派到具体变体。
enum TargetStream {
    /// TLS 目标（rustls 客户端流；装箱——变体大小差异收敛）。
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
    /// 明文 TCP 目标（同协议透传）。
    Plain(tokio::net::TcpStream),
}

impl tokio::io::AsyncRead for TargetStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for TargetStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            TargetStream::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            TargetStream::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 明文 TCP 连接错误映射：拒绝/超时精确归类，其余归目标侧 I/O 失败。
fn map_plain_connect_error(e: std::io::Error) -> crate::forward::TargetConnectError {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => crate::forward::TargetConnectError::Refused,
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            crate::forward::TargetConnectError::Timeout
        }
        _ => crate::forward::TargetConnectError::TargetIo,
    }
}

/// 目标流 → hyper h1 client 连接（handshake + 连接任务持有）。
async fn hyper_handshake(
    io: TokioIo<TargetStream>,
    timeout: Duration,
) -> Result<
    (
        hyper::client::conn::http1::SendRequest<ReqBody>,
        tokio::task::JoinHandle<()>,
    ),
    crate::forward::TargetConnectError,
> {
    let (sender, connection) = match tokio::time::timeout(
        timeout,
        hyper::client::conn::http1::handshake::<TokioIo<TargetStream>, ReqBody>(io),
    )
    .await
    {
        Ok(Ok(x)) => x,
        Ok(Err(_)) => return Err(crate::forward::TargetConnectError::TargetIo),
        Err(_) => return Err(crate::forward::TargetConnectError::Timeout),
    };
    let conn_handle = spawn_scoped(async move {
        if let Err(e) = connection.await {
            crate::log_debug!("server", "target connection ended: {e}");
        }
    });
    Ok((sender, conn_handle))
}

impl ServeContext {
    /// 目标侧是否请求 h2。
    ///
    /// 当前目标转发固定使用 hyper HTTP/1.1 客户端，因此恒为 false。
    fn connector_alpn_h2(&self) -> bool {
        false
    }
}

/// h1 Upgrade 处理：升级握手透传 + 双侧原始流纯隧道。
///
/// 流程（避免依赖 hyper client 的 upgrade 语义）：
/// 1. 经 [`TargetConnector`] 建目标 TLS 连接（失败 → 502）；
/// 2. **手工写出**原始升级请求头（客户端原文，不经过 hyper client 改写）；
/// 3. 读取目标 101 响应头并原样回传发起方；
/// 4. 审计（status=101，先于 101 回传——fail-closed 排序）；
/// 5. 双侧原始流（发起方经 hyper `on_upgrade()`，目标即该 TLS 流）交
///    [`relay_with_idle_timeout`]（连接级空闲超时 + 半关闭传播）。
///
/// Upgrade 求值已在 handle_request 上游完成（基于初始请求元数据）。
#[allow(clippy::too_many_arguments)] // 升级管道上下文（同 forward_request）。
async fn handle_upgrade(
    req: Request<Incoming>,
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    container_id: String,
    reason: Reason,
    alert: bool,
    rule_id: Option<&str>,
    host_port: Option<u16>,
    target_ip_str: Option<String>,
    target_ips: Arc<Vec<std::net::IpAddr>>,
) -> Result<Response<B>, std::convert::Infallible> {
    let timeout = ctx.connector.timeout();
    // 元数据先行提取（on_upgrade 消耗原始请求——升级 receiver 在其
    // extensions 中，重建实例无效）。
    let method = req.method().clone();
    let original_uri = req.uri().clone();
    let mut headers: Vec<(http::HeaderName, http::HeaderValue)> = req
        .headers()
        .iter()
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect();
    let client_upgrade = hyper::upgrade::on(req);
    let up_port = ctx.resolved_target_port(&conn, host_port);
    let up_host = ctx.target_host(&domain).into_owned();
    let uri = origin_form_uri(&original_uri);
    rewrite_host_header(&mut headers, &domain, up_port, conn.plaintext);

    let Some((request_guard, cancel)) = ctx.container_requests.begin(&container_id) else {
        let meta = ReqMeta {
            container_id: &container_id,
            domain: &domain,
            method: &method,
            uri: &original_uri,
            target_ips: &target_ip_str,
        };
        let entry = deny_entry(&ctx, &conn, &meta, Reason::RequestAborted, rule_id);
        return Ok(audit_deny(&entry, Reason::RequestAborted));
    };
    let pending = PendingAudit::new(
        Arc::clone(&ctx),
        Arc::clone(&conn),
        container_id.clone(),
        domain.clone(),
        method.clone(),
        original_uri.clone(),
        reason,
        alert,
        rule_id.map(str::to_owned),
        target_ip_str.clone(),
        request_guard,
    );
    let attempt = upgrade_target_exchange(
        Arc::clone(&ctx),
        Arc::clone(&conn),
        domain.clone(),
        method,
        uri,
        headers,
        host_port,
        Arc::clone(&target_ips),
        up_host,
        up_port,
        timeout,
        container_id.clone(),
    );
    tokio::pin!(attempt);
    let result = tokio::select! {
        biased;
        _ = wait_for_cancellation(cancel) => Err(Reason::RequestAborted),
        result = &mut attempt => result,
    };
    let (resp_buf, target) = match result {
        Ok(exchange) => exchange,
        Err(reason) => {
            let _ = pending.commit_deny(reason);
            return Ok(box_body(block_response(reason)));
        }
    };
    let status = parse_status_line(&resp_buf);

    // 审计（升级连接 status；先于 101 回传发起方——fail-closed）。
    if pending.commit_allow(status).is_err() {
        return Ok(box_body(block_response(Reason::LogWriteError)));
    }

    // 隧道：发起方升级流 ↔ 目标 TLS 流（残留字节先行写出）。
    spawn_upgrade_tunnel(client_upgrade, target, split_leftover(&resp_buf), timeout);

    // 回传 101 响应（原状态码 + 原升级响应头）。
    Ok(build_upgrade_response(&resp_buf, status))
}

#[allow(clippy::too_many_arguments)]
async fn upgrade_target_exchange(
    ctx: Arc<ServeContext>,
    conn: Arc<ConnContext>,
    domain: String,
    method: Method,
    uri: Uri,
    headers: Vec<(http::HeaderName, http::HeaderValue)>,
    host_port: Option<u16>,
    target_ips: Arc<Vec<std::net::IpAddr>>,
    up_host: String,
    up_port: u16,
    timeout: Duration,
    container_id: String,
) -> Result<(Vec<u8>, TargetStream), Reason> {
    let mut target =
        match connect_upgrade_target(&ctx, &conn, &domain, host_port, timeout, &target_ips).await {
            Ok(target) => target,
            Err(error) => {
                let reason = error.reason();
                crate::log_warn!(
                    "server",
                    "upgrade target connect failed: host={} port={} reason={:?} container={}",
                    up_host,
                    up_port,
                    reason,
                    container_id
                );
                return Err(reason);
            }
        };
    if write_upgrade_request(&mut target, &method, &uri, &headers)
        .await
        .is_err()
    {
        crate::log_warn!(
            "server",
            "upgrade target write failed: host={} port={} container={}",
            up_host,
            up_port,
            container_id
        );
        return Err(Reason::TargetIoError);
    }
    match read_target_head(&mut target, timeout).await {
        Ok(head) => Ok((head, target)),
        Err(reason) => {
            crate::log_warn!(
                "server",
                "upgrade target read failed: host={} port={} reason={:?} container={}",
                up_host,
                up_port,
                reason,
                container_id
            );
            Err(reason)
        }
    }
}

/// 建立 Upgrade 目标原始流（协议分流：TLS→rustls 流 :443；明文→纯
/// TCP :80——同协议透传；复用 [`TargetStream`] 双形态）。
async fn connect_upgrade_target(
    ctx: &ServeContext,
    conn: &ConnContext,
    domain: &str,
    host_port: Option<u16>,
    timeout: Duration,
    target_ips: &[std::net::IpAddr],
) -> Result<TargetStream, crate::forward::TargetConnectError> {
    if conn.plaintext {
        let port = ctx.resolved_target_port(conn, host_port);
        let tcp = connect_plain_addresses(ctx, domain, port, timeout, target_ips).await?;
        let _ = tcp.set_nodelay(true);
        Ok(TargetStream::Plain(tcp))
    } else {
        // TLS：端口优先级见 resolved_target_port。
        let port = ctx.resolved_target_port(conn, host_port);
        let alpn = ["http/1.1".to_string()];
        let tls = if target_ips.is_empty() {
            ctx.connector
                .connect(&ctx.target_host(domain), port, domain, &alpn)
                .await?
        } else {
            ctx.connector
                .connect_addresses(target_ips, port, domain, &alpn)
                .await?
        };
        Ok(TargetStream::Tls(Box::new(tls)))
    }
}

/// 手工写出原始升级请求（请求行 + 头部原文；Upgrade 请求无 body——
/// 客户端尚未发送升级后帧）。
async fn write_upgrade_request<T>(
    target: &mut T,
    method: &Method,
    uri: &Uri,
    headers: &[(http::HeaderName, http::HeaderValue)],
) -> Result<(), std::io::Error>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    let mut raw = Vec::new();
    raw.extend_from_slice(format!("{} {} HTTP/1.1\r\n", method, uri).as_bytes());
    for (name, value) in headers {
        raw.extend_from_slice(format!("{name}: ").as_bytes());
        raw.extend_from_slice(value.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    target.write_all(&raw).await
}

/// 读取目标响应头（至 `\r\n\r\n` 终结符；16KB 上限防异常目标；
/// 超时与目标流失败分别归类）。
async fn read_target_head<T>(target: &mut T, timeout: Duration) -> Result<Vec<u8>, Reason>
where
    T: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = tokio::time::timeout(timeout, target.read(&mut chunk))
            .await
            .map_err(|_| Reason::ConnectionTimeout)?
            .map_err(|_| Reason::TargetIoError)?;
        if n == 0 {
            return Err(Reason::TargetIoError);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > 16 * 1024 {
            return Err(Reason::TargetIoError);
        }
    }
}

/// 解析目标响应状态行（"HTTP/1.1 101 ..." → 101；失败归 502）。
fn parse_status_line(buf: &[u8]) -> u16 {
    String::from_utf8_lossy(buf)
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502)
}

/// 切分 101 头后的残留字节（读头时同批到达的隧道首包，不丢弃）。
fn split_leftover(buf: &[u8]) -> Vec<u8> {
    let head_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(buf.len());
    buf[head_end..].to_vec()
}

/// 启动升级隧道任务：发起方 hyper 升级流 ↔ 目标 TLS 流（残留字节先行
/// 写出后交 [`relay_with_idle_timeout`]——连接级空闲超时 + 半关闭传播）。
fn spawn_upgrade_tunnel<T>(
    client_upgrade: hyper::upgrade::OnUpgrade,
    target: T,
    leftover: Vec<u8>,
    idle: Duration,
) where
    T: AsyncReadWrite + Send + 'static,
{
    use tokio::io::AsyncWriteExt as _;
    spawn_scoped(async move {
        if let Ok(client_upgraded) = client_upgrade.await {
            let mut client_io = TokioIo::new(client_upgraded);
            // 首包残留写出（目标已收到的隧道字节不丢）。
            if !leftover.is_empty() && client_io.write_all(&leftover).await.is_err() {
                return;
            }
            relay_with_idle_timeout(client_io, target, idle).await;
        }
    });
}

/// 审计条目组装（完整字段；entry_type 见 [`crate::model::AuditEntryType`]）。
#[allow(clippy::too_many_arguments)]
fn build_entry(
    scenario: &str,
    container_id: &str,
    domain: &str,
    method: &Method,
    uri: &Uri,
    action: Action,
    reason: Reason,
    status_code: u16,
    source_ip: Option<&str>,
    target_ip: Option<&str>,
    entry_type: crate::model::AuditEntryType,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    AuditLogEntry {
        timestamp: crate::model::utc_now_millis(),
        container_id: container_id.to_string(),
        scenario: scenario.to_string(),
        domain: domain.to_string(),
        url_path: uri.path().to_string(),
        method: method.as_str().to_string(),
        status_code,
        action,
        reason,
        source_ip: source_ip.map(str::to_string),
        target_ip: target_ip.map(str::to_string),
        entry_type,
        rule_id: rule_id.map(str::to_string),
    }
}

// ===== 审计与阻断辅助 =====

/// 请求元数据摘要（审计条目组装的通用入参形态）。
struct ReqMeta<'a> {
    container_id: &'a str,
    /// 求值/审计域名（TLS=SNI；明文=Host 头——见 [`resolve_host`]）。
    domain: &'a str,
    method: &'a Method,
    uri: &'a Uri,
    /// 目标 IP 审计串（解析集逗号连接；未解析为 None）。
    target_ips: &'a Option<String>,
}

/// deny 路径审计条目（status=0、source_ip=None、type=Audit——
/// 求值拒绝/binary 缺失/目标连接失败的统一字段形态）。
fn deny_entry(
    ctx: &ServeContext,
    conn: &ConnContext,
    meta: &ReqMeta<'_>,
    reason: Reason,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    let _ = conn;
    build_entry(
        ctx.scenario,
        meta.container_id,
        meta.domain,
        meta.method,
        meta.uri,
        Action::Deny,
        reason,
        0,
        None,
        meta.target_ips.as_deref(),
        crate::model::AuditEntryType::Audit,
        rule_id,
    )
}

/// allow 路径审计条目（source_ip=发起方对端 IP；status 为目标响应码——
/// 普通转发为真实 status_code，Upgrade 为 101）。
///
/// `alert`：default_policy=alert 且黑白未命中的放行——条目标记告警
///（type=1）；其余常规审计（type=0）。`rule_id`：命中
/// 规则集的语义标识（规则命中决策携带；默认策略/旁路类 None）。
fn allow_entry(
    ctx: &ServeContext,
    conn: &ConnContext,
    meta: &ReqMeta<'_>,
    reason: Reason,
    status: u16,
    alert: bool,
    rule_id: Option<&str>,
) -> AuditLogEntry {
    build_entry(
        ctx.scenario,
        meta.container_id,
        meta.domain,
        meta.method,
        meta.uri,
        Action::Allow,
        reason,
        status,
        Some(&conn.peer.ip().to_string()),
        meta.target_ips.as_deref(),
        if alert {
            crate::model::AuditEntryType::Alert
        } else {
            crate::model::AuditEntryType::Audit
        },
        rule_id,
    )
}

fn deliver_audit(entry: &AuditLogEntry) -> bool {
    if let Err(e) = logging::audit(entry) {
        crate::log_error!("server", "audit delivery failed: {e}");
        return false;
    }
    true
}

/// deny 出口：尽力审计（Err 仅告警——deny 语义本即关闭，审计失败不改变
/// 行为）+ 阻断响应（403/502/503 按 reason 映射）。
fn audit_deny(entry: &AuditLogEntry, reason: Reason) -> Response<B> {
    deliver_audit(entry);
    box_body(block_response(reason))
}

/// 配置缺失/域名缺失/容器未注册分支整体（503 + 审计 config_not_found；
/// source_ip=Some(peer)，与其余 deny 路径的 None 区分）。
///
/// `domain`：配置缺失时（明文路径可能尚未解析 Host）取 SNI 或占位 "-"；
/// 明文 Host 缺失复用本分支（与无 SNI 对齐拒绝）。
fn config_missing_response(
    ctx: &ServeContext,
    conn: &ConnContext,
    req: &Request<Incoming>,
    domain: &str,
) -> Response<B> {
    let entry = build_entry(
        ctx.scenario,
        &group_id_stub(),
        domain,
        req.method(),
        req.uri(),
        Action::Deny,
        Reason::ConfigNotFound,
        0,
        Some(&conn.peer.ip().to_string()),
        None,
        AuditEntryType::Audit,
        None,
    );
    audit_deny(&entry, Reason::ConfigNotFound)
}

/// 求值/审计域名解析（每请求一次——明文路径 Host 可变，不缓存于连接级）。
///
/// 返回 `(域名, 显式端口)`：
/// - **TLS** = (SNI 域名, 请求级端口)——域名取 SNI（连接级权威）；
///   端口取解密后 HTTP 层：h1 的 `Host: host:port` 头显式
///   端口 ∪ h2 的 `:authority` 归一化结果（`req.uri().port_u16()`——
///   h2 无 Host 头、h1 无 authority，互补覆盖）。RFC 9110 §7.2：非默认
///   端口客户端 MUST 在 host/:authority 携带——默认端口省略（调用方
///   兜底 443），规范客户端下覆盖完备；
///
/// - **明文** = (Host 域名, 显式端口)——`Host: api.example.com:8443` 的
///   端口提取为求值目标端口维度输入与明文转发端口依据（缺省由调用方
///   补 80）。
///
/// 域名缺失/空 → None（调用方按 config_not_found 语义 503 拒绝——
/// 与无 SNI 对齐）。
fn resolve_host<T>(conn: &ConnContext, req: &Request<T>) -> Option<(String, Option<u16>)> {
    if let Some(sni) = &conn.sni {
        // TLS：域名取 SNI；端口取解密后请求层（h1 Host 头 / h2 authority
        // ——二者至多其一存在，均无则 None）。
        let port = tls_request_port(req);
        return Some((sni.trim_end_matches('.').to_string(), port));
    }
    // Explicit proxy and absolute-form requests carry the authoritative
    // authority in the request URI. Prefer it over a potentially stale Host.
    if let Some(authority) = req.uri().authority() {
        return Some((
            authority.host().trim_end_matches('.').to_string(),
            authority.port_u16(),
        ));
    }
    let host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())?
        .trim();
    if host.is_empty() {
        return None;
    }
    // 剥端口：IPv6 [::1]:80 形态保留括号内地址；域名/IPv4 host:port 剥
    // 后缀（端口非数字时不视为端口——域名含非数字冒号仅 IPv6 形态）。
    if host.starts_with('[') {
        // [::1]:8080 → ([::1], 8080)；[::1] → ([::1], None)。
        let (bare, port) = match host.split_once(']') {
            Some((bare, rest)) => {
                let port = rest.strip_prefix(':').and_then(|p| p.parse().ok());
                (format!("{bare}]"), port)
            }
            None => (host.to_string(), None),
        };
        Some((bare.trim_end_matches('.').to_string(), port))
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port) => Some((h.trim_end_matches('.').to_string(), Some(port))),
                // 端口段非数字（如裸 IPv6 无括号——畸形 Host）：整串为
                // 域名处理。
                Err(_) => Some((host.trim_end_matches('.').to_string(), None)),
            },
            None => Some((host.trim_end_matches('.').to_string(), None)),
        }
    }
}

/// TLS 路径请求级端口提取（h1 Host 头 ∪ h2 URI authority 互补）。
///
/// h2 经 hyper 归一化：`:authority: host:port` → `req.uri()` 的 authority
/// 部分（Host 头为空）——从 `port_u16()` 取；h1 无 authority，从 Host 头
/// 剥端口。二者至多其一存在；均无（默认端口省略）→ None。
fn tls_request_port<T>(req: &Request<T>) -> Option<u16> {
    // h2（或显式 absolute-form URI）：authority 携带端口。
    if let Some(port) = req.uri().port_u16() {
        return Some(port);
    }
    let host = req.headers().get(http::header::HOST)?.to_str().ok()?.trim();
    if host.starts_with('[') {
        // IPv6 [::1]:8443 → 闭括号后端口段直接解析（已是纯端口串）。
        let rest = host.strip_prefix('[')?;
        let (_, tail) = rest.split_once(']')?;
        return tail.strip_prefix(':').and_then(|p| p.parse().ok());
    }
    // 域名/IPv4 `host:port` 剥后缀。
    host.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

const DNS_CACHE_CAPACITY: usize = 1024;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

struct DnsCacheEntry {
    ips: Arc<Vec<std::net::IpAddr>>,
    expires_at: Instant,
}

struct DnsIpCache {
    entries: std::collections::HashMap<String, DnsCacheEntry>,
    capacity: usize,
    ttl: Duration,
}

impl DnsIpCache {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            capacity,
            ttl,
        }
    }

    fn get(&mut self, domain: &str, now: Instant) -> Option<Arc<Vec<std::net::IpAddr>>> {
        let expires_at = self.entries.get(domain)?.expires_at;
        if now < expires_at {
            return self.entries.get(domain).map(|entry| Arc::clone(&entry.ips));
        }
        self.entries.remove(domain);
        None
    }

    fn insert(&mut self, domain: &str, ips: Arc<Vec<std::net::IpAddr>>, now: Instant) {
        if self.capacity == 0 {
            return;
        }
        if !self.entries.contains_key(domain) && self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(domain, _)| domain.clone());
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        let expires_at = now.checked_add(self.ttl).unwrap_or(now);
        self.entries
            .insert(domain.to_string(), DnsCacheEntry { ips, expires_at });
    }
}

/// DNS 预解析（目标 IP 维度条件性激活）。
///
/// 仅当配置含 IP 条件（[`FilterConfig::has_ip_condition`]）时调用——
/// 无 IP 条件的配置零解析开销。域名到 IP 集合的结果带 TTL 缓存；缓存满时
/// 淘汰最早过期的条目。deadline 约束；失败（超时/无记录/空结果）→ None
/// → 调用方 fail-closed（`Reason::DnsResolveError`）。
async fn resolve_target_ips(domain: &str, timeout: Duration) -> Option<Arc<Vec<std::net::IpAddr>>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<DnsIpCache>> = std::sync::OnceLock::new();

    let cache = CACHE
        .get_or_init(|| std::sync::Mutex::new(DnsIpCache::new(DNS_CACHE_CAPACITY, DNS_CACHE_TTL)));
    let now = Instant::now();
    let cached = {
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        guard.get(domain, now)
    };
    if let Some(hit) = cached {
        return Some(hit);
    }
    // 解析（deadline 约束；lookup_host 需要端口形式——用 0 端口仅取 IP）。
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((domain, 0)))
        .await
        .ok()?;
    let ips: Vec<std::net::IpAddr> = lookup.ok()?.map(|addr| addr.ip()).collect();
    if ips.is_empty() {
        return None;
    }
    let ips = Arc::new(ips);
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    guard.insert(domain, Arc::clone(&ips), Instant::now());
    Some(ips)
}

// ===== 响应构建辅助 =====

/// 目标响应流式回传（状态码+头部逐条复制；body 装箱透传——零缓冲零解析）。
fn passthrough_response(response: Response<Incoming>) -> Response<B> {
    let status = response.status();
    let mut outbound = Response::builder().status(status);
    for (name, value) in response.headers().iter() {
        outbound = outbound.header(name, value);
    }
    match outbound.body(http_body_util::combinators::BoxBody::new(
        response.into_body().map_err(|e| {
            crate::log_warn!("server", "target body error: {e}");
            std::io::Error::other("target body error")
        }),
    )) {
        // 已解析头部复制回 builder 理论不可失败；失败（程序不变量破坏）
        // 时降级 502——拒绝优先于崩溃。
        Ok(resp) => resp,
        Err(e) => {
            crate::log_error!("server", "response build failed: {e}");
            box_body(block_response(Reason::TargetIoError))
        }
    }
}

/// 101 升级响应重建（原状态码 + 目标响应头逐行透传，跳过状态行；空 body）。
fn build_upgrade_response(buf: &[u8], status: u16) -> Response<B> {
    let text = String::from_utf8_lossy(buf);
    let code = http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::SWITCHING_PROTOCOLS);
    let mut outbound = Response::builder().status(code);
    for line in text.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            outbound = outbound.header(name.trim(), value.trim());
        }
    }
    match outbound.body(Full::new(bytes::Bytes::new())) {
        Ok(r) => box_body(r),
        Err(_) => box_body(block_response(Reason::TargetIoError)),
    }
}

/// 配置缺失路径的占位 group_id（审计 group_id 字段非空约束）。
fn group_id_stub() -> String {
    "-".to_string()
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn spawn_without_listener_scope() {
        super::spawn_scoped(async {}).await.unwrap();
    }

    use super::*;

    // 嗅探判定：0x16→Tls；HTTP 方法首字符→Http；其他→None。
    #[tokio::test]
    async fn sniff_classifies_protocols() {
        let pairs: [([u8; 3], Option<SniffedProtocol>); 7] = [
            ([0x16, 0x03, 0x01], Some(SniffedProtocol::Tls)), // TLS ClientHello
            (*b"GET", Some(SniffedProtocol::Http)),           // GET
            (*b"POS", Some(SniffedProtocol::Http)),           // POST
            (*b"CON", Some(SniffedProtocol::Http)),           // CONNECT
            ([0x00, 0x01, 0x02], None),                       // 二进制非 TLS
            ([0x80, 0x01, 0x02], None),                       // SSLv2 旧客户端
            (*b"abc", None),                                  // 小写（非方法）
        ];
        for (payload, expected) in pairs {
            // 真实回环 socket：对端写入首字节后 peek 判定。
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut writer = std::net::TcpStream::connect(addr).unwrap();
            use std::io::Write as _;
            writer.write_all(&payload).unwrap();
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_nonblocking(true).unwrap();
            let tcp = tokio::net::TcpStream::from_std(tcp).unwrap();
            let got = sniff_protocol(&tcp, Duration::from_secs(2)).await;
            assert_eq!(got, expected, "payload={payload:?}");
            drop(writer);
        }
    }

    // 嗅探超时：静默对端 → None（fail-closed）。
    #[tokio::test]
    async fn sniff_timeout_returns_none() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _writer = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let got = sniff_protocol(&tcp, Duration::from_millis(100)).await;
        assert_eq!(got, None);
    }

    // 审计条目类型组装：alert 标记 → type=Alert(1)；常规 allow/deny →
    // Audit(0)（default_policy=alert 场景）。
    #[test]
    fn audit_entry_type_assembly() {
        let registry = Arc::new(Registry::new());
        let cert_services = Arc::new(crate::cert::ContainerCertServices::new());
        let connector = Arc::new(TargetConnector::new(
            Arc::new(rustls::RootCertStore::empty()),
            Duration::from_secs(30),
        ));
        let ctx = ServeContext::new(registry, cert_services, connector);
        let conn = ConnContext {
            container_id: "c-test".to_string(),
            binary_path: None,
            sni: Some("a.com".to_string()),
            plaintext: false,
            connect_port: None,
            peer: "127.0.0.1:9000".parse().unwrap(),
        };
        let method = Method::GET;
        let uri: Uri = "/x".parse().unwrap();
        let meta = ReqMeta {
            container_id: "c-test",
            domain: "a.com",
            method: &method,
            uri: &uri,
            target_ips: &None,
        };

        // alert 标记 → type=Alert + action=allow。
        let entry = allow_entry(&ctx, &conn, &meta, Reason::DefaultPolicy, 200, true, None);
        assert_eq!(entry.entry_type, AuditEntryType::Alert);
        assert_eq!(entry.action, Action::Allow);
        assert_eq!(entry.reason, Reason::DefaultPolicy);
        assert_eq!(entry.status_code, 200);

        // 常规 allow → type=Audit。
        let entry = allow_entry(&ctx, &conn, &meta, Reason::WhitelistMatch, 200, false, None);
        assert_eq!(entry.entry_type, AuditEntryType::Audit);

        // deny 路径恒 Audit。
        let entry = deny_entry(&ctx, &conn, &meta, Reason::BlacklistMatch, None);
        assert_eq!(entry.entry_type, AuditEntryType::Audit);
        assert_eq!(entry.action, Action::Deny);
    }

    // Host 解析：纯域名/带端口/IPv6 带端口/缺失/空值（域名 + 端口）。
    #[test]
    fn resolve_host_from_host_header() {
        let conn_tls = |sni: &str| ConnContext {
            container_id: "c-test".to_string(),
            binary_path: None,
            sni: Some(sni.to_string()),
            plaintext: false,
            connect_port: None,
            peer: "127.0.0.1:9000".parse().unwrap(),
        };
        let conn_plain = || ConnContext {
            container_id: "c-test".to_string(),
            binary_path: None,
            sni: None,
            plaintext: true,
            connect_port: None,
            peer: "127.0.0.1:9000".parse().unwrap(),
        };

        // TLS：SNI 域名（连接级权威）+ h1 Host 头显式端口
        //（TLS 端口从解密后请求层提取；Host 域名不参与）。
        let req = http::Request::builder()
            .header("host", "other.com:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8080)))
        );

        // TLS：h2 authority 端口（URI absolute-form——hyper 将
        // :authority 归一化到 uri；Host 头缺省）。
        let req = http::Request::builder()
            .uri("https://sni.com:8443/v1/chat")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8443)))
        );

        // TLS：URI authority 与 Host 头并存时 URI 优先（h2 形态归一）。
        let req = http::Request::builder()
            .uri("https://sni.com:9000/x")
            .header("host", "other.com:7000")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(9000)))
        );

        // TLS：默认端口省略（无 Host 端口、无 authority 端口）→ None
        //（调用方兜底 443——RFC 9110 §7.2 规范客户端覆盖完备）。
        let req = http::Request::builder()
            .uri("/v1/chat")
            .header("host", "sni.com")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), None))
        );

        // TLS：Host 头 IPv6 带端口形态。
        let req = http::Request::builder()
            .header("host", "[::1]:8443")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_tls("sni.com"), &req),
            Some(("sni.com".to_string(), Some(8443)))
        );

        // 明文：Host 带端口（域名 + 端口提取——端口维度输入）。
        let req = http::Request::builder()
            .header("host", "api.example.com:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("api.example.com".to_string(), Some(8080)))
        );

        // 明文：纯域名（无端口 → None）。
        let req = http::Request::builder()
            .header("host", "api.example.com")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("api.example.com".to_string(), None))
        );

        // 明文：IPv6 [::1]:8080 形态（保留地址 + 端口）。
        let req = http::Request::builder()
            .header("host", "[::1]:8080")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("[::1]".to_string(), Some(8080)))
        );

        // 明文：IPv6 裸地址（无端口）。
        let req = http::Request::builder()
            .header("host", "[::1]")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn_plain(), &req),
            Some(("[::1]".to_string(), None))
        );

        // 明文：Host 缺失 → None（503 路径）。
        let req = http::Request::builder().body(()).unwrap();
        assert_eq!(resolve_host(&conn_plain(), &req), None);

        // 明文：Host 空值 → None。
        let req = http::Request::builder()
            .header("host", "  ")
            .body(())
            .unwrap();
        assert_eq!(resolve_host(&conn_plain(), &req), None);
    }

    #[test]
    fn plaintext_absolute_form_uses_uri_authority() {
        let conn = ConnContext {
            container_id: "c-test".to_string(),
            binary_path: None,
            sni: None,
            plaintext: true,
            connect_port: None,
            peer: "127.0.0.1:9000".parse().unwrap(),
        };
        let req = http::Request::builder()
            .uri("http://allowed.example:8080/path")
            .header("host", "stale.example:80")
            .body(())
            .unwrap();
        assert_eq!(
            resolve_host(&conn, &req),
            Some(("allowed.example".to_string(), Some(8080)))
        );
    }

    #[test]
    fn explicit_proxy_connect_authority_is_parsed_strictly() {
        assert_eq!(
            parse_connect_authority(
                b"CONNECT api.example.com:8443 HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n"
            ),
            Some(("api.example.com".to_string(), 8443))
        );
        assert_eq!(
            parse_connect_authority(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n"),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(
            parse_connect_authority(b"CONNECT api.example.com:0 HTTP/1.1\r\n\r\n"),
            None
        );
        assert_eq!(parse_connect_authority(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn terminated_tls_replaces_conflicting_host_and_authority() {
        let body = Full::new(bytes::Bytes::new())
            .map_err(|never| match never {})
            .boxed();
        let mut req = Request::builder()
            .uri("https://other.example/path")
            .header("host", "front.example")
            .body(body)
            .unwrap();
        normalize_forward_request(&mut req, "allowed.example", 443, false);
        assert_eq!(req.uri(), "/path");
        assert_eq!(req.headers()["host"], "allowed.example");
    }

    #[test]
    fn forwarded_http_target_is_origin_form_and_host_is_evaluated_domain() {
        let uri: Uri = "http://attacker.example:8080/admin?x=1".parse().unwrap();
        assert_eq!(origin_form_uri(&uri).to_string(), "/admin?x=1");
        assert_eq!(
            normalized_host("allowed.example", 8080, true).unwrap(),
            "allowed.example:8080"
        );
        assert_eq!(normalized_host("[::1]", 80, true).unwrap(), "[::1]");
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::PROXY_AUTHORIZATION,
            http::HeaderValue::from_static("Basic secret"),
        );
        headers.insert(
            http::HeaderName::from_static("proxy-connection"),
            http::HeaderValue::from_static("keep-alive"),
        );
        strip_proxy_headers(&mut headers);
        assert!(headers.is_empty());
    }

    #[test]
    fn dns_cache_expires_entries_after_ttl() {
        let start = Instant::now();
        let ttl = Duration::from_secs(30);
        let mut cache = DnsIpCache::new(8, ttl);
        let ips = Arc::new(vec!["192.0.2.10".parse().unwrap()]);
        cache.insert("example.com", Arc::clone(&ips), start);

        assert_eq!(
            cache.get("example.com", start + Duration::from_secs(29)),
            Some(ips)
        );
        assert!(cache.get("example.com", start + ttl).is_none());
        assert!(!cache.entries.contains_key("example.com"));
    }

    #[test]
    fn dns_cache_evicts_the_earliest_expiring_entry_at_capacity() {
        let start = Instant::now();
        let mut cache = DnsIpCache::new(2, Duration::from_secs(30));
        let first = Arc::new(vec!["192.0.2.1".parse().unwrap()]);
        let second = Arc::new(vec!["192.0.2.2".parse().unwrap()]);
        let third = Arc::new(vec!["192.0.2.3".parse().unwrap()]);

        cache.insert("first.example", Arc::clone(&first), start);
        cache.insert(
            "second.example",
            Arc::clone(&second),
            start + Duration::from_secs(1),
        );
        cache.insert(
            "third.example",
            Arc::clone(&third),
            start + Duration::from_secs(2),
        );

        assert!(cache.get("first.example", start).is_none());
        assert_eq!(
            cache.get("second.example", start + Duration::from_secs(2)),
            Some(second)
        );
        assert_eq!(
            cache.get("third.example", start + Duration::from_secs(2)),
            Some(third)
        );
        assert_eq!(cache.entries.len(), 2);
    }
}
