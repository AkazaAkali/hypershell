//! 公共 API 门面（按 `container_id` 管理容器端点配置与 CA）。
//!
//! 4 个配置 API + 1 个初始化 API：
//! - [`set_container_config`] / [`remove_container_policy`]：按容器键控的
//!   过滤配置（同 id 覆盖 / 按 id 删除）；
//! - [`set_container_ca`]：按容器键控的 MITM CA（双 PEM 结构体）；
//! - [`proxy_init`]：一次性初始化——绑定 forwarding 端点（接入完整服务
//!   管道；容器身份经 [`register_binary_resolver`] 回调连接级运行时解析）；
//! - [`register_binary_resolver`] / [`register_log_sink`]：进程级回调注册。
//!
//! 配置与 CA 均可独立调用（每请求实时查表）；未 set 配置或 CA 的容器
//! 流量 fail-closed 拒绝（503 / TLS 层关闭）。
//!
//! 结构校验：`filter_config` 合法性由门面层统一校验
//!（`validate_filter_config`）。

use std::sync::{Arc, RwLock};

use crate::error::{BindError, CaError, ConfigError};
use crate::logging::LogSink;
use crate::model::{CaCert, FilterConfig, ProxyConfig};
use crate::registry::{Registry, Resolver};

/// 内部运行态抽象（委托分发面；生产=Registry 委托实现，
/// 测试=fake 注入——测试注入缝）。
#[doc(hidden)]
pub trait RuntimeRegistry: Send + Sync {
    /// 设置容器过滤配置。
    fn set_container_config(&self, container_id: &str, fc: FilterConfig)
        -> Result<(), ConfigError>;
    /// 清除容器过滤配置。
    fn remove_container_policy(&self, container_id: &str) -> Result<(), ConfigError>;
    /// 设置容器 CA。
    fn set_container_ca(&self, container_id: &str, ca: CaCert) -> Result<(), CaError>;
    /// 清除容器 CA 与证书缓存。
    fn remove_container_ca(&self, container_id: &str) -> bool;
    /// 注册 binary 解析回调。
    fn register_binary_resolver(&self, resolver: Resolver);
    /// 注册日志回调。
    fn register_log_sink(&self, sink: LogSink);
}

/// 全局运行态（惰性初始化；测试注入缝见 `testing` 模块——feature 门禁）。
static RUNTIME: RwLock<Option<Arc<dyn RuntimeRegistry>>> = RwLock::new(None);

/// 生产组件单例（set_container_* 与 proxy_init 的 serve 装配**共享同一份**
/// 运行态——proxy_init 前注入的配置/CA 状态在 serve 启动后连续生效）。
fn production_components() -> (Arc<Registry>, Arc<crate::cert::ContainerCertServices>) {
    static REGISTRY: std::sync::OnceLock<Arc<Registry>> = std::sync::OnceLock::new();
    static CERTS: std::sync::OnceLock<Arc<crate::cert::ContainerCertServices>> =
        std::sync::OnceLock::new();
    (
        REGISTRY
            .get_or_init(|| {
                Arc::new(Registry::new().with_config_validator(Arc::new(validate_filter_config)))
            })
            .clone(),
        CERTS
            .get_or_init(|| Arc::new(crate::cert::ContainerCertServices::new()))
            .clone(),
    )
}

/// 取当前运行态（未初始化时惰性创建生产实现）。
fn runtime() -> Arc<dyn RuntimeRegistry> {
    let mut guard = crate::lock_util::recovered(RUNTIME.write(), "runtime");
    guard.get_or_insert_with(production_runtime).clone()
}

/// 生产运行态：Registry 委托 + 容器键控 CA 持有器。
struct RegistryRuntime {
    registry: Arc<Registry>,
    cert_services: Arc<crate::cert::ContainerCertServices>,
}

impl RuntimeRegistry for RegistryRuntime {
    fn set_container_config(
        &self,
        container_id: &str,
        fc: FilterConfig,
    ) -> Result<(), ConfigError> {
        self.registry.set_container_config(container_id, fc)
    }

    fn remove_container_policy(&self, container_id: &str) -> Result<(), ConfigError> {
        self.registry.remove_container_policy(container_id)
    }

    fn set_container_ca(&self, container_id: &str, ca: CaCert) -> Result<(), CaError> {
        // registry 记账 + cert_services 供证面同步（同一调用内更新——
        // serve 装配从 production_components() 读取，状态即时生效）。
        self.registry.set_container_ca(container_id, ca.clone())?;
        if self.cert_services.set_ca(container_id, &ca).is_err() {
            let _ = self.registry.remove_container_ca(container_id);
            return Err(CaError::Invalid);
        }
        Ok(())
    }

    fn remove_container_ca(&self, container_id: &str) -> bool {
        let removed_registry = self.registry.remove_container_ca(container_id);
        let removed_certs = self.cert_services.remove(container_id);
        removed_registry || removed_certs
    }

    fn register_binary_resolver(&self, resolver: Resolver) {
        self.registry.register_binary_resolver(resolver);
    }

    fn register_log_sink(&self, sink: LogSink) {
        // 统一日志回调：安装到 logging 模块（激活回调路径——
        // 审计/运行日志全部经回调交付）。
        crate::logging::install_callback(sink);
    }
}

/// 生产运行态装配（共享组件单例——状态连续性）。
fn production_runtime() -> Arc<dyn RuntimeRegistry> {
    let (registry, cert_services) = production_components();
    Arc::new(RegistryRuntime {
        registry,
        cert_services,
    })
}

/// 设置容器过滤配置（同 id 覆盖）。
///
/// 参数校验：container_id 非空；结构经 `validate_filter_config` 校验——非法返回
/// `ConfigError::Format` 且保持该容器旧配置（fail-closed）。
pub fn set_container_config(container_id: &str, fc: FilterConfig) -> Result<(), ConfigError> {
    if container_id.is_empty() {
        return Err(ConfigError::Format);
    }
    validate_filter_config(&fc)?;
    runtime().set_container_config(container_id, fc)
}

/// 清除容器过滤配置：无该容器配置返回 `ConfigError::NotFound`（幂等语义，
/// 调用方可忽略）；清除后该容器流量 fail-closed（config_not_found）。
pub fn remove_container_policy(container_id: &str) -> Result<(), ConfigError> {
    runtime().remove_container_policy(container_id)
}

/// 设置容器 CA（MITM 动态证书签发的 CA 来源；同 id 覆盖并清该容器
/// 证书缓存）。格式非法（PEM/X.509/PKCS#8 解析失败）返回
/// `CaError::Invalid`；未设置的容器 TLS 流量被拒（ca_error）。
pub fn set_container_ca(container_id: &str, ca: CaCert) -> Result<(), CaError> {
    runtime().set_container_ca(container_id, ca)
}

/// 移除指定容器的 CA 与其证书缓存。
pub fn remove_container_ca(container_id: &str) -> bool {
    runtime().remove_container_ca(container_id)
}

/// 注册连接身份解析回调：重复注册覆盖。
///
/// 回调签名 `(source, target, protocol) -> Option<ResolverOutput>`：
/// - **source**：发起方地址（连接对端）；
/// - **target**：本地监听地址（流量到达的端点）；
/// - **protocol**：连接协议（当前统一 `Protocol::Tcp`）；
/// - 输出 `ResolverOutput { container_id, binary_path }`——容器身份
///   （配置/CA 查表键）+ 进程二进制路径（规则 binary 维度求值输入）。
///
/// 调用语义：**每连接一次**（accept 后同步调用，连接级缓存）；
/// 未注册 / 返回 None / container_id 空串 → 身份未解析——该连接
/// fail-closed（配置 503 / TLS 拒握手 / binary_not_found）。
pub fn register_binary_resolver(resolver: Resolver) {
    runtime().register_binary_resolver(resolver);
}

/// 注册统一日志回调：重复注册覆盖。回调承接全部日志类别
/// （审计 + 运行日志四级），由Hypershell自行处理（落盘/转发）。审计回调
/// 返回 Err 时转发管道 fail-closed 关闭连接（无未审计流量通过）。
pub fn register_log_sink(handler: LogSink) {
    runtime().register_log_sink(handler);
}

/// proxy 初始化错误。
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ProxyInitError {
    /// 当前进程已完成初始化（生命周期内仅可调用一次）。
    #[error("already initialized")]
    AlreadyInitialized,
    /// 上游 CA 配置无效。
    #[error("upstream CA configuration: {0}")]
    UpstreamCa(String),
    /// forwarding 端点绑定失败（占用等）。
    #[error("forwarding bind: {0}")]
    ForwardingBind(BindError),
    /// 监听端点配置非法。
    #[error("invalid endpoint")]
    InvalidEndpoint,
}

/// 全局初始化标记（proxy_init 一次性）。
static INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static FORWARDING_ADDR: std::sync::OnceLock<std::net::SocketAddr> = std::sync::OnceLock::new();
static SERVE_CONTEXT: std::sync::OnceLock<Arc<crate::server::ServeContext>> =
    std::sync::OnceLock::new();

struct InitializationGuard(bool);

impl Drop for InitializationGuard {
    fn drop(&mut self) {
        if self.0 {
            INITIALIZED.store(false, std::sync::atomic::Ordering::Release);
        }
    }
}

/// 返回 [`proxy_init`] 成功后绑定的 forwarding 端点。
pub fn forwarding_addr() -> Option<std::net::SocketAddr> {
    FORWARDING_ADDR.get().copied()
}

pub(crate) fn finish_container_requests(container_id: &str) -> bool {
    if let Some(context) = SERVE_CONTEXT.get() {
        context.finish_container_requests(container_id)
    } else {
        true
    }
}

pub(crate) fn forget_container_requests(container_id: &str) {
    if let Some(context) = SERVE_CONTEXT.get() {
        context.forget_container_requests(container_id);
    }
}

/// proxy 初始化（一次性调用）。
///
/// - **forwarding 端点**：绑定并自动启动完整服务（MITM/过滤/审计/转发）；
///   容器身份经 [`register_binary_resolver`] 回调**连接级运行时解析**
///   （source/target/protocol → container_id + binary_path）；
///
/// forwarding 端口可为 0 并由内核选择；重复调用返回
/// `ProxyInitError::AlreadyInitialized`。
pub fn proxy_init(config: &ProxyConfig) -> Result<(), ProxyInitError> {
    validate_endpoint(&config.forwarding)?;
    if INITIALIZED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return Err(ProxyInitError::AlreadyInitialized);
    }
    let mut initialization = InitializationGuard(true);
    let roots = match load_upstream_roots() {
        Ok(roots) => roots,
        Err(error) => {
            crate::log_error!("facade", "upstream roots load failed: {error}");
            return Err(ProxyInitError::UpstreamCa(error));
        }
    };

    // forwarding 端点：绑定 + spawn serve。三阶段（bind / nonblocking /
    // tokio 注册）独立失败日志辅助定位（端口可打印——日志安全豁免；
    // io 错误消息不含路径）。注意：from_std 隐式要求当前线程处于
    // tokio runtime 上下文（含 IO driver）——缺失时 panic 而非返回 Err。
    let forward_addr = std::net::SocketAddr::new(config.forwarding.ip, config.forwarding.port);
    let forward_listener = match std::net::TcpListener::bind(forward_addr) {
        Ok(l) => l,
        Err(e) => {
            crate::log_error!(
                "facade",
                "forwarding bind failed on port {}: kind={:?} msg={e}",
                config.forwarding.port,
                e.kind()
            );
            return Err(map_forward_bind(e));
        }
    };
    let bound_addr = match forward_listener.local_addr() {
        Ok(addr) => addr,
        Err(e) => return Err(map_forward_bind(e)),
    };
    // TcpListener 默认阻塞——转 tokio 需 nonblocking（serve 在 async 上下文）。
    if let Err(e) = forward_listener.set_nonblocking(true) {
        crate::log_error!(
            "facade",
            "forwarding listener set_nonblocking failed: kind={:?} msg={e}",
            e.kind()
        );
        return Err(ProxyInitError::InvalidEndpoint);
    }
    let forward_listener = match tokio::net::TcpListener::from_std(forward_listener) {
        Ok(l) => l,
        Err(e) => {
            crate::log_error!(
                "facade",
                "forwarding listener tokio registration failed: kind={:?} msg={e}",
                e.kind()
            );
            return Err(map_forward_bind(e));
        }
    };
    if FORWARDING_ADDR.set(bound_addr).is_err() {
        return Err(ProxyInitError::AlreadyInitialized);
    }

    // 装配 ServeContext（共享生产组件单例——proxy_init 前注入的
    // set_container_* 状态连续生效）并启动 serve 任务。
    spawn_serve(forward_listener, config, roots);
    initialization.0 = false;
    Ok(())
}

struct GatewayRuntime {
    handle: tokio::runtime::Handle,
    context: Arc<crate::server::ServeContext>,
}

static GATEWAY: std::sync::OnceLock<GatewayRuntime> = std::sync::OnceLock::new();

#[derive(Debug)]
pub struct ListenerHandle(tokio::sync::watch::Sender<()>);

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// Register and serve the socket on the original gateway runtime, even from a synchronous caller.
pub fn spawn_listener(listener: std::net::TcpListener) -> std::io::Result<ListenerHandle> {
    let gateway = GATEWAY
        .get()
        .ok_or_else(|| std::io::Error::other("gateway not initialized"))?;
    let ctx = Arc::clone(&gateway.context);
    listener.set_nonblocking(true)?;
    let listener = {
        let _entered = gateway.handle.enter();
        tokio::net::TcpListener::from_std(listener)?
    };
    let (tx, mut rx) = tokio::sync::watch::channel(());
    gateway.handle.spawn(async move {
        tokio::select! {
            biased;
            _ = rx.changed() => (),
            _ = crate::server::serve(listener,ctx) => (),
        }
    });
    Ok(ListenerHandle(tx))
}

/// spawn serve 任务（共享生产组件单例装配）。
fn spawn_serve(
    forward_listener: tokio::net::TcpListener,
    config: &ProxyConfig,
    roots: rustls::RootCertStore,
) {
    let (registry, cert_services) = production_components();

    let connector = Arc::new(crate::forward::TargetConnector::new(
        Arc::new(roots),
        std::time::Duration::from_secs(30),
    ));
    let serve_ctx = crate::server::ServeContext::new(registry, cert_services, connector);
    let ctx = Arc::new(serve_ctx);
    let _ = SERVE_CONTEXT.set(Arc::clone(&ctx));
    let _ = GATEWAY.set(GatewayRuntime {
        handle: tokio::runtime::Handle::current(),
        context: ctx.clone(),
    });
    tokio::spawn(async move {
        crate::server::serve(forward_listener, ctx).await;
    });
    crate::log_info!(
        "facade",
        "serve started on {}: {}",
        config.forwarding.ip,
        config.forwarding.port
    );
}

/// 端点参数校验。
fn validate_endpoint(_endpoint: &crate::model::ContainerEndpoint) -> Result<(), ProxyInitError> {
    Ok(())
}

/// bind 错误映射（forwarding）。
fn map_forward_bind(e: std::io::Error) -> ProxyInitError {
    match e.kind() {
        std::io::ErrorKind::AddrInUse => ProxyInitError::ForwardingBind(BindError::PortInUse),
        _ => ProxyInitError::ForwardingBind(BindError::InvalidPort),
    }
}

/// filter_config 结构校验。
///
/// 规则：每个规则集——name 非空；host 按类型
/// 校验（ip → addr 为合法 IP/CIDR；host → context 为合法 glob）；
/// targetrules 的 method/path 与 binaryrules 的 path 均为合法 glob
///（非空且星号数 ≤ 1）；port 为可选 u16；action 取值由类型系统
/// 保证；default_policy 取值由类型系统保证。
pub(crate) fn validate_filter_config(fc: &FilterConfig) -> Result<(), ConfigError> {
    for rs in &fc.rule_list {
        if fc.tls == crate::TlsMode::Passthrough
            && rs
                .targetrules
                .iter()
                .any(|t| t.method != "*" || t.path != "*")
        {
            return Err(ConfigError::Format);
        }
        validate_ruleset(rs)?;
    }
    Ok(())
}

/// 单规则集校验。
fn validate_ruleset(rs: &crate::model::RuleSet) -> Result<(), ConfigError> {
    if rs.name.is_empty() {
        return Err(ConfigError::Format);
    }
    // host 按类型校验（字段存在性 + 模式合法性）。
    let host_ok = match rs.host.host_type {
        crate::model::HostType::Ip => rs.host.addr.as_deref().is_some_and(is_valid_ip_pattern),
        crate::model::HostType::Host => rs
            .host
            .context
            .as_deref()
            .is_some_and(is_valid_glob_pattern),
    };
    if !host_ok {
        return Err(ConfigError::Format);
    }
    // targetrules：method + path 均为合法 glob。
    if rs
        .targetrules
        .iter()
        .any(|t| !is_valid_glob_pattern(&t.method) || !is_valid_glob_pattern(&t.path))
    {
        return Err(ConfigError::Format);
    }
    // binaryrules：path 为合法 glob。
    if rs
        .binaryrules
        .iter()
        .any(|b| !is_valid_glob_pattern(&b.path))
    {
        return Err(ConfigError::Format);
    }
    Ok(())
}

/// 通配模式合法性：非空且星号数 ≤ 1——host context / targetrule
/// method·path / binaryrule path 统一规则；多星语义应拆分表达，
/// 配置面拒绝防歧义。
fn is_valid_glob_pattern(pattern: &str) -> bool {
    !pattern.is_empty() && pattern.matches('*').count() <= 1
}

/// IP 模式合法性（host.type=ip 的 addr）：精确 IP（IPv4/IPv6）
/// 或 CIDR（`a.b.c.d/n` / `x::y/n`，前缀 ≤ 族上限）。
fn is_valid_ip_pattern(pattern: &str) -> bool {
    let (addr_str, prefix_str) = match pattern.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (pattern, None),
    };
    let Ok(ip) = addr_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    match prefix_str {
        None => true, // 精确 IP（/32 或 /128）。
        Some(p) => match p.parse::<u8>() {
            Ok(prefix) => match ip {
                std::net::IpAddr::V4(_) => prefix <= 32,
                std::net::IpAddr::V6(_) => prefix <= 128,
            },
            Err(_) => false,
        },
    }
}

/// 加载上游信任锚。与受管代理客户端 bundle 共用系统与继承 CA 来源，并合并显式上游 CA。
fn load_upstream_roots() -> Result<rustls::RootCertStore, String> {
    let bundle = crate::ca_bundle::upstream_ca_bundle()
        .map_err(|error| format!("upstream CA bundle: {error}"))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut count = 0usize;
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(bundle)).flatten() {
        if roots.add(cert).is_ok() {
            count += 1;
        }
    }
    if count == 0 && crate::ca_bundle::has_explicit_upstream_ca_config() {
        return Err("no valid upstream CA certificate".to_string());
    }
    #[cfg(windows)]
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if roots.is_empty() {
        crate::log_warn!(
            "facade",
            "no upstream CA certificates are available; TLS target verification will fail closed"
        );
    }
    Ok(roots)
}

/// 测试注入缝（集成测试 fake registry；**仅测试构建可达**——`test-util`
/// feature 门禁，经自引用 dev-dependency 启用，生产构建完全编译排除）。
///
/// guard 持有期间与日志回调测试共享进程级串行锁，丢弃时恢复先前运行态。
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// 已注入运行态 guard（Drop 恢复先前运行态并释放锁）。
    pub struct InstalledRuntime {
        _guard: std::sync::MutexGuard<'static, ()>,
        previous: Option<Arc<dyn RuntimeRegistry>>,
    }

    impl Drop for InstalledRuntime {
        fn drop(&mut self) {
            *crate::lock_util::recovered(RUNTIME.write(), "runtime") = self.previous.take();
        }
    }

    /// 清空运行态为未初始化（后续 API 调用惰性重装生产运行态；
    /// 恢复于 guard 丢弃）。
    pub fn clear() -> InstalledRuntime {
        let guard = crate::logging::testing::serial_guard();
        let previous = crate::lock_util::recovered(RUNTIME.write(), "runtime").take();
        InstalledRuntime {
            _guard: guard,
            previous,
        }
    }

    /// 注入 fake 运行态（恢复于 guard 丢弃）。
    pub fn install(registry: Arc<dyn RuntimeRegistry>) -> InstalledRuntime {
        let guard = crate::logging::testing::serial_guard();
        let previous = crate::lock_util::recovered(RUNTIME.write(), "runtime").replace(registry);
        InstalledRuntime {
            _guard: guard,
            previous,
        }
    }

    /// 注入恒 Ok / 忽略的 fake 运行态（lib_api 契约测试全局态隔离）。
    pub fn install_fake_noop() -> InstalledRuntime {
        struct Noop;
        impl RuntimeRegistry for Noop {
            fn set_container_config(&self, _: &str, _: FilterConfig) -> Result<(), ConfigError> {
                Ok(())
            }
            fn remove_container_policy(&self, _: &str) -> Result<(), ConfigError> {
                Ok(())
            }
            fn set_container_ca(&self, _: &str, _: CaCert) -> Result<(), CaError> {
                Ok(())
            }
            fn remove_container_ca(&self, _: &str) -> bool {
                false
            }
            fn register_binary_resolver(&self, _: Resolver) {}
            fn register_log_sink(&self, sink: LogSink) {
                // 与生产语义一致：回调真实装进 logging 模块（audit 路径
                // 可测——契约测试断言 fail-closed 传播依赖此行为）。
                crate::logging::install_callback(sink);
            }
        }
        install(Arc::new(Noop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HostRule, HostType, RuleAction, RuleSet, TargetRule};

    // IP 模式判定（host.type=ip 的 addr）：精确/CIDR 合法；非 IP、
    // 前缀越界/非数字非法。
    #[test]
    fn ip_pattern_validity() {
        assert!(is_valid_ip_pattern("1.2.3.4"));
        assert!(is_valid_ip_pattern("10.0.0.0/8"));
        assert!(is_valid_ip_pattern("2001:db8::/32"));
        assert!(is_valid_ip_pattern("::1/128"));
        assert!(!is_valid_ip_pattern("not-an-ip"));
        assert!(!is_valid_ip_pattern("10.0.0.0/33"));
        assert!(!is_valid_ip_pattern("2001:db8::/129"));
        assert!(!is_valid_ip_pattern("10.0.0.0/abc"));
        assert!(!is_valid_ip_pattern(""));
    }

    // 通配模式判定（非空 + 星号数 ≤ 1——host context / targetrule
    // method·path / binaryrule path 统一规则）。
    #[test]
    fn glob_pattern_validity() {
        assert!(is_valid_glob_pattern("/v1/chat"));
        assert!(is_valid_glob_pattern("/v1/*"));
        assert!(is_valid_glob_pattern("*.js"));
        assert!(is_valid_glob_pattern("/one/box/*/v1"));
        assert!(is_valid_glob_pattern("*"));
        assert!(is_valid_glob_pattern("api.*.example.com"));
        // 多星 / 空——非法。
        assert!(!is_valid_glob_pattern("*v1*"));
        assert!(!is_valid_glob_pattern("a*b*c"));
        assert!(!is_valid_glob_pattern("**"));
        assert!(!is_valid_glob_pattern(""));
    }

    /// 构造规则集（host 型 + 单 targetrule + 可选 binaryrules）。
    fn rs_host(name: &str, context: &str, method: &str, path: &str) -> RuleSet {
        RuleSet {
            rule_id: None,
            name: name.to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(context.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: method.to_string(),
                path: path.to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }
    }

    // 规则集校验：name 空 / host 字段缺失或非法 / 规则 glob 多星
    // → Format；合法结构通过；port 类型由结构体保证。
    #[test]
    fn passthrough_rejects_http_constraints() {
        let mut config = FilterConfig {
            tls: crate::TlsMode::Passthrough,
            default_policy: crate::Policy::Deny,
            rule_list: vec![rs_host("api", "example.com", "GET", "/")],
        };
        assert!(validate_filter_config(&config).is_err());
        config.rule_list[0] = rs_host("api", "example.com", "*", "*");
        assert!(validate_filter_config(&config).is_ok());
    }
    #[test]
    fn ruleset_validation_rules() {
        // 合法：host 型完整结构。
        let ok = RuleSet {
            port: Some(8843),
            ..rs_host("allow-trusted", "*.trusted.com", "*", "*")
        };
        assert!(validate_ruleset(&ok).is_ok());

        // name 空。
        let bad_name = rs_host("", "*.trusted.com", "*", "*");
        assert_eq!(validate_ruleset(&bad_name), Err(ConfigError::Format));

        // host 型缺 context。
        let mut missing_ctx = rs_host("rs", "*.trusted.com", "*", "*");
        missing_ctx.host.context = None;
        assert_eq!(validate_ruleset(&missing_ctx), Err(ConfigError::Format));

        // host context 多星。
        let bad_ctx = rs_host("rs", "*a**b.com", "*", "*");
        assert_eq!(validate_ruleset(&bad_ctx), Err(ConfigError::Format));

        // ip 型缺 addr。
        let mut ip_missing = rs_host("rs", "a.com", "*", "*");
        ip_missing.host.host_type = HostType::Ip;
        assert_eq!(validate_ruleset(&ip_missing), Err(ConfigError::Format));

        // ip 型 addr 非法 CIDR。
        let mut ip_bad = rs_host("rs", "a.com", "*", "*");
        ip_bad.host.host_type = HostType::Ip;
        ip_bad.host.addr = Some("10.0.0.0/33".to_string());
        assert_eq!(validate_ruleset(&ip_bad), Err(ConfigError::Format));

        // targetrule method 多星。
        let bad_method = rs_host("rs", "a.com", "G*T*", "*");
        assert_eq!(validate_ruleset(&bad_method), Err(ConfigError::Format));

        // targetrule path 空。
        let bad_path = rs_host("rs", "a.com", "*", "");
        assert_eq!(validate_ruleset(&bad_path), Err(ConfigError::Format));

        // binaryrule path 多星。
        let mut bad_bin = rs_host("rs", "a.com", "*", "*");
        bad_bin.binaryrules = vec![crate::model::BinaryRule {
            path: "/a/*/b/*".to_string(),
            action: RuleAction::Deny,
        }];
        assert_eq!(validate_ruleset(&bad_bin), Err(ConfigError::Format));
    }

    #[test]
    fn explicit_upstream_ca_is_trusted() {
        let _serial = crate::logging::testing::serial_guard();
        let dir = crate::test_support::TempDir::new().unwrap();
        let path = dir.path().join("root.pem");
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        std::fs::write(&path, cert.pem()).unwrap();
        let previous = std::env::var_os("HYPERSHELL_UPSTREAM_CA");
        std::env::set_var("HYPERSHELL_UPSTREAM_CA", &path);
        let result = load_upstream_roots();
        match previous {
            Some(value) => std::env::set_var("HYPERSHELL_UPSTREAM_CA", value),
            None => std::env::remove_var("HYPERSHELL_UPSTREAM_CA"),
        }
        let mut expected = rustls::RootCertStore::empty();
        expected.add(cert.der().clone()).unwrap();
        assert!(result.unwrap().roots.contains(&expected.roots[0]));
    }

    #[test]
    fn invalid_explicit_upstream_ca_is_rejected() {
        let _serial = crate::logging::testing::serial_guard();
        let path = std::env::temp_dir().join(format!(
            "hypershell-invalid-upstream-ca-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"not a certificate\n").unwrap();
        let previous = std::env::var_os("HYPERSHELL_UPSTREAM_CA");
        std::env::set_var("HYPERSHELL_UPSTREAM_CA", &path);
        let result = load_upstream_roots();
        match previous {
            Some(value) => std::env::set_var("HYPERSHELL_UPSTREAM_CA", value),
            None => std::env::remove_var("HYPERSHELL_UPSTREAM_CA"),
        }
        let _ = std::fs::remove_file(&path);
        assert!(result.is_err());
    }
}
