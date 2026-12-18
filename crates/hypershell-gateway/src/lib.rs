//! Hypershell 进程内 HTTP/HTTPS 网关。
//!
//! 网关负责代理监听、HTTP CONNECT、TLS MITM、动态证书、规则求值与审计。
//! 审计和运行日志统一通过 [`facade::register_log_sink`] 交付；未注册时审计
//! fail-closed。

pub mod adapter;
mod audit;
#[path = "proxy/block_response.rs"]
pub mod block_response;
mod ca_bundle;
#[path = "proxy/cert/mod.rs"]
pub mod cert;
#[path = "proxy/error.rs"]
pub mod error;
#[path = "proxy/facade/mod.rs"]
pub mod facade;
#[path = "proxy/filter/mod.rs"]
pub mod filter;
#[path = "proxy/forward/mod.rs"]
pub mod forward;
#[path = "proxy/lock_util.rs"]
pub(crate) mod lock_util;
#[path = "proxy/logging/mod.rs"]
pub mod logging;
pub mod managed_proxy;
#[path = "proxy/mitm/mod.rs"]
pub mod mitm;
#[cfg(unix)]
mod mitmdump;
#[path = "proxy/model.rs"]
pub mod model;
#[path = "proxy/registry/mod.rs"]
pub mod registry;
#[path = "proxy/server/mod.rs"]
pub mod server;
#[path = "proxy/sni.rs"]
mod sni;
#[cfg(test)]
mod test_support;

pub use audit::{AuditCapture, SCENARIO_GATEWAY};
pub use cert::{parse_ca, CertCache, CertIssuer, CertService, ParsedCa};
pub use error::{BindError, CaError, ConfigError};
pub use facade::ProxyInitError;
pub use facade::ProxyInitError as GatewayInitError;
pub use facade::{
    forwarding_addr, proxy_init, register_binary_resolver, register_log_sink, remove_container_ca,
    remove_container_policy, set_container_ca, set_container_config,
};
pub use logging::{LogEvent, LogKind, LogLevel, LogSink, LogSinkError};
pub use model::ProxyConfig as GatewayConfig;
pub use model::{
    Action, AuditEntryType, AuditLogEntry, BinaryRule, CaCert, ContainerEndpoint, Decision,
    FilterConfig, HostRule, HostType, Policy, Protocol, ProxyConfig, Reason, ResolverOutput,
    RuleAction, RuleSet, TargetRule, TlsMode,
};
pub use registry::{Registry, Resolver};

/// Initialize the process-wide gateway listener.
pub fn gateway_init(config: &GatewayConfig) -> Result<(), GatewayInitError> {
    facade::proxy_init(config)
}
