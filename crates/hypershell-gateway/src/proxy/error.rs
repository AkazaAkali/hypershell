//! 公共错误类型（按接口细分，`#[non_exhaustive]` 保持演进兼容）。

use thiserror::Error;

/// 过滤策略注入错误。
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// filter_config 结构非法（含三维通配模式不合法——空值/多星），保持
    /// 旧策略（fail-closed）。
    #[error("config_format_error")]
    Format,
    /// 无生效配置（remove 幂等语义，调用方可忽略）。
    #[error("config_not_found")]
    NotFound,
}

/// 端口绑定错误。
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindError {
    /// 监听端口已被占用。
    #[error("port_in_use")]
    PortInUse,
    /// 端口号不合法。
    #[error("invalid_port")]
    InvalidPort,
}

/// CA 注入错误。
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CaError {
    /// CA 格式非法（非合法 PEM/X.509/PKCS#8），fail-closed。
    #[error("ca_invalid")]
    Invalid,
}
