//! 过滤引擎：规则求值、请求维度匹配与 `filter_config` 结构校验。

pub mod engine;
pub mod matcher;

pub use engine::evaluate;
