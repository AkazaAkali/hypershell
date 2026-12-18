use crate::model::AuditLogEntry;

/// Hypershell 网关审计场景标识。
pub const SCENARIO_GATEWAY: &str = "hypershell";

/// 单个任务的代理审计捕获结果。
///
/// `entries` 为保留的审计条目；`errors` 记录后端审计文件读取/解析失败或
/// 队列容量溢出。`errors` 非空表示捕获不完整，调用方必须随任务结果上报。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditCapture {
    pub entries: Vec<AuditLogEntry>,
    pub errors: Vec<String>,
}
