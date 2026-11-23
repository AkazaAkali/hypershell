//! Python job and pool wire data.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PythonJob {
    Code {
        code: String,
    },
    Path {
        path: PathBuf,
    },
    Call {
        function: String,
        args: serde_json::Map<String, serde_json::Value>,
    },
}

#[derive(Debug, Serialize)]
pub struct PoolInfo {
    pub profile: String,
    pub workers: usize,
    pub template_pid: u32,
    pub spare_pids: Vec<u32>,
}
