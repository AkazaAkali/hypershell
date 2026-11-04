//! Python job and pool wire data; execution is Linux-only.
#[cfg(target_os = "linux")]
use crate::enforcement::LaunchError;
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

#[cfg(target_os = "linux")]
impl PythonJob {
    pub(super) fn validate(&self) -> Result<(), LaunchError> {
        let valid = match self {
            Self::Code { code } => !code.contains('\0'),
            Self::Path { path } => {
                path.is_absolute() && path.to_str().is_some_and(|path| !path.contains('\0'))
            }
            Self::Call { function, .. } => {
                function.split_once(':').is_some_and(|(module, name)| {
                    [module, name].iter().all(|name| {
                        name.split('.').all(|part| {
                            !part.is_empty()
                                && part.bytes().enumerate().all(|(i, c)| {
                                    c == b'_'
                                        || c.is_ascii_alphabetic()
                                        || i > 0 && c.is_ascii_digit()
                                })
                        })
                    })
                })
            }
        };
        if valid {
            Ok(())
        } else {
            Err(LaunchError::InvalidPlan(
                "invalid Python code/path/module:function".into(),
            ))
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PoolInfo {
    pub profile: String,
    pub workers: usize,
    pub template_pid: u32,
    pub spare_pids: Vec<u32>,
}
