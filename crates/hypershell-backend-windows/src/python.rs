//! Prepare a one-use Python interpreter inside the ordinary MXC workload.

use crate::backend::local_path;
use hypershell_core::execution::{ExecutionError, PythonJob};
use std::{ffi::OsStr, fs, path::Path};

const BOOTSTRAP: &str = include_str!("python_bootstrap.py");

pub(crate) fn prepare(
    job: &PythonJob,
    workspace: &Path,
    stdin: Option<&[u8]>,
) -> Result<(Vec<String>, String, Vec<u8>), ExecutionError> {
    let configured = std::env::var_os("HYPERSHELL_WINDOWS_PYTHON").ok_or_else(|| {
        ExecutionError::Unsupported("Windows Executor requires an SDK Python interpreter".into())
    })?;
    let path = fs::canonicalize(configured)?;
    if !path.is_file()
        || !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(OsStr::new("exe")))
    {
        return Err(ExecutionError::Rejected(
            "Windows Executor requires a Python .exe".into(),
        ));
    }
    let executable = local_path("Python interpreter", &path, false)?;
    let library_root = local_path("Python installation", path.parent().unwrap(), false)?;
    if let PythonJob::Path { path } = job {
        local_path("Python script", path, false)?;
    }

    let packet = serde_json::to_vec(&serde_json::json!({"job": job, "workspace": workspace}))
        .map_err(std::io::Error::other)?;
    let length = u32::try_from(packet.len())
        .map_err(|_| ExecutionError::Rejected("Python request is too large".into()))?;
    let mut input = length.to_le_bytes().to_vec();
    input.extend_from_slice(&packet);
    input.extend_from_slice(stdin.unwrap_or_default());
    let mut argv = vec![executable];
    argv.extend(["-I", "-S", "-B", "-u", "-X", "utf8", "-c", BOOTSTRAP].map(str::to_owned));
    Ok((argv, library_root, input))
}
