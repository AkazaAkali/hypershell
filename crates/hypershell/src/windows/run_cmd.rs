//! Windows foreground execution through the shared runtime.

use crate::{audit::Audit, platform, profile};
use hypershell_core::execution::{ExecutionBackend, ExecutionError, JobSpec};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

pub(crate) struct InterruptibleWriter(Box<dyn Write>);

impl InterruptibleWriter {
    pub(crate) fn new(fd: i32) -> io::Result<Self> {
        match fd {
            1 => Ok(Self(Box::new(io::stdout()))),
            2 => Ok(Self(Box::new(io::stderr()))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid output stream",
            )),
        }
    }
}

impl Write for InterruptibleWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub(crate) struct SignalHandlers;
impl SignalHandlers {
    pub(crate) fn install() -> io::Result<Self> {
        Ok(Self)
    }
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(crate) fn interrupted_signal() -> i32 {
    0
}

pub fn run(
    selector: Option<&OsStr>,
    options: &profile::Options,
    cwd: Option<&Path>,
    stdin: bool,
    argv: Vec<OsString>,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    let snapshot = profile::prepare(selector, options, true, cwd)?;
    let mut job = JobSpec::new(Arc::new(snapshot), argv);
    job.timeout = options.timeout_ms.map(Duration::from_millis);
    job.max_output_bytes = options.max_output_bytes;
    if stdin {
        const LIMIT: usize = 1024 * 1024;
        let mut bytes = Vec::new();
        io::stdin()
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stdin exceeds 1 MiB",
            ));
        }
        job.stdin = Some(bytes);
    }
    let mut audit = Audit::new(audit_log)?;
    let (runtime, _, probe) = platform::runtime()?;
    let result = (|| {
        let prepared = match runtime.prepare(&job) {
            Ok(prepared) => prepared,
            Err(error) => {
                audit.policy("run", &job.snapshot, &probe, None, Some(&error.to_string()))?;
                eprintln!("hypershell: {error}");
                return Ok(ExitCode::from(error.exit_code() as u8));
            }
        };
        if let Err(error) = audit.policy(
            "run",
            &job.snapshot,
            &probe,
            Some((
                prepared.enforcement_report(),
                prepared.policy_hash(),
                prepared.id(),
            )),
            None,
        ) {
            prepared.discard().map_err(io::Error::other)?;
            return Err(error);
        }
        let handle = runtime.execute(prepared).map_err(io::Error::other)?;
        let result = loop {
            match runtime.wait(&handle, Duration::from_millis(50)) {
                Err(ExecutionError::WaitTimeout) => continue,
                outcome => break outcome.map_err(io::Error::other)?,
            }
        };
        audit.exited(&job.snapshot, &result)?;
        io::stdout().write_all(&result.stdout)?;
        io::stderr().write_all(&result.stderr)?;
        Ok(ExitCode::from(result.exit_code as u8))
    })();
    runtime.shutdown().map_err(io::Error::other)?;
    result
}
