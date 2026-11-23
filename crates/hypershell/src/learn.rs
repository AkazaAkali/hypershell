//! Fixed isolated collector; learning creates a manual-review draft only.
use std::{
    ffi::OsString,
    io,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, ExitCode},
};

const SOURCE: &str = include_str!("../../../python/_learn/learn.py");

pub fn run(output: &Path, timeout: u32, argv: Vec<OsString>) -> io::Result<ExitCode> {
    // Replacing the CLI preserves its PID and signal delivery. The collector
    // owns tracer descendants, limits, cleanup, and draft publication.
    let error = match std::path::absolute(output) {
        Ok(output) => {
            let (_, baseline, _) = crate::profile::source(std::ffi::OsStr::new(
                hypershell_core::policy::DEFAULT_PROFILE,
            ))
            .map_err(|error| match error {
                crate::profile::Error::Io(error) => error,
                crate::profile::Error::Rejected(message) => {
                    io::Error::new(io::ErrorKind::InvalidData, message)
                }
            })?;
            Command::new("/usr/bin/python3")
                .args([
                    "-I",
                    "-S",
                    "-u",
                    "-c",
                    SOURCE,
                    "--baseline",
                    &baseline,
                    "--output",
                ])
                .arg(output)
                .args(["--timeout", &timeout.to_string(), "--"])
                .args(argv)
                .exec()
        }
        Err(error) => error,
    };
    eprintln!("hypershell learn: cannot start isolated collector: {error}");
    Ok(ExitCode::from(125))
}
