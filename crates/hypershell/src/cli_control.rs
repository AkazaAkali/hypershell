//! Shared CLI signal delivery and grace policy; platform transports stay native.
use hypershell_core::{
    backend::TaskSignal,
    execution::{ExecutionError, JobHandle},
};
use std::{io, time::Duration};

pub const SIGNAL_GRACE: Duration = Duration::from_secs(1);

pub fn forward_signal(handle: &JobHandle, signal: i32) -> io::Result<()> {
    let signal = match signal {
        libc::SIGINT => TaskSignal::Interrupt,
        libc::SIGTERM => TaskSignal::Terminate,
        libc::SIGWINCH => TaskSignal::WindowChanged,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported job signal",
            ))
        }
    };
    match handle.signal(signal) {
        Ok(()) => Ok(()),
        // Completion can be published between the wait and signal request.
        Err(ExecutionError::UnknownJob) if handle.result().is_some() => Ok(()),
        Err(error) => Err(io::Error::other(error)),
    }
}
