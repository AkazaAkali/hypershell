//! Private framed stdio transport owned by the calling process.

#[cfg(target_os = "linux")]
mod credential;

use std::{
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    process::ExitCode,
    time::Duration,
};

use hypershell_core::{backend::BackendProbe, control::Controller};

use crate::{
    profile,
    run_cmd::{self, InterruptibleWriter, SignalHandlers},
};

const TICK: Duration = Duration::from_millis(50);
/// Nonblocking reads without changing a caller's shared open file description.
struct Input {
    fd: RawFd,
    _owned: Option<OwnedFd>,
    socket: bool,
}

impl Input {
    fn new(fd: RawFd) -> io::Result<Self> {
        let original = run_cmd::fd_stat(fd)?;
        let kind = original.st_mode & libc::S_IFMT;
        let mut result = Self {
            fd,
            _owned: None,
            socket: kind == libc::S_IFSOCK,
        };
        if matches!(kind, libc::S_IFIFO | libc::S_IFCHR) {
            // Observe the capability before reopening; never upgrade a write-only fd.
            // SAFETY: F_GETFL is read-only.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if flags & libc::O_ACCMODE == libc::O_WRONLY
                || crate::platform::is_path_descriptor(flags)
            {
                return Err(io::Error::from_raw_os_error(libc::EBADF));
            }
            let Some(path) = crate::platform::stdio_reopen_path(fd) else {
                return Ok(result);
            };
            // SAFETY: path is terminated; open creates an independent OFD.
            let opened = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
                )
            };
            if opened < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: open returned a fresh owned descriptor.
            let mut owned = unsafe { OwnedFd::from_raw_fd(opened) };
            if owned.as_raw_fd() < 3 {
                // Preserve closed stdio holes and never accidentally expose our read fd.
                // SAFETY: source descriptor is live; duplication returns fresh ownership.
                let copy = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                if copy < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: fcntl succeeded and assignment closes the temporary hole.
                owned = unsafe { OwnedFd::from_raw_fd(copy) };
            }
            let actual = run_cmd::fd_stat(owned.as_raw_fd())?;
            if (original.st_dev, original.st_ino, kind, original.st_rdev)
                != (
                    actual.st_dev,
                    actual.st_ino,
                    actual.st_mode & libc::S_IFMT,
                    actual.st_rdev,
                )
            {
                return Err(io::Error::other("stdin identity changed while reopening"));
            }
            result.fd = owned.as_raw_fd();
            result._owned = Some(owned);
        } else if !matches!(kind, libc::S_IFSOCK | libc::S_IFREG) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported control input descriptor",
            ));
        }
        Ok(result)
    }
}

impl Read for Input {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            run_cmd::check_cancelled()?;
            // SAFETY: fd stays live, and bytes is writable for its full length.
            let count = unsafe {
                if self.socket {
                    libc::recv(
                        self.fd,
                        bytes.as_mut_ptr().cast(),
                        bytes.len(),
                        libc::MSG_DONTWAIT,
                    )
                } else {
                    libc::read(self.fd, bytes.as_mut_ptr().cast(), bytes.len())
                }
            };
            if count >= 0 {
                return Ok(count as usize);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    let mut descriptor = libc::pollfd {
                        fd: self.fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: descriptor is a single valid pollfd.
                    let ready = unsafe { libc::poll(&mut descriptor, 1, TICK.as_millis() as i32) };
                    if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if descriptor.revents & libc::POLLNVAL != 0 {
                        return Err(io::Error::from_raw_os_error(libc::EBADF));
                    }
                }
                _ => return Err(error),
            }
        }
    }
}

fn connection(
    input: &mut impl Read,
    output: &mut impl Write,
    control: &Controller,
    report: &BackendProbe,
    credential_requested: bool,
) -> io::Result<u8> {
    crate::connection::serve(
        input,
        output,
        control,
        crate::connection::hello(report),
        credential_requested,
    )
}

fn run_inner(options: &profile::Options, endpoint: Option<&std::path::Path>) -> io::Result<u8> {
    let (compiler, context) = profile::setup(options).map_err(|error| match error {
        profile::Error::Io(error) => error,
        profile::Error::Rejected(error) => io::Error::new(io::ErrorKind::InvalidInput, error),
    })?;
    let (runtime, _, report) = crate::platform::runtime()?;
    let control = Controller::new(runtime, compiler, context).map_err(io::Error::other)?;
    #[cfg(target_os = "linux")]
    let control = match endpoint {
        Some(path) => credential::configure(control, path.to_owned()),
        None => control,
    };
    let result = (|| {
        let mut input = Input::new(libc::STDIN_FILENO)?;
        let mut output = InterruptibleWriter::new(libc::STDOUT_FILENO)?;
        connection(
            &mut input,
            &mut output,
            &control,
            &report,
            endpoint.is_some(),
        )
    })();
    // EOF, framing/output errors and signals all pass through owned-job cleanup.
    control.shutdown().map_err(io::Error::other)?;
    result
}

pub fn run(options: &profile::Options, endpoint: Option<&std::path::Path>) -> io::Result<ExitCode> {
    let mut signals = SignalHandlers::install()?;
    let result = run_inner(options, endpoint);
    let status = match result {
        Ok(_) if run_cmd::interrupted_signal() != 0 => (128 + run_cmd::interrupted_signal()) as u8,
        Ok(code) => code,
        Err(error) if run_cmd::is_cancelled(&error) => (128 + run_cmd::interrupted_signal())
            .try_into()
            .unwrap_or(125),
        Err(error) => {
            if let Ok(mut output) = InterruptibleWriter::new(libc::STDERR_FILENO) {
                let _ = writeln!(output, "hypershell: serve: {error}");
            }
            if error.kind() == io::ErrorKind::InvalidInput {
                126
            } else {
                125
            }
        }
    };
    if signals.restore().is_err() {
        return Ok(ExitCode::from(125));
    }
    Ok(ExitCode::from(status))
}
