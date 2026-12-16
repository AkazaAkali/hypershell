//! Parent-only bounded binary output collection. Never waits for pipe EOF.
use super::{
    input::stdin_file, internal_fd, launcher::pipe, resource_budget::ResourceBudget,
    terminal::TerminalLease, TerminalIo,
};
use hypershell_core::backend::{CapturedStream, OutputStream, TaskControl};
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, OwnedFd, RawFd},
    sync::Arc,
};

pub(crate) struct OutputCapture {
    input: Option<OwnedFd>,
    out_read: Option<OwnedFd>,
    err_read: Option<OwnedFd>,
    out_write: Option<OwnedFd>,
    err_write: Option<OwnedFd>,
    terminal: Option<TerminalIo>,
    task: Option<Arc<TaskControl>>,
    limit: u64,
    stdout_limit: u64,
    stderr_limit: u64,
    pub stdout: CapturedStream,
    pub stderr: CapturedStream,
    pub exceeded: bool,
}

impl OutputCapture {
    pub(super) fn new(
        enabled: bool,
        limit: u64,
        budget: Option<ResourceBudget>,
        terminal: Option<&mut TerminalLease>,
        stdin: Option<&[u8]>,
        task: Option<Arc<TaskControl>>,
    ) -> io::Result<Self> {
        let mut capture = Self {
            input: None,
            out_read: None,
            err_read: None,
            out_write: None,
            err_write: None,
            terminal: None,
            task,
            limit,
            stdout_limit: budget
                .and_then(|budget| budget.stdout_max)
                .map_or(limit, |max| max.min(limit)),
            stderr_limit: budget
                .and_then(|budget| budget.stderr_max)
                .map_or(limit, |max| max.min(limit)),
            stdout: CapturedStream::default(),
            stderr: CapturedStream::default(),
            exceeded: false,
        };
        if let Some(lease) = terminal {
            capture.input = Some(
                lease
                    .slave
                    .take()
                    .ok_or_else(|| io::Error::other("PTY slave already consumed"))?,
            );
            capture.terminal = Some(lease.terminal.clone());
        } else if enabled {
            let (out_read, out_write) = pipe()?;
            let (err_read, err_write) = pipe()?;
            for fd in [&out_read, &err_read] {
                super::capture::nonblocking(fd.as_raw_fd())?;
            }
            capture.input = Some(match stdin {
                Some(data) => stdin_file(data)?,
                None => internal_fd(File::open("/dev/null")?.into())?,
            });
            capture.out_read = Some(out_read);
            capture.err_read = Some(err_read);
            capture.out_write = Some(out_write);
            capture.err_write = Some(err_write);
        }
        Ok(capture)
    }

    pub fn child_fds(&self) -> Option<[RawFd; 3]> {
        if self.terminal.is_some() {
            return self.input.as_ref().map(|slave| [slave.as_raw_fd(); 3]);
        }
        Some([
            self.input.as_ref()?.as_raw_fd(),
            self.out_write.as_ref()?.as_raw_fd(),
            self.err_write.as_ref()?.as_raw_fd(),
        ])
    }
    pub fn parent_fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        self.out_read
            .iter()
            .chain(self.err_read.iter())
            .map(AsRawFd::as_raw_fd)
            .chain(self.terminal.iter().map(TerminalIo::master_fd))
    }
    pub fn after_spawn(&mut self) {
        self.input.take();
        self.out_write.take();
        self.err_write.take();
    }
    /// Bound each turn so a permanently readable writer cannot starve timeout
    /// and cancellation checks. Retention obeys both stream and combined limits.
    pub fn pump(&mut self) -> io::Result<usize> {
        if let Some(terminal) = &self.terminal {
            let mut consumed = 0;
            for _ in 0..16 {
                let mut bytes = [0_u8; 8192];
                let count = unsafe {
                    libc::read(terminal.master_fd(), bytes.as_mut_ptr().cast(), bytes.len())
                };
                if count < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    // Linux returns EIO after the last slave has closed.
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::EIO)
                    {
                        break;
                    }
                    return Err(error);
                }
                if count == 0 {
                    break;
                }
                let count = count as usize;
                consumed += count;
                let remaining = self.remaining(self.stdout.len(), self.stdout_limit);
                let keep = count.min(remaining);
                self.stdout
                    .append(None, OutputStream::Stdout, &bytes[..keep]);
                terminal.retain_output(&bytes[..keep]);
                if count > remaining {
                    self.exceeded = true;
                    break;
                }
            }
            return Ok(consumed);
        }
        let task = self.task.as_deref();
        let mut consumed = 0;
        if let Some(fd) = &self.out_read {
            let remaining = self.remaining(self.stdout.len(), self.stdout_limit);
            consumed +=
                super::capture::drain(fd.as_raw_fd(), remaining, &mut self.exceeded, |bytes| {
                    self.stdout.append(task, OutputStream::Stdout, bytes)
                })?;
        }
        if !self.exceeded {
            if let Some(fd) = &self.err_read {
                let remaining = self.remaining(self.stderr.len(), self.stderr_limit);
                consumed += super::capture::drain(
                    fd.as_raw_fd(),
                    remaining,
                    &mut self.exceeded,
                    |bytes| self.stderr.append(task, OutputStream::Stderr, bytes),
                )?;
            }
        }
        Ok(consumed)
    }

    fn remaining(&self, stream_len: usize, stream_limit: u64) -> usize {
        let captured = (self.stdout.len() as u64).saturating_add(self.stderr.len() as u64);
        let bytes = self
            .limit
            .saturating_sub(captured)
            .min(stream_limit.saturating_sub(stream_len as u64));
        usize::try_from(bytes).unwrap_or(usize::MAX)
    }

    pub fn finish(&mut self) -> io::Result<()> {
        while !self.exceeded && self.pump()? > 0 {}
        if let Some(terminal) = &self.terminal {
            terminal.finish();
        }
        Ok(())
    }
}

impl Drop for OutputCapture {
    fn drop(&mut self) {
        if let Some(terminal) = &self.terminal {
            terminal.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_stream_budget_keeps_independent_and_combined_limits() {
        let resources = hypershell_policy::v1::Resources {
            wall_time: 0,
            stdout_max: 0,
            stderr_max: 3,
            ..Default::default()
        };
        let budget = ResourceBudget::new(&resources).unwrap();
        let mut capture = OutputCapture::new(true, 8, Some(budget), None, None, None).unwrap();
        let fds = capture.child_fds().unwrap();
        assert_eq!(
            unsafe { libc::write(fds[1], b"hello!".as_ptr().cast(), 6) },
            6
        );
        capture.pump().unwrap();
        assert_eq!(capture.stdout.len(), 6);
        assert!(!capture.exceeded);
        assert_eq!(
            unsafe { libc::write(fds[2], b"four".as_ptr().cast(), 4) },
            4
        );
        capture.pump().unwrap();
        assert!(capture.exceeded);
        assert_eq!(capture.stdout.len() + capture.stderr.len(), 8);
        assert_eq!(capture.stdout.take_local(), b"hello!");
        assert_eq!(capture.stderr.take_local(), b"fo");
    }

    #[test]
    fn terminal_mirror_obeys_lifetime_budget_even_after_drain() {
        let terminal = TerminalIo::new(24, 80).unwrap();
        let mut lease = terminal.claim().unwrap();
        let mut capture = OutputCapture::new(true, 8, None, Some(&mut lease), None, None).unwrap();
        let slave = capture.child_fds().unwrap()[1];
        assert_eq!(capture.child_fds().unwrap(), [slave; 3]);
        assert_eq!(
            unsafe { libc::write(slave, b"abcdef".as_ptr().cast(), 6) },
            6
        );
        capture.pump().unwrap();
        assert_eq!(terminal.read_output(16), b"abcdef");
        assert_eq!(unsafe { libc::write(slave, b"ghi".as_ptr().cast(), 3) }, 3);
        capture.pump().unwrap();
        assert!(capture.exceeded);
        assert_eq!(capture.stdout.take_local(), b"abcdefgh");
        assert_eq!(terminal.read_output(16), b"gh");
        assert!(capture.stderr.is_empty());
        capture.after_spawn();
        capture.finish().unwrap();
        assert!(terminal.is_finished());
    }

    #[test]
    fn last_slave_close_is_terminal_eof_instead_of_launch_failure() {
        let terminal = TerminalIo::new(24, 80).unwrap();
        let mut lease = terminal.claim().unwrap();
        let mut capture =
            OutputCapture::new(true, 128, None, Some(&mut lease), None, None).unwrap();
        capture.after_spawn();
        capture.finish().unwrap();
        assert!(terminal.is_finished());
        assert!(capture.stdout.is_empty());
    }

    #[test]
    fn stdin_bytes_are_materialized_for_child_fd_zero() {
        let capture = OutputCapture::new(true, 16, None, None, Some(b"hello"), None).unwrap();
        let fd0 = capture.child_fds().unwrap()[0];
        let mut buf = [0_u8; 8];
        let count = unsafe { libc::read(fd0, buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(count, 5);
        assert_eq!(&buf[..5], b"hello");
    }
}
