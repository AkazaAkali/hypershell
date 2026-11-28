//! Parent-owned, single-job PTY transport. Only the launcher reads its master.
use super::internal_fd;
use std::{
    collections::VecDeque,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

#[derive(Debug)]
struct Shared {
    master: OwnedFd,
    state: Mutex<State>,
    finished: AtomicBool,
}

#[derive(Debug)]
struct State {
    slave: Option<OwnedFd>,
    claimed: bool,
    output: VecDeque<u8>,
}

/// One exclusively allocated terminal. Clones refer to the same single-use job
/// capability, and do not allow another job to claim its descriptors.
#[derive(Debug, Clone)]
pub struct TerminalIo(Arc<Shared>);

impl TerminalIo {
    pub fn new(rows: u16, cols: u16) -> io::Result<Self> {
        // O_NOCTTY prevents changing the embedding parent's controlling tty.
        let master = unsafe {
            libc::open(
                c"/dev/ptmx".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if master < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = internal_fd(unsafe { OwnedFd::from_raw_fd(master) })?;
        let unlock = 0_i32;
        if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &unlock) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // TIOCGPTPEER opens the pinned peer without a pathname lookup race.
        let slave = unsafe {
            libc::ioctl(
                master.as_raw_fd(),
                0x5441 as _,
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if slave < 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = internal_fd(unsafe { OwnedFd::from_raw_fd(slave) })?;
        let terminal = Self(Arc::new(Shared {
            master,
            state: Mutex::new(State {
                slave: Some(slave),
                claimed: false,
                output: VecDeque::new(),
            }),
            finished: AtomicBool::new(false),
        }));
        terminal.resize(rows, cols)?;
        Ok(terminal)
    }

    /// Nonblocking input. A short write or WouldBlock requires caller retry.
    pub fn write_input(&self, bytes: &[u8]) -> io::Result<usize> {
        if self.is_finished() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "terminal job finished",
            ));
        }
        let count = unsafe { libc::write(self.master_fd(), bytes.as_ptr().cast(), bytes.len()) };
        if count < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(count as usize)
        }
    }

    /// Drain bytes already retained by the runtime's cumulative output budget.
    /// stderr shares the PTY and is merged into both this stream and stdout.
    pub fn read_output(&self, max: usize) -> Vec<u8> {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let count = max.min(state.output.len());
        state.output.drain(..count).collect()
    }

    pub fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
        if rows == 0 || cols == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "terminal dimensions must be positive",
            ));
        }
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { libc::ioctl(self.master_fd(), libc::TIOCSWINSZ, &size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn is_finished(&self) -> bool {
        self.0.finished.load(Ordering::Acquire)
    }

    pub(super) fn master_fd(&self) -> RawFd {
        self.0.master.as_raw_fd()
    }
    pub(super) fn foreground_group(&self) -> io::Result<Option<i32>> {
        let mut group = 0_i32;
        if unsafe { libc::ioctl(self.master_fd(), libc::TIOCGPGRP, &mut group) } < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::ENOTTY | libc::EIO)) {
                return Ok(None);
            }
            return Err(error);
        }
        Ok((group > 1).then_some(group))
    }
    pub(super) fn retain_output(&self, bytes: &[u8]) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .output
            .extend(bytes);
    }
    pub(super) fn finish(&self) {
        self.0.finished.store(true, Ordering::Release);
    }
    pub(super) fn claim(&self) -> io::Result<TerminalLease> {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if state.claimed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "terminal is single-use and already claimed",
            ));
        }
        state.claimed = true;
        Ok(TerminalLease {
            terminal: self.clone(),
            slave: state.slave.take(),
        })
    }
}

impl hypershell_core::backend::JobTerminal for TerminalIo {
    fn write_input(&self, bytes: &[u8]) -> io::Result<usize> {
        TerminalIo::write_input(self, bytes)
    }
    fn take_output(&self) -> Vec<u8> {
        // Bounded by the runtime's cumulative output budget in the pump.
        self.read_output(64 * 1024)
    }
    fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
        TerminalIo::resize(self, rows, cols)
    }
}

#[derive(Debug)]
pub(super) struct TerminalLease {
    pub terminal: TerminalIo,
    pub slave: Option<OwnedFd>,
}

impl Drop for TerminalLease {
    fn drop(&mut self) {
        self.terminal.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_claim_closes_slave_and_marks_finished_on_discard() {
        let terminal = TerminalIo::new(24, 80).unwrap();
        assert!(terminal.master_fd() >= 3);
        let flags = unsafe { libc::fcntl(terminal.master_fd(), libc::F_GETFL) };
        assert_ne!(flags & libc::O_NONBLOCK, 0);
        let claim = terminal.claim().unwrap();
        assert!(claim.slave.as_ref().unwrap().as_raw_fd() >= 3);
        assert!(terminal.claim().is_err());
        drop(claim);
        assert!(terminal.is_finished());
        assert_eq!(
            terminal.write_input(b"x").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn dimensions_and_retained_stream() {
        assert!(TerminalIo::new(0, 80).is_err());
        let terminal = TerminalIo::new(24, 80).unwrap();
        terminal.resize(40, 120).unwrap();
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::ioctl(terminal.master_fd(), libc::TIOCGWINSZ, &mut size) },
            0
        );
        assert_eq!((size.ws_row, size.ws_col), (40, 120));
        terminal.retain_output(b"a\0bc");
        assert_eq!(terminal.read_output(2), b"a\0");
        assert_eq!(terminal.read_output(8), b"bc");
    }
}
