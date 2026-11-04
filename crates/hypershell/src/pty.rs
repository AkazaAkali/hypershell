//! The outer terminal is only a relay. Payloads own a separate session/PTY.

use std::{
    ffi::CString,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use hypershell_core::enforcement::TerminalIo;

use crate::run_cmd::{fd_stat, InterruptibleWriter};

const CHUNK: usize = 16 * 1024;

pub(crate) struct Relay {
    pub(crate) terminal: TerminalIo,
    input: OwnedFd,
    original: libc::termios,
    active: bool,
    input_closed: bool,
    input_bytes: Vec<u8>,
    input_offset: usize,
    output_bytes: Vec<u8>,
    output_offset: usize,
}

impl Relay {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: isatty observes the inherited descriptors.
        if unsafe { libc::isatty(0) != 1 || libc::isatty(1) != 1 } {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interactive profile requires terminal stdin and stdout",
            ));
        }
        // Reopening procfd must preserve the caller's read capability. TTY
        // metadata and tcgetattr also succeed on a write-only descriptor.
        // SAFETY: F_GETFL observes flags without modifying the shared OFD.
        let flags = unsafe { libc::fcntl(0, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_ACCMODE == libc::O_WRONLY || flags & libc::O_PATH != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        let mut original = std::mem::MaybeUninit::uninit();
        // SAFETY: original is writable termios storage.
        if unsafe { libc::tcgetattr(0, original.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: tcgetattr initialized the object.
        let original = unsafe { original.assume_init() };
        let expected = fd_stat(0)?;
        let path = CString::new("/proc/self/fd/0").expect("constant has no NUL");
        // A separate open description avoids changing the shell's O_NONBLOCK.
        // SAFETY: path is a valid C string; no creation mode is needed.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: open returned a descriptor solely owned by this relay.
        let input = unsafe { OwnedFd::from_raw_fd(fd) };
        let actual = fd_stat(input.as_raw_fd())?;
        if (expected.st_dev, expected.st_ino, expected.st_rdev)
            != (actual.st_dev, actual.st_ino, actual.st_rdev)
        {
            return Err(io::Error::other(
                "terminal identity changed while reopening input",
            ));
        }
        let (rows, columns) = size()?;
        Ok(Self {
            terminal: TerminalIo::new(rows, columns)?,
            input,
            original,
            active: false,
            input_closed: false,
            input_bytes: Vec::new(),
            input_offset: 0,
            output_bytes: Vec::new(),
            output_offset: 0,
        })
    }

    pub(crate) fn activate(&mut self) -> io::Result<()> {
        let mut raw = self.original;
        // SAFETY: raw is initialized; stdin is the validated outer terminal.
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } < 0 {
            return Err(io::Error::last_os_error());
        }
        self.active = true;
        Ok(())
    }

    pub(crate) fn resize(&self) -> io::Result<()> {
        let (rows, columns) = size()?;
        self.terminal.resize(rows, columns)
    }

    /// One bounded, nonblocking turn in each direction. Terminal output is
    /// mirrored by Runtime only within the job's cumulative output budget.
    pub(crate) fn pump(
        &mut self,
        output: &mut InterruptibleWriter,
        finished: bool,
    ) -> io::Result<bool> {
        if !finished && !self.input_closed {
            if self.input_offset == self.input_bytes.len() {
                self.input_bytes.resize(CHUNK, 0);
                // SAFETY: input is live and the vector is writable storage.
                let count = unsafe {
                    libc::read(
                        self.input.as_raw_fd(),
                        self.input_bytes.as_mut_ptr().cast(),
                        CHUNK,
                    )
                };
                self.input_offset = 0;
                if count > 0 {
                    self.input_bytes.truncate(count as usize);
                } else {
                    self.input_bytes.clear();
                    if count == 0 {
                        self.input_closed = true;
                    } else {
                        let error = io::Error::last_os_error();
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) {
                            return Err(error);
                        }
                    }
                }
            }
            if self.input_offset < self.input_bytes.len() {
                match self
                    .terminal
                    .write_input(&self.input_bytes[self.input_offset..])
                {
                    Ok(count) => self.input_offset += count,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    // The slave can close just before Runtime publishes the result.
                    Err(error) if matches!(error.raw_os_error(), Some(libc::EIO | libc::EPIPE)) => {
                    }
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if self.output_offset == self.output_bytes.len() {
            self.output_bytes = self.terminal.read_output(CHUNK);
            self.output_offset = 0;
        }
        if self.output_offset < self.output_bytes.len() {
            match output.try_write(&self.output_bytes[self.output_offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "terminal output closed",
                    ))
                }
                Ok(count) => self.output_offset += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(self.input_closed)
    }

    pub(crate) fn drained(&self) -> bool {
        self.output_bytes.is_empty()
    }

    pub(crate) fn output_pending(&self) -> bool {
        self.output_offset < self.output_bytes.len()
    }

    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if self.active {
            // SAFETY: original was saved before raw mode and stdin is still live.
            if unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.original) } < 0 {
                return Err(io::Error::last_os_error());
            }
            self.active = false;
        }
        Ok(())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn size() -> io::Result<(u16, u16)> {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::uninit();
    // SAFETY: ioctl writes exactly one winsize to valid storage.
    if unsafe { libc::ioctl(0, libc::TIOCGWINSZ, size.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful ioctl initialized all fields.
    let size = unsafe { size.assume_init() };
    Ok((size.ws_row.max(1), size.ws_col.max(1)))
}
