//! Parent-side bounded pipe reads shared by native backends.
use std::{io, os::fd::RawFd, time::Duration};

/// Persistent EOF removal prevents HUP spinning; the 2 ms cap bounds stop latency.
pub(super) struct Readiness(Vec<libc::pollfd>);

impl Readiness {
    pub fn new(fds: impl IntoIterator<Item = RawFd>) -> Self {
        Self(
            fds.into_iter()
                .map(|fd| libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect(),
        )
    }

    pub fn wait(&mut self, remaining: Option<Duration>) -> io::Result<()> {
        let cap = Duration::from_millis(2);
        let timeout = remaining.unwrap_or(cap).min(cap).as_millis() as i32;
        if unsafe { libc::poll(self.0.as_mut_ptr(), self.0.len() as _, timeout) } < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(error)
            };
        }
        for fd in &mut self.0 {
            if fd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(io::Error::other("output poll failed"));
            }
            // The owner still drains the real FD every turn and at finish.
            // Retire HUP even with POLLIN: some platforms report both at EOF.
            if fd.revents & libc::POLLHUP != 0 {
                fd.fd = -1;
            }
        }
        Ok(())
    }
}

pub(super) fn nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Bound each turn so readable pipes cannot starve cancellation or deadlines.
/// Retain only the budget, but observe one extra byte to distinguish exact fit.
pub(super) fn drain(
    fd: RawFd,
    remaining: usize,
    exceeded: &mut bool,
    mut publish: impl FnMut(&[u8]),
) -> io::Result<usize> {
    let mut consumed = 0;
    let mut remaining = remaining;
    for _ in 0..8 {
        let mut bytes = [0; 8192];
        let count = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
        if count < 0 {
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => break,
                _ => return Err(error),
            }
        }
        if count == 0 {
            break;
        }
        let count = count as usize;
        consumed += count;
        let keep = count.min(remaining);
        if keep > 0 {
            publish(&bytes[..keep]);
        }
        remaining -= keep;
        if count > keep {
            *exceeded = true;
            break;
        }
    }
    Ok(consumed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::File,
        io::{Read, Write},
        os::fd::{AsRawFd, FromRawFd},
        time::Instant,
    };

    #[test]
    fn drain_publishes_only_retained_bytes_including_the_tail() {
        let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let fd = reader.as_raw_fd();
        let mut published = Vec::new();
        let mut exceeded = false;
        writer.write_all(b"a\0\xff").unwrap();
        drain(fd, 5, &mut exceeded, |bytes| {
            published.extend_from_slice(bytes)
        })
        .unwrap();
        assert_eq!(published, b"a\0\xff");
        assert!(!exceeded);

        writer.write_all(b"tail").unwrap();
        drop(writer);
        drain(fd, 2, &mut exceeded, |bytes| {
            published.extend_from_slice(bytes)
        })
        .unwrap();
        assert!(exceeded);
        assert_eq!(published, b"a\0\xffta");
    }

    #[test]
    fn readiness_preserves_tail_and_bounds_idle_wait_after_hup() {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let mut reader = unsafe { File::from_raw_fd(fds[0]) };
        let mut writer = unsafe { File::from_raw_fd(fds[1]) };
        let mut readiness = Readiness::new([reader.as_raw_fd()]);
        writer.write_all(b"tail").unwrap();
        drop(writer);
        // Native tests can fork in parallel. A child that briefly inherited
        // the pipe delays HUP until it closes its copy of the writer.
        let deadline = Instant::now() + Duration::from_secs(3);
        while readiness.0[0].fd != -1 {
            assert!(Instant::now() < deadline, "pipe did not report HUP");
            readiness.wait(None).unwrap();
            if readiness.0[0].fd != -1 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"tail");
        readiness.wait(None).unwrap();
        assert_eq!(readiness.0[0].fd, -1);
        let start = Instant::now();
        readiness.wait(Some(Duration::from_secs(30))).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(1));
        assert!(start.elapsed() < Duration::from_secs(1));
        readiness.wait(Some(Duration::ZERO)).unwrap();
    }
}
