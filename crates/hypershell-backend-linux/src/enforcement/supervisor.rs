//! A per-task subreaper for inherited PID jobs that may leave their group.
//! Only the exec branch returns. The supervisor has no threads, inherited
//! signal handlers or competing waiters. Never enumerate the Runtime's children.
use super::pid_namespace::{clone_child, exit_like, set_parent_death_signal};
use std::os::fd::RawFd;

fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

pub(super) unsafe fn enter(channel: RawFd, parent: i32) -> Result<(), i32> {
    unsafe {
        let supervisor = libc::getpid();
        if libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0
            || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGCHLD, 0, 0, 0) < 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) < 0
        {
            return Err(errno());
        }
        if libc::getppid() != parent {
            return Err(libc::ESRCH);
        }
        let children = libc::open(
            c"/proc/thread-self/children".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        );
        if children < 0 {
            return Err(errno());
        }
        let payload = clone_child()?;
        if payload == 0 {
            libc::close(children);
            set_parent_death_signal()?;
            if libc::getppid() != supervisor {
                return Err(libc::ESRCH);
            }
            libc::close(channel);
            return Ok(());
        }
        // Keep only the launcher socket and our own /proc children file.
        // The payload alone holds the Ready/Go, output and error descriptors.
        if libc::dup2(channel, 0) < 0
            || libc::dup2(children, 1) < 0
            || libc::syscall(libc::SYS_close_range, 2u32, u32::MAX, 0) < 0
        {
            libc::_exit(125);
        }
        let mask = (1u64 << (libc::SIGCHLD - 1))
            | (1u64 << (libc::SIGTERM - 1))
            | (1u64 << (libc::SIGINT - 1))
            | (1u64 << (libc::SIGWINCH - 1));
        let signals = libc::syscall(
            libc::SYS_signalfd4,
            -1,
            &mask,
            size_of::<u64>(),
            libc::SFD_CLOEXEC,
        ) as i32;
        if signals < 0 {
            libc::_exit(125);
        }
        let pid = payload.to_ne_bytes();
        if libc::send(0, pid.as_ptr().cast(), pid.len(), libc::MSG_NOSIGNAL) != pid.len() as isize {
            libc::_exit(125);
        }
        let status = supervise(payload, parent, signals);
        let error = drain_children()
            .and(status)
            .err()
            .unwrap_or(0)
            .to_ne_bytes();
        let _ = libc::send(0, error.as_ptr().cast(), error.len(), libc::MSG_NOSIGNAL);
        exit_like(status.unwrap_or(libc::SIGKILL));
    }
}

unsafe fn supervise(payload: i32, parent: i32, signals: RawFd) -> Result<i32, i32> {
    unsafe {
        let mut watch = [0, signals].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        loop {
            let mut status = 0;
            let pid = libc::waitpid(-1, &mut status, libc::WNOHANG | libc::__WALL);
            if pid == payload {
                return Ok(status);
            }
            if pid > 0 || (pid < 0 && errno() == libc::EINTR) {
                continue;
            }
            if pid < 0 {
                return Err(errno());
            }
            if libc::getppid() != parent {
                return Ok(libc::SIGKILL);
            }
            if libc::poll(watch.as_mut_ptr(), 2, -1) < 0 {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(errno());
            }
            if watch[0].revents != 0 {
                return Ok(libc::SIGKILL);
            }
            let mut event: libc::signalfd_siginfo = std::mem::zeroed();
            if libc::read(
                signals,
                (&mut event as *mut libc::signalfd_siginfo).cast(),
                size_of::<libc::signalfd_siginfo>(),
            ) < 0
            {
                if errno() == libc::EINTR {
                    continue;
                }
                return Err(errno());
            }
            let signal = event.ssi_signo as i32;
            // The launcher has already signaled our group. A detached root
            // still belongs to us until the sole waiter above consumes it.
            if matches!(signal, libc::SIGTERM | libc::SIGINT | libc::SIGWINCH)
                && libc::getpgid(payload) != libc::getpid()
            {
                libc::kill(payload, signal);
            }
        }
    }
}

unsafe fn monotonic_ms() -> Result<i64, i32> {
    unsafe {
        let mut now = std::mem::zeroed();
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) < 0 {
            return Err(errno());
        }
        Ok(now.tv_sec as i64 * 1000 + now.tv_nsec as i64 / 1_000_000)
    }
}

// Re-scan after each adoption. A finite buffer is sufficient: every pass
// consumes a prefix of complete space-terminated PIDs. WNOWAIT proves direct
// ownership and pins even an exiting child until our next waitpid.
unsafe fn drain_children() -> Result<(), i32> {
    unsafe {
        let mut buffer = [0u8; 4096];
        let deadline = monotonic_ms()? + super::reaper::CLEANUP_TIMEOUT.as_millis() as i64;
        loop {
            if monotonic_ms()? >= deadline {
                return Err(libc::ETIMEDOUT);
            }
            let pid = libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG | libc::__WALL);
            if pid > 0 || (pid < 0 && errno() == libc::EINTR) {
                continue;
            }
            if pid < 0 {
                return if errno() == libc::ECHILD {
                    Ok(())
                } else {
                    Err(errno())
                };
            }
            if libc::lseek(1, 0, libc::SEEK_SET) < 0 {
                return Err(errno());
            }
            let count = libc::read(1, buffer.as_mut_ptr().cast(), buffer.len());
            if count < 0 {
                return Err(errno());
            }
            let mut child = 0i32;
            for &byte in buffer.iter().take(count as usize) {
                if byte.is_ascii_digit() {
                    child = child
                        .saturating_mul(10)
                        .saturating_add(i32::from(byte - b'0'));
                    continue;
                }
                if byte != b' ' || child <= 1 {
                    return Err(libc::EINVAL);
                }
                let mut info = std::mem::zeroed();
                if libc::waitid(
                    libc::P_PID,
                    child as u32,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT | libc::WNOHANG | libc::__WALL,
                ) < 0
                {
                    if !matches!(errno(), libc::EINTR | libc::ECHILD) {
                        return Err(errno());
                    }
                } else if info.si_pid() == 0 {
                    if libc::kill(child, libc::SIGKILL) < 0 && errno() != libc::ESRCH {
                        return Err(errno());
                    }
                }
                child = 0;
            }
            libc::poll(std::ptr::null_mut(), 0, 1);
        }
    }
}
