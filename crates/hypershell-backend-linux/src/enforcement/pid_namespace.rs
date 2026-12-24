//! A task PID namespace has a trusted init and an ordinary workload process.
//! The host-side child remains the existing process group/cgroup/reaping anchor.

use std::os::fd::RawFd;

/// Called after unsharing CLONE_NEWPID and dropping all namespace capabilities.
/// All signals are still blocked. Only the workload branch returns to setup.
pub(super) unsafe fn enter(terminal: bool, error_fd: RawFd) -> Result<(), i32> {
    unsafe {
        let mut pair = [-1; 2];
        if libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        ) < 0
        {
            return Err(errno());
        }
        let parent_socket = relocate(pair[0])?;
        let init_socket = relocate(pair[1])?;
        let init = clone_child()?;
        if init != 0 {
            // This host-visible child owns PID 1 throughout the job lifetime.
            // The control socket also closes the race between clone and
            // setting PR_SET_PDEATHSIG on the inaccessible outer parent.
            // Called before the stage-loop capability drop, so every branch
            // that does not need installation authority drops it here.
            if let Err(error) = crate::identity::install_capabilities(0) {
                report_error(error_fd, error);
                libc::_exit(125);
            }
            close_except(parent_socket)?;
            let (_, init_status) = match wait(init) {
                Ok(result) => result,
                Err(_) => libc::_exit(125),
            };
            let mut workload_status = 0;
            let count = libc::recv(
                parent_socket,
                (&mut workload_status as *mut libc::c_int).cast(),
                size_of::<libc::c_int>(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            );
            if count == size_of::<libc::c_int>() as isize {
                exit_like(workload_status);
            }
            exit_like(init_status);
        }

        libc::close(parent_socket);
        set_parent_death_signal()?;
        let mut watch = libc::pollfd {
            fd: init_socket,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let count = libc::poll(&mut watch, 1, 0);
            if count == 0 {
                break;
            }
            if count < 0 && errno() == libc::EINTR {
                continue;
            }
            return Err(if count < 0 { errno() } else { libc::EPIPE });
        }
        if libc::getpid() != 1 {
            return Err(libc::EINVAL);
        }

        let payload = clone_child()?;
        if payload == 0 {
            libc::close(init_socket);
            set_parent_death_signal()?;
            if libc::getppid() != 1 {
                return Err(libc::ESRCH);
            }
            if terminal {
                // The host-side session leader's process group has no PID
                // in this namespace. Give the workload a visible foreground
                // group after inheriting the controlling terminal.
                if libc::setpgid(0, 0) < 0 {
                    return Err(errno());
                }
                let group = libc::getpid();
                if libc::syscall(libc::SYS_ioctl, 0, libc::TIOCSPGRP, &group) < 0 {
                    return Err(errno());
                }
            }
            return Ok(());
        }

        // PID 1 never runs user code or holds inherited host handles while
        // reaping. The workload alone owns the exec status and ready/go pipes.
        // The workload branch keeps installation authority for the private
        // procfs mount and drops it in its own stage loop; PID 1 has no use
        // for any capability and drops everything here.
        if let Err(error) = crate::identity::install_capabilities(0) {
            report_error(error_fd, error);
            libc::kill(payload, libc::SIGKILL);
            libc::_exit(125);
        }
        if let Err(error) = close_except(init_socket) {
            let _ = libc::kill(payload, libc::SIGKILL);
            // The error pipe might have been closed from one of the ranges.
            // The actual payload cannot pass Go after the launcher observes
            // the failing wrapper, so report on the pipe whenever still live.
            report_error(error_fd, error);
            libc::_exit(125);
        }
        loop {
            let (pid, status) = match wait(-1) {
                Ok(result) => result,
                Err(_) => libc::_exit(125),
            };
            if pid == payload {
                let bytes = status.to_ne_bytes();
                let sent = libc::send(
                    init_socket,
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    libc::MSG_NOSIGNAL,
                );
                // On PID 1 exit the kernel kills and reaps any processes
                // still in this task's PID namespace, including new groups.
                libc::_exit(if sent == bytes.len() as isize { 0 } else { 125 });
            }
        }
    }
}

/// Called in a disposable probe child after unsharing CLONE_NEWPID.
pub(super) unsafe fn probe_first_process() -> Result<(), i32> {
    unsafe {
        let init = clone_child()?;
        if init == 0 {
            libc::_exit(if libc::getpid() == 1 { 0 } else { 1 });
        }
        let (_, status) = wait(init)?;
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            Ok(())
        } else {
            Err(libc::EINVAL)
        }
    }
}

pub(super) unsafe fn clone_child() -> Result<libc::pid_t, i32> {
    // x86-64 and AArch64 only. Remaining raw clone arguments are all zero;
    // no libc fork hooks run and the new process owns a copy of the stack.
    let pid = unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0) };
    if pid < 0 {
        Err(errno())
    } else {
        Ok(pid as libc::pid_t)
    }
}

pub(super) unsafe fn set_parent_death_signal() -> Result<(), i32> {
    if unsafe {
        libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL,
            0,
            0,
            0,
        )
    } < 0
    {
        return Err(errno());
    }
    Ok(())
}

unsafe fn relocate(fd: RawFd) -> Result<RawFd, i32> {
    if fd >= 3 {
        return Ok(fd);
    }
    unsafe {
        let internal = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
        let error = errno();
        libc::close(fd);
        if internal < 0 {
            Err(error)
        } else {
            Ok(internal)
        }
    }
}

unsafe fn close_except(fd: RawFd) -> Result<(), i32> {
    for (first, last) in [(0, fd as u32 - 1), (fd as u32 + 1, u32::MAX)] {
        if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) } < 0 {
            return Err(errno());
        }
    }
    Ok(())
}

unsafe fn wait(pid: libc::pid_t) -> Result<(libc::pid_t, i32), i32> {
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, 0) };
        if result > 0 {
            return Ok((result, status));
        }
        let error = errno();
        if error != libc::EINTR {
            return Err(error);
        }
    }
}

pub(super) unsafe fn exit_like(status: i32) -> ! {
    unsafe {
        if libc::WIFEXITED(status) {
            libc::_exit(libc::WEXITSTATUS(status));
        }
        if libc::WIFSIGNALED(status) {
            let signal = libc::WTERMSIG(status);
            let mask = 1_u64 << (signal - 1);
            if libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_UNBLOCK,
                &mask,
                std::ptr::null_mut::<libc::c_void>(),
                size_of::<u64>(),
            ) == 0
            {
                let _ = libc::kill(libc::getpid(), signal);
            }
        }
        libc::_exit(125);
    }
}

unsafe fn report_error(fd: RawFd, error: i32) {
    let mut packet = [0_u8; 8];
    packet[..4].copy_from_slice(&(super::Stage::Namespace as u32).to_ne_bytes());
    packet[4..].copy_from_slice(&error.to_ne_bytes());
    unsafe {
        let _ = libc::write(fd, packet.as_ptr().cast(), packet.len());
    }
}

fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

/// Fork before CLONE_NEWPID so this process cannot become sandbox init.
/// The only command channel is the launcher's private seqpacket socket.
pub(super) unsafe fn start_factory(fd: RawFd) -> Result<(), i32> {
    unsafe {
        crate::network_bridge::ensure_loopback()?;
        let parent = libc::getpid();
        if clone_child()? != 0 {
            libc::close(fd);
            return Ok(());
        }
        if close_except(fd).is_err()
            || crate::identity::install_capabilities(0).is_err()
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) < 0
            || set_parent_death_signal().is_err()
            || libc::getppid() != parent
            || !super::seccomp::install_factory_filter()
        {
            libc::_exit(125);
        }
        loop {
            let mut kind = 0u8;
            if libc::recv(fd, (&raw mut kind).cast(), 1, 0) != 1 {
                libc::_exit(0);
            }
            let socket = match kind as i32 {
                libc::AF_INET | libc::AF_INET6 => libc::socket(
                    kind.into(),
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    libc::IPPROTO_TCP,
                ),
                libc::AF_NETLINK => libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_SOCK_DIAG,
                ),
                _ => libc::_exit(125),
            };
            if socket < 0 || crate::network_bridge::send_listener_descriptor(fd, socket).is_err() {
                libc::_exit(125);
            }
            libc::close(socket);
        }
    }
}
