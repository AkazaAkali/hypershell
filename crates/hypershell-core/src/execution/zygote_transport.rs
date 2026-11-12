//! Bounded private Unix transport. Every received descriptor gains an owner
//! before validation, so malformed ancillary data cannot leak capabilities.
use super::zygote::{invalid, poll};
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    time::Instant,
};

pub(super) fn receive(
    fd: RawFd,
    limit: usize,
    deadline: Instant,
) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    loop {
        poll(fd, libc::POLLIN, deadline)?;
        let mut bytes = vec![0u8; limit];
        let mut control = [0usize; 32];
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: all pointers refer to writable storage retained through recvmsg.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        let count = unsafe {
            libc::recvmsg(
                fd,
                &mut message,
                libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error);
        }
        let mut descriptors = Vec::new();
        let mut unexpected = false;
        // SAFETY: recvmsg supplies kernel-validated headers within control storage.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&message);
            while !header.is_null() {
                let header_len = libc::CMSG_LEN(0) as usize;
                if (*header).cmsg_level == libc::SOL_SOCKET
                    && (*header).cmsg_type == libc::SCM_RIGHTS
                    && (*header).cmsg_len as usize >= header_len
                {
                    let size = (*header).cmsg_len as usize - header_len;
                    unexpected |= size % std::mem::size_of::<RawFd>() != 0;
                    for index in 0..size / std::mem::size_of::<RawFd>() {
                        let received = libc::CMSG_DATA(header)
                            .cast::<RawFd>()
                            .add(index)
                            .read_unaligned();
                        descriptors.push(OwnedFd::from_raw_fd(received));
                    }
                } else {
                    unexpected = true;
                }
                header = libc::CMSG_NXTHDR(&message, header);
            }
        }
        if count == 0 || unexpected || message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        {
            return Err(invalid("invalid clone packet or ancillary data"));
        }
        bytes.truncate(count as usize);
        return Ok((bytes, descriptors));
    }
}

pub(super) fn send(
    fd: RawFd,
    bytes: &[u8],
    rights: &[OwnedFd],
    deadline: Instant,
) -> io::Result<()> {
    let descriptors: Vec<RawFd> = rights.iter().map(AsRawFd::as_raw_fd).collect();
    // Linux SCM_MAX_FD is 253. Keep aligned ancillary storage for that bound.
    let mut control = [0usize; 132];
    let rights_len = std::mem::size_of_val(descriptors.as_slice());
    // SAFETY: CMSG_SPACE computes storage size without dereferencing pointers.
    let space = unsafe { libc::CMSG_SPACE(rights_len as u32) } as usize;
    if descriptors.len() > 253 || space > std::mem::size_of_val(&control) {
        return Err(invalid("too many clone descriptors"));
    }
    loop {
        poll(fd, libc::POLLOUT, deadline)?;
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: all referenced buffers remain alive throughout sendmsg.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        if !rights.is_empty() {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = space as _;
            unsafe {
                let header = libc::CMSG_FIRSTHDR(&message);
                (*header).cmsg_level = libc::SOL_SOCKET;
                (*header).cmsg_type = libc::SCM_RIGHTS;
                (*header).cmsg_len = libc::CMSG_LEN(rights_len as u32) as _;
                std::ptr::copy_nonoverlapping(
                    descriptors.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(header),
                    rights_len,
                );
            }
        }
        let count = unsafe { libc::sendmsg(fd, &message, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
        if count == bytes.len() as isize {
            return Ok(());
        }
        if count >= 0 {
            return Err(invalid("partial clone packet"));
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
        ) {
            return Err(error);
        }
    }
}
