//! Linux-only local transport. Never resolve a request-provided address.
use hypershell_core::control::Controller;
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

pub(super) fn configure(control: Controller, endpoint: PathBuf) -> Controller {
    control.with_credential_resolver("linux.process", move |frame| exchange(&endpoint, frame))
}

// Pin each component, including the final socket. A rename or rebind after
// validation cannot redirect connect() to a different inode.
fn pin(endpoint: &Path) -> Option<File> {
    let mut node = File::open("/").ok()?;
    for component in endpoint.strip_prefix("/").ok()?.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        let name = CString::new(name.as_encoded_bytes()).ok()?;
        // SAFETY: node stays alive during openat. No mode is required with
        // these flags, and a successful call transfers a new fd to File.
        let fd = unsafe {
            libc::openat(
                node.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: openat returned a new descriptor owned by this function.
        node = unsafe { File::from_raw_fd(fd) };
        if node.metadata().ok()?.file_type().is_symlink() {
            return None;
        }
    }
    Some(node)
}

fn peer_uid(socket: &Socket) -> Option<libc::uid_t> {
    let mut peer = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: socket is live. Both output buffers are sized as required
    // by SO_PEERCRED. Only read the credentials after a full successful call.
    unsafe {
        if libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            peer.as_mut_ptr().cast(),
            &mut len,
        ) != 0
            || len != size
        {
            return None;
        }
        Some(peer.assume_init().uid)
    }
}

fn exchange(endpoint: &Path, frame: &[u8]) -> Option<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
    };
    let node = pin(endpoint)?;
    let meta = node.metadata().ok()?;
    // SAFETY: geteuid has no arguments or preconditions.
    let uid = unsafe { libc::geteuid() };
    if !meta.file_type().is_socket() || meta.mode() & 0o077 != 0 || meta.uid() != uid {
        return None;
    }
    let addr = SockAddr::unix(format!("/proc/self/fd/{}", node.as_raw_fd())).ok()?;
    let mut socket = Socket::new(Domain::UNIX, Type::STREAM, None).ok()?;
    socket.connect_timeout(&addr, remaining()?).ok()?;
    if peer_uid(&socket)? != uid {
        return None;
    }

    // Recompute the remaining budget after *each* partial write or read.
    for mut bytes in [&(frame.len() as u32).to_be_bytes()[..], frame] {
        while !bytes.is_empty() {
            socket.set_write_timeout(Some(remaining()?)).ok()?;
            let n = socket.write(bytes).ok()?;
            if n == 0 {
                return None;
            }
            bytes = &bytes[n..];
        }
    }
    let mut read = |mut bytes: &mut [u8]| {
        while !bytes.is_empty() {
            socket.set_read_timeout(Some(remaining()?)).ok()?;
            let n = socket.read(bytes).ok()?;
            if n == 0 {
                return None;
            }
            bytes = &mut bytes[n..];
        }
        remaining()
    };
    let mut size = [0; 4];
    read(&mut size)?;
    let length = u32::from_be_bytes(size) as usize;
    if !(1..=8192).contains(&length) {
        return None;
    }
    let mut response = vec![0; length];
    read(&mut response)?;
    Some(response)
}
