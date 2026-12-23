//! TCP listener handoff from the sandbox netns to a trusted host bridge.
//!
//! The listener socket belongs to the private network namespace even after its
//! descriptor is received by the host process.  Accepted clients therefore see
//! the proxy at `127.0.0.1:3128` inside the sandbox, while the bridge's upstream
//! socket is created in the host namespace.

use hypershell_gateway::managed_proxy::{BridgeTarget, SANDBOX_PROXY_ADDR};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    collections::HashMap,
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[path = "network_ingress.rs"]
pub(crate) mod ingress;

const MESSAGE_BYTE: u8 = 1;
const LOOPBACK_INTERFACE: &[u8] = b"lo";
const MAX_ACTIVE_CONNECTIONS: usize = 64;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Trusted parent-side bridge for one sandbox job.
pub(crate) struct SandboxBridge {
    stop: Arc<AtomicBool>,
    connections: Arc<ActiveConnections>,
    worker: Option<JoinHandle<()>>,
}

impl SandboxBridge {
    pub(crate) fn start(listener: TcpListener, target: BridgeTarget) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(ActiveConnections::default());
        let worker_stop = Arc::clone(&stop);
        let worker_connections = Arc::clone(&connections);
        let worker = thread::Builder::new()
            .name("hypershell-gateway-bridge".into())
            .spawn(move || accept_loop(listener, target, worker_stop, worker_connections))?;
        Ok(Self {
            stop,
            connections,
            worker: Some(worker),
        })
    }
}

impl Drop for SandboxBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if !self.connections.wait_for_zero(Duration::from_secs(5)) {
            self.connections.shutdown_all();
            let _ = self.connections.wait_for_zero(Duration::from_secs(1));
        }
    }
}

#[derive(Default)]
struct ActiveConnections {
    state: Mutex<ActiveState>,
    finished: Condvar,
}

#[derive(Default)]
struct ActiveState {
    count: usize,
    next_id: u64,
    streams: HashMap<u64, Vec<TcpStream>>,
}

impl ActiveConnections {
    fn try_guard(self: &Arc<Self>, limit: usize) -> Option<ActiveConnectionGuard> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.count >= limit {
            return None;
        }
        state.count += 1;
        state.next_id = state.next_id.wrapping_add(1).max(1);
        let id = state.next_id;
        state.streams.insert(id, Vec::new());
        Some(ActiveConnectionGuard {
            id,
            connections: Arc::clone(self),
        })
    }

    fn track(&self, id: u64, stream: &TcpStream) {
        if let Ok(clone) = stream.try_clone() {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(streams) = state.streams.get_mut(&id) {
                streams.push(clone);
            }
        }
    }

    fn wait_for_zero(&self, timeout: Duration) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (state, _) = self
            .finished
            .wait_timeout_while(state, timeout, |state| state.count != 0)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.count == 0
    }

    fn shutdown_all(&self) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for stream in state.streams.values().flatten() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

struct ActiveConnectionGuard {
    id: u64,
    connections: Arc<ActiveConnections>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        let mut state = self
            .connections
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.streams.remove(&self.id);
        state.count = state.count.saturating_sub(1);
        self.connections.finished.notify_all();
    }
}

fn accept_loop(
    listener: TcpListener,
    target: BridgeTarget,
    stop: Arc<AtomicBool>,
    connections: Arc<ActiveConnections>,
) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((client, _)) => {
                let Some(guard) = connections.try_guard(MAX_ACTIVE_CONNECTIONS) else {
                    drop(client);
                    continue;
                };
                let target = target.clone();
                connections.track(guard.id, &client);
                let connection_id = guard.id;
                let worker_connections = Arc::clone(&connections);
                let _ = thread::Builder::new()
                    .name("hypershell-gateway-connection".into())
                    .spawn(move || {
                        let _guard = guard;
                        if let Err(error) =
                            bridge_connection(client, &target, &worker_connections, connection_id)
                        {
                            let _ = error;
                        }
                    });
            }
            Err(error) => {
                let Some(delay) = accept_retry_delay(&error) else {
                    break;
                };
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
            }
        }
    }
}

fn accept_retry_delay(error: &io::Error) -> Option<Duration> {
    match error.kind() {
        io::ErrorKind::WouldBlock => Some(Duration::from_millis(10)),
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => Some(Duration::ZERO),
        _ if matches!(
            error.raw_os_error(),
            Some(code)
                if code == libc::EMFILE
                    || code == libc::ENFILE
                    || code == libc::ENOBUFS
                    || code == libc::ENOMEM
        ) =>
        {
            Some(ACCEPT_BACKOFF)
        }
        _ => None,
    }
}

fn bridge_connection(
    client: TcpStream,
    target: &BridgeTarget,
    connections: &Arc<ActiveConnections>,
    connection_id: u64,
) -> io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.bind(&SockAddr::from(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    )))?;
    let source = socket.local_addr()?.as_socket().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "bridge source has no socket address",
        )
    })?;
    let source_port = source.port();
    let _registration = target.register_source(source_port)?;
    socket.connect(&SockAddr::from(target.endpoint()))?;
    relay(client, socket.into(), connections, connection_id)
}

fn relay(
    mut client: TcpStream,
    mut upstream: TcpStream,
    connections: &ActiveConnections,
    connection_id: u64,
) -> io::Result<()> {
    connections.track(connection_id, &upstream);
    let mut upstream_reader = upstream.try_clone()?;
    let mut client_writer = client.try_clone()?;
    let response = thread::Builder::new().spawn(move || {
        let result = io::copy(&mut upstream_reader, &mut client_writer);
        let _ = client_writer.shutdown(Shutdown::Write);
        result
    })?;
    let request = io::copy(&mut client, &mut upstream);
    let _ = upstream.shutdown(Shutdown::Write);
    let response = response
        .join()
        .map_err(|_| io::Error::other("proxy bridge thread panicked"))?;
    response?;
    request?;
    Ok(())
}

/// Receive a TCP listener sent by the namespace child using `SCM_RIGHTS`.
pub(crate) fn receive_listener(control: &OwnedFd, expected_port: u16) -> io::Result<TcpListener> {
    let listener = TcpListener::from(receive_descriptor(control)?);
    let address = listener.local_addr()?;
    if address.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || address.port() != expected_port {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy handoff listener has an unexpected address",
        ));
    }
    validate_tcp_listener(&listener)?;
    Ok(listener)
}

pub(crate) fn receive_descriptor(control: &OwnedFd) -> io::Result<OwnedFd> {
    let mut data = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    let mut control_buffer = [0_usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control_buffer.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control_buffer) as _;

    let received = loop {
        let result = unsafe {
            libc::recvmsg(
                std::os::fd::AsRawFd::as_raw_fd(control),
                &mut message,
                libc::MSG_CMSG_CLOEXEC,
            )
        };
        if result >= 0 {
            break result;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut descriptors: Vec<OwnedFd> = Vec::new();
    let mut unexpected_message = false;
    let mut malformed_message = false;
    let mut cursor = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !cursor.is_null() {
        let header = unsafe { &*cursor };
        if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SCM_RIGHTS {
            let base = unsafe { libc::CMSG_LEN(0) } as usize;
            let record = header.cmsg_len as usize;
            if record < base {
                malformed_message = true;
            } else {
                let bytes = unsafe { libc::CMSG_DATA(cursor) } as *const RawFd;
                let count = (record - base) / size_of::<RawFd>();
                for index in 0..count {
                    descriptors.push(unsafe { OwnedFd::from_raw_fd(*bytes.add(index)) });
                }
                if (record - base) % size_of::<RawFd>() != 0 {
                    malformed_message = true;
                }
            }
        } else {
            unexpected_message = true;
        }
        cursor = unsafe { libc::CMSG_NXTHDR(&message, cursor) };
    }
    if received != 1 || data != [MESSAGE_BYTE] || message.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid proxy listener handoff",
        ));
    }
    if unexpected_message || malformed_message || descriptors.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy handoff requires exactly one SCM_RIGHTS listener and no other ancillary data",
        ));
    }
    descriptors.pop().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy handoff descriptor missing",
        )
    })
}

fn validate_tcp_listener(listener: &TcpListener) -> io::Result<()> {
    let fd = listener.as_raw_fd();
    if getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_TYPE)? != libc::SOCK_STREAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy handoff requires a stream socket",
        ));
    }
    if getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_PROTOCOL)? != libc::IPPROTO_TCP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy handoff requires a TCP socket",
        ));
    }
    if getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy handoff requires a listening socket",
        ));
    }
    Ok(())
}

fn getsockopt_int(fd: RawFd, level: libc::c_int, option: libc::c_int) -> io::Result<libc::c_int> {
    let mut value = 0 as libc::c_int;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if length as usize != size_of::<libc::c_int>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socket option returned an unexpected width",
        ));
    }
    Ok(value)
}

/// Run in the fresh child after `CLONE_NEWNET`.  This path allocates nothing.
pub(super) unsafe fn install_sandbox_listener(control_fd: RawFd) -> Result<(), i32> {
    unsafe { ensure_loopback()? };
    let listener =
        unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if listener < 0 {
        return Err(last_errno());
    }
    let address = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: SANDBOX_PROXY_ADDR.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
        },
        sin_zero: [0; 8],
    };
    if unsafe {
        libc::bind(
            listener,
            (&address as *const libc::sockaddr_in).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } < 0
        || unsafe { libc::listen(listener, 128) } < 0
    {
        let error = last_errno();
        unsafe {
            libc::close(listener);
        }
        return Err(error);
    }

    let sent = unsafe { send_listener_descriptor(control_fd, listener) };
    unsafe {
        libc::close(listener);
        libc::close(control_fd);
    }
    sent
}

pub(crate) unsafe fn send_listener_descriptor(
    control_fd: RawFd,
    listener: RawFd,
) -> Result<(), i32> {
    unsafe { send_descriptor(control_fd, listener, MESSAGE_BYTE) }
}

unsafe fn send_descriptor(control_fd: RawFd, listener: RawFd, message_byte: u8) -> Result<(), i32> {
    let byte = [message_byte];
    let mut iov = libc::iovec {
        iov_base: byte.as_ptr().cast_mut().cast(),
        iov_len: 1,
    };
    let mut control = [0_usize; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as _;
    let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    if header.is_null() {
        return Err(libc::EIO);
    }
    unsafe {
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        *(libc::CMSG_DATA(header) as *mut RawFd) = listener;
    }
    let sent = loop {
        let result =
            unsafe { libc::sendmsg(control_fd, &message, libc::MSG_NOSIGNAL as libc::c_int) };
        if result >= 0 {
            break result;
        }
        let error = last_errno();
        if error != libc::EINTR {
            return Err(error);
        }
    };
    if sent != 1 {
        return Err(libc::EIO);
    }
    Ok(())
}

pub(crate) unsafe fn ensure_loopback() -> Result<(), i32> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(last_errno());
    }
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (index, byte) in LOOPBACK_INTERFACE.iter().copied().enumerate() {
        request.ifr_name[index] = byte as libc::c_char;
    }
    if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as libc::Ioctl, &mut request) } < 0 {
        let error = last_errno();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    if flags & libc::IFF_UP as libc::c_short == 0 {
        request.ifr_ifru.ifru_flags = flags | libc::IFF_UP as libc::c_short;
        if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as libc::Ioctl, &request) } < 0 {
            let error = last_errno();
            unsafe {
                libc::close(fd);
            }
            return Err(error);
        }
    }

    let mut address_request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (index, byte) in LOOPBACK_INTERFACE.iter().copied().enumerate() {
        address_request.ifr_name[index] = byte as libc::c_char;
    }
    let loopback = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
        },
        sin_zero: [0; 8],
    };
    address_request.ifr_ifru.ifru_addr =
        unsafe { *(&loopback as *const libc::sockaddr_in).cast::<libc::sockaddr>() };
    if unsafe { libc::ioctl(fd, libc::SIOCSIFADDR as libc::Ioctl, &address_request) } < 0 {
        let error = last_errno();
        if error != libc::EEXIST && error != libc::EPERM {
            unsafe {
                libc::close(fd);
            }
            return Err(error);
        }
    }
    unsafe {
        libc::close(fd);
    }
    Ok(())
}

fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn invalid_handoff_closes_received_descriptor() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "hypershell-scm-leak-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let file = std::fs::File::create(&path).unwrap();
        let metadata = file.metadata().unwrap();
        let identity = (metadata.dev(), metadata.ino());
        let (sender, receiver) = UnixStream::pair().unwrap();
        unsafe {
            send_descriptor(sender.as_raw_fd(), file.as_raw_fd(), b'2').unwrap();
        }
        drop(sender);
        drop(file);
        let receiver: OwnedFd = receiver.into();
        let error = receive_descriptor(&receiver).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        let leaked = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let metadata = std::fs::metadata(entry.path()).ok()?;
                (metadata.dev() == identity.0 && metadata.ino() == identity.1)
                    .then_some(entry.path())
            })
            .count();
        let _ = std::fs::remove_file(&path);
        assert_eq!(leaked, 0, "received descriptor was not closed");
    }

    #[test]
    fn listener_descriptor_handoff_preserves_socket() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let expected = listener.local_addr().unwrap();
        unsafe {
            send_listener_descriptor(sender.as_raw_fd(), listener.as_raw_fd()).unwrap();
        }
        drop(sender);
        drop(listener);
        let receiver: OwnedFd = receiver.into();
        let received = receive_listener(&receiver, expected.port()).unwrap();
        assert_eq!(received.local_addr().unwrap(), expected);
    }

    #[test]
    fn listener_handoff_rejects_non_listener_descriptors() {
        for descriptor in [
            unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    libc::IPPROTO_UDP,
                )
            },
            unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    libc::IPPROTO_TCP,
                )
            },
        ] {
            assert!(descriptor >= 0);
            let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
            let (sender, receiver) = UnixStream::pair().unwrap();
            unsafe {
                send_listener_descriptor(sender.as_raw_fd(), descriptor.as_raw_fd()).unwrap();
            }
            drop(sender);
            drop(descriptor);
            let receiver: OwnedFd = receiver.into();
            let error = receive_listener(&receiver, SANDBOX_PROXY_ADDR.port()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        }
    }

    #[test]
    fn active_connection_shutdown_closes_tracked_sockets() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let connections = Arc::new(ActiveConnections::default());
        let guard = connections.try_guard(MAX_ACTIVE_CONNECTIONS).unwrap();
        connections.track(guard.id, &server);

        assert!(!connections.wait_for_zero(Duration::from_millis(10)));
        connections.shutdown_all();

        let mut byte = [0_u8; 1];
        assert_eq!(server.read(&mut byte).unwrap(), 0);
        assert!(client.take_error().unwrap().is_none());
        drop(guard);
        assert!(connections.wait_for_zero(Duration::from_millis(100)));
    }

    #[test]
    fn active_connection_limit_rejects_new_entries_until_one_finishes() {
        let connections = Arc::new(ActiveConnections::default());
        let mut guards = (0..MAX_ACTIVE_CONNECTIONS)
            .map(|_| {
                connections
                    .try_guard(MAX_ACTIVE_CONNECTIONS)
                    .expect("connection below limit")
            })
            .collect::<Vec<_>>();
        assert!(connections.try_guard(MAX_ACTIVE_CONNECTIONS).is_none());

        guards.remove(0);
        assert!(connections.try_guard(MAX_ACTIVE_CONNECTIONS).is_some());
    }

    #[test]
    fn accept_loop_retries_resource_pressure_and_stops_on_unknown_errors() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let delay = accept_retry_delay(&io::Error::from_raw_os_error(code));
            assert_eq!(delay, Some(ACCEPT_BACKOFF), "errno={code}");
        }
        assert_eq!(
            accept_retry_delay(&io::Error::from(io::ErrorKind::WouldBlock)),
            Some(Duration::from_millis(10))
        );
        assert_eq!(
            accept_retry_delay(&io::Error::from(io::ErrorKind::Interrupted)),
            Some(Duration::ZERO)
        );
        assert_eq!(
            accept_retry_delay(&io::Error::from(io::ErrorKind::ConnectionAborted)),
            Some(Duration::ZERO)
        );
        assert_eq!(
            accept_retry_delay(&io::Error::from_raw_os_error(libc::EINVAL)),
            None
        );
    }
}
