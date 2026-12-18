//! Discover private TCP listeners and publish only on host IPv4 loopback.
use super::*;
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, Write},
    net::Ipv6Addr,
    time::Instant,
};

#[derive(Debug, Default, serde::Serialize)]
pub(crate) struct IngressReport {
    pub published: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}
pub(crate) type History = Arc<Mutex<IngressReport>>;
type Ports = BTreeMap<u16, SocketAddr>;
const LIMIT: usize = 64;

fn request(control: &OwnedFd, family: i32, stop: Option<&AtomicBool>) -> io::Result<OwnedFd> {
    let byte = family as u8;
    if unsafe {
        libc::send(
            control.as_raw_fd(),
            (&raw const byte).cast(),
            1,
            libc::MSG_NOSIGNAL,
        )
    } != 1
    {
        return Err(io::Error::last_os_error());
    }
    // Before GO, bound setup to two receive windows. After GO, a timeout
    // is a cancellation checkpoint. Never send another request until the
    // factory has answered this one, even after a prolonged suspension.
    let mut retried = false;
    let socket = loop {
        match receive_descriptor(control) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if stop.map_or(retried, |flag| flag.load(Ordering::Acquire)) {
                    return Err(e);
                }
                retried = true;
            }
            result => break result?,
        }
    };
    let opt = |key| getsockopt_int(socket.as_raw_fd(), libc::SOL_SOCKET, key);
    let diag = family == libc::AF_NETLINK;
    if opt(libc::SO_DOMAIN)? != family
        || opt(libc::SO_TYPE)?
            != if diag {
                libc::SOCK_RAW
            } else {
                libc::SOCK_STREAM
            }
        || opt(libc::SO_PROTOCOL)?
            != if diag {
                libc::NETLINK_SOCK_DIAG
            } else {
                libc::IPPROTO_TCP
            }
        || opt(libc::SO_ACCEPTCONN)? != 0
    {
        return Err(io::Error::other("invalid ingress descriptor"));
    }
    Ok(socket)
}

fn fresh_socket(control: &OwnedFd, target: SocketAddr, stop: &AtomicBool) -> io::Result<Socket> {
    let family = if target.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let socket = Socket::from(request(control, family, Some(stop))?);
    if socket.peer_addr().err().and_then(|e| e.raw_os_error()) != Some(libc::ENOTCONN)
        || !socket
            .local_addr()?
            .as_socket()
            .is_some_and(|a| a.ip().is_unspecified() && a.port() == 0)
    {
        return Err(io::Error::other("expected fresh ingress socket"));
    }
    Ok(socket)
}

fn record(ports: &mut Ports, port: u16, v6: bool) {
    if port == 0 || port == SANDBOX_PROXY_ADDR.port() || ports.len() >= LIMIT {
        return;
    }
    let ip = if v6 {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    ports.entry(port).or_insert(SocketAddr::new(ip, port));
}

fn proc_ports(files: &mut [(File, bool)]) -> io::Result<Ports> {
    let mut ports = Ports::new();
    for (file, v6) in files {
        file.rewind()?;
        let mut table = BufReader::new(file);
        let mut line = String::new();
        while ports.len() < LIMIT {
            line.clear();
            if table.read_line(&mut line)? == 0 {
                break;
            }
            let mut fields = line.split_ascii_whitespace();
            let Some((_, port)) = fields.nth(1).and_then(|s| s.split_once(':')) else {
                continue;
            };
            if fields.nth(1) == Some("0A") {
                if let Ok(port) = u16::from_str_radix(port, 16) {
                    record(&mut ports, port, *v6);
                }
            }
        }
    }
    Ok(ports)
}

// SOCK_DIAG_BY_FAMILY dump, used when procfs hides the child's net tables.
fn diag_ports(control: &OwnedFd, stop: Option<&AtomicBool>) -> io::Result<Ports> {
    let mut ports = Ports::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let socket = Socket::from(request(control, libc::AF_NETLINK, stop)?);
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        // nlmsghdr followed by inet_diag_req_v2, TCP_LISTEN only.
        let mut msg = [0u8; 72];
        msg[..4].copy_from_slice(&72u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&20u16.to_ne_bytes());
        msg[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
        msg[16] = family as u8;
        msg[17] = libc::IPPROTO_TCP as u8;
        msg[20..24].copy_from_slice(&(1u32 << 10).to_ne_bytes());
        let mut stream = &socket;
        stream.write_all(&msg)?;
        let mut buf = [0u8; 32768];
        'dump: loop {
            let n = stream.read(&mut buf)?;
            let mut data = &buf[..n];
            if n < 16 {
                return Err(io::Error::other("short socket dump"));
            }
            while data.len() >= 16 {
                let len = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
                if len < 16 || len > data.len() {
                    return Err(io::Error::other("bad socket dump"));
                }
                match u16::from_ne_bytes([data[4], data[5]]) as i32 {
                    libc::NLMSG_DONE => break 'dump,
                    libc::NLMSG_ERROR if family == libc::AF_INET6 => break 'dump,
                    20 if len >= 22 && data[17] == 10 => record(
                        &mut ports,
                        u16::from_be_bytes([data[20], data[21]]),
                        family == libc::AF_INET6,
                    ),
                    _ => return Err(io::Error::other("socket discovery failed")),
                }
                data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
            }
        }
    }
    Ok(ports)
}

pub(crate) fn start(
    control: OwnedFd,
    pid: libc::pid_t,
    history: History,
) -> io::Result<SandboxBridge> {
    let control = Socket::from(control);
    control.set_read_timeout(Some(Duration::from_millis(500)))?;
    control.set_write_timeout(Some(Duration::from_millis(500)))?;
    let control = OwnedFd::from(control);
    // Pin the tables before GO. Never reopen a numeric PID after workload exit.
    let mut files = Vec::new();
    for (name, v6) in [("tcp", false), ("tcp6", true)] {
        match File::open(format!("/proc/{pid}/net/{name}")) {
            Ok(file) => files.push((file, v6)),
            Err(e) if v6 && e.kind() == io::ErrorKind::NotFound => (),
            Err(_) => {
                files.clear();
                break;
            }
        }
    }
    let mut discover = move |control: &OwnedFd, stop: Option<&AtomicBool>| {
        if !files.is_empty() {
            if let Ok(ports) = proc_ports(&mut files) {
                return Ok(ports);
            }
            files.clear();
        }
        diag_ports(control, stop)
    };
    // Confirm the factory survived setup even if procfs discovery needs no IPC.
    drop(request(&control, libc::AF_INET, None)?);
    discover(&control, None)?;
    let stop = Arc::new(AtomicBool::new(false));
    let connections = Arc::new(ActiveConnections::default());
    let active = connections.clone();
    let done = stop.clone();
    let worker = thread::Builder::new()
        .name("hypershell-ingress".into())
        .spawn(move || {
            let mut live = BTreeMap::<SocketAddr, TcpListener>::new();
            let mut next = Instant::now();
            'worker: while !done.load(Ordering::Acquire) {
                if Instant::now() >= next {
                    next = Instant::now() + Duration::from_millis(500);
                    let ports = match discover(&control, Some(&done)) {
                        Ok(ports) => ports,
                        Err(e) => {
                            if !done.load(Ordering::Acquire) {
                                history.lock().unwrap().error = Some(e.to_string());
                            }
                            break;
                        }
                    };
                    live.retain(|addr, listener| {
                        let keep = ports.get(&addr.port()) == Some(addr);
                        if !keep {
                            event("unpublish", *addr, listener);
                        }
                        keep
                    });
                    for target in ports.into_values() {
                        if live.contains_key(&target) {
                            continue;
                        }
                        let bind = |port| TcpListener::bind((Ipv4Addr::LOCALHOST, port));
                        let Ok(listener) = bind(target.port()).or_else(|_| bind(0)) else {
                            continue;
                        };
                        if listener.set_nonblocking(true).is_err() {
                            continue;
                        }
                        if let Ok(addr) = listener.local_addr() {
                            let history = &mut history.lock().unwrap().published;
                            if history.len() == 4096 {
                                history.remove(0);
                            }
                            history.push(json!({"sandbox_port":target.port(),"host_addr":addr}));
                        }
                        event("publish", target, &listener);
                        live.insert(target, listener);
                    }
                }
                for (&target, listener) in &live {
                    if done.load(Ordering::Acquire) {
                        break;
                    }
                    if let Ok((client, _)) = listener.accept() {
                        let Some(guard) = active.try_guard(MAX_ACTIVE_CONNECTIONS) else {
                            continue;
                        };
                        let socket = match fresh_socket(&control, target, &done) {
                            Ok(socket) => socket,
                            Err(e) => {
                                if !done.load(Ordering::Acquire) {
                                    history.lock().unwrap().error = Some(e.to_string());
                                }
                                break 'worker;
                            }
                        };
                        active.track(guard.id, &client);
                        let _ = thread::Builder::new().spawn(move || {
                            if socket
                                .connect_timeout(&target.into(), Duration::from_secs(1))
                                .is_err()
                            {
                                return;
                            }
                            let _ = relay(client, socket.into(), &guard.connections, guard.id);
                        });
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            for (addr, listener) in live {
                event("unpublish", addr, &listener);
            }
            active.shutdown_all();
        })?;
    Ok(SandboxBridge {
        stop,
        connections,
        worker: Some(worker),
    })
}
fn event(action: &str, target: SocketAddr, listener: &TcpListener) {
    if let Ok(addr) = listener.local_addr() {
        let _ = writeln!(
            io::stderr(),
            "network_ingress {action} sandbox_port={} host_addr={addr}",
            target.port()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_caps_publications_and_excludes_proxy() {
        let mut ports = Ports::new();
        record(&mut ports, SANDBOX_PROXY_ADDR.port(), false);
        for port in 1..=100 {
            record(&mut ports, port, false);
        }
        assert_eq!(ports.len(), LIMIT);
        assert!(!ports.contains_key(&SANDBOX_PROXY_ADDR.port()));
    }

    #[test]
    fn late_factory_reply_survives_multiple_timeouts_without_resending() {
        let (parent, mut child) = std::os::unix::net::UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let parent = OwnedFd::from(parent);
        let worker = thread::spawn(move || {
            for family in [libc::AF_INET, libc::AF_NETLINK] {
                let mut kind = [0];
                child.read_exact(&mut kind).unwrap();
                assert_eq!(kind[0], family as u8);
                if family == libc::AF_INET {
                    thread::sleep(Duration::from_millis(120));
                }
                let fd = if family == libc::AF_INET {
                    Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
                } else {
                    Socket::new(
                        Domain::from(family),
                        Type::from(libc::SOCK_RAW),
                        Some(Protocol::from(libc::NETLINK_SOCK_DIAG)),
                    )
                }
                .unwrap();
                unsafe {
                    send_listener_descriptor(child.as_raw_fd(), fd.as_raw_fd()).unwrap();
                }
            }
        });
        let stop = AtomicBool::new(false);
        drop(request(&parent, libc::AF_INET, Some(&stop)).unwrap());
        drop(request(&parent, libc::AF_NETLINK, Some(&stop)).unwrap());
        worker.join().unwrap();
    }

    #[test]
    fn diag_discovers_listener_without_procfs() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (parent, mut child) = std::os::unix::net::UnixStream::pair().unwrap();
        let worker = thread::spawn(move || {
            for _ in 0..2 {
                let mut kind = [0u8];
                child.read_exact(&mut kind).unwrap();
                assert_eq!(kind[0], libc::AF_NETLINK as u8);
                let fd = Socket::new(
                    Domain::from(libc::AF_NETLINK),
                    Type::from(libc::SOCK_RAW),
                    Some(Protocol::from(libc::NETLINK_SOCK_DIAG)),
                )
                .unwrap();
                unsafe {
                    send_listener_descriptor(child.as_raw_fd(), fd.as_raw_fd()).unwrap();
                }
            }
        });
        let ports = diag_ports(&parent.into(), None).unwrap();
        worker.join().unwrap();
        assert!(ports.contains_key(&port));
    }
}
