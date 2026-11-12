#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Exercise the installed network filter in a fresh static executable, including
//! a low-level launcher embedded in a process whose stdout is a TCP socket.

use hypershell_core::{
    capabilities::{self, ProbeReport, ResidualRisk},
    enforcement::{LaunchError, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
    execution::{ExecutionBackend, JobSpec, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    ffi::CStr,
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    os::{
        fd::OwnedFd,
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr as UnixSocketAddr, UnixDatagram, UnixListener, UnixStream},
    },
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

const CASE: &str = "HYPERSHELL_NETWORK_CASE";
const TCP_PORT: &str = "HYPERSHELL_NETWORK_TCP_PORT";
const UDP_PORT: &str = "HYPERSHELL_NETWORK_UDP_PORT";
const STDIO_HELPER: &str = "HYPERSHELL_NETWORK_STDIO_HELPER";
const UNIX_PATH: &str = "HYPERSHELL_NETWORK_UNIX_PATH";
const UNIX_ABSTRACT: &str = "HYPERSHELL_NETWORK_UNIX_ABSTRACT";
const MARKER: &str = "HYPERSHELL_NETWORK_MARKER";
const HOST_STDIO: &[u8] = b"HYPERSHELL-HOST-STDIO-ALLOWED";
const LEAK: &[u8] = b"HYPERSHELL-NETWORK-LEAK";

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe network test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_NETWORK_CGROUP").is_none()
                    || (report.namespace_ok && report.nnp_ok && report.seccomp_ok && report.cgroup_writable),
                "required network test lacks mandatory isolation or actual cgroup delegation: {report:?}",
            );
            if report.namespace_ok && report.nnp_ok && report.seccomp_ok {
                Some(report)
            } else {
                eprintln!("SKIP reason=namespace/NNP/seccomp unavailable; report={report:?}");
                None
            }
        })
        .as_ref()
}

struct Fixture {
    root: PathBuf,
    snapshot: Arc<PolicySnapshot>,
}

impl Fixture {
    fn new(mode: &str) -> Self {
        Self::with_unix(mode, "deny")
    }

    fn with_unix(mode: &str, unix: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-network-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        for name in ["workspace", "scratch", "home"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        let source = format!(
            r#"schema=1
abi_required=1
[fs]
backend="plain"
tmp="host"
readonly=[{:?}, "{{workspace}}"]
writable=["{{job_scratch}}"]
[net]
mode={mode:?}
[unix]
mode={unix:?}
[degrade]
allow=["no_cgroup"]
"#,
            std::env::current_exe().unwrap()
        );
        let snapshot = PolicyCompiler::new(None)
            .compile_source(
                "network-test",
                &source,
                &CompileContext {
                    workspace: root.join("workspace"),
                    job_scratch: root.join("scratch"),
                    home: root.join("home"),
                    uid: unsafe { libc::geteuid() },
                },
                None,
            )
            .unwrap();
        Self {
            root,
            snapshot: Arc::new(snapshot),
        }
    }

    fn job(&self, case: &str) -> JobSpec {
        let mut job = JobSpec::new(self.snapshot.clone(), [std::env::current_exe().unwrap()]);
        job.env.insert(CASE.into(), case.into());
        job.env.insert(
            MARKER.into(),
            self.root.join("scratch/executed").into_os_string(),
        );
        job.timeout = Some(Duration::from_secs(2));
        job
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn none_denies_tcp_udp_ipv6_and_every_other_external_socket_family() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new("none");
    let runtime = Runtime::new(probe.clone()).unwrap();
    let result = runtime.run(fixture.job("socket-families")).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "{result:?}"
    );
    assert!(!result
        .enforcement
        .assessment
        .residual_risks
        .contains(&ResidualRisk::HostNetworkUnrestricted));
    runtime.shutdown().unwrap();
}

#[test]
fn none_preserves_stream_and_seqpacket_ipc_but_rejects_datagram_pair_escape() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new("none");
    let runtime = Runtime::new(probe.clone()).unwrap();
    let result = runtime.run(fixture.job("socket-pairs")).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "{result:?}"
    );
    runtime.shutdown().unwrap();
}

#[test]
fn host_allows_real_loopback_tcp_and_udp_and_reports_the_residual_risk() {
    let Some(probe) = kernel() else { return };
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    tcp.set_nonblocking(true).unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = Fixture::new("host");
    let runtime = Runtime::new(probe.clone()).unwrap();
    let mut job = fixture.job("host-loopback");
    job.env.insert(
        TCP_PORT.into(),
        tcp.local_addr().unwrap().port().to_string().into(),
    );
    job.env.insert(
        UDP_PORT.into(),
        udp.local_addr().unwrap().port().to_string().into(),
    );
    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "{result:?}"
    );
    assert!(result
        .enforcement
        .assessment
        .residual_risks
        .contains(&ResidualRisk::HostNetworkUnrestricted));
    let (mut stream, _) = tcp
        .accept()
        .expect("payload actually connected to the host listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"tcp");
    let mut received = [0; 16];
    let (count, _) = udp.recv_from(&mut received).unwrap();
    assert_eq!(&received[..count], b"udp");
    runtime.shutdown().unwrap();
}

#[test]
fn restricted_never_falls_back_to_host_even_with_future_abi_observations() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new("restricted");
    let mut future = probe.clone();
    future.abi = Some(u32::MAX);
    let runtime = Runtime::new(future).unwrap();
    assert!(runtime.prepare(&fixture.job("must-not-execute")).is_err());
    assert!(!fixture.root.join("scratch/executed").exists());
    runtime.shutdown().unwrap();
}

#[test]
fn unix_host_fails_closed_before_fork_for_both_network_modes() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    for network in ["none", "host"] {
        let fixture = Fixture::with_unix(network, "host");
        let error = runtime
            .prepare(&fixture.job("must-not-execute"))
            .unwrap_err();
        assert!(
            matches!(error, hypershell_core::execution::ExecutionError::Launch(LaunchError::Unsupported(message)) if message.contains("unix host"))
        );
        assert!(!fixture.root.join("scratch/executed").exists());
    }
    runtime.shutdown().unwrap();
}

#[test]
fn none_replaces_inherited_tcp_stdout_before_low_level_exec() {
    if std::env::var_os(STDIO_HELPER).is_some() {
        let Some(probe) = kernel() else { return };
        let fixture = Fixture::new("none");
        let mut spec = LaunchSpec::new([std::env::current_exe().unwrap()]);
        spec.env.insert(CASE.into(), "stdio".into());
        let plan = LaunchPlan::prepare(fixture.snapshot.clone(), spec)
            .unwrap()
            .compile_enforcement(probe)
            .unwrap();
        let launcher = Launcher::new().unwrap();
        let outcome = launcher.execute(plan).unwrap();
        launcher.shutdown().unwrap();
        assert_eq!(outcome.reason, LaunchReason::Exited { code: 0 });
        assert_eq!(outcome.stdout, LEAK);
        // The Unix stdio guard must preserve explicitly granted TCP stdio in
        // host mode. This positive control uses the same inherited descriptor.
        let host = Fixture::new("host");
        let mut spec = LaunchSpec::new([std::env::current_exe().unwrap()]);
        spec.env.insert(CASE.into(), "host-stdio".into());
        let plan = LaunchPlan::prepare(host.snapshot.clone(), spec)
            .unwrap()
            .compile_enforcement(probe)
            .unwrap();
        let launcher = Launcher::new().unwrap();
        let outcome = launcher.execute(plan).unwrap();
        launcher.shutdown().unwrap();
        assert_eq!(outcome.reason, LaunchReason::Exited { code: 0 });
        assert!(outcome.stdout.is_empty());
        return;
    }
    let Some(_) = kernel() else { return };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut received, _) = listener.accept().unwrap();
    received
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "none_replaces_inherited_tcp_stdout_before_low_level_exec",
            "--nocapture",
        ])
        .env(STDIO_HELPER, "1")
        .stdout(Stdio::from(OwnedFd::from(stream)))
        .spawn()
        .unwrap();
    assert!(child.wait().unwrap().success());
    let mut bytes = Vec::new();
    received.read_to_end(&mut bytes).unwrap();
    assert!(
        !bytes.windows(LEAK.len()).any(|window| window == LEAK),
        "payload leaked over inherited TCP stdout"
    );
    assert!(
        bytes
            .windows(HOST_STDIO.len())
            .any(|window| window == HOST_STDIO),
        "host mode must preserve permitted inherited TCP stdout"
    );
}

#[test]
fn host_unix_deny_blocks_clients_and_datagram_pair_redirection_but_keeps_local_ipc() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new("host");
    let datagram_path = fixture.root.join("scratch/datagram.sock");
    let receiver = UnixDatagram::bind(&datagram_path).unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (first, _second) = UnixDatagram::pair().unwrap();
    // A connected datagram socketpair is not restricted to its original peer.
    // Prove both escape operations are usable before installing the filter.
    assert_eq!(first.send_to(b"sendto", &datagram_path).unwrap(), 6);
    let mut bytes = [0; 16];
    let count = receiver.recv(&mut bytes).unwrap();
    assert_eq!(&bytes[..count], b"sendto");
    first.connect(&datagram_path).unwrap();
    assert_eq!(first.send(b"connect").unwrap(), 7);
    let count = receiver.recv(&mut bytes).unwrap();
    assert_eq!(&bytes[..count], b"connect");
    receiver.set_nonblocking(true).unwrap();

    let pathname = fixture.root.join("scratch/docker.sock");
    let path_listener = UnixListener::bind(&pathname).unwrap();
    path_listener.set_nonblocking(true).unwrap();
    let abstract_name = format!(
        "hypershell-network-{}",
        fixture.root.file_name().unwrap().to_str().unwrap()
    );
    let abstract_address = UnixSocketAddr::from_abstract_name(abstract_name.as_bytes()).unwrap();
    let abstract_listener = UnixListener::bind_addr(&abstract_address).unwrap();
    abstract_listener.set_nonblocking(true).unwrap();
    // Both pathname and abstract endpoints really exist and accept host clients.
    drop(UnixStream::connect(&pathname).unwrap());
    drop(path_listener.accept().unwrap());
    drop(UnixStream::connect_addr(&abstract_address).unwrap());
    drop(abstract_listener.accept().unwrap());

    let runtime = Runtime::new(probe.clone()).unwrap();
    let mut job = fixture.job("unix-deny");
    job.env.insert(UNIX_PATH.into(), pathname.into_os_string());
    job.env.insert(UNIX_ABSTRACT.into(), abstract_name.into());
    let result = runtime.run(job).unwrap();
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "{result:?}"
    );
    assert_eq!(
        receiver.recv(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        path_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        abstract_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    runtime.shutdown().unwrap();
}

#[test]
fn unix_deny_rejects_inherited_unix_stdout_while_runtime_capture_replaces_it() {
    if std::env::var_os(STDIO_HELPER).is_some() {
        let Some(probe) = kernel() else { return };
        let fixture = Fixture::new("host");
        let mut spec = LaunchSpec::new([std::env::current_exe().unwrap()]);
        spec.env.insert(CASE.into(), "stdio".into());
        let plan = LaunchPlan::prepare(fixture.snapshot.clone(), spec)
            .unwrap()
            .compile_enforcement(probe)
            .unwrap();
        let launcher = Launcher::new().unwrap();
        let error = launcher
            .execute(plan)
            .expect_err("Unix stdio is an external socket capability");
        assert!(matches!(error, LaunchError::Unsupported(message) if message.contains("stdio")));
        launcher.shutdown().unwrap();
        // Runtime always replaces all three descriptors with bounded pipes/null.
        let runtime = Runtime::new(probe.clone()).unwrap();
        let result = runtime.run(fixture.job("stdio")).unwrap();
        assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
        assert_eq!(result.stdout, LEAK);
        runtime.shutdown().unwrap();
        return;
    }
    let Some(_) = kernel() else { return };
    let (stream, mut received) = UnixStream::pair().unwrap();
    received
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "unix_deny_rejects_inherited_unix_stdout_while_runtime_capture_replaces_it",
            "--nocapture",
        ])
        .env(STDIO_HELPER, "1")
        .stdout(Stdio::from(OwnedFd::from(stream)))
        .spawn()
        .unwrap();
    assert!(child.wait().unwrap().success());
    let mut bytes = Vec::new();
    received.read_to_end(&mut bytes).unwrap();
    assert!(
        !bytes.windows(LEAK.len()).any(|window| window == LEAK),
        "payload leaked over inherited Unix stdout"
    );
}

extern "C" fn payload_entry() {
    let value = unsafe { libc::getenv(c"HYPERSHELL_NETWORK_CASE".as_ptr()) };
    if value.is_null() {
        return;
    }
    let case = unsafe { CStr::from_ptr(value) }.to_bytes();
    match case {
        b"socket-families" => socket_families(),
        b"socket-pairs" => socket_pairs(),
        b"unix-deny" => unix_deny(),
        b"host-loopback" => host_loopback(),
        b"stdio" => assert_eq!(
            unsafe { libc::write(1, LEAK.as_ptr().cast(), LEAK.len()) },
            LEAK.len() as isize
        ),
        b"host-stdio" => assert_eq!(
            unsafe { libc::write(1, HOST_STDIO.as_ptr().cast(), HOST_STDIO.len()) },
            HOST_STDIO.len() as isize
        ),
        b"must-not-execute" => {
            fs::write(std::env::var_os(MARKER).unwrap(), "executed").unwrap();
        }
        _ => unsafe { libc::_exit(101) },
    }
    unsafe { libc::_exit(0) }
}

fn denied(result: libc::c_long) {
    assert_eq!(result, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
}

fn socket_families() {
    // Include unknown/currently unsupported families: the filter must return
    // EPERM itself rather than rely on EAFNOSUPPORT from this kernel.
    for high in [0, 1, u32::MAX] {
        for family in [
            0,
            libc::AF_UNIX,
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_NETLINK,
            libc::AF_PACKET,
            libc::AF_BLUETOOTH,
            libc::AF_TIPC,
            libc::AF_VSOCK,
            255,
            -1,
        ] {
            for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
                denied(unsafe {
                    libc::syscall(
                        libc::SYS_socket,
                        (u64::from(high) << 32) | u64::from(family as u32),
                        kind,
                        0,
                    )
                });
            }
        }
    }
}

fn socket_pairs() {
    for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
        for flags in [
            0,
            libc::SOCK_CLOEXEC,
            libc::SOCK_NONBLOCK,
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        ] {
            let mut pair = [-1; 2];
            assert_eq!(
                unsafe { libc::socketpair(libc::AF_UNIX, kind | flags, 0, pair.as_mut_ptr()) },
                0
            );
            assert_eq!(unsafe { libc::write(pair[0], b"x".as_ptr().cast(), 1) }, 1);
            let mut byte = 0_u8;
            assert_eq!(
                unsafe { libc::read(pair[1], (&mut byte as *mut u8).cast(), 1) },
                1
            );
            assert_eq!(byte, b'x');
            for fd in pair {
                assert_eq!(unsafe { libc::close(fd) }, 0);
            }
        }
    }
    for high in [0, 1, u32::MAX] {
        for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_TIPC] {
            let mut pair = [-1; 2];
            denied(unsafe {
                libc::syscall(
                    libc::SYS_socketpair,
                    (u64::from(high) << 32) | family as u64,
                    (u64::from(high) << 32) | libc::SOCK_DGRAM as u64,
                    0,
                    pair.as_mut_ptr(),
                )
            });
            assert_eq!(pair, [-1, -1]);
        }
    }
}

fn unix_deny() {
    let pathname = std::env::var_os(UNIX_PATH).unwrap();
    let error = UnixStream::connect(pathname).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    let name = std::env::var(UNIX_ABSTRACT).unwrap();
    let address = UnixSocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let error = UnixStream::connect_addr(&address).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    for high in [0, 1, u32::MAX] {
        for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
            denied(unsafe {
                libc::syscall(
                    libc::SYS_socket,
                    (u64::from(high) << 32) | libc::AF_UNIX as u64,
                    kind,
                    0,
                )
            });
        }
    }
    socket_pairs();
}

fn host_loopback() {
    let tcp = std::env::var(TCP_PORT).unwrap().parse().unwrap();
    let udp = std::env::var(UDP_PORT).unwrap().parse().unwrap();
    let mut stream = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp)).unwrap();
    stream.write_all(b"tcp").unwrap();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    assert_eq!(
        socket
            .send_to(b"udp", SocketAddrV4::new(Ipv4Addr::LOCALHOST, udp))
            .unwrap(),
        3
    );
}

#[used]
#[link_section = ".init_array"]
static PAYLOAD: extern "C" fn() = payload_entry;
