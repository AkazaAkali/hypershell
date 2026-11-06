//! Trusted, single-threaded Python template and one-use spare pool.
//!
//! The controller owns template commands and clone identities; Runtime owns
//! user-job I/O, confinement dispatch and per-job lifecycle monitoring.
//! A persistent Rust thread owns spawn, protocol I/O and process-tree reaping.
//! The template never imports or runs application code itself.

use super::zygote_transport;
use crate::enforcement::{
    reaper::{self, ProcessTree},
    CgroupEvents, ClonePolicy, KernelEnforcementReport,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::PathBuf,
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    sync::mpsc::{self, Sender, SyncSender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const SOURCE: &str = include_str!("../../../../python/_zygote/template.py");
const TIMEOUT: Duration = Duration::from_secs(3);
const FRAME_LIMIT: usize = 4096;
const MAX_SPARES: usize = 32;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateInfo {
    pub schema: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub pid: u32,
    pub ppid: u32,
    pub threads: u32,
    pub isolated: bool,
    pub no_site: bool,
    pub no_user_site: bool,
    pub frozen_objects: usize,
    pub cwd: String,
    pub environment_keys: Vec<String>,
    pub sys_path: Vec<String>,
    pub open_fds: Vec<i32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateFailure {
    schema: u32,
    #[serde(rename = "type")]
    kind: String,
    code: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForkProbe {
    pub schema: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub pid: u32,
    pub parent_pid: u32,
    pub threads: u32,
    pub frozen_objects: usize,
    pub at_fork_before: bool,
    pub at_fork_parent: bool,
    pub at_fork_child: bool,
    pub random_reseeded: bool,
    pub exit_code: i32,
    pub reaped: bool,
}

enum Request {
    Probe(SyncSender<io::Result<ForkProbe>>),
    Ensure(usize, SyncSender<io::Result<Vec<u32>>>),
    Pids(SyncSender<Vec<u32>>),
    Confine(Box<ClonePolicy>, SyncSender<io::Result<ConfinedProbe>>),
    Reserve(SyncSender<io::Result<Spare>>),
    Reap(u32, SyncSender<io::Result<i32>>),
    Shutdown(SyncSender<io::Result<()>>),
}

/// Fixed post-installation diagnostic, followed by verified child reap and
/// per-job resource cleanup. No user source is accepted by this interface.
#[derive(Debug, Serialize)]
pub struct ConfinedProbe {
    pub id: u64,
    pub pid: u32,
    pub no_new_privs: bool,
    pub landlock: bool,
    pub seccomp: bool,
    pub filesystem_denied: bool,
    pub seccomp_denied: bool,
    pub template_protected: bool,
    pub exit_code: i32,
    pub reaped: bool,
    pub cgroup_path: PathBuf,
    pub cgroup_stats: CgroupEvents,
    pub enforcement_report: KernelEnforcementReport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfinedReply {
    schema: u32,
    #[serde(rename = "type")]
    kind: String,
    id: u64,
    pid: u32,
    no_new_privs: bool,
    landlock: bool,
    seccomp: bool,
    filesystem_denied: bool,
    seccomp_denied: bool,
    template_protected: bool,
}

pub(super) struct Spare {
    pub(super) pid: u32,
    pub(super) channel: OwnedFd,
}

/// Owns an exec-created interpreter with no caller environment or inherited FDs.
/// Diagnostic helpers are fixed trusted code. Runtime uses private reserve/reap
/// operations to execute separately confined jobs without blocking this owner.
pub struct Template {
    info: TemplateInfo,
    sender: Option<Sender<Request>>,
    worker: Option<JoinHandle<()>>,
}

impl Template {
    pub fn spawn() -> io::Result<Self> {
        Self::spawn_source(SOURCE.to_owned())
    }

    fn spawn_source(source: String) -> io::Result<Self> {
        reaper::enable_subreaper()?;
        let (sender, requests) = mpsc::channel();
        let (ready, receiver) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("hypershell-template".into())
            .spawn(move || {
                let mut process = match TemplateProcess::spawn(&source) {
                    Ok(process) => process,
                    Err(error) => {
                        if ready.send(Err(error)).is_err() {
                            return;
                        }
                        return;
                    }
                };
                let info = process.ready();
                let failed = info.is_err();
                if ready.send(info).is_err() || failed {
                    return;
                }
                while let Ok(request) = requests.recv() {
                    match request {
                        Request::Probe(response) => {
                            let result = process.fork_probe();
                            let failed = result.is_err();
                            if response.send(result).is_err() || failed {
                                return;
                            }
                        }
                        Request::Ensure(count, response) => {
                            let result = process.ensure_spares(count);
                            let failed = result.is_err();
                            if response.send(result).is_err() || failed {
                                return;
                            }
                        }
                        Request::Pids(response) => {
                            if response.send(process.spare_pids()).is_err() {
                                return;
                            }
                        }
                        Request::Confine(policy, response) => {
                            let result = process.confine_probe(*policy);
                            let failed = result.is_err();
                            if response.send(result).is_err() || failed {
                                return;
                            }
                        }
                        Request::Reserve(response) => {
                            let result = match process.spares.pop() {
                                Some(spare) => Ok(spare),
                                None => process.new_spare(),
                            };
                            let failed = result.is_err();
                            if response.send(result).is_err() || failed {
                                return;
                            }
                        }
                        Request::Reap(pid, response) => {
                            let result = process.reap_spare(pid);
                            let failed = result.is_err();
                            if response.send(result).is_err() || failed {
                                return;
                            }
                        }
                        Request::Shutdown(response) => {
                            if response.send(process.shutdown()).is_err() {
                                return;
                            }
                            return;
                        }
                    }
                }
            })?;
        let startup = match receiver.recv() {
            Ok(startup) => startup,
            Err(_) => {
                drop(sender);
                join(worker)?;
                return Err(stopped());
            }
        };
        match startup {
            Ok(info) => Ok(Self {
                info,
                sender: Some(sender),
                worker: Some(worker),
            }),
            Err(error) => {
                drop(sender);
                join(worker)?;
                Err(error)
            }
        }
    }

    pub fn info(&self) -> &TemplateInfo {
        &self.info
    }

    pub fn pid(&self) -> u32 {
        self.info.pid
    }

    pub fn fork_probe(&mut self) -> io::Result<ForkProbe> {
        let (response, receiver) = mpsc::sync_channel(1);
        self.sender
            .as_ref()
            .ok_or_else(stopped)?
            .send(Request::Probe(response))
            .map_err(|_| stopped())?;
        let result = receiver.recv().map_err(|_| stopped()).and_then(|v| v);
        if result.is_err() {
            self.sender.take();
            if let Some(worker) = self.worker.take() {
                join(worker)?;
            }
        }
        result
    }

    /// Set the idle target, creating or reaping one-use children as necessary.
    pub fn ensure_spares(&mut self, count: usize) -> io::Result<Vec<u32>> {
        if count > MAX_SPARES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "spare target exceeds 32",
            ));
        }
        self.request(|response| Request::Ensure(count, response))
    }

    pub fn spare_pids(&mut self) -> io::Result<Vec<u32>> {
        let (response, receiver) = mpsc::sync_channel(1);
        self.sender
            .as_ref()
            .ok_or_else(stopped)?
            .send(Request::Pids(response))
            .map_err(|_| stopped())?;
        receiver.recv().map_err(|_| stopped())
    }

    /// Consume a spare only after attaching it to the mandatory job cgroup.
    /// A confinement or transport failure poisons this template and reaps its
    /// entire process tree before returning the error.
    pub fn confine_probe(&mut self, policy: ClonePolicy) -> io::Result<ConfinedProbe> {
        self.request(|response| Request::Confine(Box::new(policy), response))
    }

    pub(super) fn reserve(&mut self) -> io::Result<Spare> {
        self.request(Request::Reserve)
    }
    pub(super) fn reap(&mut self, pid: u32) -> io::Result<i32> {
        self.request(|response| Request::Reap(pid, response))
    }

    fn request<T>(
        &mut self,
        request: impl FnOnce(SyncSender<io::Result<T>>) -> Request,
    ) -> io::Result<T> {
        let (response, receiver) = mpsc::sync_channel(1);
        self.sender
            .as_ref()
            .ok_or_else(stopped)?
            .send(request(response))
            .map_err(|_| stopped())?;
        let result = receiver.recv().map_err(|_| stopped()).and_then(|v| v);
        if result.is_err() {
            self.sender.take();
            if let Some(worker) = self.worker.take() {
                join(worker)?;
            }
        }
        result
    }

    /// Stop the template and confirm process-tree cleanup. Repeated calls are safe.
    pub fn shutdown(&mut self) -> io::Result<()> {
        let result = if let Some(sender) = self.sender.take() {
            let (response, receiver) = mpsc::sync_channel(1);
            if sender.send(Request::Shutdown(response)).is_ok() {
                receiver.recv().map_err(|_| stopped()).and_then(|v| v)
            } else {
                Err(stopped())
            }
        } else {
            Ok(())
        };
        if let Some(worker) = self.worker.take() {
            join(worker)?;
        }
        result
    }
}

impl Drop for Template {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            eprintln!("hypershell: template shutdown failed: {error}");
        }
    }
}

fn join(worker: JoinHandle<()>) -> io::Result<()> {
    worker
        .join()
        .map_err(|_| io::Error::other("template owner thread panicked"))
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "template owner stopped")
}

struct TemplateProcess {
    child: Child,
    input: ChildStdin,
    output: UnixStream,
    tree: Option<ProcessTree>,
    reaped: bool,
    exit_status: Option<ExitStatus>,
    spares: Vec<Spare>,
    target: usize,
    next_id: u64,
}

impl TemplateProcess {
    fn spawn(source: &str) -> io::Result<Self> {
        // Capture the process PID in the parent, not after a possible reparenting.
        let owner = std::process::id() as libc::pid_t;
        let (output, child_output) = UnixStream::pair()?;
        let mut command = Command::new("/usr/bin/python3");
        command
            .args(["-I", "-S", "-u", "-c", source])
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::from(OwnedFd::from(child_output)))
            .stderr(Stdio::null())
            .process_group(0);
        // SAFETY: this closure calls only raw syscalls and constructs errno-only
        // errors. All strings, FDs and process arguments were prepared above.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != owner {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                // CLOEXEC preserves Rust's exec-error pipe until exec itself;
                // closing that pipe here could hide an exec failure from spawn.
                if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 1u32 << 2) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let input = child.stdin.take().expect("piped template stdin");
        let mut process = Self {
            child,
            input,
            output,
            tree: None,
            reaped: false,
            exit_status: None,
            spares: Vec::new(),
            target: 0,
            next_id: 0,
        };
        process.tree = Some(ProcessTree::capture(process.child.id() as i32, false)?);
        for fd in [process.input.as_raw_fd(), process.output.as_raw_fd()] {
            // SAFETY: both owned pipe descriptors are live in this parent.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(process)
    }

    fn ready(&mut self) -> io::Result<TemplateInfo> {
        let info: TemplateInfo = self.read(Instant::now() + TIMEOUT)?;
        let mut keys = info.environment_keys.clone();
        keys.sort();
        if info.schema != 1
            || info.kind != "ready"
            || info.pid != self.child.id()
            || info.ppid != std::process::id()
            || info.threads != 1
            || !info.isolated
            || !info.no_site
            || !info.no_user_site
            || info.frozen_objects == 0
            || info.cwd != "/"
            || keys != ["LANG", "LC_ALL", "PATH"]
            || !valid_startup_fds(&info.open_fds)
            || info.sys_path.is_empty()
            || info
                .sys_path
                .iter()
                .any(|p| p.is_empty() || p == "/" || !p.starts_with('/'))
        {
            return Err(invalid("invalid template readiness proof"));
        }
        Ok(info)
    }

    fn fork_probe(&mut self) -> io::Result<ForkProbe> {
        let deadline = Instant::now() + TIMEOUT;
        self.write(b"{\"schema\":1,\"op\":\"fork_probe\"}\n", deadline)?;
        let probe: ForkProbe = self.read(deadline)?;
        if probe.schema != 1
            || probe.kind != "forked"
            || probe.pid <= 1
            || probe.pid == self.child.id()
            || probe.pid == std::process::id()
            || probe.parent_pid != self.child.id()
            || probe.threads != 1
            || probe.frozen_objects == 0
            || !probe.at_fork_before
            || !probe.at_fork_parent
            || !probe.at_fork_child
            || !probe.random_reseeded
            || probe.exit_code != 0
            || !probe.reaped
        {
            return Err(invalid("invalid template fork proof"));
        }
        Ok(probe)
    }

    fn spare_pids(&self) -> Vec<u32> {
        self.spares.iter().map(|spare| spare.pid).collect()
    }

    fn new_spare(&mut self) -> io::Result<Spare> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Reply {
            schema: u32,
            #[serde(rename = "type")]
            kind: String,
            pid: u32,
            parent_pid: u32,
        }
        let deadline = Instant::now() + TIMEOUT;
        self.write(b"{\"schema\":1,\"op\":\"spare\"}\n", deadline)?;
        let reply: Reply = self.read(deadline)?;
        if reply.schema != 1
            || reply.kind != "spare"
            || reply.parent_pid != self.child.id()
            || reply.pid <= 1
            || reply.pid > i32::MAX as u32
            || reply.pid == self.child.id()
            || reply.pid == std::process::id()
            || self.spares.iter().any(|spare| spare.pid == reply.pid)
        {
            return Err(invalid("invalid spare identity"));
        }
        // JSON is sent separately, before the one-byte ancillary marker. The
        // byte-wise JSON reader never consumes a byte carrying SCM_RIGHTS.
        let (marker, mut rights) = zygote_transport::receive(self.output.as_raw_fd(), 1, deadline)?;
        if marker != b"F" || rights.len() != 1 {
            return Err(invalid("invalid spare descriptor transfer"));
        }
        let channel = rights.pop().expect("one verified descriptor");
        let mut socket_type = 0i32;
        let mut length = std::mem::size_of_val(&socket_type) as libc::socklen_t;
        // SAFETY: live owned descriptor and correctly sized writable option.
        if unsafe {
            libc::getsockopt(
                channel.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut i32).cast(),
                &mut length,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if socket_type != libc::SOCK_SEQPACKET {
            return Err(invalid("spare channel is not seqpacket"));
        }
        let (ready, rights) =
            zygote_transport::receive(channel.as_raw_fd(), FRAME_LIMIT, deadline)?;
        if ready != b"R" || !rights.is_empty() {
            return Err(invalid("invalid spare readiness"));
        }
        Ok(Spare {
            pid: reply.pid,
            channel,
        })
    }

    fn reap_spare(&mut self, pid: u32) -> io::Result<i32> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Reply {
            schema: u32,
            #[serde(rename = "type")]
            kind: String,
            pid: u32,
            exit_code: i32,
        }
        let deadline = Instant::now() + TIMEOUT;
        self.write(
            format!("{{\"schema\":1,\"op\":\"reap\",\"pid\":{pid}}}\n").as_bytes(),
            deadline,
        )?;
        let reply: Reply = self.read(deadline)?;
        if reply.schema != 1 || reply.kind != "reaped" || reply.pid != pid {
            return Err(invalid("invalid clone reap proof"));
        }
        Ok(reply.exit_code)
    }

    fn ensure_spares(&mut self, count: usize) -> io::Result<Vec<u32>> {
        if count > MAX_SPARES {
            return Err(invalid("invalid spare target"));
        }
        self.target = count;
        while self.spares.len() > count {
            let spare = self.spares.pop().expect("excess spare");
            let pid = spare.pid;
            drop(spare); // EOF makes the waiting child fail closed with 125.
            if self.reap_spare(pid)? != 125 {
                return Err(invalid("idle spare exited unexpectedly"));
            }
        }
        while self.spares.len() < count {
            let spare = self.new_spare()?;
            self.spares.push(spare);
        }
        Ok(self.spare_pids())
    }

    fn confine_probe(&mut self, mut policy: ClonePolicy) -> io::Result<ConfinedProbe> {
        if policy.template_pid() != self.child.id() {
            return match policy.cleanup() {
                Ok(_) => Err(invalid("clone policy belongs to another template")),
                Err(error) => Err(io::Error::other(format!(
                    "wrong template; cleanup: {error}"
                ))),
            };
        }
        let spare = match self.spares.pop() {
            Some(spare) => spare,
            None => match self.new_spare() {
                Ok(spare) => spare,
                Err(error) => {
                    return match policy.cleanup() {
                        Ok(_) => Err(error),
                        Err(cleanup) => {
                            Err(io::Error::other(format!("{error}; cleanup: {cleanup}")))
                        }
                    }
                }
            },
        };
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| invalid("clone sequence exhausted"))?;
        let id = self.next_id;
        let pid = spare.pid;
        let cgroup_path = policy.cgroup_path().to_owned();
        let enforcement_report = policy.report().clone();
        let result = (|| {
            policy.attach(pid).map_err(io::Error::other)?;
            let rights = policy.transfer_fds().map_err(io::Error::other)?;
            let packet = serde_json::to_vec(
                &serde_json::json!({"schema":1,"op":"confine_probe","id":id,"seccomp_instructions":enforcement_report.seccomp_instructions}),
            )?;
            let deadline = Instant::now() + TIMEOUT;
            zygote_transport::send(spare.channel.as_raw_fd(), &packet, &rights, deadline)?;
            let (bytes, received) =
                zygote_transport::receive(spare.channel.as_raw_fd(), FRAME_LIMIT, deadline)?;
            if !received.is_empty() {
                return Err(invalid("clone returned unexpected descriptors"));
            }
            let reply: ConfinedReply = serde_json::from_slice(&bytes)
                .map_err(|_| invalid("invalid clone confinement reply"))?;
            if reply.schema != 1
                || reply.kind != "confined"
                || reply.id != id
                || reply.pid != pid
                || !reply.no_new_privs
                || !reply.landlock
                || !reply.seccomp
            {
                return Err(invalid("invalid clone confinement proof"));
            }
            Ok(reply)
        })();
        drop(spare);
        // On error, kill/drain the cgroup before asking the template to wait.
        // On success, preserve the child's actual exit status before teardown.
        let (reaped, cleanup) = if result.is_ok() {
            let reaped = self.reap_spare(pid);
            (reaped, policy.cleanup())
        } else {
            let cleanup = policy.cleanup();
            (self.reap_spare(pid), cleanup)
        };
        let mut errors = Vec::new();
        let reply = match result {
            Ok(reply) => Some(reply),
            Err(error) => {
                errors.push(error.to_string());
                None
            }
        };
        let exit_code = match reaped {
            Ok(code) => code,
            Err(error) => {
                errors.push(format!("clone reap: {error}"));
                125
            }
        };
        if reply.is_some() && exit_code != 0 {
            errors.push(format!("confined clone exited {exit_code}"));
        }
        let cgroup_stats = match cleanup {
            Ok(events) => Some(events),
            Err(error) => {
                errors.push(format!("clone cleanup: {error}"));
                None
            }
        };
        if !errors.is_empty() {
            return Err(io::Error::other(errors.join("; ")));
        }
        let reply = reply.expect("verified confinement reply");
        let cgroup_stats = cgroup_stats.expect("verified cleanup");
        self.ensure_spares(self.target)?;
        Ok(ConfinedProbe {
            id,
            pid,
            no_new_privs: reply.no_new_privs,
            landlock: reply.landlock,
            seccomp: reply.seccomp,
            filesystem_denied: reply.filesystem_denied,
            seccomp_denied: reply.seccomp_denied,
            template_protected: reply.template_protected,
            exit_code,
            reaped: true,
            cgroup_path,
            cgroup_stats,
            enforcement_report,
        })
    }

    fn shutdown(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        self.write(b"{\"schema\":1,\"op\":\"shutdown\"}\n", deadline)?;
        let reply: serde_json::Value = self.read(deadline)?;
        if reply != serde_json::json!({"schema":1,"type":"bye"}) {
            return Err(invalid("invalid template shutdown reply"));
        }
        wait_exited(self.child.id(), deadline)?;
        self.cleanup()?;
        if !self.exit_status.is_some_and(|status| status.success()) {
            return Err(invalid("template exited abnormally after shutdown reply"));
        }
        Ok(())
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if self.reaped {
            return Ok(());
        }
        let cleanup = match &mut self.tree {
            Some(tree) => tree.cleanup(),
            None => self.child.kill(),
        };
        // Never consume the direct child's status until the tree cleanup has
        // finished; its waitable PID pins the group identity against reuse.
        wait_exited(self.child.id(), Instant::now() + TIMEOUT)?;
        self.exit_status = Some(self.child.wait()?);
        self.reaped = true;
        cleanup
    }

    fn read<T: DeserializeOwned>(&mut self, deadline: Instant) -> io::Result<T> {
        let mut frame = Vec::new();
        loop {
            if frame.len() == FRAME_LIMIT {
                return Err(invalid("template frame exceeds limit"));
            }
            poll(self.output.as_raw_fd(), libc::POLLIN, deadline)?;
            // Read exactly through the newline, preserving following bytes.
            // This channel is private to the embedded, fixed-purpose bootstrap.
            let mut byte = [0u8];
            match self.output.read(&mut byte) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "template EOF")),
                Ok(_) if byte[0] == b'\n' => {
                    // Decode bounded semantic failures before the expected type,
                    // including callers that ask for an untyped JSON value.
                    if let Ok(failure) = serde_json::from_slice::<TemplateFailure>(&frame) {
                        if failure.schema == 1
                            && failure.kind == "error"
                            && (1..=64).contains(&failure.code.len())
                            && failure
                                .code
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("template error: {}", failure.code),
                            ));
                        }
                    }
                    return serde_json::from_slice(&frame)
                        .map_err(|_| invalid("invalid template JSON or schema"));
                }
                Ok(_) => frame.push(byte[0]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    }

    fn write(&mut self, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
        while !bytes.is_empty() {
            poll(self.input.as_raw_fd(), libc::POLLOUT, deadline)?;
            match self.input.write(bytes) {
                Ok(0) => return Err(stopped()),
                Ok(count) => bytes = &bytes[count..],
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl Drop for TemplateProcess {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("hypershell: template process-tree cleanup failed: {error}");
        }
    }
}

pub(super) fn poll(fd: i32, events: i16, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "template deadline exceeded",
            ));
        }
        let mut descriptor = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: descriptor points to exactly one valid pollfd.
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result > 0 {
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(stopped());
            }
            return Ok(());
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

fn wait_exited(pid: u32, deadline: Instant) -> io::Result<()> {
    loop {
        // SAFETY: waitid initializes the record and WNOWAIT retains ownership.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        } else if unsafe { info.si_pid() } != 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "template exit not confirmed",
            ));
        }
        thread::sleep(Duration::from_millis(2));
    }
}

fn valid_startup_fds(fds: &[i32]) -> bool {
    // CPython 3.14 may keep a read-only libffi trampoline FD after import
    // ctypes. Stdio must still be 0/1/2; extras are bounded and strictly
    // increasing. The trusted bootstrap admits only import-created, identity-
    // checked, read-only descriptors to executable file mappings.
    fds.len() >= 3
        && fds.len() <= 8
        && fds[..3] == [0, 1, 2]
        && fds.windows(2).all(|pair| pair[0] < pair[1])
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    /// E16 runs the real child path. A diagnostic can only be emitted after
    /// installation; invalid ruleset and BPF descriptors must instead exit125.
    #[test]
    fn confinement_failure_never_reports_success() {
        use std::{fs::File, os::fd::FromRawFd};
        let mut process = TemplateProcess::spawn(SOURCE).unwrap();
        process.ready().unwrap();
        for (run, invalid_bpf) in [(false, false), (false, true), (true, false), (true, true)] {
            let fixture = Fixture::new();
            let marker = fixture.0.join("user-code-executed");
            let spare = process.new_spare().unwrap();
            let ruleset: OwnedFd = if invalid_bpf {
                let handled_read_file = 1u64 << 2;
                // SAFETY: initialized UAPI ruleset attribute and exact size.
                let raw = unsafe {
                    libc::syscall(
                        libc::SYS_landlock_create_ruleset,
                        &handled_read_file,
                        8usize,
                        0,
                    )
                };
                assert!(
                    raw >= 0,
                    "E16 needs actual Landlock: {}",
                    io::Error::last_os_error()
                );
                unsafe { OwnedFd::from_raw_fd(raw as i32) }
            } else {
                File::open("/dev/null").unwrap().into()
            };
            // SAFETY: static name and supported sealable memfd flags.
            let raw = unsafe {
                libc::memfd_create(
                    c"e16-bpf".as_ptr(),
                    libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                )
            };
            assert!(raw >= 0);
            let mut bpf = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
            let code: u16 = if invalid_bpf { 0xffff } else { 6 };
            bpf.write_all(&code.to_ne_bytes()).unwrap();
            bpf.write_all(&[0, 0]).unwrap();
            bpf.write_all(&0x7fff0000u32.to_ne_bytes()).unwrap();
            let seals =
                libc::F_SEAL_SEAL | libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
            assert_eq!(
                unsafe { libc::fcntl(bpf.as_raw_fd(), libc::F_ADD_SEALS, seals) },
                0
            );
            let mut rights = vec![ruleset, bpf.into()];
            if run {
                let data = serde_json::to_vec(&serde_json::json!({"cwd":"/","env":{},"job":{"kind":"code","code":format!("open({:?}, 'w').write('unsafe execution')",marker)}})).unwrap();
                let raw = unsafe {
                    libc::memfd_create(
                        c"e16-job".as_ptr(),
                        libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                    )
                };
                assert!(raw >= 0);
                let mut payload = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
                payload.write_all(&data).unwrap();
                assert_eq!(
                    unsafe { libc::fcntl(payload.as_raw_fd(), libc::F_ADD_SEALS, seals) },
                    0
                );
                rights.push(payload.into());
                for _ in 0..3 {
                    rights.push(File::open("/dev/null").unwrap().into());
                }
            }
            let header = serde_json::to_vec(&serde_json::json!({"schema":1,"op":if run {"run"} else {"confine_probe"},"id":1,"seccomp_instructions":1})).unwrap();
            let deadline = Instant::now() + TIMEOUT;
            zygote_transport::send(spare.channel.as_raw_fd(), &header, &rights, deadline).unwrap();
            assert!(
                zygote_transport::receive(spare.channel.as_raw_fd(), FRAME_LIMIT, deadline)
                    .is_err(),
                "failed confinement emitted a success marker"
            );
            let pid = spare.pid;
            drop(spare);
            assert_eq!(process.reap_spare(pid).unwrap(), 125);
            assert!(
                !marker.exists(),
                "E16: user code executed after failed confinement"
            );
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        }
        process.fork_probe().unwrap();
        process.shutdown().unwrap();
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "hypershell-template-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn pid_file(&self) -> PathBuf {
            self.0.join("pid")
        }

        fn check_reaped(&self) {
            let pid = fs::read_to_string(self.pid_file()).unwrap();
            assert!(
                !PathBuf::from(format!("/proc/{pid}")).exists(),
                "owned template/clone was not reaped"
            );
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn patch(before: &str, after: &str) -> String {
        let source = SOURCE.replace("\r\n", "\n");
        let before = before.replace("\r\n", "\n");
        assert_eq!(source.matches(&before).count(), 1);
        source.replace(&before, after)
    }

    fn sealed_job_configuration(data: &[u8]) -> OwnedFd {
        use std::{fs::File, os::fd::FromRawFd};
        // SAFETY: a fixed terminated name and supported sealable memfd flags.
        let raw = unsafe {
            libc::memfd_create(
                c"w2-go-job".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(raw >= 0);
        let mut file = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        file.write_all(data).unwrap();
        let seals =
            libc::F_SEAL_SEAL | libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) },
            0
        );
        file.into()
    }

    #[test]
    fn confined_job_requires_the_private_go_byte_before_executing() {
        use crate::{
            capabilities,
            policy::{CompileContext, PolicyCompiler},
        };
        use std::{fs::File, sync::Arc};
        let probe = capabilities::probe().unwrap();
        if !(probe.landlock_ok && probe.nnp_ok && probe.seccomp_ok && probe.cgroup_writable) {
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_CGROUP_TESTS").is_none()
                    && std::env::var_os("HYPERSHELL_REQUIRE_ZYGOTE_CONFINEMENT").is_none(),
                "required ready/go kernel enforcement unavailable: {probe:?}"
            );
            eprintln!("SKIP reason=ready/go positive requires actual confinement and delegation");
            return;
        }
        for go in [None, Some(b'B'), Some(b'G')] {
            let fixture = Fixture::new();
            let scratch = fixture.0.join("scratch");
            fs::create_dir(&scratch).unwrap();
            let marker = scratch.join("user-code-executed");
            let context = CompileContext {
                workspace: fixture.0.clone(),
                job_scratch: scratch.clone(),
                home: fixture.0.clone(),
                uid: unsafe { libc::geteuid() },
            };
            let snapshot = PolicyCompiler::new(None)
                .compile_source(
                    "private-go",
                    r#"schema=1
abi_required=3
supervisor_required=false
[fs]
backend="plain"
tmp="host"
readonly=["{workspace}"]
writable=["{job_scratch}"]
[net]
mode="none"
[unix]
mode="deny"
[process]
clean_env=true
no_new_privs=true
interactive=false
[limits]
max_memory=67108864
max_processes=4
"#,
                    &context,
                    None,
                )
                .unwrap();
            let mut process = TemplateProcess::spawn(SOURCE).unwrap();
            process.ready().unwrap();
            let template_pid = process.child.id();
            let spare = process.new_spare().unwrap();
            let pid = spare.pid;
            let mut policy =
                ClonePolicy::prepare(Arc::new(snapshot), &probe, template_pid).unwrap();
            policy.attach(pid).unwrap();
            let leaf = policy.cgroup_path().to_owned();
            let mut rights = Vec::from(policy.transfer_fds().unwrap());
            let configuration = serde_json::to_vec(&serde_json::json!({
                "cwd":scratch,"env":{},
                "job":{"kind":"code","code":format!("open({marker:?}, 'w').write('ran after go')")}
            }))
            .unwrap();
            rights.push(sealed_job_configuration(&configuration));
            for _ in 0..3 {
                rights.push(
                    File::options()
                        .read(true)
                        .write(true)
                        .open("/dev/null")
                        .unwrap()
                        .into(),
                );
            }
            let header = serde_json::to_vec(&serde_json::json!({
                "schema":1,"op":"run","id":1,
                "seccomp_instructions":policy.report().seccomp_instructions
            }))
            .unwrap();
            let deadline = Instant::now() + TIMEOUT;
            zygote_transport::send(spare.channel.as_raw_fd(), &header, &rights, deadline).unwrap();
            drop(rights);
            let (ready, descriptors) =
                zygote_transport::receive(spare.channel.as_raw_fd(), FRAME_LIMIT, deadline)
                    .unwrap();
            assert_eq!(ready, b"C");
            assert!(descriptors.is_empty());
            assert!(
                !marker.exists(),
                "payload executed before the private go byte"
            );
            if let Some(byte) = go {
                zygote_transport::send(spare.channel.as_raw_fd(), &[byte], &[], deadline).unwrap();
            }
            drop(spare); // Missing GO becomes EOF; a wrong byte also exits125.
            assert_eq!(
                process.reap_spare(pid).unwrap(),
                if go == Some(b'G') { 0 } else { 125 }
            );
            policy.cleanup().unwrap();
            assert_eq!(marker.exists(), go == Some(b'G'));
            assert!(!leaf.exists());
            assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
            process.shutdown().unwrap();
            assert!(!PathBuf::from(format!("/proc/{template_pid}")).exists());
        }
    }

    #[test]
    fn confined_timeout_and_wrong_sequence_reap_the_pool_and_job_cgroup() {
        use crate::{
            capabilities,
            policy::{CompileContext, PolicyCompiler},
        };
        use std::sync::Arc;
        let probe = capabilities::probe().unwrap();
        if !probe.cgroup_writable {
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_CGROUP_TESTS").is_none()
                    && std::env::var_os("HYPERSHELL_REQUIRE_ZYGOTE_CONFINEMENT").is_none(),
                "required clone fault cgroup delegation unavailable"
            );
            eprintln!("SKIP reason=clone fault cleanup requires actual cgroup delegation");
            return;
        }
        for timeout in [true, false] {
            let fixture = Fixture::new();
            let scratch = fixture.0.join("scratch");
            fs::create_dir(&scratch).unwrap();
            let context = CompileContext {
                workspace: fixture.0.clone(),
                job_scratch: scratch,
                home: fixture.0.clone(),
                uid: unsafe { libc::geteuid() },
            };
            let snapshot = PolicyCompiler::new(None)
                .compile_source(
                    "clone-fault",
                    r#"schema=1
name="clone-fault"
abi_required=3
supervisor_required=false
[fs]
backend="plain"
tmp="host"
readonly=["{workspace}"]
writable=["{job_scratch}"]
[net]
mode="none"
[unix]
mode="deny"
[process]
clean_env=true
no_new_privs=true
interactive=false
[limits]
max_memory=67108864
max_processes=4
"#,
                    &context,
                    None,
                )
                .unwrap();
            let source = if timeout {
                format!(
                    "import time\n{}",
                    patch(
                        "_install_confinement(descriptors[0], program)",
                        "_install_confinement(descriptors[0], program)\n        time.sleep(30)"
                    )
                )
            } else {
                patch("\"id\": command[\"id\"]", "\"id\": command[\"id\"] + 1")
            };
            let mut template = Template::spawn_source(source).unwrap();
            let pid = template.pid();
            let spares = template.ensure_spares(2).unwrap();
            let policy = ClonePolicy::prepare(Arc::new(snapshot), &probe, pid).unwrap();
            let leaf = policy.cgroup_path().to_owned();
            let began = Instant::now();
            let error = template.confine_probe(policy).unwrap_err().to_string();
            assert!(
                error.contains(if timeout {
                    "deadline"
                } else {
                    "confinement proof"
                }),
                "{error}"
            );
            assert!(began.elapsed() < Duration::from_secs(8));
            assert!(!leaf.exists(), "failed job cgroup was not removed");
            for owned in spares.into_iter().chain([pid]) {
                assert!(
                    !PathBuf::from(format!("/proc/{owned}")).exists(),
                    "failed clone owner was not reaped"
                );
            }
            assert!(template.spare_pids().is_err());
        }
    }

    #[test]
    fn inherited_device_descriptor_is_reported_as_a_template_error() {
        let source = format!("import os\nheld = os.open('/dev/null', os.O_RDONLY)\n{SOURCE}");
        let error = Template::spawn_source(source)
            .err()
            .expect("inherited device fd must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error.to_string().contains("unexpected_descriptors"),
            "{error}"
        );
    }

    #[test]
    fn startup_json_eof_and_frame_limits_kill_and_reap_the_template() {
        for response in [
            "print('not-json', flush=True); import time; time.sleep(30)",
            "print('x'*4097, flush=True); import time; time.sleep(30)",
            "os._exit(125)",
        ] {
            let fixture = Fixture::new();
            let source = format!(
                "import os\nopen({:?},'w').write(str(os.getpid()))\n{response}\n",
                fixture.pid_file()
            );
            assert!(Template::spawn_source(source).is_err());
            fixture.check_reaped();
        }
    }

    #[test]
    fn startup_partial_frame_has_an_absolute_deadline_and_is_reaped() {
        let fixture = Fixture::new();
        let source = format!("import os,time,sys\nopen({:?},'w').write(str(os.getpid()))\nsys.stdout.write('{{');sys.stdout.flush();time.sleep(30)\n", fixture.pid_file());
        let began = Instant::now();
        let error = Template::spawn_source(source)
            .err()
            .expect("partial ready must fail");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(8));
        fixture.check_reaped();
    }

    #[test]
    fn request_timeout_reaps_template_and_live_probe_descendant() {
        let fixture = Fixture::new();
        let replacement = format!(
            "open({:?}, 'w').write(str(os.getpid()))\n            import time; time.sleep(30)",
            fixture.pid_file()
        );
        let source = patch(
            "_child_probe(write_fd, parent_pid, parent_random_state)",
            &replacement,
        );
        let mut template = Template::spawn_source(source).unwrap();
        let pid = template.pid();
        let began = Instant::now();
        assert_eq!(
            template.fork_probe().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(began.elapsed() < Duration::from_secs(8));
        assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
        fixture.check_reaped();
        assert!(template.fork_probe().is_err());
        template.shutdown().unwrap();
    }

    #[test]
    fn invalid_probe_reply_poisoned_owner_is_reaped() {
        let source = patch(
            "_send(fork_probe())",
            "sys.stdout.write('invalid\\n'); sys.stdout.flush()",
        );
        let mut template = Template::spawn_source(source).unwrap();
        let pid = template.pid();
        assert_eq!(
            template.fork_probe().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
        assert!(template.fork_probe().is_err());
    }

    #[test]
    fn multithreaded_template_never_forks() {
        let fixture = Fixture::new();
        // Add a genuine second kernel task only after ready. No production
        // switch or protocol command can run this test-only source injection.
        let injected = format!("import threading\n    event = threading.Event()\n    worker = threading.Thread(target=event.wait, daemon=True)\n    worker.start()\n    open({:?}, 'w').write(str(os.getpid()))\n    if thread_count() != 1:\n        raise TemplateError(\"template_multithreaded\")", fixture.pid_file());
        let source = patch("def fork_probe():\n    if thread_count() != 1:\n        raise TemplateError(\"template_multithreaded\")", &format!("def fork_probe():\n    {injected}"));
        let source = source.replace(
            "child_pid = os.fork()",
            "raise AssertionError('fork reached after unsafe template check')",
        );
        let mut process = TemplateProcess::spawn(&source).unwrap();
        process.ready().unwrap();
        let deadline = Instant::now() + TIMEOUT;
        process
            .write(b"{\"schema\":1,\"op\":\"fork_probe\"}\n", deadline)
            .unwrap();
        let error = process.read::<serde_json::Value>(deadline).unwrap_err();
        assert_eq!(error.to_string(), "template error: template_multithreaded");
        process.cleanup().unwrap();
        fixture.check_reaped();
    }

    #[test]
    fn shutdown_deadline_reclaims_the_owner() {
        let source = patch(
            "_send({\"schema\": SCHEMA, \"type\": \"bye\"})",
            "import time; time.sleep(30)",
        );
        let mut template = Template::spawn_source(source).unwrap();
        let pid = template.pid();
        assert_eq!(
            template.shutdown().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
        template.shutdown().unwrap();
    }

    #[test]
    fn shutdown_reply_cannot_hide_an_abnormal_exit() {
        let source = patch("                return 0", "                return 125");
        let mut template = Template::spawn_source(source).unwrap();
        let pid = template.pid();
        assert_eq!(
            template.shutdown().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
        template.shutdown().unwrap();
    }
}
