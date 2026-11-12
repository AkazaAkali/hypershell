#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Independent clients exercise the shipped server's framing and ownership.

use std::{
    fs,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

use hypershell_core::capabilities::{self, ProbeReport};
use serde_json::{json, Value};

const FRAME_LIMIT: usize = 8 * 1024 * 1024;

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let probe = capabilities::probe().expect("probe server test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_SERVE_CGROUP").is_none()
                    || (probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok && probe.cgroup_writable),
                "required server test lacks mandatory isolation or actual cgroup delegation: {probe:?}"
            );
            if probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok {
                Some(probe)
            } else {
                eprintln!("SKIP reason=namespace/NNP/seccomp unavailable; report={probe:?}");
                None
            }
        })
        .as_ref()
}

fn shipped_usr_has_nested_mount() -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .is_some_and(|mounts| {
            mounts.lines().any(|line| {
                line.split_whitespace()
                    .nth(4)
                    .is_some_and(|path| path.starts_with("/usr/"))
            })
        })
}

struct Fixture {
    root: PathBuf,
    profile: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-serve-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        for name in ["home", "config", "automatic"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let profile = root.join("serve.toml");
        let source = r#"schema = 1
name = "serve-test"
abi_required = 3
supervisor_required = false
[fs]
backend = "scratch"
tmp = "private"
readonly = ["/usr/bin", "/usr/lib64", "/etc/ld.so.cache"]
writable = ["{job_scratch}", "/dev/null"]
[net]
mode = "none"
[unix]
mode = "deny"
[limits]
timeout = 5000
max_output_bytes = 1048576
[process]
clean_env = true
no_new_privs = true
interactive = false
[degrade]
allow = ["no_cgroup"]
"#;
        // Only this explicit test fixture selects native system libraries.
        let source = if cfg!(target_arch = "aarch64") {
            source.replace("\"/usr/lib64\"", "\"/usr/lib\"")
        } else {
            source.into()
        };
        fs::write(&profile, source).unwrap();
        Self { root, profile }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hypershell"));
        command
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("TMPDIR", self.root.join("automatic"));
        command
    }

    fn clean(&self, server_pid: u32) {
        assert_eq!(
            fs::read_dir(self.root.join("automatic")).unwrap().count(),
            0,
            "server left automatically allocated scratch behind"
        );
        if let Some(path) = kernel().and_then(|probe| probe.cgroup_delegated_path.as_ref()) {
            let prefix = format!("hypershell.{server_pid}.");
            assert!(
                !fs::read_dir(path).unwrap().any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&prefix)),
                "server left its cgroup leaf behind"
            );
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

trait ReadFd: Read + AsRawFd {}
impl<T: Read + AsRawFd> ReadFd for T {}

struct Client {
    input: Box<dyn Write>,
    output: Box<dyn ReadFd>,
    next_id: u64,
}

impl Client {
    fn send(&mut self, mut value: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        value
            .as_object_mut()
            .unwrap()
            .insert("id".into(), id.into());
        let body = serde_json::to_vec(&value).unwrap();
        self.input
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        self.input.write_all(&body).unwrap();
        self.input.flush().unwrap();
        id
    }

    fn receive(&mut self) -> Value {
        let mut header = [0; 4];
        self.read_exact(&mut header).expect("response header");
        let len = u32::from_be_bytes(header) as usize;
        assert!(len > 0 && len <= FRAME_LIMIT, "bad response length {len}");
        let mut body = vec![0; len];
        self.read_exact(&mut body).expect("response body");
        serde_json::from_slice(&body).expect("UTF-8 JSON response")
    }

    fn read_exact(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(7);
        while !bytes.is_empty() {
            let mut fd = libc::pollfd {
                fd: self.output.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            if remaining == 0 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let result = unsafe { libc::poll(&mut fd, 1, remaining.min(i32::MAX as u128) as i32) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if result == 0 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let count = self.output.read(bytes)?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes = &mut bytes[count..];
        }
        Ok(())
    }

    fn request(&mut self, value: Value) -> Value {
        let id = self.send(value);
        let response = self.receive();
        assert_eq!(response["id"], id, "response correlation");
        response
    }

    fn hello(&mut self) -> Value {
        self.request(json!({"type":"hello", "proto":2}))
    }
}

struct Server {
    child: Child,
    client: Option<Client>,
    log: PathBuf,
}

impl Server {
    fn stdio(fixture: &Fixture) -> Self {
        let log = fixture.root.join("stdio.log");
        let mut child = fixture
            .command()
            .args(["serve", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let client = Client {
            input: Box::new(child.stdin.take().unwrap()),
            output: Box::new(child.stdout.take().unwrap()),
            next_id: 1,
        };
        Self {
            child,
            client: Some(client),
            log,
        }
    }

    fn client(&mut self) -> &mut Client {
        self.client.as_mut().unwrap()
    }
    fn diagnostics(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(7);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "server did not exit: {}",
                self.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn signal(&mut self, signal: i32) -> ExitStatus {
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
        self.wait()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.client.take();
        if self.child.try_wait().unwrap().is_none() {
            unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
            let deadline = Instant::now() + Duration::from_secs(6);
            while self.child.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.child.try_wait().unwrap().is_none() {
                let _ = self.child.kill();
            }
        }
        let _ = self.child.wait();
    }
}

fn expect_type(response: &Value, expected: &str) {
    assert_eq!(response["type"], expected, "{response}");
}

fn expect_error(response: &Value, expected: &str) {
    expect_type(response, "error");
    assert_eq!(response["code"], expected, "{response}");
}

fn register(client: &mut Client, fixture: &Fixture, scratch: &str) -> u64 {
    let response = client.request(json!({"type":"policy.register",
        "source":fs::read_to_string(&fixture.profile).unwrap(),
        "workspace":fixture.root, "job_scratch":fixture.root.join(scratch)}));
    expect_type(&response, "policy_ok");
    let generation = response["generation"].as_u64().unwrap();
    assert_eq!(response["snapshot"]["generation"], generation);
    assert_eq!(
        response["snapshot"]["profile_hash"],
        response["profile_hash"]
    );
    generation
}

fn run(client: &mut Client, generation: u64, script: &str) -> String {
    let response = client.request(json!({"type":"job.run", "generation":generation,
        "argv":["/bin/sh", "-c", script]}));
    expect_type(&response, "job.started");
    response["job_id"].as_str().unwrap().to_owned()
}

fn done(client: &mut Client, job_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(7);
    loop {
        let response =
            client.request(json!({"type":"job.wait", "job_id":job_id, "timeout_ms":1000}));
        if response["type"] == "job.done" {
            assert_eq!(response["job_id"], job_id);
            assert_eq!(response["result"]["reaped"], true);
            return response["result"].clone();
        }
        expect_type(&response, "job.pending");
        assert!(Instant::now() < deadline, "job never completed");
    }
}

fn ready(path: &Path) -> Vec<u32> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = fs::read_to_string(path.join("ready")) {
            let pids: Vec<u32> = text.lines().filter_map(|line| line.parse().ok()).collect();
            if pids.len() == 2 {
                return pids;
            }
        }
        assert!(
            Instant::now() < deadline,
            "payload did not become ready: {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

const LONG_JOB: &str = "trap '' INT TERM; /bin/sleep 30 & child=$!; printf '%s\\n%s\\n' \"$$\" \"$child\" > ready; wait";

fn reaped(pids: &[u32], scratch: &Path) {
    for pid in pids {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "payload PID {pid} was not reaped"
        );
    }
    assert!(
        !scratch.exists(),
        "scratch {} was not removed",
        scratch.display()
    );
}

#[test]
fn serve_requires_stdio_and_rejects_removed_socket_commands() {
    let fixture = Fixture::new();
    for args in [
        vec!["serve"],
        vec!["serve", "--stdio", "--stdio"],
        vec!["serve", "--stdio", "--socket", "test"],
        vec!["serve", "--socket"],
        vec!["serve", "--socket", "/tmp/hypershell.sock"],
        vec!["serve", "--socket", ""],
        vec!["serve", "--socket", "bad name"],
        vec!["serve", "--unknown"],
        vec!["serve", "--socket", "control"],
        vec!["ps"],
        vec!["inspect", "job"],
        vec!["kill", "job"],
    ] {
        let output = fixture.command().args(&args).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "args={args:?}, stderr={:?}",
            output.stderr
        );
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn stdio_hello_reports_the_frozen_version_and_clean_eof_exits() {
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    let response = server.client().hello();
    expect_type(&response, "hello_ok");
    assert_eq!(response["proto"], 2);
    assert!(response["version"].as_str().is_some());
    assert!(response["features"].is_array());
    assert!(response["probe"].is_object());
    server.client.take();
    assert_eq!(server.wait().code(), Some(0), "{}", server.diagnostics());
    fixture.clean(server.child.id());
}

#[test]
fn stdio_register_run_wait_preserves_binary_streams_and_exit_reason() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let generation = register(server.client(), &fixture, "binary-job");
    let id = run(
        server.client(),
        generation,
        "printf '\\377\\000\\200\\177'; printf '\\000\\376\\201\\001' >&2; exit 7",
    );
    let result = done(server.client(), &id);
    assert_eq!(result["stdout"], json!("/wCAfw=="));
    assert_eq!(result["stderr"], json!("AP6BAQ=="));
    assert_eq!(result["exit_code"], 7);
    assert_eq!(result["reason"], json!({"kind":"exited", "code":7}));
    assert_eq!(result["generation"], generation);
    assert!(!fixture.root.join("binary-job").exists());
    server.client.take();
    assert_eq!(server.wait().code(), Some(0));
    fixture.clean(server.child.id());
    assert!(
        !server.diagnostics().contains("\\u{fffd}"),
        "binary child stderr must stay in its frame"
    );
}

#[test]
fn builtin_default_profile_runs_with_delegation_and_fails_closed_without_it() {
    let Some(probe) = kernel() else { return };
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let scratch = fixture.root.join("builtin-job");
    let registered = server
        .client()
        .request(json!({"type":"policy.register", "profile":"default",
        "workspace":fixture.root, "job_scratch":scratch}));
    expect_type(&registered, "policy_ok");
    assert_eq!(registered["snapshot"]["profile_name"], "default");
    assert_eq!(
        registered["snapshot"]["requirements"]["degrade_allow"],
        json!([])
    );
    let response = server.client().request(json!({"type":"job.run",
        "generation":registered["generation"], "argv":["/bin/echo", "ok"]}));
    if probe.cgroup_writable && shipped_usr_has_nested_mount() {
        expect_error(&response, "execution_failed");
        assert_eq!(response["exit_code"], 126);
        assert!(
            response["message"].as_str().unwrap_or("").contains("nested mount"),
            "{response}"
        );
        eprintln!(
            "VERIFIED REFUSAL: shipped default profile rejected before echo because /usr contains a nested mount"
        );
    } else if probe.cgroup_writable {
        expect_type(&response, "job.started");
        let result = done(server.client(), response["job_id"].as_str().unwrap());
        assert_eq!(result["exit_code"], 0);
        assert_eq!(result["stdout"], json!("b2sK"));
        assert_eq!(result["stderr"], json!(""));
    } else {
        expect_error(&response, "execution_failed");
        assert_eq!(response["exit_code"], 126);
        assert!(response["message"].as_str().unwrap().contains("cgroup"));
        let listed = server.client().request(json!({"type":"job.list"}));
        assert_eq!(listed["jobs"], json!([]));
    }
    assert!(!scratch.exists());
    server.client.take();
    assert_eq!(server.wait().code(), Some(0));
    fixture.clean(server.child.id());
}

#[test]
fn handshake_versions_and_pool_lifecycle_are_explicit() {
    let fixture = Fixture::new();
    for (request, expected) in [
        (json!({"type":"job.list"}), "hello_required"),
        (json!({"type":"hello", "proto":1}), "unsupported_version"),
    ] {
        let mut server = Server::stdio(&fixture);
        expect_error(&server.client().request(request), expected);
        server.client.take();
        assert!(!server.wait().success());
    }
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    expect_error(&server.client().hello(), "unexpected_hello");
    for workers in [0, 33] {
        expect_error(
            &server
                .client()
                .request(json!({"type":"pool.ensure", "workers":workers})),
            "invalid_request",
        );
    }
    expect_error(
        &server
            .client()
            .request(json!({"type":"pool.ensure", "profile":"missing-profile"})),
        "policy_rejected",
    );
    let ready = server
        .client()
        .request(json!({"type":"pool.ensure", "workers":1}));
    expect_type(&ready, "pool.ready");
    assert_eq!(ready["profile"], "python-code");
    assert_eq!(ready["workers"], 1);
    assert_eq!(ready["spare_pids"].as_array().unwrap().len(), 1);
    assert!(ready["template_pid"].as_u64().unwrap() > 1);
    let repeated = server
        .client()
        .request(json!({"type":"pool.ensure", "workers":1}));
    assert_eq!(repeated["template_pid"], ready["template_pid"]);
    assert_eq!(repeated["spare_pids"], ready["spare_pids"]);
    expect_type(
        &server.client().request(json!({"type":"pool.drop"})),
        "pool.dropped",
    );
    expect_error(
        &server.client().request(json!({"type":"unknown.method"})),
        "invalid_request",
    );
}

#[test]
fn truncated_oversized_empty_and_invalid_json_frames_are_bounded_errors() {
    let fixture = Fixture::new();
    let frames = [
        vec![0, 0],
        vec![0, 0, 0, 7, b'{'],
        ((FRAME_LIMIT + 1) as u32).to_be_bytes().to_vec(),
        vec![0; 4],
        vec![0, 0, 0, 1, b'{'],
        vec![0, 0, 0, 1, 0xff],
    ];
    for bytes in frames {
        let mut server = Server::stdio(&fixture);
        server.client().input.write_all(&bytes).unwrap();
        server.client.take();
        assert!(
            !server.wait().success(),
            "malformed input {bytes:?} was accepted"
        );
        fixture.clean(server.child.id());
    }
}

#[test]
fn register_and_run_reject_ambiguous_policy_unknown_generation_and_broadening() {
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    for request in [
        json!({"type":"policy.register", "profile":"default", "source":"schema=1"}),
        json!({"type":"policy.register", "snapshot":{"schema":1,"generation":999}}),
        json!({"type":"job.run", "generation":999, "argv":["/bin/true"]}),
        json!({"type":"job.wait", "job_id":"not-issued", "timeout_ms":1001}),
    ] {
        expect_type(&server.client().request(request), "error");
    }
    let response = server.client().request(json!({"type":"policy.register",
        "source":fs::read_to_string(&fixture.profile).unwrap(),
        "workspace":fixture.root, "job_scratch":fixture.root.join("rejected"),
        "project":"schema=1\n[net]\nmode='host'\n"}));
    expect_type(&response, "error");
    assert!(!fixture.root.join("rejected").exists());
    let response = server.client().request(json!({"type":"job.list"}));
    expect_type(&response, "job.list");
    assert_eq!(response["jobs"], json!([]));
}

#[test]
fn wait_poll_kill_and_forget_observe_terminal_cleanup() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let generation = register(server.client(), &fixture, "killed-job");
    let id = run(server.client(), generation, LONG_JOB);
    let pids = ready(&fixture.root.join("killed-job"));
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.wait", "job_id":id, "timeout_ms":0})),
        "job.pending",
    );
    expect_type(
        &server
            .client()
            .request(json!({"type":"policy.forget", "generation":generation})),
        "error",
    );
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.forget", "job_id":id})),
        "error",
    );
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.kill", "job_id":id})),
        "job.killed",
    );
    let result = done(server.client(), &id);
    assert_eq!(result["reason"]["kind"], "killed", "{result}");
    assert_eq!(result["exit_code"], 137);
    reaped(&pids, &fixture.root.join("killed-job"));
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.forget", "job_id":id})),
        "job.forgotten",
    );
    expect_type(
        &server
            .client()
            .request(json!({"type":"policy.forget", "generation":generation})),
        "policy.forgotten",
    );
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.inspect", "job_id":id})),
        "error",
    );
}

#[test]
fn stdio_disconnect_cancels_and_reaps_the_owned_process_tree() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let generation = register(server.client(), &fixture, "disconnect-job");
    run(server.client(), generation, LONG_JOB);
    let pids = ready(&fixture.root.join("disconnect-job"));
    server.client.take();
    assert_eq!(server.wait().code(), Some(0), "{}", server.diagnostics());
    reaped(&pids, &fixture.root.join("disconnect-job"));
    fixture.clean(server.child.id());
}

#[test]
fn stdio_sigterm_reclaims_running_and_queued_jobs_during_wait() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let generation = register(server.client(), &fixture, "shutdown-job");
    let id = run(server.client(), generation, LONG_JOB);
    let pids = ready(&fixture.root.join("shutdown-job"));
    // Reusing one scratch-owning generation concurrently must fail rather
    // than adopting the running job's directory or deleting its contents.
    let duplicate = server
        .client()
        .request(json!({"type":"job.run", "generation":generation,
        "argv":["/bin/echo", "must-not-execute"]}));
    expect_type(&duplicate, "error");
    assert_eq!(duplicate["exit_code"], 126);
    assert!(fixture.root.join("shutdown-job/ready").exists());
    let other_generation = register(server.client(), &fixture, "shutdown-other");
    let queued_id = run(server.client(), other_generation, LONG_JOB);
    // The MVP launcher executes jobs serially. Its queued plan already owns
    // scratch and must be discarded during shutdown before entering exec.
    assert!(fixture.root.join("shutdown-other/tmp").is_dir());
    assert!(!fixture.root.join("shutdown-other/ready").exists());
    let queued = server
        .client()
        .request(json!({"type":"job.inspect", "job_id":queued_id}));
    expect_type(&queued, "job.info");
    assert_eq!(queued["state"], "prepared");
    server
        .client()
        .send(json!({"type":"job.wait", "job_id":id, "timeout_ms":1000}));
    assert_eq!(
        server.signal(libc::SIGTERM).code(),
        Some(143),
        "{}",
        server.diagnostics()
    );
    reaped(&pids, &fixture.root.join("shutdown-job"));
    assert!(!fixture.root.join("shutdown-other").exists());
    fixture.clean(server.child.id());
}

#[test]
fn sigterm_interrupts_a_full_stdio_response_pipe_after_job_cleanup() {
    let Some(_) = kernel() else { return };
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let generation = register(server.client(), &fixture, "output-job");
    let id = run(
        server.client(),
        generation,
        "exec /usr/bin/python3 -I -c \"import sys; sys.stdout.buffer.write(b'x'*131072)\"",
    );
    server
        .client()
        .send(json!({"type":"job.wait", "job_id":id, "timeout_ms":1000}));
    let deadline = Instant::now() + Duration::from_secs(5);
    while fixture.root.join("output-job").exists() {
        assert!(Instant::now() < deadline, "output workload did not finish");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Do not consume stdout: a byte-array result exceeds pipe capacity.
    std::thread::sleep(Duration::from_millis(100));
    assert!(server.child.try_wait().unwrap().is_none());
    assert_eq!(
        server.signal(libc::SIGTERM).code(),
        Some(143),
        "{}",
        server.diagnostics()
    );
    fixture.clean(server.child.id());
}
