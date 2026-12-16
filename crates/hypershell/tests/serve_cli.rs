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

use serde_json::{json, Value};

const FRAME_LIMIT: usize = 8 * 1024 * 1024;
const PROFILE: &str = include_str!("../../../profiles/python-code.toml");

fn probe() -> &'static Value {
    static PROBE: OnceLock<Value> = OnceLock::new();
    PROBE.get_or_init(|| {
        let fixture = Fixture::new();
        let mut server = Server::stdio(&fixture);
        let response = server.client().hello();
        expect_type(&response, "hello_ok");
        server.client.take();
        assert_eq!(server.wait().code(), Some(0));
        response["probe"]
            .get("details")
            .unwrap_or(&response["probe"])
            .clone()
    })
}

fn execution_available() -> bool {
    let probe = probe();
    let available = unsafe { libc::geteuid() } != 0
        && ["namespace_ok", "nnp_ok", "seccomp_ok", "cgroup_writable"]
            .iter()
            .all(|key| probe[*key] == true);
    if !available {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_SERVE_CGROUP").is_none(),
            "ordinary-user SDK/CLI test prerequisite unavailable: {probe}"
        );
        eprintln!(
            "SKIP reason=requires ordinary-user isolation and delegated cgroup; report={probe}"
        );
    }
    available
}

struct Fixture {
    root: PathBuf,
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
        Self { root }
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
        if let Some(path) = probe()["cgroup_delegated_path"].as_str() {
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
        self.request(json!({"type":"hello", "proto":3}))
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

#[derive(Clone)]
struct Registration {
    instance_id: String,
    generation: u64,
    document_hash: String,
}

impl Registration {
    fn from_reply(response: &Value) -> Self {
        expect_type(response, "policy_ok");
        assert!(response["policy_hash"].is_null());
        let document_hash = response["document_hash"].as_str().unwrap().to_owned();
        assert_eq!(document_hash.len(), 64);
        let instance_id = response["instance_id"].as_str().unwrap().to_owned();
        assert!(!instance_id.is_empty());
        Self {
            instance_id,
            generation: response["generation"].as_u64().unwrap(),
            document_hash,
        }
    }

    fn validate_association(&self, response: &Value) {
        assert_eq!(response["instance_id"], self.instance_id);
        assert_eq!(response["generation"], self.generation);
        assert_eq!(response["document_hash"], self.document_hash);
    }

    fn forget(&self, client: &mut Client) -> Value {
        client.request(
            json!({"type":"policy.forget", "instance_id":self.instance_id,
            "generation":self.generation}),
        )
    }
}

fn register(client: &mut Client, fixture: &Fixture) -> Registration {
    Registration::from_reply(&client.request(json!({"type":"policy.register",
        "profile":"python-code", "workspace":fixture.root})))
}

struct Started {
    id: String,
    policy_hash: String,
}

fn run(client: &mut Client, policy: &Registration, script: &str) -> Started {
    run_argv(client, policy, &["/bin/sh", "-c", script])
}

fn run_argv(client: &mut Client, policy: &Registration, argv: &[&str]) -> Started {
    let response = client.request(json!({"type":"job.run", "instance_id":policy.instance_id,
        "generation":policy.generation, "argv":argv}));
    expect_type(&response, "job.started");
    policy.validate_association(&response);
    let policy_hash = response["policy_hash"].as_str().unwrap().to_owned();
    assert_eq!(policy_hash.len(), 64);
    Started {
        id: response["job_id"].as_str().unwrap().to_owned(),
        policy_hash,
    }
}

fn done(client: &mut Client, policy: &Registration, job: &Started) -> Value {
    let deadline = Instant::now() + Duration::from_secs(7);
    loop {
        let response =
            client.request(json!({"type":"job.wait", "job_id":job.id, "timeout_ms":1000}));
        if response["type"] == "job.done" {
            assert_eq!(response["job_id"], job.id);
            policy.validate_association(&response);
            assert_eq!(response["policy_hash"], job.policy_hash);
            assert_eq!(response["result"]["reaped"], true);
            assert_eq!(response["result"]["cleanup"]["completed"], true);
            assert_eq!(response["result"]["profile_hash"], job.policy_hash);
            return response["result"].clone();
        }
        expect_type(&response, "job.pending");
        assert!(Instant::now() < deadline, "job never completed");
    }
}

fn wait_for_marker(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "payload did not become ready: {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn job_tree_pids(client: &mut Client, job: &Started) -> Vec<u32> {
    fn descendants(root: u32, pids: &mut Vec<u32>) {
        pids.push(root);
        if let Ok(children) = fs::read_to_string(format!("/proc/{root}/task/{root}/children")) {
            for child in children.split_whitespace() {
                descendants(child.parse().unwrap(), pids);
            }
        }
    }
    // The PID is published only after the exec handshake; a fresh job may
    // briefly report none, so poll instead of racing the unwrap.
    let deadline = Instant::now() + Duration::from_secs(10);
    let info = loop {
        let info = client.request(json!({"type":"job.inspect", "job_id":job.id}));
        expect_type(&info, "job.info");
        if info["pid"].as_u64().is_some() || Instant::now() > deadline {
            break info;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut pids = Vec::new();
    descendants(info["pid"].as_u64().unwrap() as u32, &mut pids);
    pids
}

const LONG_JOB: &str = "trap '' INT TERM; /bin/sleep 30 & : > ready; wait";

fn assert_reaped(pids: &[u32]) {
    for pid in pids {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "payload PID {pid} was not reaped"
        );
    }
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
    assert_eq!(response["proto"], 3);
    assert!(response["version"].as_str().is_some());
    assert!(response["features"]
        .as_array()
        .unwrap()
        .contains(&json!("job.output")));
    assert!(response["probe"].is_object());
    server.client.take();
    assert_eq!(server.wait().code(), Some(0), "{}", server.diagnostics());
    fixture.clean(server.child.id());
}

#[test]
fn output_can_be_read_before_exit_and_replayed_until_forget() {
    // Exercise the real service even on hosts without a delegated cgroup.
    if unsafe { libc::geteuid() } == 0
        || ["namespace_ok", "nnp_ok", "seccomp_ok"]
            .iter()
            .any(|key| probe()[*key] != true)
    {
        assert!(std::env::var_os("HYPERSHELL_REQUIRE_SERVE_CGROUP").is_none());
        eprintln!("SKIP reason=requires ordinary-user isolation");
        return;
    }
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    let client = server.client();
    expect_type(&client.hello(), "hello_ok");
    let mut source: toml::Table = PROFILE.parse().unwrap();
    source["resources"] = toml::Value::Table(
        "mode='external'\nwall_time='15s'\nstdout_max='1MiB'\nstderr_max='1MiB'"
            .parse()
            .unwrap(),
    );
    let policy = Registration::from_reply(&client.request(json!({
        "type":"policy.register", "source":toml::to_string(&source).unwrap(), "workspace":fixture.root
    })));
    let started = client.request(json!({
        "type":"job.run", "instance_id":policy.instance_id, "generation":policy.generation,
        "stream_output":true, "argv":["/bin/sh","-c",
            "printf out; printf err >&2; while [ ! -f release ]; do sleep 0.02; done; printf '\\000\\377'"]
    }));
    expect_type(&started, "job.started");
    let job = Started {
        id: started["job_id"].as_str().unwrap().to_owned(),
        policy_hash: started["policy_hash"].as_str().unwrap().to_owned(),
    };
    let mut request = json!({"type":"job.output", "job_id":job.id, "timeout_ms":500});
    let deadline = Instant::now() + Duration::from_secs(7);
    loop {
        let page = client.request(request.clone());
        expect_type(&page, "job.output");
        assert_eq!(page["eof"], false, "{page}");
        assert_eq!(page["job_id"], job.id);
        request["stdout_offset"] = page["stdout_offset"].clone();
        request["stderr_offset"] = page["stderr_offset"].clone();
        if page["stdout_offset"] == 3 && page["stderr_offset"] == 3 {
            break;
        }
        assert!(Instant::now() < deadline, "no live output: {page}");
    }
    let replay = client.request(json!({"type":"job.output", "job_id":job.id}));
    assert_eq!(replay["stdout"], "b3V0");
    assert_eq!(replay["stderr"], "ZXJy");
    request["timeout_ms"] = 10.into();
    let empty = client.request(request.clone());
    assert_eq!(empty["stdout"], "");
    assert_eq!(empty["stderr"], "");
    assert_eq!(empty["eof"], false);
    expect_error(
        &client.request(json!({"type":"job.output", "job_id":job.id, "stdout_offset":4})),
        "invalid_request",
    );
    expect_type(
        &client.request(json!({"type":"job.wait", "job_id":job.id, "timeout_ms":0})),
        "job.pending",
    );
    fs::write(fixture.root.join("release"), []).unwrap();
    let result = done(client, &policy, &job);
    assert_eq!(result["stdout"], "b3V0AP8=");
    assert_eq!(result["stderr"], "ZXJy");
    request["max_bytes"] = 1.into();
    let page = client.request(request.clone());
    assert_eq!(page["stdout"], "AA==");
    assert_eq!(page["eof"], false);
    request["stdout_offset"] = page["stdout_offset"].clone();
    let tail = client.request(request.clone());
    assert_eq!(tail["stdout"], "/w==");
    assert_eq!(tail["eof"], true);
    expect_type(
        &client.request(json!({"type":"job.forget", "job_id":job.id})),
        "job.forgotten",
    );
    expect_error(&client.request(request), "unknown_job");
    let plain = run(client, &policy, "printf plain");
    expect_error(
        &client.request(json!({"type":"job.output", "job_id":plain.id})),
        "invalid_request",
    );
    assert_eq!(done(client, &policy, &plain)["stdout"], "cGxhaW4=");
    server.client.take();
    assert_eq!(server.wait().code(), Some(0));
    fixture.clean(server.child.id());
}

#[test]
fn stdio_register_run_wait_preserves_binary_streams_and_exit_reason() {
    if !execution_available() {
        return;
    }
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let policy = register(server.client(), &fixture);
    let job = run(
        server.client(),
        &policy,
        "printf '\\377\\000\\200\\177'; printf '\\000\\376\\201\\001' >&2; exit 7",
    );
    let result = done(server.client(), &policy, &job);
    assert_eq!(result["stdout"], "/wCAfw==");
    assert_eq!(result["stderr"], "AP6BAQ==");
    assert_eq!(result["exit_code"], 7);
    assert_eq!(result["reason"], json!({"kind":"exited", "code":7}));
    assert_eq!(result["generation"], policy.generation);
    server.client.take();
    assert_eq!(server.wait().code(), Some(0));
    fixture.clean(server.child.id());
    assert!(
        !server.diagnostics().contains('\u{fffd}'),
        "binary child stderr must stay in its frame"
    );
}

#[test]
fn builtin_default_profile_requires_real_execution_support() {
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let policy = Registration::from_reply(&server.client().request(json!({
        "type":"policy.register", "profile":"default", "workspace":fixture.root,
    })));
    let response = server
        .client()
        .request(json!({"type":"job.run", "instance_id":policy.instance_id,
        "generation":policy.generation, "argv":["/bin/echo", "ok"]}));
    if execution_available() {
        expect_type(&response, "job.started");
        let job = Started {
            id: response["job_id"].as_str().unwrap().to_owned(),
            policy_hash: response["policy_hash"].as_str().unwrap().to_owned(),
        };
        let result = done(server.client(), &policy, &job);
        assert_eq!(result["exit_code"], 0);
        assert_eq!(result["stdout"], "b2sK");
        assert_eq!(result["stderr"], "");
    } else {
        expect_error(&response, "policy_unsupported");
        assert_eq!(response["exit_code"], 126);
        assert_eq!(response["document_hash"], policy.document_hash);
        assert!(response["policy_hash"].is_null());
        assert_eq!(
            server.client().request(json!({"type":"job.list"}))["jobs"],
            json!([])
        );
    }
    server.client.take();
    assert_eq!(server.wait().code(), Some(0));
    fixture.clean(server.child.id());
}

#[test]
fn handshake_versions_and_deferred_pool_are_explicit() {
    let fixture = Fixture::new();
    for (request, expected) in [
        (json!({"type":"job.list"}), "hello_required"),
        (json!({"type":"hello", "proto":2}), "unsupported_version"),
    ] {
        let mut server = Server::stdio(&fixture);
        expect_error(&server.client().request(request), expected);
        server.client.take();
        assert!(!server.wait().success());
    }
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    expect_error(&server.client().hello(), "unexpected_hello");
    for request in [
        json!({"type":"pool.ensure", "workers":1}),
        json!({"type":"pool.drop"}),
    ] {
        expect_error(&server.client().request(request), "policy_unsupported");
    }
    let policy = register(server.client(), &fixture);
    expect_error(
        &server
            .client()
            .request(json!({"type":"job.run", "instance_id":policy.instance_id,
            "generation":policy.generation, "code":"print('payload must not run')",
            "pool":"python-code"})),
        "policy_unsupported",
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
fn register_and_run_reject_invalid_declarations_unknown_instances_and_job_fields() {
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    for request in [
        json!({"type":"policy.register", "profile":"default", "source":"version=1"}),
        json!({"type":"policy.register", "snapshot":{"version":1,"generation":999}}),
        json!({"type":"job.run", "generation":999, "argv":["/bin/true"]}),
        json!({"type":"job.wait", "job_id":"not-issued", "timeout_ms":1001}),
        json!({"type":"job.output", "job_id":"not-issued", "timeout_ms":1001}),
        json!({"type":"job.output", "job_id":"not-issued", "max_bytes":0}),
        json!({"type":"job.output", "job_id":"not-issued", "max_bytes":1048577}),
    ] {
        expect_type(&server.client().request(request), "error");
    }
    let invalid = server
        .client()
        .request(json!({"type":"policy.register", "source":"version=1"}));
    expect_error(&invalid, "policy_invalid");
    assert!(invalid["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue["path"] == "identity"));
    let declared = Registration::from_reply(&server.client().request(json!({
        "type":"policy.register", "source":PROFILE, "workspace":fixture.root,
    })));
    for (request, expected) in [
        (
            json!({"type":"job.run", "instance_id":"old-service", "generation":declared.generation,
            "argv":["/bin/true"]}),
            "unknown_policy",
        ),
        (
            json!({"type":"job.run", "instance_id":declared.instance_id, "generation":declared.generation,
            "argv":["/bin/true"], "restrictions":{"capability_add":["CAP_CHOWN"]}}),
            "invalid_request",
        ),
    ] {
        expect_error(&server.client().request(request), expected);
    }
    assert_eq!(
        server.client().request(json!({"type":"job.list"}))["jobs"],
        json!([])
    );
}

#[test]
fn exec_rules_follow_registered_generation_and_create_no_denied_job() {
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    let client = server.client();
    expect_type(&client.hello(), "hello_ok");
    let mut source: toml::Table = PROFILE.parse().unwrap();
    let exec_rules: toml::Table = r#"
default = "deny"
allowlist = [['/usr/bin/python3', '-S', '-c', 'import sys; print(sys.argv[1])', 'one argument']]
denylist = [['/bin/sh', '*']]
"#
    .parse()
    .unwrap();
    source.insert("exec_rules".into(), exec_rules.into());
    let source = toml::to_string(&source).unwrap();
    let strict = Registration::from_reply(&client.request(json!({
        "type": "policy.register", "source": source, "workspace": fixture.root,
    })));
    let other = register(client, &fixture);
    assert_ne!(strict.generation, other.generation);
    let denied = client.request(json!({
        "type": "job.run", "instance_id": strict.instance_id, "generation": strict.generation,
        "argv": ["/bin/sh", "-c", "printf unexpected > marker"],
    }));
    expect_error(&denied, "command_permission_denied");
    assert_eq!(denied["exit_code"], 126);
    assert!(denied["message"]
        .as_str()
        .unwrap()
        .contains("exec_rules.denylist[0]"));
    assert_eq!(denied["document_hash"], strict.document_hash);
    assert!(denied["policy_hash"].is_null(), "{denied}");
    assert!(denied.get("job_id").is_none(), "{denied}");
    assert_eq!(
        client.request(json!({"type": "job.list"}))["jobs"],
        json!([])
    );
    assert!(!fixture.root.join("marker").exists());

    if execution_available() {
        let allowed = run_argv(
            client,
            &strict,
            &[
                "/usr/bin/python3",
                "-S",
                "-c",
                "import sys; print(sys.argv[1])",
                "one argument",
            ],
        );
        let result = done(client, &strict, &allowed);
        assert_eq!(result["exit_code"], 0, "{result}");
        assert_eq!(result["stdout"], "b25lIGFyZ3VtZW50Cg==", "{result}");
    }
}

#[test]
fn wait_poll_kill_and_forget_observe_terminal_cleanup() {
    if !execution_available() {
        return;
    }
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let policy = register(server.client(), &fixture);
    let job = run(server.client(), &policy, LONG_JOB);
    wait_for_marker(&fixture.root.join("ready"));
    let pids = job_tree_pids(server.client(), &job);
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.wait", "job_id":job.id, "timeout_ms":0})),
        "job.pending",
    );
    expect_error(&policy.forget(server.client()), "policy_in_use");
    expect_error(
        &server
            .client()
            .request(json!({"type":"job.forget", "job_id":job.id})),
        "job_not_reaped",
    );
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.kill", "job_id":job.id})),
        "job.killed",
    );
    let result = done(server.client(), &policy, &job);
    assert_eq!(result["reason"]["kind"], "killed");
    assert_eq!(result["exit_code"], 137);
    assert_reaped(&pids);
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.forget", "job_id":job.id})),
        "job.forgotten",
    );
    let forgotten = policy.forget(server.client());
    expect_type(&forgotten, "policy.forgotten");
    assert_eq!(forgotten["instance_id"], policy.instance_id);
    assert_eq!(forgotten["generation"], policy.generation);
    expect_error(
        &server
            .client()
            .request(json!({"type":"job.inspect", "job_id":job.id})),
        "unknown_job",
    );
    server.client.take();
    assert_eq!(server.wait().code(), Some(0));
    fixture.clean(server.child.id());
}

#[test]
fn stdio_disconnect_cancels_and_reaps_the_owned_process_tree() {
    if !execution_available() {
        return;
    }
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let policy = register(server.client(), &fixture);
    let job = run(server.client(), &policy, LONG_JOB);
    wait_for_marker(&fixture.root.join("ready"));
    let pids = job_tree_pids(server.client(), &job);
    server.client.take();
    assert_eq!(server.wait().code(), Some(0), "{}", server.diagnostics());
    assert_reaped(&pids);
    fixture.clean(server.child.id());
}

#[test]
fn stdio_sigterm_reclaims_running_and_queued_jobs_during_wait() {
    if !execution_available() {
        return;
    }
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let policy = register(server.client(), &fixture);
    let first = run(server.client(), &policy, LONG_JOB);
    wait_for_marker(&fixture.root.join("ready"));
    let pids = job_tree_pids(server.client(), &first);
    let second = run(
        server.client(),
        &policy,
        &LONG_JOB.replace("ready", "ready-second"),
    );
    assert_ne!(first.id, second.id);
    assert_ne!(first.policy_hash, second.policy_hash);
    expect_type(
        &server
            .client()
            .request(json!({"type":"job.inspect", "job_id":second.id})),
        "job.info",
    );
    server
        .client()
        .send(json!({"type":"job.wait", "job_id":first.id, "timeout_ms":1000}));
    assert_eq!(
        server.signal(libc::SIGTERM).code(),
        Some(143),
        "{}",
        server.diagnostics()
    );
    assert_reaped(&pids);
    fixture.clean(server.child.id());
}

#[test]
fn sigterm_interrupts_a_full_stdio_response_pipe_after_job_cleanup() {
    if !execution_available() {
        return;
    }
    let fixture = Fixture::new();
    let mut server = Server::stdio(&fixture);
    expect_type(&server.client().hello(), "hello_ok");
    let policy = register(server.client(), &fixture);
    let job = run(
        server.client(),
        &policy,
        "exec /usr/bin/python3 -I -c \"import sys; sys.stdout.buffer.write(b'x'*131072)\"",
    );
    server
        .client()
        .send(json!({"type":"job.wait", "job_id":job.id, "timeout_ms":1000}));
    let deadline = Instant::now() + Duration::from_secs(5);
    while fs::read_dir(fixture.root.join("automatic"))
        .unwrap()
        .count()
        != 0
    {
        assert!(Instant::now() < deadline, "output workload did not finish");
        std::thread::sleep(Duration::from_millis(5));
    }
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
