#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Private temporary storage is a job-owned directory enforced by Landlock;
//! absolute host /tmp, /var/tmp, and /dev/shm paths are never remapped.

use hypershell_core::{
    capabilities::{self, ProbeReport},
    execution::{ExecutionBackend, JobResult, JobSpec, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    ffi::{CStr, OsStr},
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};

const CASE: &str = "HYPERSHELL_PRIVATE_TMP_CASE";
const EXPECTED_TMP: &str = "HYPERSHELL_EXPECTED_TMP";
const EXPECTED_CWD: &str = "HYPERSHELL_EXPECTED_CWD";
const OTHER_TMP: &str = "HYPERSHELL_OTHER_TMP";
const INHERITED_CHILD: &str = "HYPERSHELL_PRIVATE_TMP_INHERITED_CHILD";

fn kernel() -> Option<&'static ProbeReport> {
    static PROBE: OnceLock<Option<ProbeReport>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let report = capabilities::probe().expect("probe private tmp test kernel");
            assert!(
                std::env::var_os("HYPERSHELL_REQUIRE_PRIVATE_TMP_CGROUP").is_none()
                    || (report.namespace_ok && report.nnp_ok && report.seccomp_ok && report.cgroup_writable),
                "required private tmp test lacks mandatory isolation or actual cgroup delegation: {report:?}"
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
    host_sentinels: Vec<PathBuf>,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "hypershell-private-tmp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let root = Path::new("/tmp").join(&name);
        for directory in ["workspace", "home"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(root.join("workspace/keep"), "workspace contents").unwrap();
        let host_sentinels = ["/tmp", "/var/tmp", "/dev/shm"]
            .map(|directory| Path::new(directory).join(format!("{name}-host")))
            .to_vec();
        for sentinel in &host_sentinels {
            fs::write(sentinel, "unmodified host temporary data").unwrap();
        }
        Self {
            root,
            host_sentinels,
        }
    }

    fn scratch(&self, name: &str) -> PathBuf {
        self.root.join(format!("job-{name}"))
    }

    fn snapshot(&self, backend: &str, name: &str) -> Arc<PolicySnapshot> {
        self.custom_snapshot(backend, name, "\"{job_scratch}\"", "", true)
    }

    fn custom_snapshot(
        &self,
        backend: &str,
        name: &str,
        writable: &str,
        extra_readonly: &str,
        clean_env: bool,
    ) -> Arc<PolicySnapshot> {
        let libraries = if cfg!(target_arch = "x86_64") {
            r#""/usr/bin", "/usr/lib64""#
        } else {
            r#""/usr/bin", "/usr/lib""#
        };
        let source = format!(
            r#"schema = 1
abi_required = 1
supervisor_required = false
[fs]
backend = {backend:?}
tmp = "private"
readonly = [{:?}, {libraries}, "{{workspace}}"{extra_readonly}]
writable = [{writable}]
[net]
mode = "host"
[unix]
mode = "deny"
[process]
clean_env = {clean_env}
no_new_privs = true
interactive = false
[degrade]
allow = ["no_cgroup"]
"#,
            std::env::current_exe().unwrap()
        );
        Arc::new(
            PolicyCompiler::new(None)
                .compile_source(
                    "private-tmp-test",
                    &source,
                    &CompileContext {
                        workspace: self.root.join("workspace"),
                        job_scratch: self.scratch(name),
                        home: self.root.join("home"),
                        uid: unsafe { libc::geteuid() },
                    },
                    None,
                )
                .unwrap(),
        )
    }

    fn job(&self, backend: &str, name: &str, case: &str) -> JobSpec {
        self.job_with_snapshot(self.snapshot(backend, name), backend, name, case)
    }

    fn job_with_snapshot(
        &self,
        snapshot: Arc<PolicySnapshot>,
        backend: &str,
        name: &str,
        case: &str,
    ) -> JobSpec {
        let mut job = JobSpec::new(
            snapshot,
            [std::env::current_exe().unwrap().into_os_string()],
        );
        job.env.insert(CASE.into(), case.into());
        job.env.insert(
            EXPECTED_TMP.into(),
            self.scratch(name).join("tmp").into_os_string(),
        );
        job.env.insert(
            EXPECTED_CWD.into(),
            if backend == "plain" {
                self.root.join("workspace")
            } else {
                self.scratch(name)
            }
            .into_os_string(),
        );
        for (index, path) in self.host_sentinels.iter().enumerate() {
            job.env.insert(
                format!("HYPERSHELL_HOST_TMP_{index}").into(),
                path.clone().into_os_string(),
            );
        }
        job
    }

    fn assert_removed(&self, name: &str) {
        assert!(
            !self.scratch(name).exists(),
            "private temporary lease was not removed"
        );
        assert_eq!(
            fs::read_to_string(self.root.join("workspace/keep")).unwrap(),
            "workspace contents"
        );
        for path in &self.host_sentinels {
            assert_eq!(
                fs::read_to_string(path).unwrap(),
                "unmodified host temporary data"
            );
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
        for path in &self.host_sentinels {
            fs::remove_file(path).unwrap();
        }
    }
}

fn assert_completed(result: &JobResult, probe: &ProbeReport) {
    assert!(result.reaped);
    assert_eq!(result.cgroup_stats.is_some(), probe.cgroup_writable);
}

#[test]
fn scratch_private_tmp_has_private_permissions_environment_and_writable_storage() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let result = runtime
        .run(fixture.job("scratch", "scratch", "normal"))
        .unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(
        result.stdout,
        fixture
            .scratch("scratch")
            .join("tmp")
            .as_os_str()
            .as_bytes()
    );
    assert_completed(&result, probe);
    fixture.assert_removed("scratch");
}

#[test]
fn plain_private_tmp_keeps_workspace_and_its_original_cwd() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let result = runtime
        .run(fixture.job("plain", "plain", "normal"))
        .unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(
        result.stdout,
        fixture.scratch("plain").join("tmp").as_os_str().as_bytes()
    );
    assert_completed(&result, probe);
    fixture.assert_removed("plain");
}

#[test]
fn explicit_environment_overrides_cannot_replace_private_tmp() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for backend in ["plain", "scratch"] {
        let name = format!("override-{backend}");
        let mut job = fixture.job(backend, &name, "normal");
        for (key, value) in [
            ("TMPDIR", "/tmp"),
            ("TMP", "/var/tmp"),
            ("TEMP", "/dev/shm"),
        ] {
            job.env.insert(key.into(), value.into());
        }
        let result = runtime.run(job).unwrap();
        assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
        fixture.assert_removed(&name);
    }
}

#[test]
fn inherited_environment_cannot_replace_private_tmp() {
    if std::env::var_os(INHERITED_CHILD).is_none() {
        // Environment changes are confined to a new process; parallel tests
        // never mutate the embedding process's environment.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inherited_environment_cannot_replace_private_tmp",
                "--nocapture",
            ])
            .env(INHERITED_CHILD, "1")
            .env("TMPDIR", "/tmp")
            .env("TMP", "/var/tmp")
            .env("TEMP", "/dev/shm")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "inherited environment child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let snapshot = fixture.custom_snapshot("plain", "inherited", "\"{job_scratch}\"", "", false);
    let job = fixture.job_with_snapshot(snapshot, "plain", "inherited", "normal");
    assert!(!job.env.contains_key(OsStr::new("TMPDIR")));
    let result = runtime.run(job).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    fixture.assert_removed("inherited");
}

#[test]
fn host_temporary_files_are_denied_and_jobs_cannot_access_each_others_tmp() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    let second = runtime
        .prepare(&fixture.job("scratch", "second", "normal"))
        .unwrap();
    let other = fixture.scratch("second").join("tmp/other-secret");
    fs::write(&other, "other job secret").unwrap();
    let mut first = fixture.job("scratch", "first", "isolated");
    first
        .env
        .insert(OTHER_TMP.into(), other.clone().into_os_string());
    let result = runtime.run(first).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_eq!(fs::read_to_string(&other).unwrap(), "other job secret");
    fixture.assert_removed("first");
    let handle = runtime.execute(second).unwrap();
    let result = runtime.wait(&handle, Duration::from_secs(3)).unwrap();
    assert_eq!(result.reason, TerminationReason::Exited { code: 0 });
    assert_completed(&result, probe);
    fixture.assert_removed("second");
}

#[test]
fn prepared_drop_timeout_and_setup_failure_clean_private_tmp_for_both_backends() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for backend in ["plain", "scratch"] {
        let name = format!("prepared-{backend}");
        let prepared = runtime
            .prepare(&fixture.job(backend, &name, "normal"))
            .unwrap();
        assert!(fixture.scratch(&name).join("tmp").is_dir());
        drop(prepared);
        fixture.assert_removed(&name);
        for (suffix, expected) in [
            ("timeout", TerminationReason::Timeout),
            (
                "setup",
                TerminationReason::SetupFailed {
                    stage: hypershell_core::enforcement::Stage::Chdir,
                    errno: libc::ENOENT,
                },
            ),
        ] {
            let name = format!("{suffix}-{backend}");
            let mut job = fixture.job(backend, &name, "hang");
            job.timeout = Some(Duration::from_millis(80));
            if suffix == "setup" {
                job.cwd = Some(fixture.root.join("missing-cwd"));
            }
            let result = runtime.run(job).unwrap();
            assert_eq!(result.reason, expected);
            assert_completed(&result, probe);
            fixture.assert_removed(&name);
        }
    }
}

#[test]
fn wide_host_temporary_grants_are_rejected_before_execution_without_leaks() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for (index, host) in ["/tmp", "/var/tmp", "/dev/shm"].into_iter().enumerate() {
        for writable_grant in [false, true] {
            let name = format!("wide-{index}-{writable_grant}");
            let writable = if writable_grant {
                format!("\"{{job_scratch}}\", {host:?}")
            } else {
                "\"{job_scratch}\"".into()
            };
            let readonly = if writable_grant {
                String::new()
            } else {
                format!(", {host:?}")
            };
            let snapshot = fixture.custom_snapshot("plain", &name, &writable, &readonly, true);
            assert!(runtime
                .prepare(&fixture.job_with_snapshot(snapshot, "plain", &name, "must-not-exec"))
                .is_err());
            fixture.assert_removed(&name);
        }
    }
}

#[test]
fn private_tmp_requires_explicit_writable_coverage_and_never_adds_a_grant() {
    let Some(probe) = kernel() else { return };
    let runtime = Runtime::new(probe.clone()).unwrap();
    let fixture = Fixture::new();
    for backend in ["plain", "scratch"] {
        let name = format!("no-grant-{backend}");
        let snapshot = fixture.custom_snapshot(backend, &name, "", "", true);
        assert!(runtime
            .prepare(&fixture.job_with_snapshot(snapshot, backend, &name, "must-not-exec"))
            .is_err());
        fixture.assert_removed(&name);
    }
}

fn env_path(name: &str) -> PathBuf {
    std::env::var_os(name).map(PathBuf::from).unwrap()
}

fn denied_host(path: &Path) {
    assert!(
        matches!(
            fs::read(path).unwrap_err().raw_os_error(),
            Some(libc::ENOENT | libc::EACCES | libc::EPERM)
        ),
        "hidden host path {} must not be readable",
        path.display()
    );
    assert!(
        matches!(
            fs::write(path, "must be denied")
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOENT | libc::EROFS | libc::EACCES | libc::EPERM)
        ),
        "hidden host path {} must not be writable",
        path.display()
    );
}

extern "C" fn payload_entry() {
    let case = unsafe { libc::getenv(c"HYPERSHELL_PRIVATE_TMP_CASE".as_ptr()) };
    if case.is_null() {
        return;
    }
    let case = unsafe { CStr::from_ptr(case) }.to_bytes();
    unsafe { libc::alarm(5) };
    let private_tmp = env_path(EXPECTED_TMP);
    match case {
        b"normal" | b"isolated" => {
            assert_eq!(std::env::current_dir().unwrap(), env_path(EXPECTED_CWD));
            for key in ["TMPDIR", "TMP", "TEMP"] {
                assert_eq!(env_path(key), private_tmp);
            }
            assert_eq!(std::env::temp_dir(), private_tmp);
            assert_eq!(
                fs::metadata(&private_tmp).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(private_tmp.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            fs::write(private_tmp.join("created"), "private temp data").unwrap();
            assert_eq!(
                fs::read_to_string(private_tmp.join("created")).unwrap(),
                "private temp data"
            );
            for index in 0..3 {
                denied_host(&env_path(&format!("HYPERSHELL_HOST_TMP_{index}")));
            }
            if case == b"isolated" {
                denied_host(&env_path(OTHER_TMP));
            }
            write_all(1, private_tmp.as_os_str().as_bytes());
        }
        b"hang" => {
            fs::write(private_tmp.join("started"), "private temp data").unwrap();
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        b"must-not-exec" => unsafe { libc::_exit(120) },
        _ => unsafe { libc::_exit(121) },
    }
    unsafe { libc::_exit(0) }
}

fn write_all(fd: i32, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if written <= 0 {
            unsafe { libc::_exit(122) }
        }
        bytes = &bytes[written as usize..];
    }
}

#[used]
#[link_section = ".init_array"]
static PAYLOAD_ENTRY: extern "C" fn() = payload_entry;
