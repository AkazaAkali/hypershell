#![cfg(target_os = "linux")]

use hypershell_core::{
    enforcement::LaunchError,
    filesystem,
    policy::{
        CompileContext, FsBackend as BackendKind, PolicyCompiler, PolicyError, PolicySnapshot,
    },
};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-filesystem-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["workspace", "scratch", "home"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        Self(root)
    }

    fn snapshot(&self, backend: &str, tmp: &str) -> PolicySnapshot {
        self.snapshot_at(backend, tmp, &self.0.join("scratch"))
    }

    fn snapshot_at(&self, backend: &str, tmp: &str, scratch: &Path) -> PolicySnapshot {
        PolicyCompiler::new(None)
            .compile_source(
                "filesystem-test",
                &format!(
                    r#"schema = 1
[fs]
backend = {backend:?}
tmp = {tmp:?}
readonly = ["{{workspace}}"]
writable = ["{{job_scratch}}"]
"#
                ),
                &CompileContext {
                    workspace: self.0.join("workspace"),
                    job_scratch: scratch.to_owned(),
                    home: self.0.join("home"),
                    uid: unsafe { libc::getuid() },
                },
                None,
            )
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn plain_preparation_preserves_original_policy_paths_and_ownership() {
    let fixture = Fixture::new();
    let snapshot = fixture.snapshot("plain", "host");
    let prepared = filesystem::prepare(&snapshot).unwrap();
    assert_eq!(prepared.backend(), BackendKind::Plain);
    assert_eq!(prepared.workspace_root(), snapshot.workspace_root());
    assert_eq!(prepared.readonly(), snapshot.fs().readonly());
    assert_eq!(prepared.writable(), snapshot.fs().writable());
    drop(prepared);
    assert!(fixture.0.join("workspace").is_dir());
    assert!(fixture.0.join("scratch").is_dir());
}

#[test]
fn workspace_backend_returns_unsupported_without_touching_files() {
    let fixture = Fixture::new();
    let workspace = fixture.snapshot("workspace", "host");
    assert!(matches!(
        filesystem::prepare(&workspace),
        Err(LaunchError::Unsupported(_))
    ));
    assert!(fixture.0.join("workspace").is_dir());
}

#[test]
fn scratch_and_private_tmp_refuse_to_adopt_existing_paths() {
    let fixture = Fixture::new();
    let scratch = fixture.snapshot("scratch", "host");
    assert!(matches!(
        filesystem::prepare(&scratch),
        Err(LaunchError::InvalidPlan(_))
    ));
    let private_tmp = fixture.snapshot("plain", "private");
    assert!(matches!(
        filesystem::prepare(&private_tmp),
        Err(LaunchError::InvalidPlan(_))
    ));
}

#[test]
fn private_tmp_is_owned_for_plain_and_scratch_without_expanding_grants() {
    for backend in ["plain", "scratch"] {
        let fixture = Fixture::new();
        let root = fixture.0.join("private-job");
        let snapshot = fixture.snapshot_at(backend, "private", &root);
        let prepared = filesystem::prepare(&snapshot).unwrap();
        assert_eq!(
            prepared.private_tmp_path(),
            Some(root.join("tmp").as_path())
        );
        assert_eq!(prepared.scratch_path(), Some(root.as_path()));
        assert_eq!(prepared.readonly(), snapshot.fs().readonly());
        assert_eq!(prepared.writable(), snapshot.fs().writable());
        assert_eq!(
            fs::metadata(root.join("tmp")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        if backend == "plain" {
            assert_eq!(prepared.workspace_root(), fixture.0.join("workspace"));
        } else {
            assert_eq!(prepared.workspace_root(), root);
        }
        fs::write(root.join("tmp/file"), b"discard").unwrap();
        drop(prepared);
        assert!(!root.exists());
        assert!(fixture.0.join("workspace").exists());
    }
}

fn custom_private_snapshot(fixture: &Fixture, root: &Path, grants: &str) -> PolicySnapshot {
    try_custom_private_snapshot(fixture, root, grants).unwrap()
}

fn try_custom_private_snapshot(
    fixture: &Fixture,
    root: &Path,
    grants: &str,
) -> Result<PolicySnapshot, PolicyError> {
    PolicyCompiler::new(None).compile_source(
        "private-tmp-test",
        &format!("schema = 1\n[fs]\nbackend = 'plain'\ntmp = 'private'\n{grants}"),
        &CompileContext {
            workspace: fixture.0.join("workspace"),
            job_scratch: root.to_owned(),
            home: fixture.0.join("home"),
            uid: unsafe { libc::getuid() },
        },
        None,
    )
}

#[test]
fn private_tmp_requires_existing_writable_authority_for_its_exact_directory() {
    for grant in ["writable = []", "writable = ['{job_scratch}/different']"] {
        let fixture = Fixture::new();
        let root = fixture.0.join("private-job");
        let snapshot = custom_private_snapshot(&fixture, &root, grant);
        assert!(matches!(
            filesystem::prepare(&snapshot),
            Err(LaunchError::InvalidPlan(_))
        ));
        assert!(!root.exists());
    }
    let fixture = Fixture::new();
    let root = fixture.0.join("private-job");
    let snapshot = custom_private_snapshot(&fixture, &root, "writable = ['{job_scratch}/tmp']");
    let prepared = filesystem::prepare(&snapshot).unwrap();
    assert_eq!(prepared.writable(), [root.join("tmp")]);
    drop(prepared);
    assert!(!root.exists());
}

#[test]
fn private_tmp_rejects_host_temporary_roots_and_broad_ancestors() {
    for host in ["/tmp", "/var/tmp", "/dev/shm", "/var", "/"] {
        let fixture = Fixture::new();
        let root = fixture.0.join("private-job");
        let compiled = try_custom_private_snapshot(
            &fixture,
            &root,
            &format!("readonly = [{host:?}]\nwritable = ['{{job_scratch}}']"),
        );
        match compiled {
            Ok(snapshot) => assert!(matches!(
                filesystem::prepare(&snapshot),
                Err(LaunchError::InvalidPlan(_))
            )),
            // A broad root can already conflict with the mandatory Docker or
            // user-bus denies. Earlier policy rejection is equally fail-closed.
            Err(PolicyError::Invalid(_)) => {}
            Err(error) => panic!("unexpected policy I/O failure: {error}"),
        }
        assert!(!root.exists());
    }
}

#[test]
fn private_tmp_rejects_canonical_host_aliases_and_writable_broad_roots() {
    let fixture = Fixture::new();
    let root = fixture.0.join("private-job");
    symlink("/tmp", fixture.0.join("tmp-alias")).unwrap();
    let snapshot = custom_private_snapshot(
        &fixture,
        &root,
        &format!(
            "readonly = [{:?}]\nwritable = ['{{job_scratch}}']",
            fixture.0.join("tmp-alias")
        ),
    );
    assert!(filesystem::prepare(&snapshot).is_err());
    let snapshot = custom_private_snapshot(&fixture, &root, "writable = ['/tmp']");
    assert!(filesystem::prepare(&snapshot).is_err());
    assert!(!root.exists());
}

#[test]
fn scratch_preparation_owns_exactly_its_new_root_without_expanding_grants() {
    let fixture = Fixture::new();
    let root = fixture.0.join("new-job");
    let snapshot = fixture.snapshot_at("scratch", "host", &root);
    let prepared = filesystem::prepare(&snapshot).unwrap();
    assert_eq!(prepared.backend(), BackendKind::Scratch);
    assert_eq!(prepared.workspace_root(), root);
    assert_eq!(prepared.scratch_path(), Some(root.as_path()));
    assert_eq!(prepared.readonly(), snapshot.fs().readonly());
    assert_eq!(prepared.writable(), snapshot.fs().writable());
    fs::write(root.join("payload-output"), b"discard").unwrap();
    assert!(filesystem::prepare(&snapshot).is_err());
    drop(prepared);
    assert!(!root.exists());
    // A policy may be reused sequentially, but cannot share one active root.
    let prepared = filesystem::prepare(&snapshot).unwrap();
    drop(prepared);
    assert!(!root.exists());
    assert!(fixture.0.join("scratch").exists());
    assert!(fixture.0.join("workspace").exists());
}

#[test]
fn scratch_rejects_writable_grants_outside_its_owned_root() {
    let fixture = Fixture::new();
    let root = fixture.0.join("new-job");
    let snapshot = PolicyCompiler::new(None)
        .compile_source(
            "scratch-bad-grant",
            r#"schema = 1
[fs]
backend = "scratch"
tmp = "host"
writable = ["{workspace}"]
"#,
            &CompileContext {
                workspace: fixture.0.join("workspace"),
                job_scratch: root.clone(),
                home: fixture.0.join("home"),
                uid: unsafe { libc::getuid() },
            },
            None,
        )
        .unwrap();
    assert!(matches!(
        filesystem::prepare(&snapshot),
        Err(LaunchError::InvalidPlan(_))
    ));
    assert!(!root.exists());
    assert!(fixture.0.join("workspace").exists());
}

#[test]
fn scratch_null_device_exception_does_not_authorize_other_external_paths() {
    let fixture = Fixture::new();
    for (index, extra) in [
        "/dev/null",
        "/dev",
        "/dev/zero",
        "/dev/null-other",
        "{workspace}",
    ]
    .into_iter()
    .enumerate()
    {
        let root = fixture.0.join(format!("device-job-{index}"));
        let snapshot = PolicyCompiler::new(None)
            .compile_source(
                "scratch-device",
                &format!(
                    "schema=1\n[fs]\nbackend='scratch'\ntmp='host'\nwritable=['{{job_scratch}}',{extra:?}]"
                ),
                &CompileContext {
                    workspace: fixture.0.join("workspace"),
                    job_scratch: root.clone(),
                    home: fixture.0.join("home"),
                    uid: unsafe { libc::getuid() },
                },
                None,
            )
            .unwrap();
        if extra == "/dev/null" {
            let prepared = filesystem::prepare(&snapshot).unwrap();
            assert!(prepared.writable().contains(&PathBuf::from("/dev/null")));
            assert_eq!(prepared.scratch_path(), Some(root.as_path()));
            drop(prepared);
        } else {
            assert!(matches!(
                filesystem::prepare(&snapshot),
                Err(LaunchError::InvalidPlan(_))
            ));
        }
        assert!(!root.exists());
    }
    let snapshot = fixture.snapshot_at("scratch", "host", &fixture.0.join("without-device"));
    let prepared = filesystem::prepare(&snapshot).unwrap();
    assert!(!prepared.writable().contains(&PathBuf::from("/dev/null")));
}
