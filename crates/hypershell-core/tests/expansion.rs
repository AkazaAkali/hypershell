//! Per-job filesystem additions: `add_read_only` / `add_read_write` grants the
//! calling Agent approved, applied after narrowing and before denies.

use hypershell_core::policy::{
    AccessMode, CompileContext, JobFilesystemRestrictions, JobRestrictions, PolicyCompiler,
    PolicyDeclaration, PolicyError, PolicySnapshot,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "hypershell-expansion-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        for dir in [
            "work/limited",
            "extra/data/.git/hooks",
            "extra/data/sub",
            "extra/denied",
            "extra/optional/sub",
            "extra/upgrade",
            "outside",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        Self { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn context(&self) -> CompileContext {
        CompileContext {
            workspace: self.path("work"),
            job_scratch: self.root.clone(),
            agent_root: PathBuf::new(),
            uid: 0,
        }
    }

    /// The python-code profile with fixture-local read-only paths and a deny.
    fn source(&self) -> String {
        include_str!("../../../profiles/python-code.toml")
            .lines()
            .map(|line| {
                if line.starts_with("read_only_if_exists = ") {
                    // One existing optional grant, one that is missing, and a
                    // dangling link inside the denied directory.
                    format!(
                        "read_only_if_exists = [{:?}, {:?}, {:?}]",
                        self.path("extra/optional"),
                        self.path("outside/absent"),
                        self.path("extra/denied/dangling"),
                    )
                } else if line.starts_with("read_only = ") {
                    format!(
                        "read_only = [\"/usr\", {:?}, {:?}]",
                        self.path("extra/upgrade"),
                        self.path("extra/data/.git"),
                    )
                } else if line == "deny = []" {
                    format!("deny = [{:?}]", self.path("extra/denied"))
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn try_prepare(
        &self,
        filesystem: JobFilesystemRestrictions,
    ) -> Result<PolicySnapshot, PolicyError> {
        PolicyCompiler::new(None).prepare(
            "test",
            &PolicyDeclaration::parse(&self.source()).unwrap(),
            &self.context(),
            1,
            &JobRestrictions {
                filesystem: Some(filesystem),
                ..JobRestrictions::default()
            },
        )
    }

    fn prepare(&self, filesystem: JobFilesystemRestrictions) -> PolicySnapshot {
        self.try_prepare(filesystem).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect()
}

fn add(read_only: &[PathBuf], read_write: &[PathBuf]) -> JobFilesystemRestrictions {
    JobFilesystemRestrictions {
        add_read_only: text(read_only),
        add_read_write: text(read_write),
        ..JobFilesystemRestrictions::default()
    }
}

fn entries(snapshot: &PolicySnapshot) -> Vec<(AccessMode, &Path)> {
    snapshot
        .expansion()
        .unwrap_or_default()
        .iter()
        .map(|entry| (entry.mode, entry.path.as_path()))
        .collect()
}

fn has(paths: &[PathBuf], path: &Path) -> bool {
    paths.iter().any(|candidate| candidate == path)
}

#[test]
fn an_added_write_grant_keeps_nested_profile_readonly_paths() {
    let fixture = Fixture::new();
    let data = fixture.path("extra/data");
    let snapshot = fixture.prepare(add(&[], &[data.clone()]));
    assert!(has(snapshot.fs().writable(), &data));
    assert!(has(snapshot.fs().readonly(), &data.join(".git")));
    assert_eq!(
        entries(&snapshot),
        [(AccessMode::ReadWrite, data.as_path())]
    );
    assert_eq!(snapshot.expansion(), Some(snapshot.fs().added()));
}

#[test]
fn added_read_grants_never_downgrade_writable_paths() {
    let fixture = Fixture::new();
    let limited = fixture.path("work/limited");
    let outside = fixture.path("outside");
    let snapshot = fixture.prepare(add(&[limited.clone(), outside.clone()], &[]));
    assert!(!has(snapshot.fs().readonly(), &limited));
    assert!(has(snapshot.fs().readonly(), &outside));
    assert_eq!(
        entries(&snapshot),
        [(AccessMode::ReadOnly, outside.as_path())]
    );
}

#[test]
fn grants_the_profile_already_has_add_nothing() {
    let fixture = Fixture::new();
    let snapshot = fixture.prepare(add(
        &[fixture.path("extra/upgrade")],
        &[fixture.path("work/limited")],
    ));
    assert!(snapshot.expansion().is_none());
}

#[test]
fn active_optional_readonly_grants_already_count_as_readable() {
    let fixture = Fixture::new();
    let optional = fixture.path("extra/optional");
    // The grant itself and a path inside it are already readable.
    let snapshot = fixture.prepare(add(&[optional.clone(), optional.join("sub")], &[]));
    assert!(snapshot.expansion().is_none());
    assert!(has(snapshot.fs().readonly(), &optional));
    assert!(!has(snapshot.fs().readonly(), &optional.join("sub")));
}

#[cfg(unix)]
#[test]
fn a_dangling_optional_grant_under_a_deny_does_not_fail_preparation() {
    let fixture = Fixture::new();
    std::os::unix::fs::symlink(
        fixture.path("missing-target"),
        fixture.path("extra/denied/dangling"),
    )
    .unwrap();
    // The deny removes the dangling grant before its existence is checked,
    // with or without additions in the job.
    for filesystem in [
        JobFilesystemRestrictions::default(),
        add(&[fixture.path("outside")], &[]),
        add(
            &[fixture.path("extra/optional")],
            &[fixture.path("extra/data")],
        ),
        // Narrowing drops the dangling grant, then an addition covers it.
        JobFilesystemRestrictions {
            read_only: Some(vec!["/usr".into()]),
            ..add(&[], &[fixture.path("extra")])
        },
    ] {
        let snapshot = fixture.prepare(filesystem);
        assert!(!has(
            snapshot.fs().readonly(),
            &fixture.path("extra/denied/dangling")
        ));
    }
}

#[test]
fn a_profile_readonly_path_can_be_upgraded_to_read_write() {
    let fixture = Fixture::new();
    let upgrade = fixture.path("extra/upgrade");
    let git = fixture.path("extra/data/.git");
    let snapshot = fixture.prepare(add(
        &[],
        &[upgrade.clone(), fixture.path("extra/data"), git.clone()],
    ));
    for path in [&upgrade, &git] {
        assert!(has(snapshot.fs().writable(), path));
        assert!(!has(snapshot.fs().readonly(), path));
    }
}

#[test]
fn additions_apply_after_narrowing_and_keep_carveouts() {
    let fixture = Fixture::new();
    let work = fixture.path("work");
    let data = fixture.path("extra/data");
    // The narrowing lists drop extra/data/.git and name neither addition.
    let snapshot = fixture.prepare(JobFilesystemRestrictions {
        read_only: Some(vec!["/usr".into()]),
        read_write: Some(text(&[work.clone()])),
        ..add(&[fixture.path("outside")], &[data.clone()])
    });
    assert_eq!(snapshot.fs().writable(), [data.clone(), work]);
    assert!(has(snapshot.fs().readonly(), &fixture.path("outside")));
    assert!(has(snapshot.fs().readonly(), &data.join(".git")));
}

#[test]
fn an_explicit_upgrade_survives_narrowing_and_its_parents_carveout() {
    let fixture = Fixture::new();
    let data = fixture.path("extra/data");
    let git = data.join(".git");
    // Narrowing drops extra/data/.git from the read-only grants. Adding its
    // parent writable must not then skip the explicit .git upgrade as covered,
    // or the parent's carve-out would restore .git as read-only.
    let snapshot = fixture.prepare(JobFilesystemRestrictions {
        read_only: Some(vec!["/usr".into()]),
        ..add(&[], &[data.clone(), git.clone()])
    });
    for path in [&data, &git] {
        assert!(has(snapshot.fs().writable(), path), "{}", path.display());
        assert!(!has(snapshot.fs().readonly(), path), "{}", path.display());
    }
    assert_eq!(
        entries(&snapshot),
        [
            (AccessMode::ReadWrite, data.as_path()),
            (AccessMode::ReadWrite, git.as_path()),
        ]
    );
}

#[test]
fn a_path_below_a_carveout_can_be_added_writable() {
    let fixture = Fixture::new();
    let data = fixture.path("extra/data");
    let hooks = data.join(".git/hooks");
    let snapshot = fixture.prepare(add(&[], &[data.clone(), hooks.clone()]));
    assert!(has(snapshot.fs().writable(), &hooks));
    // .git itself stays a read-only carve-out around the writable hooks.
    assert!(has(snapshot.fs().readonly(), &data.join(".git")));
    assert_eq!(
        entries(&snapshot),
        [
            (AccessMode::ReadWrite, data.as_path()),
            (AccessMode::ReadWrite, hooks.as_path()),
        ]
    );
}

#[test]
fn profile_and_job_denies_still_win() {
    let fixture = Fixture::new();
    let denied = fixture.path("extra/denied");
    let sub = fixture.path("extra/data/sub");
    let snapshot = fixture.prepare(JobFilesystemRestrictions {
        deny: text(&[sub.clone()]),
        ..add(&[], &[denied.clone(), fixture.path("extra/data")])
    });
    assert!(!has(snapshot.fs().writable(), &denied));
    assert!(snapshot.fs().deny().iter().any(|rule| rule.declared == sub));
    assert_eq!(
        entries(&snapshot),
        [(AccessMode::ReadWrite, fixture.path("extra/data").as_path())]
    );
}

#[test]
fn malformed_and_reserved_paths_are_rejected() {
    let fixture = Fixture::new();
    for path in ["/", "/dev/shm", "relative", "${WORKSPACE}/x", "/usr/../etc"] {
        for filesystem in [
            JobFilesystemRestrictions {
                add_read_only: vec![path.into()],
                ..JobFilesystemRestrictions::default()
            },
            JobFilesystemRestrictions {
                add_read_write: vec![path.into()],
                ..JobFilesystemRestrictions::default()
            },
        ] {
            let error = fixture.try_prepare(filesystem).unwrap_err();
            assert!(matches!(error, PolicyError::Invalid(_)), "{path}: {error}");
        }
    }
}

#[test]
fn a_missing_added_path_fails_preparation() {
    let fixture = Fixture::new();
    let error = fixture
        .try_prepare(add(&[fixture.path("outside/missing")], &[]))
        .unwrap_err();
    assert!(matches!(error, PolicyError::Io { .. }), "{error}");
}

#[test]
fn a_missing_path_under_an_existing_grant_still_fails() {
    let fixture = Fixture::new();
    // Each missing path is covered by a grant that would otherwise skip it:
    // the writable workspace, a profile read-only path, an existing optional
    // grant, and an added writable parent.
    let missing = [
        "work/missing",
        "extra/upgrade/missing",
        "extra/optional/missing",
        "extra/data/sub/missing",
    ];
    for relative in missing {
        let path = fixture.path(relative);
        for filesystem in [
            add(&[path.clone()], &[]),
            add(&[], &[path.clone()]),
            add(&[path.clone()], &[fixture.path("extra/data")]),
            add(&[], &[fixture.path("extra/data"), path.clone()]),
        ] {
            let error = fixture.try_prepare(filesystem).unwrap_err();
            assert!(
                matches!(&error, PolicyError::Io { path: failed, .. } if *failed == path),
                "{relative}: {error}"
            );
        }
    }
}

#[test]
fn additions_change_the_effective_policy() {
    let fixture = Fixture::new();
    let baseline = fixture.prepare(JobFilesystemRestrictions::default());
    let expanded = fixture.prepare(add(&[], &[fixture.path("extra/data")]));
    assert_ne!(baseline.fs(), expanded.fs());
    assert!(baseline.expansion().is_none());
    assert!(baseline.fs().added().is_empty());
}

#[test]
fn additions_round_trip_through_the_wire_restrictions() {
    let restrictions: JobRestrictions = serde_json::from_value(serde_json::json!({
        "filesystem": {"add_read_only": ["/opt/sdk"], "add_read_write": ["/srv/cache"]}
    }))
    .unwrap();
    let filesystem = restrictions.filesystem.unwrap();
    assert_eq!(filesystem.add_read_only, ["/opt/sdk"]);
    assert_eq!(filesystem.add_read_write, ["/srv/cache"]);
    assert!(filesystem.read_only.is_none() && filesystem.read_write.is_none());
}
