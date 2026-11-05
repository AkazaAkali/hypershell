//! Adversarial compiler boundaries. These tests never rely on kernel isolation.

use hypershell_core::policy::{CompileContext, PolicyCompiler};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    context: CompileContext,
}

impl Fixture {
    fn new() -> Self {
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "hypershell-policy-adversarial-{}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&root).unwrap();
        for name in ["workspace", "scratch", "home", "outside"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        fs::create_dir(root.join("workspace/private")).unwrap();
        Self {
            context: CompileContext {
                workspace: root.join("workspace"),
                job_scratch: root.join("scratch"),
                home: root.join("home"),
                uid: 1000,
            },
            root,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

const BASE: &str = r#"
schema = 1
abi_required = 3
supervisor_required = false
[fs]
readonly = ["{workspace}"]
writable = ["{job_scratch}"]
deny = []
tmp = "private"
backend = "plain"
[net]
mode = "none"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
[degrade]
allow = []
"#;

fn compiler(fixture: &Fixture) -> PolicyCompiler {
    let mut compiler = PolicyCompiler::new(None);
    compiler
        .compile_source("base", BASE, &fixture.context, None)
        .expect("the attack fixture must first compile successfully");
    compiler
}

#[test]
fn readonly_root_cannot_be_promoted_to_writable() {
    let fixture = Fixture::new();
    let mut compiler = compiler(&fixture);
    let attack = "schema = 1\n[fs]\nwritable = [\"{workspace}\"]\n";
    assert!(compiler
        .compile_source("base", BASE, &fixture.context, Some(attack))
        .is_err());
}

#[test]
fn writable_root_can_be_narrowed_to_readonly() {
    let fixture = Fixture::new();
    let mut compiler = compiler(&fixture);
    let writable = BASE.replace(
        "readonly = [\"{workspace}\"]\nwritable = [\"{job_scratch}\"]",
        "readonly = []\nwritable = [\"{workspace}\", \"{job_scratch}\"]",
    );
    let project = "schema = 1\n[fs]\nreadonly = [\"{workspace}\"]\nwritable = []\n";
    let snapshot = compiler
        .compile_source("base", &writable, &fixture.context, Some(project))
        .unwrap();
    assert!(snapshot.fs().writable().is_empty());
    assert_eq!(
        snapshot.fs().readonly(),
        std::slice::from_ref(&fixture.context.workspace)
    );
}

#[test]
fn project_cannot_widen_network_degradation_or_process_guards() {
    let fixture = Fixture::new();
    let attacks = [
        "schema = 1\n[net]\nmode = \"host\"",
        "schema = 1\n[degrade]\nallow = [\"no_cgroup\"]",
        "schema = 1\n[process]\nclean_env = false",
        "schema = 1\n[process]\nno_new_privs = false",
    ];
    let mut compiler = compiler(&fixture);
    for attack in attacks {
        assert!(
            compiler
                .compile_source("base", BASE, &fixture.context, Some(attack))
                .is_err(),
            "accepted widening: {attack}"
        );
    }
}

#[test]
fn project_cannot_replace_inheritance_with_a_wider_profile_or_file() {
    let fixture = Fixture::new();
    let mut compiler = compiler(&fixture);
    compiler.register_builtin("base", BASE).unwrap();
    compiler
        .register_builtin("wide", &BASE.replace("mode = \"none\"", "mode = \"host\""))
        .unwrap();
    for parent in ["wide", "../wide.toml", "/tmp/wide.toml"] {
        let project = format!("schema = 1\nextends = {parent:?}");
        assert!(
            compiler
                .compile("base", &fixture.context, Some(&project))
                .is_err(),
            "project replaced trusted inheritance with {parent}"
        );
    }
}

#[test]
fn inheritance_cycle_is_rejected_without_recursion_overflow() {
    let fixture = Fixture::new();
    let mut compiler = compiler(&fixture);
    compiler
        .register_builtin("first", "schema = 1\nextends = \"second\"")
        .unwrap();
    compiler
        .register_builtin("second", "schema = 1\nextends = \"first\"")
        .unwrap();
    assert!(compiler.compile("first", &fixture.context, None).is_err());
}

#[cfg(unix)]
#[test]
fn symlink_inside_parent_root_cannot_grant_outside_child_root() {
    let fixture = Fixture::new();
    std::os::unix::fs::symlink(
        fixture.root.join("outside"),
        fixture.context.workspace.join("escape"),
    )
    .unwrap();
    let project = "schema = 1\n[fs]\nreadonly = [\"{workspace}/escape\"]\nwritable = []";
    assert!(compiler(&fixture)
        .compile_source("base", BASE, &fixture.context, Some(project))
        .is_err());
}

#[test]
fn traversal_and_unknown_placeholders_are_rejected() {
    let fixture = Fixture::new();
    let mut compiler = compiler(&fixture);
    for path in ["{workspace}/../outside", "{unknown}/file"] {
        let source = BASE.replace("\"{workspace}\"", &format!("{path:?}"));
        assert!(
            compiler
                .compile_source("base", &source, &fixture.context, None)
                .is_err(),
            "accepted untrusted path {path}"
        );
    }
    let mut traversing_context = fixture.context.clone();
    traversing_context.workspace = fixture.root.join("workspace/../outside");
    assert!(compiler
        .compile_source("base", BASE, &traversing_context, None)
        .is_err());
}

#[test]
fn deny_hole_cannot_be_silently_erased_by_landlock_allow_root() {
    let fixture = Fixture::new();
    let project = "schema = 1\n[fs]\ndeny = [\"{workspace}/private\"]";
    assert!(compiler(&fixture)
        .compile_source("base", BASE, &fixture.context, Some(project))
        .is_err());
}

#[test]
fn deny_covering_entire_allow_root_removes_the_permission() {
    let fixture = Fixture::new();
    let project = "schema = 1\n[fs]\ndeny = [\"{workspace}\"]";
    let snapshot = PolicyCompiler::new(None)
        .compile_source("base", BASE, &fixture.context, Some(project))
        .unwrap();
    assert!(snapshot.fs().readonly().is_empty());
    assert!(snapshot.fs().deny().contains(&fixture.context.workspace));
    assert_eq!(
        snapshot.fs().writable(),
        std::slice::from_ref(&fixture.context.job_scratch)
    );
}

#[test]
fn hash_is_semantic_and_does_not_include_generation() {
    let fixture = Fixture::new();
    let mut compiler = PolicyCompiler::new(None);
    let first = compiler
        .compile_source("base", BASE, &fixture.context, None)
        .unwrap();
    let second = compiler
        .compile_source(
            "base",
            &format!("# another spelling\n{BASE}\n"),
            &fixture.context,
            None,
        )
        .unwrap();
    assert_ne!(first.generation(), second.generation());
    assert_eq!(first.profile_hash(), second.profile_hash());

    let duplicate = BASE.replace(
        "readonly = [\"{workspace}\"]",
        "readonly = [\"{workspace}\", \"{workspace}\"]",
    );
    let third = compiler
        .compile_source("base", &duplicate, &fixture.context, None)
        .unwrap();
    assert_eq!(first.profile_hash(), third.profile_hash());
}

#[test]
fn same_workspace_with_different_read_permissions_has_different_hash() {
    let fixture = Fixture::new();
    let mut compiler = PolicyCompiler::new(None);
    let first = compiler
        .compile_source("base", BASE, &fixture.context, None)
        .unwrap();
    let restricted = BASE.replace(
        "readonly = [\"{workspace}\"]",
        "readonly = [\"{workspace}/private\"]",
    );
    let second = compiler
        .compile_source("base", &restricted, &fixture.context, None)
        .unwrap();
    assert_eq!(first.workspace_root(), second.workspace_root());
    assert_ne!(first.profile_hash(), second.profile_hash());
}

#[test]
fn inherited_profile_cannot_silently_widen_network_or_unix() {
    let fixture = Fixture::new();
    let mut compiler = compiler(&fixture);
    compiler.register_builtin("base", BASE).unwrap();
    compiler
        .register_builtin(
            "wide_net",
            "schema = 1\nextends = \"base\"\n[net]\nmode = \"host\"",
        )
        .unwrap();
    let err = compiler
        .compile("wide_net", &fixture.context, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("broadens"), "{err}");
    compiler
        .register_builtin(
            "wide_unix",
            "schema = 1\nextends = \"base\"\n[unix]\nmode = \"host\"",
        )
        .unwrap();
    let err = compiler
        .compile("wide_unix", &fixture.context, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("broadens"), "{err}");
}
