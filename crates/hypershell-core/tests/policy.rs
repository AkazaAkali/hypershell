use hypershell_core::capabilities::{Degrade, LandlockMode, NetMode};
use hypershell_core::policy::{
    CompileContext, EnforcementCompilation, FsBackend, PolicyCompiler, PolicySnapshot, TmpMode,
    UnixMode,
};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    root: PathBuf,
    context: CompileContext,
}
impl Fixture {
    fn new() -> Self {
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "hypershell-policy-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let context = CompileContext {
            workspace: root.join("work"),
            job_scratch: root.join("scratch"),
            home: root.join("home"),
            uid: 12345,
        };
        for dir in [&context.workspace, &context.job_scratch, &context.home] {
            fs::create_dir_all(dir).unwrap();
        }
        Self { root, context }
    }
    fn compiler(&self) -> PolicyCompiler {
        let mut compiler = PolicyCompiler::new(None);
        compiler.register_builtin("base", BASE).unwrap();
        compiler
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

const BASE: &str = r#"
schema = 1
name = "base"
abi_required = 3
supervisor_required = false
[fs]
readonly = ["{workspace}/read"]
writable = ["{job_scratch}"]
deny = ["{home}/blocked"]
tmp = "private"
backend = "plain"
[net]
mode = "restricted"
connect_tcp = [443, 80]
[unix]
mode = "host"
[limits]
max_memory = "1G"
max_processes = 64
max_output_bytes = 1048576
timeout = "30s"
[process]
clean_env = true
no_new_privs = true
interactive = true
[degrade]
allow = ["no_cgroup"]
"#;

fn compile(f: &Fixture, text: &str) -> PolicySnapshot {
    f.compiler()
        .compile_source("file", text, &f.context, None)
        .unwrap()
}

#[test]
fn resolves_placeholders_limits_and_immutable_json_shape() {
    let f = Fixture::new();
    let policy = compile(&f, BASE);
    assert_eq!(policy.generation(), 1);
    assert_eq!(policy.schema(), 1);
    assert_eq!(policy.profile_name(), "base");
    assert_eq!(policy.profile_hash().len(), 64);
    assert_eq!(policy.fs().readonly(), &[f.context.workspace.join("read")]);
    assert_eq!(
        policy.fs().writable(),
        std::slice::from_ref(&f.context.job_scratch)
    );
    assert_eq!(policy.fs().backend(), FsBackend::Plain);
    assert_eq!(policy.fs().tmp(), TmpMode::Private);
    assert_eq!(policy.net().connect_tcp(), &[80, 443]);
    assert_eq!(policy.unix().mode(), UnixMode::Host);
    assert_eq!(policy.limits().max_memory(), Some(1024 * 1024 * 1024));
    assert_eq!(policy.limits().timeout_ms(), Some(30_000));
    assert_eq!(policy.requirements().degrade_allow, vec![Degrade::NoCgroup]);
    assert_eq!(policy.enforcement(), EnforcementCompilation::Pending);
    let json = serde_json::to_value(policy).unwrap();
    assert_eq!(json["enforcement"], "pending");
    assert!(json.get("seccomp_program").is_none());
}

#[test]
fn capability_only_sources_default_to_empty_fs_and_safe_process() {
    let f = Fixture::new();
    let policy = compile(&f, "schema=1\nabi_required=3\n[net]\nmode='none'");
    assert!(policy.fs().readonly().is_empty());
    assert!(policy.fs().writable().is_empty());
    assert_eq!(policy.unix().mode(), UnixMode::Deny);
    assert!(policy.process().clean_env());
    assert!(policy.process().no_new_privs());
    assert_eq!(policy.requirements().landlock, LandlockMode::Auto);
}

#[test]
fn landlock_modes_are_explicit_hashed_and_strictly_parsed() {
    let f = Fixture::new();
    let mut hashes = Vec::new();
    for (text, mode) in [
        ("auto", LandlockMode::Auto),
        ("required", LandlockMode::Required),
        ("off", LandlockMode::Off),
    ] {
        let policy = compile(&f, &format!("schema=1\nlandlock='{text}'\nabi_required=3"));
        assert_eq!(policy.requirements().landlock, mode);
        assert_eq!(policy.requirements().abi_required, 3);
        assert_eq!(
            serde_json::to_value(&policy).unwrap()["requirements"]["landlock"],
            text
        );
        hashes.push(policy.profile_hash().to_owned());
    }
    hashes.sort();
    hashes.dedup();
    assert_eq!(hashes.len(), 3);
    for mode in ["disabled", "optional", "AUTO", "", "best_effort"] {
        assert!(f
            .compiler()
            .compile_source(
                "bad-mode",
                &format!("schema=1\nlandlock='{mode}'"),
                &f.context,
                None
            )
            .is_err());
    }
}

#[test]
fn landlock_inheritance_and_overlays_cannot_weaken_the_selected_mode() {
    let f = Fixture::new();
    for (parent, child, allowed) in [
        ("off", "off", true),
        ("off", "auto", true),
        ("off", "required", true),
        ("auto", "off", false),
        ("auto", "auto", true),
        ("auto", "required", true),
        ("required", "off", false),
        ("required", "auto", false),
        ("required", "required", true),
    ] {
        let mut compiler = PolicyCompiler::new(None);
        compiler
            .register_builtin("parent", &format!("schema=1\nlandlock='{parent}'"))
            .unwrap();
        compiler
            .register_builtin(
                "child",
                &format!("schema=1\nextends='parent'\nlandlock='{child}'"),
            )
            .unwrap();
        let overlay = format!("schema=1\nlandlock='{child}'");
        for result in [
            compiler.compile("child", &f.context, None),
            compiler.compile("parent", &f.context, Some(&overlay)),
            compiler.compile_with_overrides("parent", &f.context, None, Some(&overlay)),
        ] {
            assert_eq!(result.is_ok(), allowed, "{parent} -> {child}: {result:?}");
        }
    }
}

#[test]
fn scratch_binding_is_preserved_and_changes_the_snapshot_hash() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    let first = compiler
        .compile_source("binding", "schema=1", &f.context, None)
        .unwrap();
    let mut other = f.context.clone();
    other.job_scratch = f.root.join("another-job");
    let second = compiler
        .compile_source("binding", "schema=1", &other, None)
        .unwrap();
    assert_eq!(first.job_scratch_root(), f.context.job_scratch);
    assert_eq!(second.job_scratch_root(), other.job_scratch);
    assert_ne!(first.profile_hash(), second.profile_hash());
}

#[test]
fn canonical_hash_ignores_toml_order_array_order_and_generation() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    let first = compiler.compile("base", &f.context, None).unwrap();
    let reordered = BASE
        .replace("connect_tcp = [443, 80]", "connect_tcp = [80, 443, 80]")
        .replace("schema = 1\nname = \"base\"", "name = \"base\"\nschema = 1");
    let second = compiler
        .compile_source("base", &reordered, &f.context, None)
        .unwrap();
    assert_eq!(first.profile_hash(), second.profile_hash());
    assert_eq!(second.generation(), 2);
    let mut other = f.context.clone();
    other.workspace = f.root.join("other-work");
    let third = compiler.compile("base", &other, None).unwrap();
    assert_ne!(second.profile_hash(), third.profile_hash());
}

#[test]
fn inherited_grants_intersect_by_ancestors_and_limits_take_minimum() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    compiler
        .register_builtin(
            "child",
            r#"schema=1
extends='base'
[fs]
readonly=['{workspace}/read/child']
writable=['{job_scratch}/child']
deny=['{home}/other']
[limits]
max_memory='512M'
max_processes=32
[net]
mode='none'
[degrade]
allow=[]"#,
        )
        .unwrap();
    let p = compiler.compile("child", &f.context, None).unwrap();
    assert_eq!(p.fs().readonly(), &[f.context.workspace.join("read/child")]);
    assert_eq!(p.fs().writable(), &[f.context.job_scratch.join("child")]);
    assert!(p.fs().deny().contains(&f.context.home.join("blocked")));
    assert!(p.fs().deny().contains(&f.context.home.join("other")));
    assert_eq!(p.limits().max_memory(), Some(512 * 1024 * 1024));
    assert_eq!(p.limits().max_processes(), Some(32));
    assert_eq!(p.net().mode(), NetMode::None);
    assert!(p.requirements().degrade_allow.is_empty());
}

#[test]
fn readonly_cannot_become_writable_and_sibling_prefix_is_not_an_ancestor() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    let overlay = "schema=1\n[fs]\nwritable=['{workspace}/read/sub']";
    assert!(compiler
        .compile("base", &f.context, Some(overlay))
        .unwrap_err()
        .to_string()
        .contains("fs.writable"));
    let overlay = "schema=1\n[fs]\nreadonly=['{workspace}/read-more']";
    assert!(compiler.compile("base", &f.context, Some(overlay)).is_err());
    compiler
        .register_builtin(
            "child",
            "schema=1\nextends='base'\n[fs]\nwritable=['{workspace}/read/sub']",
        )
        .unwrap();
    // Inheritance may only narrow; requesting a writable path outside the
    // parent's writable roots is now an explicit error, never a silent drop.
    let error = compiler
        .compile("child", &f.context, None)
        .unwrap_err()
        .to_string();
    assert!(error.contains("fs.writable"), "{error}");
}

#[test]
fn inherited_profile_cannot_widen_limits_fs_tmp_or_backend() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    // BASE: max_memory=1G, max_processes=64, tmp=private, backend=plain.
    for (name, body, needle) in [
        (
            "wide_limits",
            "schema=1\nextends='base'\n[limits]\nmax_memory='2G'",
            "increases limits.max_memory",
        ),
        (
            "wide_fs",
            "schema=1\nextends='base'\n[fs]\nreadonly=['/etc']",
            "broadens fs.readonly",
        ),
        (
            "wide_tmp",
            "schema=1\nextends='base'\n[fs]\ntmp='host'",
            "broadens fs.tmp",
        ),
        (
            "wide_backend",
            "schema=1\nextends='base'\n[fs]\nbackend='scratch'",
            "replace fs.backend",
        ),
    ] {
        compiler.register_builtin(name, body).unwrap();
        let error = compiler
            .compile(name, &f.context, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains(needle), "{name}: {error}");
    }
}

#[test]
fn project_and_cli_allow_only_narrowing() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    let project = "schema=1\nextends='base'\n[fs]\nwritable=['{job_scratch}/job']\n[limits]\nmax_processes=16\n[net]\nmode='restricted'\nconnect_tcp=[443]";
    let cli = "schema=1\n[limits]\nmax_processes=8\n[net]\nmode='none'";
    let p = compiler
        .compile_with_overrides("base", &f.context, Some(project), Some(cli))
        .unwrap();
    assert_eq!(p.limits().max_processes(), Some(8));
    assert_eq!(p.net().mode(), NetMode::None);
    for overlay in [
        "schema=1\n[net]\nmode='host'",
        "schema=1\n[net]\nconnect_tcp=[443,22]",
        "schema=1\n[limits]\nmax_processes=128",
        "schema=1\n[process]\nclean_env=false",
        "schema=1\nabi_required=2",
    ] {
        assert!(
            compiler.compile("base", &f.context, Some(overlay)).is_err(),
            "accepted {overlay}"
        );
        assert!(compiler
            .compile_with_overrides("base", &f.context, None, Some(overlay))
            .is_err());
    }
}

#[test]
fn project_cannot_broaden_degrade_or_change_baseline() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    compiler.register_builtin("strict", "schema=1").unwrap();
    assert!(compiler
        .compile(
            "strict",
            &f.context,
            Some("schema=1\n[degrade]\nallow=['no_cgroup']")
        )
        .is_err());
    assert!(compiler
        .compile("base", &f.context, Some("schema=1\nextends='strict'"))
        .is_err());
    assert!(compiler
        .compile(
            "base",
            &f.context,
            Some("schema=1\nextends='./project.toml'")
        )
        .is_err());
}

#[test]
fn home_uid_and_missing_tails_expand_in_parent() {
    let f = Fixture::new();
    let p = compile(&f, "schema=1\n[fs]\nreadonly=['~/data','{home}/other','/run/user/{uid}/state']\nwritable=['{job_scratch}/does/not/exist']");
    assert!(p.fs().readonly().contains(&f.context.home.join("data")));
    assert!(p.fs().readonly().contains(&f.context.home.join("other")));
    assert!(p
        .fs()
        .readonly()
        .contains(&PathBuf::from("/run/user/12345/state")));
    assert_eq!(
        p.fs().writable(),
        &[f.context.job_scratch.join("does/not/exist")]
    );
}

#[test]
fn unknown_schema_fields_tokens_and_traversals_fail() {
    let f = Fixture::new();
    for bad in [
        "schema=2",
        "schema=1\nextra=true",
        "schema=1\n[fs]\nwriteable=[]",
        "schema=1\n[limits]\nunknown=1",
        "schema=1\n[net]\nmode='hosts'",
        "schema=1\n[fs]\nreadonly=['relative']",
        "schema=1\n[fs]\nreadonly=['{workspace}/../outside']",
        "schema=1\n[fs]\nreadonly=['{unknown}/x']",
        "schema=1\n[process]\nno_new_privs=false",
        "schema=1\n[fs]\nbackend='unknown-backend'",
    ] {
        assert!(
            f.compiler()
                .compile_source("file", bad, &f.context, None)
                .is_err(),
            "accepted {bad}"
        );
    }
}

#[test]
fn default_socket_denies_apply_to_custom_policies_and_cannot_be_erased() {
    let f = Fixture::new();
    for mode in ["none", "host", "restricted"] {
        let ports = if mode == "restricted" {
            "connect_tcp=[443]"
        } else {
            ""
        };
        let source = format!("schema=1\n[fs]\nreadonly=['/run/docker.sock','/run/user/{{uid}}/bus']\ndeny=[]\n[net]\nmode={mode:?}\n{ports}");
        let p = f
            .compiler()
            .compile_source(
                "custom",
                &source,
                &f.context,
                Some("schema=1\n[fs]\ndeny=[]"),
            )
            .unwrap();
        assert!(p.fs().readonly().is_empty());
        assert!(p.fs().deny().contains(&PathBuf::from("/run/docker.sock")));
        assert!(p
            .fs()
            .deny()
            .contains(&PathBuf::from("/run/user/12345/bus")));
    }
    for wide in [
        "schema=1\n[fs]\nwritable=['/']",
        "schema=1\n[fs]\nreadonly=['/run']",
    ] {
        let error = f
            .compiler()
            .compile_source("wide", wide, &f.context, None)
            .unwrap_err();
        assert!(error.to_string().contains("cannot express an exclusion"));
    }
}

#[test]
fn cycle_and_registry_path_references_are_rejected() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    compiler
        .register_builtin("a", "schema=1\nextends='b'")
        .unwrap();
    compiler
        .register_builtin("b", "schema=1\nextends='a'")
        .unwrap();
    assert!(compiler
        .compile("a", &f.context, None)
        .unwrap_err()
        .to_string()
        .contains("cyclic"));
    for name in ["../base", "/tmp/base", "base.toml", ""] {
        assert!(compiler.compile(name, &f.context, None).is_err());
    }
    assert!(compiler
        .compile_source(
            "/tmp/custom.toml",
            "schema=1\nname='custom'",
            &f.context,
            None
        )
        .is_ok());
}

#[test]
fn failed_compilation_does_not_consume_generation() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    assert_eq!(
        compiler
            .compile("base", &f.context, None)
            .unwrap()
            .generation(),
        1
    );
    assert!(compiler
        .compile("base", &f.context, Some("schema=99"))
        .is_err());
    assert_eq!(
        compiler
            .compile("base", &f.context, None)
            .unwrap()
            .generation(),
        2
    );
}

#[test]
fn user_registry_resolves_only_named_trusted_sources() {
    let f = Fixture::new();
    let registry = f.root.join("profiles");
    fs::create_dir(&registry).unwrap();
    fs::write(registry.join("user.toml"), "schema=1\nextends='base'").unwrap();
    let mut compiler = PolicyCompiler::new(Some(registry));
    compiler.register_builtin("base", BASE).unwrap();
    assert_eq!(
        compiler
            .compile("user", &f.context, None)
            .unwrap()
            .profile_name(),
        "user"
    );
    assert!(compiler
        .compile("missing", &f.context, None)
        .unwrap_err()
        .is_io());
}

#[test]
fn deny_union_removes_whole_roots_and_rejects_unrepresentable_holes() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    let p = compiler
        .compile(
            "base",
            &f.context,
            Some("schema=1\n[fs]\ndeny=['{job_scratch}']"),
        )
        .unwrap();
    assert!(p.fs().writable().is_empty());
    assert!(p.fs().deny().contains(&f.context.home.join("blocked")));
    assert!(p.fs().deny().contains(&f.context.job_scratch));
    let bad = "schema=1\n[fs]\ndeny=['{job_scratch}/secret']";
    assert!(compiler
        .compile("base", &f.context, Some(bad))
        .unwrap_err()
        .to_string()
        .contains("cannot express an exclusion"));
}

#[test]
fn quantity_validation_rejects_zero_negative_overflow_and_unknown_units() {
    let f = Fixture::new();
    for limits in [
        "max_memory='0M'",
        "max_memory='18446744073709551615G'",
        "max_memory='3MB'",
        "max_processes=0",
        "max_processes=-1",
        "max_output_bytes=0",
        "timeout='1hour'",
    ] {
        let source = format!("schema=1\n[limits]\n{limits}");
        assert!(
            f.compiler()
                .compile_source("file", &source, &f.context, None)
                .is_err(),
            "accepted {limits}"
        );
    }
}

#[test]
fn network_ports_require_restricted_and_valid_range() {
    let f = Fixture::new();
    for net in [
        "mode='none'\nconnect_tcp=[443]",
        "mode='host'\nconnect_tcp=[443]",
        "mode='restricted'\nconnect_tcp=[0]",
        "mode='restricted'\nconnect_tcp=[65536]",
    ] {
        assert!(f
            .compiler()
            .compile_source("file", &format!("schema=1\n[net]\n{net}"), &f.context, None)
            .is_err());
    }
}

#[test]
fn narrowing_writes_retains_inherited_reads_and_can_downgrade_to_readonly() {
    let f = Fixture::new();
    let mut compiler = f.compiler();
    let p = compiler
        .compile(
            "base",
            &f.context,
            Some("schema=1\n[fs]\nwritable=['{job_scratch}/child']"),
        )
        .unwrap();
    assert!(p.fs().readonly().contains(&f.context.job_scratch));
    let p = compiler
        .compile(
            "base",
            &f.context,
            Some("schema=1\n[fs]\nreadonly=['{job_scratch}/child']\nwritable=[]"),
        )
        .unwrap();
    assert_eq!(p.fs().readonly(), &[f.context.job_scratch.join("child")]);
    assert!(p.fs().writable().is_empty());
}

#[cfg(unix)]
#[test]
fn existing_ancestor_symlinks_cannot_escape_grants_or_placeholder_roots() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    fs::create_dir_all(f.context.workspace.join("read")).unwrap();
    symlink(&f.context.home, f.context.workspace.join("read/escape")).unwrap();
    let mut compiler = f.compiler();
    let bad = "schema=1\n[fs]\nreadonly=['{workspace}/read/escape/missing']";
    assert!(compiler
        .compile("base", &f.context, Some(bad))
        .unwrap_err()
        .to_string()
        .contains("symlink escapes"));
    let direct = format!(
        "schema=1\n[fs]\nreadonly=['{}']",
        f.context.workspace.join("read/escape/missing").display()
    );
    assert!(compiler
        .compile("base", &f.context, Some(&direct))
        .unwrap_err()
        .to_string()
        .contains("broadens"));
    symlink(
        f.root.join("missing-target"),
        f.context.workspace.join("broken"),
    )
    .unwrap();
    assert!(compiler
        .compile_source(
            "broken",
            "schema=1\n[fs]\nreadonly=['{workspace}/broken/tail']",
            &f.context,
            None
        )
        .is_err());
}

#[cfg(unix)]
#[test]
fn user_registry_symlink_cannot_escape_trusted_directory() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    let registry = f.root.join("registry");
    fs::create_dir(&registry).unwrap();
    let untrusted = f.root.join("project.toml");
    fs::write(&untrusted, "schema=1").unwrap();
    symlink(&untrusted, registry.join("escape.toml")).unwrap();
    let mut compiler = PolicyCompiler::new(Some(registry));
    assert!(compiler
        .compile("escape", &f.context, None)
        .unwrap_err()
        .to_string()
        .contains("escapes its registry"));
}
