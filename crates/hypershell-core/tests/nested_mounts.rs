#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

//! Directory grants clone ordinary submounts and refuse pseudo-filesystem ones.
//! Mounts are created only inside a private mount namespace, on paths this test owns.

use hypershell_core::{
    capabilities,
    execution::{ExecutionBackend, JobSpec, PythonJob, Runtime, TerminationReason},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    env, fs, io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

const ROOT: &str = "HYPERSHELL_NESTED_ROOT";
const PARENT_NS: &str = "HYPERSHELL_NESTED_PARENT_NS";
const CASE: &str = "HYPERSHELL_NESTED_CASE";
const TREE: &str = "HYPERSHELL_NESTED_TREE";
const SECRET: &str = "HYPERSHELL_NESTED_SECRET";
const REQUIRE: &str = "HYPERSHELL_REQUIRE_NESTED_MOUNT_TESTS";

fn required() -> bool {
    env::var_os(REQUIRE).is_some_and(|value| value == "1")
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = env::temp_dir().join(format!(
            "hypershell-nested-mounts-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mounted_under(path: &Path) -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mounts.lines().any(|line| {
        line.split_whitespace().nth(4).is_some_and(|mount| {
            let mount = Path::new(mount);
            mount == path || mount.starts_with(path)
        })
    })
}

#[test]
fn nested_mount_subtree_semantics() {
    let fixture = Fixture::new();
    assert!(
        !mounted_under(&fixture.0),
        "refusing to start while the fixture path is already a mount"
    );
    let parent_namespace = fs::read_link("/proc/self/ns/mnt").unwrap();
    let output = Command::new("/usr/bin/unshare")
        .args(["--mount", "--propagation", "private"])
        .arg(env::current_exe().unwrap())
        .args([
            "--exact",
            "nested_mount_namespace_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROOT, &fixture.0)
        .env(PARENT_NS, &parent_namespace)
        .env("LC_ALL", "C")
        .output();
    assert_eq!(
        fs::read_link("/proc/self/ns/mnt").unwrap(),
        parent_namespace,
        "parent mount namespace changed"
    );
    assert!(
        !mounted_under(&fixture.0),
        "private namespace leaked a mount into the parent"
    );
    let output = match output {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !required() => {
            eprintln!("SKIP reason=/usr/bin/unshare is unavailable: {error}");
            return;
        }
        Err(error) => panic!("cannot start nested-mount helper: {error}"),
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success()
        && stderr.contains("unshare failed: Operation not permitted")
        && !required()
    {
        eprintln!("SKIP reason=mount namespace creation requires CAP_SYS_ADMIN");
        return;
    }
    assert!(
        output.status.success(),
        "nested-mount helper failed: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    let completion =
        fs::read_to_string(fixture.0.join("completed")).expect("helper did not record a result");
    if let Some(reason) = completion.strip_prefix("skip:") {
        assert!(
            !required(),
            "required nested-mount coverage skipped: {reason}"
        );
        eprintln!("SKIP reason={reason}");
        return;
    }
    assert!(
        completion.starts_with("passed "),
        "unexpected helper result: {completion}"
    );
    assert!(completion.contains("proc=rejected"), "{completion}");
    assert!(completion.contains("devpts=rejected"), "{completion}");
    assert!(completion.contains("writable=ok"), "{completion}");
    assert!(completion.contains("readonly=ok"), "{completion}");
    if nested_count(Path::new("/usr")) >= 1 {
        assert!(completion.contains("usr=ok"), "{completion}");
    }
    if required() {
        assert!(
            completion.contains("zygote=ok"),
            "required nested-mount coverage did not exercise zygote: {completion}"
        );
    }
    eprintln!("{completion}");
}

fn skip_child(root: &Path, reason: &str) {
    assert!(
        !required(),
        "required nested-mount coverage unavailable: {reason}"
    );
    fs::write(root.join("completed"), format!("skip:{reason}")).unwrap();
}

struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        let Ok(path) = std::ffi::CString::new(self.0.as_os_str().as_bytes()) else {
            return;
        };
        unsafe {
            libc::umount2(path.as_ptr(), libc::MNT_DETACH);
        }
    }
}

fn privatize() -> io::Result<()> {
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bind_mount(source: &Path, target: &Path, readonly: bool) -> io::Result<Mounted> {
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    let target_c = std::ffi::CString::new(target.as_os_str().as_bytes())?;
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mounted = Mounted(target.to_path_buf());
    if readonly
        && unsafe {
            libc::mount(
                c"none".as_ptr(),
                target_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                std::ptr::null(),
            )
        } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(mounted)
}

fn mount_fs(fstype: &str, target: &Path, data: Option<&std::ffi::CStr>) -> io::Result<Mounted> {
    let kind = std::ffi::CString::new(fstype)?;
    let target_c = std::ffi::CString::new(target.as_os_str().as_bytes())?;
    if unsafe {
        libc::mount(
            kind.as_ptr(),
            target_c.as_ptr(),
            kind.as_ptr(),
            0,
            data.map(|value| value.as_ptr().cast())
                .unwrap_or(std::ptr::null()),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Mounted(target.to_path_buf()))
}

fn nested_count(root: &Path) -> usize {
    fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .filter(|line| {
            line.split_whitespace().nth(4).is_some_and(|mount| {
                let mount = Path::new(mount);
                mount != root && mount.starts_with(root)
            })
        })
        .count()
}

fn context(root: &Path) -> CompileContext {
    CompileContext {
        workspace: root.join("workspace"),
        job_scratch: root.join("scratch"),
        home: root.join("home"),
        uid: unsafe { libc::getuid() },
    }
}

fn test_exe() -> PathBuf {
    fs::canonicalize(env::current_exe().unwrap()).unwrap()
}

/// Directories the system interpreter needs after the namespace pivot.
///
/// Hard-coding `/usr/lib64` covers openEuler and misses Debian/Ubuntu, where
/// the standard library lives under `/usr/lib/pythonX.Y`.
fn interpreter_library_roots() -> Vec<PathBuf> {
    let output = match Command::new("/usr/bin/python3")
        .args([
            "-c",
            "import sysconfig\nfor name in ('stdlib', 'platstdlib'):\n print(sysconfig.get_path(name) or '')\n",
        ])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return Vec::new(),
    };
    let mut paths = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if line.is_empty() {
            continue;
        }
        let Ok(path) = fs::canonicalize(line) else {
            continue;
        };
        if path.is_dir() && !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

fn snapshot(root: &Path, name: &str, tree: &Path, writable_tree: bool) -> Arc<PolicySnapshot> {
    let mut readonly = vec![test_exe()];
    for path in ["/usr/lib64", "/usr/bin", "/etc/ld.so.cache"] {
        let path = PathBuf::from(path);
        if path.exists() {
            readonly.push(path);
        }
    }
    readonly.extend(interpreter_library_roots());
    if !writable_tree {
        readonly.push(tree.to_path_buf());
    }
    let mut writable = vec![root.join("workspace")];
    if writable_tree {
        writable.push(tree.to_path_buf());
    }
    let readonly = readonly
        .iter()
        .map(|path| format!("{:?}", path))
        .collect::<Vec<_>>()
        .join(", ");
    let writable = writable
        .iter()
        .map(|path| format!("{:?}", path))
        .collect::<Vec<_>>()
        .join(", ");
    let source = format!(
        r#"schema = 1
name = "{name}"
abi_required = 1
landlock = "off"
supervisor_required = false
[fs]
backend = "plain"
tmp = "host"
readonly = [{readonly}]
writable = [{writable}]
[net]
mode = "none"
[unix]
mode = "deny"
[process]
clean_env = true
no_new_privs = true
interactive = false
[degrade]
allow = ["no_cgroup"]
"#
    );
    Arc::new(
        PolicyCompiler::new(None)
            .compile_source(name, &source, &context(root), None)
            .unwrap_or_else(|error| panic!("compile {name}: {error}")),
    )
}

fn expect_pseudo(
    runtime: &Runtime,
    root: &Path,
    snapshot: Arc<PolicySnapshot>,
    path: &Path,
    kind: &str,
    magic: &str,
) {
    let marker = root.join("user-code-ran");
    let mut job = JobSpec::new(
        snapshot,
        [
            test_exe().into_os_string(),
            "--exact".into(),
            "nested_mount_payload".into(),
        ],
    );
    job.cwd = Some(root.join("workspace"));
    job.env.insert(CASE.into(), "forbidden".into());
    job.env.insert(TREE.into(), path.as_os_str().to_os_string());
    job.env.insert(
        "HYPERSHELL_NESTED_MARKER".into(),
        marker.as_os_str().to_os_string(),
    );
    job.timeout = Some(Duration::from_secs(10));
    let error = runtime
        .prepare(&job)
        .expect_err("pseudo-filesystem submount must fail before execution");
    let text = error.to_string();
    assert!(
        text.contains(&path.display().to_string()) || text.contains(&*path.to_string_lossy()),
        "{text}"
    );
    assert!(text.contains("unsupported pseudo-filesystem"), "{text}");
    assert!(text.contains(kind), "{text}");
    assert!(text.contains(magic), "{text}");
    assert!(!text.contains("nested mount"), "{text}");
    assert!(!marker.exists(), "user code ran despite {text}");
}

fn run_exec(
    runtime: &Runtime,
    snapshot: Arc<PolicySnapshot>,
    root: &Path,
    tree: &Path,
    case: &str,
    min_nested: usize,
) {
    let mut job = JobSpec::new(
        snapshot,
        [
            test_exe().into_os_string(),
            "--exact".into(),
            "nested_mount_payload".into(),
            "--nocapture".into(),
        ],
    );
    job.cwd = Some(root.join("workspace"));
    job.env.insert(CASE.into(), case.into());
    job.env.insert(TREE.into(), tree.as_os_str().to_os_string());
    job.env.insert(
        SECRET.into(),
        root.join("secret").as_os_str().to_os_string(),
    );
    job.timeout = Some(Duration::from_secs(20));
    let prepared = runtime
        .prepare(&job)
        .unwrap_or_else(|error| panic!("{case} prepare failed: {error}"));
    let report = prepared.enforcement_report();
    assert!(report.directory_grants_recursive);
    let grant = report
        .directory_grants
        .iter()
        .find(|grant| Path::new(&grant.path) == tree)
        .unwrap_or_else(|| panic!("missing {tree:?} in {:?}", report.directory_grants));
    let count = nested_count(tree);
    assert!(
        count >= min_nested,
        "{tree:?} nested mount count {count}, wanted at least {min_nested}"
    );
    assert_eq!(grant.nested_mount_count, count);
    let result = runtime
        .execute(prepared)
        .and_then(|handle| runtime.wait(&handle, Duration::from_secs(20)))
        .unwrap_or_else(|error| panic!("{case} execution failed: {error}"));
    assert_eq!(
        result.reason,
        TerminationReason::Exited { code: 0 },
        "stderr={}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn prepare_tree(root: &Path, name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let tree = root.join(name);
    let rw_source = root.join(format!("{name}-rw-src"));
    let ro_source = root.join(format!("{name}-ro-src"));
    fs::create_dir_all(tree.join("rw")).unwrap();
    fs::create_dir_all(tree.join("ro")).unwrap();
    fs::create_dir_all(&rw_source).unwrap();
    fs::create_dir_all(&ro_source).unwrap();
    fs::write(tree.join("parent.txt"), "parent").unwrap();
    fs::write(rw_source.join("file"), "rw-src").unwrap();
    fs::write(ro_source.join("file"), "ro-src").unwrap();
    (
        fs::canonicalize(tree).unwrap(),
        fs::canonicalize(rw_source).unwrap(),
        fs::canonicalize(ro_source).unwrap(),
    )
}

#[test]
fn nested_mount_namespace_child() {
    let Some(root) = env::var_os(ROOT).map(PathBuf::from) else {
        return;
    };
    let parent_namespace =
        env::var_os(PARENT_NS).expect("helper requires the parent mount namespace");
    assert_ne!(
        fs::read_link("/proc/self/ns/mnt").unwrap().as_os_str(),
        parent_namespace.as_os_str(),
        "refusing to mount in the parent's mount namespace"
    );
    let root = fs::canonicalize(&root).unwrap();
    let probe = capabilities::probe().unwrap();
    if !probe.namespace_ok || !probe.nnp_ok || !probe.seccomp_ok {
        skip_child(
            &root,
            &format!("namespace/NNP/seccomp unavailable: {probe:?}"),
        );
        return;
    }
    if let Err(error) = privatize() {
        skip_child(&root, &format!("private propagation unavailable: {error}"));
        return;
    }
    for name in ["workspace", "scratch", "home"] {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    fs::write(root.join("secret"), "do-not-leak").unwrap();
    let (writable_tree, writable_rw, writable_ro) = prepare_tree(&root, "writable-tree");
    let (readonly_tree, readonly_rw, readonly_ro) = prepare_tree(&root, "readonly-tree");
    let (zygote_tree, zygote_rw, zygote_ro) = prepare_tree(&root, "zygote-tree");
    let mut mounts = Vec::new();
    for (tree, rw_source, ro_source) in [
        (&writable_tree, &writable_rw, &writable_ro),
        (&readonly_tree, &readonly_rw, &readonly_ro),
        (&zygote_tree, &zygote_rw, &zygote_ro),
    ] {
        mounts.push(bind_mount(rw_source, &tree.join("rw"), false).unwrap());
        mounts.push(bind_mount(ro_source, &tree.join("ro"), true).unwrap());
    }
    let proc_root = root.join("blocked-proc");
    let proc_mount = proc_root.join("inner");
    fs::create_dir_all(&proc_mount).unwrap();
    mounts.push(mount_fs("proc", &proc_mount, None).unwrap_or_else(|error| {
        panic!("proc fixture mount failed: {error}");
    }));
    let pts_root = root.join("blocked-devpts");
    let pts_mount = pts_root.join("inner");
    fs::create_dir_all(&pts_mount).unwrap();
    mounts.push(
        mount_fs("devpts", &pts_mount, Some(c"newinstance,ptmxmode=0666")).unwrap_or_else(
            |error| {
                panic!("devpts fixture mount failed: {error}");
            },
        ),
    );

    let runtime = Runtime::new(probe.clone()).unwrap();
    expect_pseudo(
        &runtime,
        &root,
        snapshot(
            &root,
            "reject-proc",
            &fs::canonicalize(&proc_root).unwrap(),
            false,
        ),
        &fs::canonicalize(&proc_mount).unwrap(),
        "procfs",
        "f_type=0x9fa0",
    );
    expect_pseudo(
        &runtime,
        &root,
        snapshot(
            &root,
            "reject-devpts",
            &fs::canonicalize(&pts_root).unwrap(),
            false,
        ),
        &fs::canonicalize(&pts_mount).unwrap(),
        "devpts",
        "f_type=0x1cd1",
    );
    run_exec(
        &runtime,
        snapshot(&root, "writable-submounts", &writable_tree, true),
        &root,
        &writable_tree,
        "writable",
        2,
    );
    assert_eq!(
        fs::read(writable_tree.join("parent.txt")).unwrap(),
        b"parent-written"
    );
    assert_eq!(fs::read(writable_rw.join("file")).unwrap(), b"rw-written");
    assert_eq!(fs::read(writable_ro.join("file")).unwrap(), b"ro-src");
    run_exec(
        &runtime,
        snapshot(&root, "readonly-submounts", &readonly_tree, false),
        &root,
        &readonly_tree,
        "readonly",
        2,
    );
    let usr = Path::new("/usr");
    let usr_status = if nested_count(usr) >= 1 {
        run_exec(
            &runtime,
            snapshot(&root, "usr-subtree", usr, false),
            &root,
            usr,
            "usr",
            1,
        );
        "ok"
    } else {
        "skipped"
    };
    assert_eq!(
        fs::read(readonly_tree.join("parent.txt")).unwrap(),
        b"parent"
    );
    assert_eq!(fs::read(readonly_rw.join("file")).unwrap(), b"rw-src");
    assert_eq!(fs::read(readonly_ro.join("file")).unwrap(), b"ro-src");

    let zygote = if probe.cgroup_writable && Path::new("/usr/bin/python3").is_file() {
        let mut job = JobSpec::new(
            snapshot(&root, "zygote-submounts", &zygote_tree, true),
            Vec::<String>::new(),
        );
        job.cwd = Some(root.join("workspace"));
        job.python = Some(PythonJob::Code {
            code: r#"
import errno, os
from pathlib import Path
tree = Path(os.environ["HYPERSHELL_NESTED_TREE"])
secret = Path(os.environ["HYPERSHELL_NESTED_SECRET"])
try:
    secret.read_bytes()
except FileNotFoundError:
    pass
else:
    raise SystemExit("secret visible")
(tree / "from-zygote").write_text("zygote-ok")
(tree / "rw" / "file").write_text("zygote-rw")
try:
    (tree / "ro" / "file").write_text("nope")
except OSError as error:
    if error.errno != errno.EROFS:
        raise SystemExit(f"ro errno {error.errno}")
else:
    raise SystemExit("ro submount writable")
"#
            .into(),
        });
        job.env
            .insert(TREE.into(), zygote_tree.as_os_str().to_os_string());
        job.env.insert(
            SECRET.into(),
            root.join("secret").as_os_str().to_os_string(),
        );
        job.timeout = Some(Duration::from_secs(30));
        job.pool = Some("nested-mounts".into());
        let result = runtime
            .run(job)
            .unwrap_or_else(|error| panic!("zygote nested mounts failed: {error}"));
        assert_eq!(
            result.reason,
            TerminationReason::Exited { code: 0 },
            "stderr={}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            fs::read(zygote_tree.join("from-zygote")).unwrap(),
            b"zygote-ok"
        );
        assert_eq!(fs::read(zygote_rw.join("file")).unwrap(), b"zygote-rw");
        assert_eq!(fs::read(zygote_ro.join("file")).unwrap(), b"ro-src");
        "ok"
    } else {
        "skipped"
    };
    runtime.shutdown().unwrap();
    fs::write(
        root.join("completed"),
        format!(
            "passed writable=ok readonly=ok usr={usr_status} proc=rejected devpts=rejected zygote={zygote}"
        ),
    )
    .unwrap();
    drop(mounts);
}

#[test]
fn nested_mount_payload() {
    let Ok(case) = env::var(CASE) else {
        return;
    };
    if case == "forbidden" {
        let marker = env::var_os("HYPERSHELL_NESTED_MARKER").map(PathBuf::from);
        if let Some(marker) = marker {
            fs::write(marker, b"ran").unwrap();
        }
        panic!("pseudo-filesystem grant executed user code");
    }
    let tree = PathBuf::from(env::var(TREE).unwrap());
    let secret = PathBuf::from(env::var(SECRET).unwrap());
    assert_eq!(
        fs::read(&secret).unwrap_err().kind(),
        io::ErrorKind::NotFound,
        "host secret must be absent"
    );
    let expect_ro = |path: &Path| {
        let error = fs::write(path, b"nope").expect_err(&format!("write {}", path.display()));
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EROFS),
            "{}: {error}",
            path.display()
        );
    };
    match case.as_str() {
        "writable" => {
            fs::write(tree.join("parent.txt"), b"parent-written").unwrap();
            fs::write(tree.join("rw/file"), b"rw-written").unwrap();
            expect_ro(&tree.join("ro/file"));
            assert_eq!(fs::read(tree.join("ro/file")).unwrap(), b"ro-src");
        }
        "readonly" => {
            expect_ro(&tree.join("parent.txt"));
            expect_ro(&tree.join("rw/file"));
            expect_ro(&tree.join("ro/file"));
            assert_eq!(fs::read(tree.join("parent.txt")).unwrap(), b"parent");
            assert_eq!(fs::read(tree.join("rw/file")).unwrap(), b"rw-src");
            assert_eq!(fs::read(tree.join("ro/file")).unwrap(), b"ro-src");
        }
        "usr" => {
            assert!(
                tree.join("bin").is_dir(),
                "readonly /usr did not expose /usr/bin"
            );
            let nested = ["lib/wsl/drivers", "lib/wsl/lib", "lib/modules", "src"];
            assert!(
                nested.iter().any(|relative| tree.join(relative).exists()),
                "recursive clone did not expose a /usr submount"
            );
            let writable_on_host = tree.join("lib/wsl/lib");
            if writable_on_host.is_dir() {
                let probe = writable_on_host.join("hypershell-nested-must-not-create");
                match fs::write(&probe, b"no") {
                    Ok(()) => {
                        let _ = fs::remove_file(&probe);
                        panic!(
                            "host-writable submount stayed writable under a readonly /usr grant"
                        );
                    }
                    Err(error) => assert_eq!(
                        error.raw_os_error(),
                        Some(libc::EROFS),
                        "readonly /usr submount: {error}"
                    ),
                }
            }
        }
        other => panic!("unknown nested-mount case {other}"),
    }
}
