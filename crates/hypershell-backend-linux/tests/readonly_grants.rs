#![cfg(target_os = "linux")]

#[path = "support/inherited.rs"]
mod support;
use hypershell_core::{
    execution::ExecutionBackend,
    policy::{JobFilesystemRestrictions, JobRestrictions, PolicyCompiler, PolicyDeclaration},
};
use std::time::Duration;

#[test]
fn readonly_file_through_parent_symlink() {
    if !support::available() {
        return;
    }
    let outside = support::Fixture::new();
    let mut fixture = support::Fixture::new();
    let target = outside.root.join("actual");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("data"), "original").unwrap();
    std::fs::write(target.join("other"), "hidden").unwrap();
    let alias = outside.root.join("relative");
    std::os::unix::fs::symlink("actual", &alias).unwrap();
    let path = outside.root.join("absolute");
    std::os::unix::fs::symlink(&alias, &path).unwrap();
    let file = path.join("data");
    fixture.source =
        fixture
            .source
            .replacen("read_only = [", &format!("read_only = [{file:?}, "), 1);
    let runtime = support::runtime();
    let job = fixture.job(&format!(
        r#"
import errno, os, pathlib
p = pathlib.Path({file:?})
assert p.read_text() == 'original'
assert not p.with_name('other').exists()
assert not pathlib.Path({target:?}).exists()
assert os.statvfs(p).f_flag & os.ST_RDONLY
try:
    fd = os.open(p, os.O_WRONLY | os.O_CLOEXEC)
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES), e
else:
    os.close(fd)
    raise AssertionError('file was opened for writing')
"#,
    ));
    let prepared = runtime.prepare(&job).unwrap();
    // Retarget the declared link after preparation. The sandbox must still
    // read the original source which the trusted preparation pinned.
    let replacement = outside.root.join("replacement");
    std::fs::create_dir(&replacement).unwrap();
    std::fs::write(replacement.join("data"), "different").unwrap();
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&replacement, &path).unwrap();
    let handle = runtime.execute(prepared).unwrap();
    let result = runtime.wait(&handle, Duration::from_secs(5)).unwrap();
    assert_eq!(result.exit_code, 0, "{result:?}");
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&alias, &path).unwrap();

    let mut job = fixture.job("raise AssertionError('must not execute')");
    job.snapshot = PolicyCompiler::new(None)
        .prepare(
            "narrowed",
            &PolicyDeclaration::parse(&fixture.source).unwrap(),
            job.snapshot.context(),
            0,
            &JobRestrictions {
                filesystem: Some(JobFilesystemRestrictions {
                    read_only: Some(vec![
                        "/proc".into(),
                        "/usr".into(),
                        file.to_str().unwrap().into(),
                    ]),
                    read_write: None,
                    deny: Vec::new(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap()
        .into();
    let error = runtime
        .prepare(&job)
        .err()
        .expect("narrowed grant followed a separate source");
    assert!(
        error.to_string().contains("requires an exact grant"),
        "{error}"
    );

    fixture.source = fixture
        .source
        .replacen("\ndeny = []", &format!("\ndeny = [{target:?}]"), 1);
    let error = runtime
        .prepare(&fixture.job("raise AssertionError('must not execute')"))
        .err()
        .expect("link to a denied directory accepted");
    assert!(error.to_string().contains("targets denied path"), "{error}");
}

#[test]
fn explicitly_granted_sysfs_file_is_readonly() {
    if !support::available() {
        return;
    }
    let mut fixture = support::Fixture::new();
    fixture.source = fixture.source.replacen(
        "read_only = [",
        "read_only = [\"/sys/devices/system/cpu/online\", ",
        1,
    );
    let result = support::runtime()
        .run(fixture.job(
            r#"
import errno, os, pathlib
p = pathlib.Path('/sys/devices/system/cpu/online')
assert p.read_text().strip()
assert not p.with_name('possible').exists()
assert os.statvfs(p).f_flag & os.ST_RDONLY
try:
    fd = os.open(p, os.O_WRONLY | os.O_CLOEXEC)
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES), e
else:
    os.close(fd)
    raise AssertionError('sysfs file was opened for writing')
print('READONLY_OK')
"#,
        ))
        .unwrap();
    assert_eq!(
        result.exit_code,
        0,
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"READONLY_OK\n");
}

#[test]
fn readonly_directory_preserves_nested_mount_flags() {
    if !support::available() {
        return;
    }
    const FIXTURE: &str = "HYPERSHELL_READONLY_MOUNT_FIXTURE";
    if std::env::var_os(FIXTURE).is_none() {
        let output = std::process::Command::new("unshare")
            .args(["--mount", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "readonly_directory_preserves_nested_mount_flags"])
            .env(FIXTURE, "1")
            .output()
            .unwrap();
        if !output.status.success()
            && std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none()
            && output.stderr.starts_with(b"unshare:")
        {
            eprintln!("SKIP: mount fixture requires CAP_SYS_ADMIN");
            return;
        }
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }

    let mut fixture = support::Fixture::new();
    let directory = fixture.root.join("readonly");
    let nested = directory.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let command = |program: &str, args: &[&str]| {
        assert!(std::process::Command::new(program)
            .args(args)
            .arg(&nested)
            .status()
            .unwrap()
            .success());
    };
    command("mount", &["-t", "tmpfs", "-o", "noexec", "tmpfs"]);
    std::fs::write(nested.join("data"), "nested").unwrap();
    fixture.source =
        fixture
            .source
            .replacen("read_only = [", &format!("read_only = [{directory:?}, "), 1);
    let result = support::runtime().run(fixture.job(&format!(
        r#"
import os, pathlib
p = pathlib.Path({nested:?}) / 'data'
assert p.read_text() == 'nested'
attrs = os.ST_RDONLY | os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
assert os.statvfs(p).f_flag & attrs == attrs
"#
    )));
    command("umount", &[]);
    let result = result.unwrap();
    assert_eq!(
        result.exit_code,
        0,
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
