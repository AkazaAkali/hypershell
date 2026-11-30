#![cfg(target_os = "linux")]

use hypershell_backend_linux::{
    capabilities,
    enforcement::{LaunchError, LaunchPlan, LaunchReason, LaunchSpec, Launcher},
};
use hypershell_core::policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration};
use std::{
    fs, io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const NET_BIND_SERVICE: u64 = 1 << 10;

struct Fixture {
    path: PathBuf,
    workspace: PathBuf,
}

impl Fixture {
    fn new(uid: u32, gid: u32) -> Self {
        let timer = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "hypershell-credentials-{}-{timer}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let workspace = path.join("work");
        fs::create_dir(&workspace).unwrap();
        let raw = std::ffi::CString::new(workspace.as_os_str().as_bytes()).unwrap();
        if unsafe { (libc::geteuid(), libc::getegid()) } != (uid, gid) {
            // Only this freshly created fixture changes owner.
            assert_eq!(unsafe { libc::chown(raw.as_ptr(), uid, gid) }, 0);
        }
        Self { path, workspace }
    }

    fn plan(
        &self,
        identity: &str,
        add: &[&str],
        drop: &[String],
        mask: u64,
        ids: (u32, u32),
        require_empty_groups: bool,
    ) -> LaunchPlan {
        let (uid, gid) = ids;
        let executable = std::env::current_exe().unwrap();
        let source = include_str!("../../../profiles/default.toml")
            .lines()
            .map(|line| {
                if line == "mode = \"unprivileged\"" {
                    identity.to_owned()
                } else if let Some(readonly) = line.strip_prefix("read_only = [") {
                    format!("read_only = [{executable:?}, {readonly}")
                } else if line.starts_with("add = ") {
                    format!("add = {add:?}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        // The offline [network] declaration is what requests a private
        // network namespace on Linux; identity capability scoping rejects
        // network capabilities (e.g. CAP_NET_BIND_SERVICE) without one.
        let declaration = PolicyDeclaration::parse(&format!(
            "{source}\n[network]\ningress_default = \"deny\"\ndns = \"deny\"\n\
             allow_private_destinations = false\nblock_cloud_metadata = true\n\
             [network.egress]\ndefault = \"deny\"\nallow = []\n\
             [network.tls]\nmode = \"passthrough\"\n\
             [network.http]\nrules = []\n"
        ))
        .unwrap();
        let metadata = CompileContext {
            workspace: self.workspace.clone(),
            job_scratch: self.path.clone(),
            agent_root: PathBuf::new(),
            uid: unsafe { libc::geteuid() },
        };
        let snapshot = Arc::new(
            PolicyCompiler::new(None)
                .prepare(
                    "credentials-v1",
                    &declaration,
                    &metadata,
                    1,
                    &JobRestrictions {
                        capability_drop: drop.to_vec(),
                        ..JobRestrictions::default()
                    },
                )
                .unwrap(),
        );
        let mut spec = LaunchSpec::new([
            executable.into_os_string(),
            "--exact".into(),
            "credential_observer".into(),
            "--nocapture".into(),
        ]);
        for (name, value) in [
            ("HYPERSHELL_CREDENTIAL_OBSERVER", "1".to_owned()),
            ("HS_EXPECT_UID", uid.to_string()),
            ("HS_EXPECT_GID", gid.to_string()),
            ("HS_EXPECT_MASK", mask.to_string()),
            (
                "HS_EXPECT_GROUPS_COUNT",
                if require_empty_groups {
                    "0".to_owned()
                } else {
                    unsafe { libc::getgroups(0, std::ptr::null_mut()) }.to_string()
                },
            ),
        ] {
            spec.env.insert(name.into(), value.into());
        }
        LaunchPlan::prepare(snapshot, spec).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn kernel() -> Option<capabilities::ProbeReport> {
    let report = capabilities::probe().unwrap();
    if report.namespace_ok && report.cgroup_writable && report.namespaces.pid {
        Some(report)
    } else {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "{report:?}"
        );
        eprintln!("SKIP reason=requires real namespace and cgroup delegation");
        None
    }
}

fn executed(plan: LaunchPlan, report: &capabilities::ProbeReport) {
    let plan = plan.compile_enforcement(report).unwrap();
    let result = Launcher::new().unwrap().execute(plan).unwrap();
    assert_eq!(
        result.reason,
        LaunchReason::Exited { code: 0 },
        "stdout={} stderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn ordinary_user_receives_only_the_requested_ambient_and_other_sets() {
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        eprintln!("SKIP reason=ordinary UID required");
        return;
    }
    let Some(report) = kernel() else { return };
    if unsafe { libc::prctl(libc::PR_CAPBSET_READ, 10, 0, 0, 0) } != 1 {
        eprintln!("SKIP reason=controller Bounding does not allow CAP_NET_BIND_SERVICE");
        return;
    }
    let fixture = Fixture::new(uid, gid);
    for (drop, target) in [(vec![], NET_BIND_SERVICE), (vec!["ALL".into()], 0)] {
        executed(
            fixture.plan(
                r#"mode = "unprivileged""#,
                &["CAP_NET_BIND_SERVICE"],
                &drop,
                target,
                (uid, gid),
                false,
            ),
            &report,
        );
    }
}

#[test]
fn delegated_root_switches_to_the_actual_host_user_and_clears_groups() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP reason=dedicated identity transition requires actual controller authority");
        return;
    }
    let Some(report) = kernel() else { return };
    let uid = 65534;
    let gid = 65534;
    let fixture = Fixture::new(uid, gid);
    let identity = format!("mode = \"dedicated_user\"\nuid = {uid}\ngid = {gid}");
    executed(
        fixture.plan(&identity, &[], &[], 0, (uid, gid), true),
        &report,
    );
    let marker = fs::metadata(fixture.workspace.join("credential-marker")).unwrap();
    assert_eq!(
        (marker.uid(), marker.gid(), marker.mode() & 0o777),
        (uid, gid, 0o600)
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert!(fs::read_dir(fixture.path.clone())
        .unwrap()
        .all(|entry| entry.unwrap().file_name() == "work"));
}

#[test]
fn same_identity_is_explicit_and_unprivileged_switch_is_refused() {
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        eprintln!("SKIP reason=ordinary UID required");
        return;
    }
    let Some(report) = kernel() else { return };
    let fixture = Fixture::new(uid, gid);
    let same = format!("mode = \"dedicated_user\"\nuid = {uid}\ngid = {gid}");
    executed(fixture.plan(&same, &[], &[], 0, (uid, gid), false), &report);
    let other = if uid == 2000 { 2001 } else { 2000 };
    let changed = format!("mode = \"dedicated_user\"\nuid = {other}\ngid = {gid}");
    let error = fixture
        .plan(&changed, &[], &[], 0, (other, gid), true)
        .compile_enforcement(&report)
        .unwrap_err();
    assert!(
        matches!(error, LaunchError::Unsupported(reason) if reason.contains("CAP_SETUID/CAP_SETGID"))
    );
}

#[test]
fn credential_observer() {
    if std::env::var_os("HYPERSHELL_CREDENTIAL_OBSERVER").is_none() {
        return;
    }
    let env_num = |name| std::env::var(name).unwrap().parse::<u64>().unwrap();
    let uid = env_num("HS_EXPECT_UID") as u32;
    let gid = env_num("HS_EXPECT_GID") as u32;
    let mask = env_num("HS_EXPECT_MASK");
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    let header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut sets = [0_u32; 6];
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_capget, &header, &mut sets) },
        0,
        "{}",
        io::Error::last_os_error()
    );
    for index in 0..3 {
        assert_eq!(
            u64::from(sets[index]) | (u64::from(sets[index + 3]) << 32),
            mask
        );
    }
    for bit in 0..=40 {
        let expected = ((mask >> bit) & 1) as i32;
        assert_eq!(
            unsafe { libc::prctl(libc::PR_CAPBSET_READ, bit, 0, 0, 0) },
            expected
        );
        assert_eq!(
            unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_IS_SET, bit, 0, 0) },
            expected
        );
    }
    let (mut ruid, mut euid, mut suid) = (0, 0, 0);
    let (mut rgid, mut egid, mut sgid) = (0, 0, 0);
    assert_eq!(
        unsafe { libc::getresuid(&mut ruid, &mut euid, &mut suid) },
        0
    );
    assert_eq!(
        unsafe { libc::getresgid(&mut rgid, &mut egid, &mut sgid) },
        0
    );
    assert_eq!([ruid, euid, suid], [uid; 3]);
    assert_eq!([rgid, egid, sgid], [gid; 3]);
    assert_eq!(
        unsafe { libc::getgroups(0, std::ptr::null_mut()) } as u64,
        env_num("HS_EXPECT_GROUPS_COUNT"),
    );
    assert_eq!(
        unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
        1
    );
    fs::write("credential-marker", b"authorized").unwrap();
    let scratch = PathBuf::from(std::env::var_os("TMPDIR").unwrap());
    fs::write(scratch.join("scratch-marker"), b"authorized").unwrap();
}
