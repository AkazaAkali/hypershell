//! VM-only qualification of the product guard; not an installed broker.
use crate::{
    acl_acceptance, desktop,
    legacy_account_secret,
    legacy_installation::{InstallRecord, InstalledController},
    legacy_journal::FenceRecord,
    legacy_journal_dir::{JournalDirId, TrustedJournalDir},
    legacy_launch::{self, Launch, WorkloadPipes},
    legacy_local_pipe::{HELLO, LocalPipe, listen_as_fixture_owner, query_fixture_status},
    legacy_network::RetainedFenceKeys,
    legacy_registration::Registration,
    legacy_run_guard::{CaptureLimits, CapturedExit, LegacyRunGuard},
    legacy_run_record::{RunRecord, TrustedRunJournal},
    legacy_run_request::{self, RunIntent},
    legacy_test_account::DisposableAccount,
};
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, OpenOptions},
    io::{self, Read},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle},
    },
    path::{Path, PathBuf},
    time::Duration,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, GetFileInformationByHandle,
};

fn with_identity<T>(
    token: std::os::windows::io::BorrowedHandle<'_>,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    use windows_sys::Win32::Security::{ImpersonateLoggedOnUser, RevertToSelf};

    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }
    if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _revert = Revert;
    operation()
}

fn fixture_pipe_client(
    identity: &DisposableAccount,
    hello: &[u8],
) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::{
        os::windows::io::FromRawHandle,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            CreateFileW, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING,
            SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
        },
    };
    let name: Vec<u16> = crate::legacy_local_pipe::test_name()
        .encode_utf16()
        .chain([0])
        .collect();
    with_identity(identity.base_token(), || {
        // SAFETY: fixed local fixture endpoint and minimal specific access.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!("CreateFileW fixture: {e}"),
            ));
        }
        let file = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) };
        let mut written = 0;
        if unsafe {
            WriteFile(
                raw,
                hello.as_ptr(),
                hello.len() as u32,
                &mut written,
                null_mut(),
            )
        } == 0
            || written as usize != hello.len()
        {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(e.kind(), format!("WriteFile fixture: {e}")));
        }
        Ok(file)
    })
}

fn inspect_dir(path: &Path) -> io::Result<JournalDirId> {
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut id = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(JournalDirId {
        volume_serial: id.dwVolumeSerialNumber,
        file_index: u64::from(id.nFileIndexHigh) << 32 | u64::from(id.nFileIndexLow),
    })
}

fn account_sid(account: &DisposableAccount) -> String {
    let mut sid = String::from("S-1-5");
    for word in account.account_sid()[8..].chunks_exact(4) {
        sid.push_str(&format!(
            "-{}",
            u32::from_le_bytes(word.try_into().unwrap())
        ));
    }
    sid
}

fn run(root: &Path) -> io::Result<()> {
    let journal_path = root.join("journal");
    let workspace = root.join("work");
    let pinned = inspect_dir(&journal_path)?;
    let wrong = JournalDirId { file_index: pinned.file_index ^ 1, ..pinned };
    assert!(TrustedJournalDir::open(&journal_path, wrong).is_err());
    let journal_dir = TrustedJournalDir::open(&journal_path, pinned)?;
    let install_path = root.join("install");
    let account = DisposableAccount::create_with_worker_password(|account, password| {
        let install = TrustedJournalDir::open_installation_root(&install_path)?;
        legacy_account_secret::persist_worker(
            &install,
            account.name(),
            &account_sid(account),
            password,
        )
    })?;
    let sid = account_sid(&account);
    // Scoped fixed task capability only for this isolated test run.
    let capability = [0x421a106, 0x10ca622, 0x142124b, std::process::id()];
    let [a, b, c, d] = capability;
    let task_sid = format!("S-1-9-{a}-{b}-{c}-{d}");
    let private = desktop::open(&sid, &task_sid)?;
    let desk = String::from_utf16_lossy(&private.selector[..private.selector.len() - 1]);
    let windows = PathBuf::from(env::var_os("SystemRoot").unwrap());
    let environment = legacy_launch::private_environment(&windows, &workspace.join("task-temp"))?;
    let program = workspace.join("fixed-payload.exe");
    fs::copy(env::current_exe()?, &program)?;
    let missing_program = workspace.join("fixture-missing.exe");
    let fixed_args = |case: &str| -> Vec<OsString> {
        ["--ignored", "--exact", case, "--test-threads=1"]
            .into_iter()
            .map(Into::into)
            .collect()
    };
    // A wrong SID cannot reach filesystem authorization or install a journal.
    let wrong_sid = format!("{}-{}", sid.rsplit_once('-').unwrap().0, u32::MAX);
    let bad = LegacyRunGuard::arm(
        &journal_dir,
        account.name(),
        &wrong_sid,
        capability,
        |_, _| panic!("wrong identity invoked authorizer"),
    );
    assert!(bad.is_err());
    assert_eq!(fs::read_dir(&journal_path)?.count(), 0);
    for (target, live) in [
        (&missing_program, false),
        (&program, false),
        (&program, true),
    ] {
        if live {
            fs::write(workspace.join("allowed.txt"), b"fixture")?;
        }
        let args = fixed_args(if live {
            "guard_acceptance::fixed_guard_live_payload"
        } else {
            "guard_acceptance::fixed_guard_payload"
        });
        let mut guard = LegacyRunGuard::arm(
            &journal_dir,
            account.name(),
            &sid,
            capability,
            |observed, words| {
                assert_eq!(observed, account.account_sid());
                assert_eq!(words, capability);
                assert_eq!(fs::read_dir(&journal_path)?.count(), 0);
                acl_acceptance::plan(&workspace, &sid, &task_sid)
            },
        )?;
        let entry = fs::read_dir(&journal_path)?
            .next()
            .transpose()?
            .ok_or_else(|| io::Error::other("armed guard is missing its run record"))?;
        assert_eq!(entry.path().extension().unwrap(), "run");
        let stem = entry
            .path()
            .file_stem()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let lease = u128::from_str_radix(&stem, 16).map_err(io::Error::other)?;
        let record = TrustedRunJournal::new(&journal_dir).read(lease)?;
        assert_eq!(record.fence.sid, sid);
        assert_eq!(record.files.len(), 2);
        let pipes = WorkloadPipes::new()?;
        let launched = guard.start(
            account.base_token(),
            Launch {
                program: target,
                args: &args,
                cwd: &workspace,
                environment: &environment,
                private_desktop: OsStr::new(&desk),
            },
            pipes.workload(),
        );
        if live {
            let child = launched?;
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let observed = loop {
                if fs::read(workspace.join("allowed.txt"))? == b"fixtureguard-allowed" {
                    break child.wait(Duration::ZERO)? == None;
                }
                if std::time::Instant::now() >= deadline || child.wait(Duration::ZERO)?.is_some() {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(25));
            };
            guard.finish(Duration::from_secs(8))?;
            assert!(
                observed,
                "restricted process was not demonstrably live before reap"
            );
            assert!(
                child.wait(Duration::from_secs(3))?.is_some(),
                "live process survived cleanup"
            );
            assert_eq!(fs::read_dir(&journal_path)?.count(), 0);
            continue;
        }
        let exited = match launched {
            Ok(child) => child.wait(Duration::from_secs(10)).map(|v| (true, v)),
            Err(error) if target == &missing_program && error.raw_os_error() == Some(2) => {
                Ok((false, None))
            }
            Err(error) => Err(error),
        };
        // Cleanup is mandatory even if creation, startup, or exit fails.
        guard.finish(Duration::from_secs(8))?;
        assert_eq!(fs::read_dir(&journal_path)?.count(), 0);
        if target == &missing_program {
            assert_eq!(exited?, (false, None));
            assert_eq!(fs::read(workspace.join("allowed.txt"))?, b"fixture");
        } else {
            assert_eq!(exited?, (true, Some(0)));
            assert_eq!(
                fs::read(workspace.join("allowed.txt"))?,
                b"fixtureguard-allowed"
            );
        }
        assert_eq!(fs::read(workspace.join("protected-world.txt"))?, b"fixture");
    }
    // No process/fence in this second exercise. Drop all old authorization
    // handles without rollback, re-read the disk log, and reopen by identity.
    // Rename the original and put an unrelated fixture at its former path.
    let journal = TrustedRunJournal::new(&journal_dir);
    let plan = acl_acceptance::plan(&workspace, &sid, &task_sid)?;
    plan.verify_recovery_volume(&journal_dir)?;
    let keys = RetainedFenceKeys::new()?.journal_words();
    let record = RunRecord {
        fence: FenceRecord {
            lease_id: keys[0],
            account: account.name().into(),
            sid: sid.clone(),
            keys,
        },
        files: plan.recovery_entries(),
    };
    let active = plan.apply_after(|_| journal.write_before_install(&record))?;
    active.release_for_journal_recovery();
    assert!(journal.write_before_install(&record).is_err());
    let alias = journal_path.join("alias");
    fs::hard_link(journal_path.join(format!("{:032x}.run", keys[0])), &alias)?;
    let aliased = journal.read(keys[0]);
    fs::remove_file(alias)?;
    assert!(aliased.is_err());

    let file = workspace.join("allowed.txt");
    let renamed = workspace.join("renamed-original.txt");
    fs::rename(&file, &renamed)?;
    fs::write(&file, b"innocent substitute")?;
    let mut recovered = journal.read(keys[0])?;
    assert_eq!(recovered, record);
    recovered.files[0].file.volume_serial ^= 1;
    assert!(journal.restore_files_after_reap(&recovered).is_err());
    assert!(journal.remove_after_cleanup(&recovered).is_err());
    let recovered = journal.read(keys[0])?;
    journal.restore_files_after_reap(&recovered)?;
    journal.restore_files_after_reap(&recovered)?;
    assert_eq!(fs::read(&file)?, b"innocent substitute");
    assert_eq!(fs::read(&renamed)?, b"fixtureguard-allowed");
    fs::remove_file(&file)?;
    fs::rename(renamed, file)?;
    journal.remove_after_cleanup(&recovered)?;
    assert!(journal.read(keys[0]).is_err());
    assert_eq!(fs::read_dir(&journal_path)?.count(), 0);
    // Installed path bootstrap: bind two real SAM identities and a pinned
    // journal. Reject the worker-as-caller and refuse a second live controller.
    let caller = DisposableAccount::create()?;
    let installed_runs = install_path.join("runs");
    let install = TrustedJournalDir::open_installation_root(&install_path)?;
    let binding = InstallRecord {
        account: account.name().into(),
        account_sid: sid.clone(),
        caller_sid: account_sid(&caller),
        runs: inspect_dir(&installed_runs)?,
    };
    binding.persist(&install)?;
    assert!(binding.persist(&install).is_err());
    let approved = root.join("approved");
    fs::create_dir(&approved)?;
    let scoped_workspace = approved.join("work");
    fs::rename(&workspace, &scoped_workspace)
        .map_err(|err| io::Error::other(format!("move disposable workspace into scope: {err}")))?;
    let workspace = scoped_workspace;
    let registered_program = root.join("registered-payload.exe");
    fs::copy(env::current_exe()?, &registered_program)?;
    let ownership = std::process::Command::new(windows.join("System32/icacls.exe"))
        .arg(&workspace)
        .args(["/setowner", &format!("*{}", binding.caller_sid)])
        .output()?;
    if !ownership.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&ownership.stderr).into_owned()));
    }
    let hash = crate::legacy_registration::legacy_profile()?
        .document_hash()
        .to_owned();
    let intent = RunIntent {
        registration: "fixture".into(),
        generation: 7,
        trial: legacy_run_request::TrialBinding {
            program: registered_program.to_str().unwrap().into(),
            workspace: workspace.to_str().unwrap().into(),
            document_hash: hash.clone(),
            stdin_length: 0,
            timeout_ms: None,
            max_output_bytes: None,
        },
        args: [
            "--ignored",
            "--exact",
            "guard_acceptance::registered_payload",
            "--test-threads=1",
            "--nocapture",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    };
    Registration::scoped(
        intent.registration.clone(),
        intent.generation,
        hash.clone(),
        registered_program.clone(),
        approved,
    )?
    .persist(&install)?;
    drop(install);
    let mut controller = InstalledController::open_fixture_root(&install_path)?;
    assert!(InstalledController::open_fixture_root(&install_path).is_err());
    assert!(
        controller
            .arm_test_peer(account.base_token(), capability, |_, _| {
                panic!("worker token must never reach the authorizer")
            })
            .is_err()
    );
    let marker = installed_runs.join("fixture-pending");
    fs::write(&marker, b"controlled blocker")?;
    assert!(
        controller
            .arm_test_peer(caller.base_token(), capability, |_, _| {
                panic!("must not admit with an outstanding run")
            })
            .is_err()
    );
    fs::remove_file(marker)?;
    let mut pipe = LocalPipe::listen_for_test(&binding.caller_sid)?;
    assert!(LocalPipe::listen_for_test(&binding.caller_sid).is_err());
    let rejected = fixture_pipe_client(&account, HELLO).unwrap_err();
    assert_eq!(rejected.kind(), io::ErrorKind::PermissionDenied);
    let invalid_peer = fixture_pipe_client(&caller, b"wrong message")
        .map_err(|e| io::Error::other(format!("connect malformed fixture: {e}")))?;
    assert!(pipe.receive(Duration::from_secs(2)).is_err());
    drop(invalid_peer);
    pipe.reset()?;
    let raw_greeting = fixture_pipe_client(&caller, HELLO)?;
    assert!(
        pipe.receive_run(Duration::from_secs(2)).is_err(),
        "status is not a run frame"
    );
    drop(raw_greeting);
    pipe.reset()?;
    let stale = RunIntent {
        generation: 6,
        ..intent.clone()
    };
    let raw_stale = fixture_pipe_client(&caller, &legacy_run_request::encode(&stale)?)?;
    let (stale_peer, stale_from_wire) = pipe.receive_run(Duration::from_secs(2))?;
    assert!(
        controller
            .arm_registered(
                &stale_peer,
                &stale_from_wire,
                &hash,
                capability,
                |_, _, _| { panic!("stale registration cannot authorize filesystem changes") }
            )
            .is_err()
    );
    drop(raw_stale);
    for (test, expected, limit) in [
        ("guard_acceptance::registered_payload", CapturedExit::Exited(0), 8192),
        ("guard_acceptance::fixed_guard_live_payload", CapturedExit::Cancelled, 8192),
        ("guard_acceptance::registered_payload", CapturedExit::OutputLimit, 8),
    ] {
        pipe.reset()?;
        let mut request = intent.clone();
        request.args[2] = test.into();
        let client = fixture_pipe_client(&caller, &legacy_run_request::encode(&request)?)?;
        let (peer, wire) = pipe.receive_run(Duration::from_secs(2))?;
        let success = expected == CapturedExit::Exited(0);
        if success {
            assert_eq!(wire, intent);
            let profile = crate::legacy_registration::legacy_profile()?;
            let receipt = controller.prepare_registered_intent(&peer, &wire, profile.document_hash())?;
            let plan = receipt.plan_profile(&profile, controller.scratch_parent()?)?;
            assert_eq!(receipt.program(), registered_program);
            assert_eq!(plan.workspace, workspace);
            assert_eq!(
                plan.create_scratch.parent(),
                Some(fs::canonicalize(&install_path)?.as_path())
            );
            assert!(!plan.create_scratch.exists(), "preflight cannot create scratch");
            assert_eq!(fs::read_dir(&installed_runs)?.count(), 0);
        }
        fs::write(workspace.join("allowed.txt"), b"fixture")?;
        let token = controller.open_worker_primary(&peer)?;
        let registered = controller.arm_registered(&peer, &wire, &hash, capability, |receipt, observed, words| {
            assert_eq!(receipt.program(), &registered_program);
            assert_eq!(observed, account.account_sid());
            assert_eq!(words, capability);
            acl_acceptance::plan(receipt.workspace(), &sid, &task_sid)
        })?;
        let client = if success {
            assert!(fs::rename(&registered_program, root.join("replacement.exe")).is_err());
            None // Preserve the original closed-client success case.
        } else {
            Some(client)
        };
        let captured = registered.capture(
            token.as_handle(),
            &environment,
            OsStr::new(&desk),
            REGISTERED_BYTES.to_vec(),
            CaptureLimits {
                wall: Some(Duration::from_secs(10)),
                stdout: 4096,
                stderr: 4096,
                combined: limit,
            },
            |_| Ok(()),
            || {
                expected == CapturedExit::Cancelled
                    && fs::read(workspace.join("allowed.txt"))
                        .as_deref()
                        .is_ok_and(|data| data == b"fixtureguard-allowed")
            },
        )?;
        drop(client);
        assert_eq!(captured.status, expected);
        assert!(captured.stdout.len() + captured.stderr.len() <= limit);
        if success {
            assert_ne!(captured.pid, 0);
            assert!(captured.stdout.windows(REGISTERED_BYTES.len()).any(|w| w == REGISTERED_BYTES));
            assert!(String::from_utf8(captured.stderr).unwrap().contains("REGISTRATION-WITNESS"));
            assert_eq!(fs::read(workspace.join("allowed.txt"))?, b"fixtureguard-allowed");
        }
        assert_eq!(fs::read_dir(&installed_runs)?.count(), 0);
        assert_eq!(fs::read(workspace.join("protected-world.txt"))?, b"fixture");
    }
    pipe.reset()?;
    let result = query_fixture_status(|| Ok(std::process::id().wrapping_add(1)));
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(
        pipe.receive(Duration::from_millis(100)).is_err(),
        "client sent a greeting before verifying server identity"
    );
    pipe.reset()?;
    std::thread::scope(|scope| -> io::Result<()> {
        let token = caller.base_token();
        let client = scope.spawn(move || {
            with_identity(token, || query_fixture_status(|| Ok(std::process::id())))
        });
        let peer = pipe.receive(Duration::from_secs(2))?;
        controller.verify_status_peer(&peer)?;
        pipe.reply_status(Duration::from_secs(1))?;
        client.join().expect("status client fixture")
    })?;
    // Same PID, but an endpoint owned by a standard account is still rejected.
    drop(pipe);
    let mut other_pipe = with_identity(caller.base_token(), || {
        listen_as_fixture_owner(&binding.caller_sid)
    })?;
    let rejected = query_fixture_status(|| Ok(std::process::id())).unwrap_err();
    assert_eq!(rejected.kind(), io::ErrorKind::PermissionDenied);
    assert!(
        rejected.to_string().contains("not owned by LocalSystem"),
        "{rejected}"
    );
    assert!(other_pipe.receive(Duration::from_millis(100)).is_err());
    drop(other_pipe);
    caller.cleanup()?;
    drop(private);
    account.cleanup()?;
    Ok(())
}

#[test]
#[ignore = "requires the disposable SYSTEM fixture; never run against a user's workspace"]
fn product_guard_start_and_cleanup() {
    let root = PathBuf::from(
        env::var_os("HYPERSHELL_TEST_PRODUCT_GUARD_ROOT").expect("fresh privileged VM fixture"),
    );
    run(&root).unwrap();
}

fn append_authorized_test_file() {
    use std::io::Write;
    assert_eq!(fs::read("allowed.txt").unwrap(), b"fixture");
    OpenOptions::new()
        .append(true)
        .open("allowed.txt")
        .unwrap()
        .write_all(b"guard-allowed")
        .unwrap();
}

#[test]
#[ignore = "fixed payload launched only from the restricted VM fixture"]
fn fixed_guard_payload() {
    append_authorized_test_file();
    assert!(matches!(
        OpenOptions::new().append(true).open("protected-world.txt"),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[test]
#[ignore = "fixed registered workspace witness launched only from the SCM trial"]
fn fixed_guard_tree_payload() {
    if Path::new("created.txt").exists() {
        assert_eq!(fs::read("created.txt").unwrap(), b"inside");
        assert_eq!(fs::read("created-dir/nested.txt").unwrap(), b"nested");
        fs::write("created.txt", b"again").unwrap();
        fs::write("created-dir/nested.txt", b"nested-again").unwrap();
    } else {
        append_authorized_test_file();
        fs::write("created.txt", b"inside").unwrap();
        fs::create_dir("created-dir").unwrap();
        fs::write("created-dir/nested.txt", b"nested").unwrap();
    }
    let temp = PathBuf::from(env::var_os("TEMP").expect("trusted managed scratch"));
    assert!(temp.is_absolute() && temp != env::current_dir().unwrap());
    fs::write(temp.join("scratch-file"), b"temp").unwrap();
    fs::create_dir(temp.join("scratch-dir")).unwrap();
    fs::write(temp.join("scratch-dir/child"), b"temp").unwrap();
    for anchor in [".agents", ".codex"] {
        let path = Path::new(anchor);
        if path.join("keep.txt").exists() {
            assert_eq!(fs::read(path.join("keep.txt")).unwrap(), b"protected");
            for error in [
                fs::write(path.join("keep.txt"), b"bad").unwrap_err(),
                fs::remove_file(path.join("keep.txt")).unwrap_err(),
            ] {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
        }
        assert_eq!(
            fs::write(path.join("created.txt"), b"bad")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
        );
    }
}

#[test]
#[ignore = "fixed waiting payload launched only from the restricted VM fixture"]
fn fixed_guard_live_payload() {
    fixed_guard_payload();
    std::thread::sleep(Duration::from_secs(30));
}

const REGISTERED_BYTES: &[u8] = &[0x00, 0xf1, 0x0a, 0x52, 0x88];

#[test]
#[ignore = "fixed registered payload launched only under the restricted VM fixture"]
fn registered_payload() {
    use std::io::Write;
    let mut received = [0; REGISTERED_BYTES.len()];
    io::stdin().read_exact(&mut received).unwrap();
    assert_eq!(&received, REGISTERED_BYTES);
    fixed_guard_payload();
    io::stdout().write_all(&received).unwrap();
    eprintln!("REGISTRATION-WITNESS");
}

fn trial_binary_bytes() -> Vec<u8> {
    (0..49_152).map(|i| (i % 251) as u8).collect()
}

#[test]
#[ignore = "binary witness from the actual SCM and Windows CLI"]
fn fixed_guard_binary_payload() {
    use std::io::Write;
    let mut data = Vec::new();
    io::stdin().take(65_536).read_to_end(&mut data).unwrap();
    assert_eq!(data, trial_binary_bytes());
    io::stdout().write_all(&data).unwrap();
    io::stderr().write_all(&data[..12_288]).unwrap();
}

#[test]
#[ignore = "bounded runtime witness launched only by the real Legacy CLI"]
fn fixed_guard_timeout_payload() {
    use std::io::Write;
    io::stdout().write_all(b"TIMEOUT-WITNESS").unwrap();
    io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
#[ignore = "disconnect witness launched only by the real Legacy CLI"]
fn fixed_guard_disconnect_payload() {
    fs::write("disconnect.pid", std::process::id().to_string()).unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

// Run only with a fresh, protected ProgramData fixture prepared by the VM
// script and the candidate in its own protected directory. Never repoint an
// existing service or product installation.
#[test]
#[ignore = "requires a pristine, disposable SCM test installation on a VM"]
fn scm_status_endpoint() {
    use std::process::Command;
    use std::time::Instant;
    let root =
        PathBuf::from(env::var_os("HYPERSHELL_TEST_SCM_ROOT").expect("fresh ProgramData fixture"));
    let exe =
        PathBuf::from(env::var_os("HYPERSHELL_TEST_SCM_EXE").expect("protected CLI candidate"));
    let sc = PathBuf::from(env::var_os("SystemRoot").expect("Windows system root"))
        .join("System32")
        .join("sc.exe");
    fn checked(command: &mut Command) -> io::Result<()> {
        let result = command.output()?;
        if !result.status.success() {
            return Err(io::Error::other(format!(
                "{:?}: {} {}",
                command,
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            )));
        }
        Ok(())
    }
    const NAME: &str = "HyperShellLegacy";
    let trial = env::var_os("HYPERSHELL_TEST_SCM_TRIAL_WORKSPACE").map(PathBuf::from);
    let trial_io = env::var_os("HYPERSHELL_TEST_SCM_TRIAL_IO").is_some();
    let trial_absent = env::var_os("HYPERSHELL_TEST_SCM_TRIAL_ABSENT").is_some();
    let trial_tree = env::var_os("HYPERSHELL_TEST_SCM_TRIAL_TREE").is_some();
    let install = TrustedJournalDir::open_installation_root(&root).unwrap();
    let worker = DisposableAccount::create_with_worker_password(|worker, secret| {
        if trial.is_some() {
            legacy_account_secret::persist_worker(
                &install,
                worker.name(),
                &account_sid(worker),
                secret,
            )?;
        }
        Ok(())
    })
    .unwrap();
    let caller = DisposableAccount::create().unwrap();
    let trial_program = trial.as_ref().map(|parent| parent.with_file_name("payload.exe"));
    let mut outside = Vec::new();
    let work = trial.as_ref().map(|parent| {
        let base = parent.parent().unwrap();
        let sibling = base.join("not-approved");
        fs::create_dir(&sibling).unwrap();
        let wrong = parent.join("wrong-owner");
        fs::create_dir(&wrong).unwrap();
        let sid = account_sid(&caller);
        let icacls = sc.with_file_name("icacls.exe");
        for p in [parent, &sibling] {
            checked(
                Command::new(&icacls)
                    .arg(p)
                    .args(["/grant", &format!("*{sid}:(OI)(CI)(M)")]),
            )
            .unwrap();
        }
        let workspace = parent.join("ordinary-workspace");
        with_identity(caller.base_token(), || -> io::Result<()> {
            fs::create_dir(&workspace)?;
            fs::write(workspace.join("allowed.txt"), b"fixture")?;
            for name in [".agents", ".codex"] {
                if !trial_absent {
                    fs::create_dir(workspace.join(name))?;
                    fs::write(workspace.join(name).join("keep.txt"), b"protected")?;
                }
            }
            fs::create_dir(sibling.join("caller-owned"))?;
            Ok(())
        }).unwrap();
        outside.extend([parent.clone(), sibling.join("caller-owned"), wrong]);
        workspace
    });
    if let (Some(work), Some(program)) = (&trial, &trial_program) {
        Registration::scoped(
            "internal-trial".into(),
            1,
            crate::legacy_registration::legacy_profile()
                .unwrap()
                .document_hash()
                .into(),
            program.clone(),
            work.clone(),
        )
        .unwrap()
        .persist(&install)
        .unwrap();
    }
    InstallRecord {
        account: worker.name().into(),
        account_sid: account_sid(&worker),
        caller_sid: account_sid(&caller),
        runs: inspect_dir(&root.join("runs")).unwrap(),
    }
    .persist(&install)
    .unwrap();
    drop(install);
    assert!(crate::legacy_service::probe_status().is_err());
    checked(Command::new(&sc).args([
        "create",
        NAME,
        "binPath=",
        &format!("\"{}\" __legacy-service", exe.display()),
        "start=",
        "demand",
    ]))
    .unwrap();
    let run = std::panic::catch_unwind(|| -> io::Result<()> {
        checked(Command::new(&sc).args(["start", NAME]))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let status_as = |account: &DisposableAccount| {
            with_identity(account.base_token(), crate::legacy_service::probe_status)
        };
        loop {
            match status_as(&caller) {
                Ok(()) => break,
                Err(err) if Instant::now() >= deadline => return Err(err),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        if status_as(&worker).is_ok() {
            return Err(io::Error::other(
                "worker account can use the service status endpoint",
            ));
        }
        if let (Some(workspace), Some(program)) = (&work, &trial_program) {
            let snapshot_acl = |path: &Path| {
                use windows_sys::Win32::Storage::FileSystem::{
                    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
                    FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
                };
                let pinned = OpenOptions::new().access_mode(READ_CONTROL)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)?;
                crate::legacy_acl::witness_scoped_acl(&pinned)
            };
            let mut before = Vec::new();
            let caller_sid = crate::legacy_identity::pinned_sid(&account_sid(&caller))?;
            assert_eq!(snapshot_acl(workspace)?.0, caller_sid);
            for path in [workspace.clone(), workspace.join("allowed.txt")]
                .into_iter().chain(outside.iter().cloned())
            {
                let snapshot = snapshot_acl(&path)?;
                before.push((path, snapshot));
            }
            if !trial_absent {
                for name in [".agents", ".codex"] {
                    for path in [workspace.join(name), workspace.join(name).join("keep.txt")] {
                        let snapshot = snapshot_acl(&path)?;
                        before.push((path, snapshot));
                    }
                }
            }
            let station = desktop::open(&account_sid(&caller), "S-1-9-7824-91-551-93")?;
            let desk = String::from_utf16_lossy(&station.selector[..station.selector.len() - 1]);
            let windows =
                env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?;
            let environment =
                legacy_launch::private_environment(Path::new(&windows), workspace)?;
            let exercise_claim = |workspace_claim: &Path, exe_claim: &Path, with_input: bool, tighter: &[&str]| -> io::Result<(u32, Vec<u8>, Vec<u8>)> {
                let disconnect = tighter == ["fixture-disconnect"];
                let mut args: Vec<OsString> = [
                    "run".into(),
                    "--profile".into(),
                    "windows-legacy".into(),
                    "--workspace".into(),
                    workspace_claim.as_os_str().to_owned(),
                    "--".into(),
                    exe_claim.as_os_str().to_owned(),
                    "--ignored".into(),
                    "--exact".into(),
                    if disconnect { "guard_acceptance::fixed_guard_disconnect_payload" }
                    else if tighter.first() == Some(&"--timeout-ms") { "guard_acceptance::fixed_guard_timeout_payload" }
                    else if with_input { "guard_acceptance::fixed_guard_binary_payload" }
                    else if trial_tree { "guard_acceptance::fixed_guard_tree_payload" }
                    else { "guard_acceptance::fixed_guard_payload" }.into(),
                    "--test-threads=1".into(),
                    "--nocapture".into(),
                ]
                .into();
                if with_input { args.insert(1, "--stdin".into()); }
                if !disconnect { args.splice(1..1, tighter.iter().map(OsString::from)); }
                let job = crate::job::Job::new()?;
                let pipes = WorkloadPipes::new()?;
                let cli = legacy_launch::start(
                    caller.base_token(),
                    job.as_handle(),
                    Launch {
                        program: &exe,
                        args: &args,
                        cwd: workspace,
                        environment: &environment,
                        private_desktop: OsStr::new(&desk),
                    },
                    pipes.workload(),
                )?;
                let mut streams = pipes.into_host();
                let input = std::thread::spawn(move || -> io::Result<()> {
                    if with_input {
                        use std::io::Write;
                        streams.stdin.write_all(&trial_binary_bytes())?;
                    }
                    Ok(())
                });
                let drain = |file: fs::File| -> io::Result<Vec<u8>> {
                    let mut data = Vec::new();
                    file.take(131_072).read_to_end(&mut data)?;
                    Ok(data)
                };
                let out = std::thread::spawn(move || drain(streams.stdout));
                let err = std::thread::spawn(move || drain(streams.stderr));
                if disconnect {
                    use windows_sys::Win32::{
                        Foundation::{CloseHandle, WAIT_OBJECT_0},
                        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
                    };
                    let deadline = Instant::now() + Duration::from_secs(8);
                    let worker = loop {
                        if let Some(pid) = fs::read_to_string(workspace.join("disconnect.pid")).ok()
                            .and_then(|text| text.parse::<u32>().ok())
                        {
                            let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
                            if !handle.is_null() { break handle; }
                        }
                        if Instant::now() >= deadline { return Err(io::Error::other("disconnect workload never started")); }
                        std::thread::sleep(Duration::from_millis(25));
                    };
                    let killed = job.terminate_and_confirm(Duration::from_secs(3));
                    let waited = unsafe { WaitForSingleObject(worker, 15_000) };
                    unsafe { CloseHandle(worker); }
                    killed?;
                    assert_eq!(waited, WAIT_OBJECT_0, "worker survived CLI disconnect");
                    let deadline = Instant::now() + Duration::from_secs(8);
                    while fs::read_dir(root.join("runs"))?.next().is_some() || root.join("namespace-v1").exists() {
                        if Instant::now() >= deadline { return Err(io::Error::other("namespace remained after CLI disconnect")); }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                }
                let code = cli
                    .wait(Duration::from_secs(30))?
                    .ok_or_else(|| io::Error::other("real Legacy trial CLI did not finish"))?;
                job.terminate_and_confirm(Duration::from_secs(3))?;
                input.join().unwrap()?;
                let stdout = out.join().unwrap()?;
                let stderr = err.join().unwrap()?;
                Ok((code, stdout, stderr))
            };
            let exercise = |exe_claim: &Path, with_input: bool, tighter: &[&str]| {
                exercise_claim(workspace, exe_claim, with_input, tighter)
            };
            for rejected in &outside {
                let (code, stdout, stderr) = exercise_claim(rejected, program, false, &[])?;
                assert_eq!(code, 125, "unapproved workspace {:?}: {:?}", rejected, String::from_utf8_lossy(&stderr));
                assert!(stdout.is_empty());
                assert!(!rejected.join("created.txt").exists());
            }
            println!("SCOPE SCM+CLI PASSED: approved parent itself, outside sibling and wrong owner refused");
            let (code, stdout, stderr) = exercise(&program.with_file_name("not-registered.exe"), false, &[])?;
            assert_eq!(
                code,
                125,
                "wrong binary claim: {:?}",
                String::from_utf8_lossy(&stderr)
            );
            assert!(stdout.is_empty());
            assert_eq!(fs::read(workspace.join("allowed.txt"))?, b"fixture");
            if trial_io {
                let (code, stdout, stderr) = exercise(program, true, &[])?;
                assert_eq!(code, 0, "binary CLI exit: {:?}", String::from_utf8_lossy(&stderr[..stderr.len().min(1024)]));
                let expected = trial_binary_bytes();
                assert!(stdout.windows(expected.len()).any(|part| part == expected));
                assert_eq!(stderr, expected[..12_288]);
                println!("BINARY SCM+CLI PASSED: 48 KiB stdin, 48 KiB stdout, 12 KiB separate stderr");
                let (limited, cout, cerr) = exercise(program, true, &["--max-output-bytes", "16"])?;
                assert_eq!(limited, 125);
                let marker = b"hypershell: termination: ";
                let diagnostic = cerr.windows(marker.len()).position(|window| window == marker)
                    .expect("shared CLI must emit the output limit diagnostic");
                assert_eq!(cout.len() + diagnostic, 16, "aggregate workload byte limit");
                assert!(String::from_utf8_lossy(&cerr[diagnostic..]).contains("output_limit"));
                let (timed, stdout, diagnostic) = exercise(program, false, &["--timeout-ms", "1500"])?;
                assert_eq!(timed, 124, "{:?}", String::from_utf8_lossy(&diagnostic));
                assert!(String::from_utf8_lossy(&stdout).contains("TIMEOUT-WITNESS"));
                assert_eq!(fs::read_dir(root.join("runs"))?.count(), 0);
                assert!(!root.join("namespace-v1").exists());
                println!("LIMITS SCM+CLI PASSED: real job timeout and exact aggregate output cap, cleanup confirmed");
                let (client_exit, _, _) = exercise(program, false, &["fixture-disconnect"])?;
                assert_eq!(client_exit, 125);
                println!("DISCONNECT SCM+CLI PASSED: actual client disappeared, service reaped worker and removed markers");


            }
            let (code, stdout, stderr) = exercise(program, false, &[])?;
            assert_eq!(
                code,
                0,
                "real Legacy trial CLI stderr={:?}, stdout={:?}",
                String::from_utf8_lossy(&stderr),
                String::from_utf8_lossy(&stdout)
            );
            if trial_tree {
                assert!(String::from_utf8_lossy(&stdout).contains("fixed_guard_tree_payload ... ok"));
                assert_eq!(fs::read(workspace.join("created.txt"))?, b"inside");
                assert_eq!(fs::read(workspace.join("created-dir/nested.txt"))?, b"nested");
                for anchor in [".agents", ".codex"] {
                    if trial_absent {
                        assert!(!workspace.join(anchor).exists(), "reservation was not removed");
                    } else {
                        assert_eq!(fs::read(workspace.join(anchor).join("keep.txt"))?, b"protected");
                        assert!(!workspace.join(anchor).join("created.txt").exists());
                    }
                }
                let (repeat, _, diagnostic) = exercise(program, false, &[])?;
                assert_eq!(repeat, 0, "repeat stdin/stdout: {:?}", String::from_utf8_lossy(&diagnostic));
                assert_eq!(fs::read(workspace.join("created.txt"))?, b"again");
                assert_eq!(fs::read(workspace.join("created-dir/nested.txt"))?, b"nested-again");
                println!("REPEATED SCM+CLI PASSED: same registered tree, task-owned outputs remain writable");
                for entry in fs::read_dir(&root)? {
                    let name = entry?.file_name().to_string_lossy().into_owned();
                    assert!(name != "namespace-v1" && !name.starts_with("hypershell-"), "scratch state remained: {name}");
                }
                for anchor in [".agents", ".codex"] {
                    if trial_absent {
                        assert!(!workspace.join(anchor).exists());
                    }
                }
                println!("NAMESPACE SCM+CLI PASSED: managed scratch writable then removed; protected names preserved");

            } else {
                assert!(String::from_utf8_lossy(&stdout).contains("fixed_guard_payload ... ok"));
            }
            assert_eq!(
                fs::read(workspace.join("allowed.txt"))?,
                b"fixtureguard-allowed"
            );
            for (path, original) in before {
                assert_eq!(snapshot_acl(&path)?, original, "original ACL changed at {}", path.display());
            }
            println!("ORDINARY CALLER WORKSPACE SCM+CLI PASSED: exact owner, control flags and ACEs restored; parent/sibling unchanged");
            assert_eq!(fs::read_dir(root.join("runs"))?.count(), 0);
            println!(
                "REAL SCM + CLI LEGACY TRIAL PASSED: wrong image refused, low-privilege workload exited 0, authorizations cleaned up"
            );
        }
        checked(Command::new(&sc).args(["stop", NAME]))?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // Pin released only once actual service exit has closed installation.
            match InstalledController::open_fixture_root(&root) {
                Ok(_) => break,
                Err(err) if Instant::now() >= deadline => return Err(err),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        if status_as(&caller).is_ok() {
            return Err(io::Error::other("stopped SCM service returned status"));
        }
        Ok(())
    }).unwrap_or_else(|_| Err(io::Error::other("SCM trial assertion failed")));
    if run.is_err() {
        let _ = Command::new(&sc).args(["stop", NAME]).output();
    }
    let delete = checked(Command::new(&sc).args(["delete", NAME]));
    worker.cleanup().unwrap();
    caller.cleanup().unwrap();
    delete.unwrap();
    run.unwrap();
}

#[test]
#[ignore = "requires a fresh SYSTEM-owned NTFS fixture; no user paths"]
fn exact_registered_generation_policy_and_ntfs_identity() -> io::Result<()> {
    let parent = PathBuf::from(
        env::var_os("HYPERSHELL_LEGACY_REG_FIXTURE").expect("fresh qualification fixture"),
    );
    let root_path = parent.join("registration");
    let program = parent.join("fixture.exe");
    let approved = parent.join("approved");
    let workspace = approved.join("workspace");
    fs::create_dir_all(&workspace)?;
    let account = crate::legacy_test_account::DisposableAccount::create()?;
    let caller: &[u8; 28] = account.account_sid().try_into().unwrap();
    let owner_sid = account_sid(&account);
    let owner = std::process::Command::new("icacls.exe")
        .arg(&workspace)
        .args(["/setowner", &format!("*{owner_sid}")])
        .output()?;
    if !owner.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&owner.stderr).into_owned()));
    }
    fs::copy(env::current_exe()?, &program)?;
    let root = TrustedJournalDir::open_installation_root(&root_path)?;
    let hash = "48".repeat(32);
    let intent = RunIntent {
        registration: "fixture-1".into(),
        generation: 42,
        trial: legacy_run_request::TrialBinding {
            program: program.to_str().unwrap().into(),
            workspace: workspace.to_str().unwrap().into(),
            document_hash: hash.clone(),
            stdin_length: 0,
            timeout_ms: None,
            max_output_bytes: None,
        },
        args: vec!["arg".into()],
    };
    let record = Registration::scoped(
        intent.registration.clone(),
        intent.generation,
        hash.clone(),
        program.clone(),
        approved.clone(),
    )?;
    let open = |intent: &RunIntent, hash: &str| crate::legacy_registration::RegisteredIntent::open_for_caller(&root, intent, hash, caller);
    assert!(open(&intent, &hash).is_err());
    record.persist(&root)?;
    assert!(record.persist(&root).is_err());
    let valid = open(&intent, &hash)?;
    assert_eq!(valid.program(), &program);
    assert_eq!(valid.workspace(), &workspace);
    assert!(
        open(&intent, &hash).is_err(),
        "open receipt must pin the actual rule"
    );
    let benign = std::process::Command::new(&program)
        .current_dir(&workspace)
        .args(["--list", "legacy_run_request::tests::"])
        .output()?;
    assert!(
        benign.status.success(),
        "allow reopening the pinned image for execution"
    );
    assert!(String::from_utf8_lossy(&benign.stdout).contains("preserves_argument_boundaries"));
    assert!(fs::write(&program, b"blocked by live pin").is_err());
    assert!(fs::rename(&program, parent.join("during-program.exe")).is_err());
    assert!(fs::rename(&workspace, parent.join("during-workspace")).is_err());
    let allowed_child = workspace.join("new-child.txt");
    fs::write(
        &allowed_child,
        b"workspace remains usable beneath the held root",
    )?;
    fs::remove_file(allowed_child)?;
    drop(valid);
    let stale = RunIntent {
        generation: 41,
        ..intent.clone()
    };
    let unknown = RunIntent {
        registration: "unknown".into(),
        ..intent.clone()
    };
    assert_eq!(
        open(&stale, &hash)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        open(&unknown, &hash)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        open(&intent, &"49".repeat(32))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let old_workspace = parent.join("old-approved");
    fs::rename(&approved, &old_workspace)?;
    fs::create_dir_all(&workspace)?;
    assert!(open(&intent, &hash).is_err());
    fs::remove_dir(&workspace)?;
    fs::remove_dir(&approved)?;
    fs::rename(&old_workspace, &approved)?;
    fs::rename(&program, parent.join("old.exe"))?;
    fs::write(&program, b"same spelling, different file")?;
    assert!(open(&intent, &hash).is_err());
    Ok(())
}
