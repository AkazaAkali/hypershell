//! Trust bootstrap for the local service. No credentials or launch verbs.
use crate::{
    legacy_acl::PlannedAcl,
    legacy_identity,
    legacy_journal_dir::{verify_record_security, JournalDirId, TrustedJournalDir},
    legacy_journal_io::{open_installation_record, JournalOpen},
    legacy_run_guard::LegacyRunLease,
    legacy_token,
};
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStringExt,
        io::{AsHandle, BorrowedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null_mut, NonNull},
};
use windows_sys::{
    core::GUID,
    Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{
            FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath, KF_FLAG_DEFAULT_PATH,
        },
    },
};

const MAGIC: &str = "hypershell-legacy-installation-v1";
const MAX_BYTES: u64 = 256;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct InstallRecord {
    pub(crate) account: String,
    pub(crate) account_sid: String,
    pub(crate) caller_sid: String,
    pub(crate) runs: JournalDirId,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl InstallRecord {
    fn encode(&self) -> io::Result<String> {
        legacy_identity::validate_binding(&self.account, &self.account_sid)?;
        let worker = legacy_identity::pinned_sid(&self.account_sid)?;
        let caller = legacy_identity::pinned_sid(&self.caller_sid)?;
        if caller == worker || caller[..24] != worker[..24] || self.runs.file_index == 0 {
            return Err(invalid(
                "installation requires distinct single-machine caller and worker SIDs",
            ));
        }
        Ok(format!(
            "{MAGIC}\n{}\n{}\n{}\n{:08x}\n{:016x}\n",
            self.account,
            self.account_sid,
            self.caller_sid,
            self.runs.volume_serial,
            self.runs.file_index
        ))
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() as u64 > MAX_BYTES {
            return Err(invalid("oversized installation binding"));
        }
        let fields: Vec<_> = std::str::from_utf8(bytes)
            .map_err(|_| invalid("invalid installation binding text"))?
            .split('\n')
            .collect();
        let [magic, account, worker, caller, serial, file, ""] = fields.as_slice() else {
            return Err(invalid("invalid installation binding framing"));
        };
        if *magic != MAGIC {
            return Err(invalid("invalid installation binding version"));
        }
        let record = Self {
            account: (*account).into(),
            account_sid: (*worker).into(),
            caller_sid: (*caller).into(),
            runs: JournalDirId {
                volume_serial: u32::from_str_radix(serial, 16)
                    .map_err(|_| invalid("invalid installed volume"))?,
                file_index: u64::from_str_radix(file, 16)
                    .map_err(|_| invalid("invalid installed journal ID"))?,
            },
        };
        if record.encode()?.as_bytes() != bytes {
            return Err(invalid("noncanonical installation binding"));
        }
        Ok(record)
    }

    /// Creates once only; the installer must manage migrations and removal separately.
    pub(crate) fn persist(&self, root: &TrustedJournalDir) -> io::Result<()> {
        let content = self.encode()?;
        let mut file = open_installation_record(root.as_handle(), JournalOpen::CreateNew)?;
        verify_record_security(&file)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()
    }
}

pub(crate) struct InstalledController {
    _root: TrustedJournalDir,
    _exclusive_binding: File,
    records: TrustedJournalDir,
    record_path: PathBuf,
    worker: String,
    worker_sid: String,
    caller: [u8; 28],
    caller_text: String,
}

impl InstalledController {
    pub(crate) fn open() -> io::Result<Self> {
        Self::open_at(&program_data()?.join("HyperShell").join("Legacy"))
    }

    #[cfg(test)]
    pub(crate) fn open_fixture_root(path: &Path) -> io::Result<Self> {
        Self::open_at(path)
    }

    fn open_at(path: &Path) -> io::Result<Self> {
        let root = TrustedJournalDir::open_installation_root(path)?;
        // Anchored open denies all sharing; the live handle is an interprocess
        // admission lock as well as keeping the verified install record pinned.
        let mut file = open_installation_record(root.as_handle(), JournalOpen::Read)?;
        verify_record_security(&file)?;
        let mut bytes = Vec::new();
        (&mut file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        let binding = InstallRecord::decode(&bytes)?;
        let record_path = path.join("runs");
        let records = TrustedJournalDir::open(&record_path, binding.runs)?;
        legacy_identity::verify_local_account(&binding.account, &binding.account_sid)?;
        Ok(Self {
            _root: root,
            _exclusive_binding: file,
            records,
            record_path,
            worker: binding.account,
            worker_sid: binding.account_sid,
            caller: legacy_identity::pinned_sid(&binding.caller_sid)?,
            caller_text: binding.caller_sid,
        })
    }

    /// The service must provide the actual authenticated local peer token.
    /// Single-run admission intentionally refuses any uncleared record.
    /// The coordinator holds exclusive admission while constructing a lease.
    fn authorize_local_peer(
        &self,
        peer: BorrowedHandle<'_>,
    ) -> io::Result<(&TrustedJournalDir, &str, &str)> {
        legacy_token::verify_installed_caller(peer, &self.caller)?;
        legacy_identity::verify_local_account(&self.worker, &self.worker_sid)?;
        // The checked directory and every ancestor remain pinned without
        // DELETE sharing for the controller's lifetime.
        if std::fs::read_dir(&self.record_path)?
            .next()
            .transpose()?
            .is_some()
        {
            return Err(io::Error::other(
                "Legacy has an outstanding run requiring recovery",
            ));
        }
        Ok((&self.records, &self.worker, &self.worker_sid))
    }
    pub(crate) fn verify_status_peer(
        &self,
        peer: &crate::legacy_local_pipe::AuthenticatedPeer,
    ) -> io::Result<()> {
        legacy_token::verify_installed_caller(peer.token(), &self.caller)
    }

    pub(crate) fn local_endpoint(&self) -> io::Result<crate::legacy_local_pipe::LocalPipe> {
        crate::legacy_local_pipe::LocalPipe::listen(&self.caller_text)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn local_worker_endpoint(&self) -> io::Result<crate::legacy_local_pipe::LocalPipe> {
        crate::legacy_local_pipe::LocalPipe::listen_worker(&self.caller_text)
    }

    /// A decoded request is not authority. First verify the authenticated
    /// caller and installed worker, then consult only the protected registration.
    /// Result is a preflight receipt, not a runnable command.
    pub(crate) fn prepare_registered_intent(
        &self,
        peer: &crate::legacy_local_pipe::AuthenticatedPeer,
        intent: &crate::legacy_run_request::RunIntent,
        policy_hash: &str,
    ) -> io::Result<crate::legacy_registration::RegisteredIntent> {
        self.verify_status_peer(peer)?;
        legacy_identity::verify_local_account(&self.worker, &self.worker_sid)?;
        crate::legacy_registration::RegisteredIntent::open_for_caller(
            &self._root,
            intent,
            policy_hash,
            &self.caller,
        )
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn install_root(&self) -> &TrustedJournalDir {
        &self._root
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn run_journal_empty(&self) -> io::Result<bool> {
        Ok(std::fs::read_dir(&self.record_path)?
            .next()
            .transpose()?
            .is_none())
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn bound_caller_sid(&self) -> [u8; 28] {
        self.caller
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn cleanup_clear(&self) -> io::Result<bool> {
        if !self.run_journal_empty()? {
            return Ok(false);
        }
        match crate::legacy_journal_io::open_namespace_record(
            self._root.as_handle(),
            JournalOpen::Read,
        ) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Ok(_) => Ok(false),
            Err(error) => Err(error),
        }
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn ready_or_recoverable(&self) -> io::Result<bool> {
        if self.cleanup_clear()? {
            return Ok(true);
        }
        crate::legacy_namespace::from_earlier_boot(&self._root, crate::legacy_boot::current()?)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn recover_before_run(
        &self,
        peer: &crate::legacy_local_pipe::AuthenticatedPeer,
    ) -> io::Result<()> {
        self.verify_status_peer(peer)?;
        self.recover_registered()
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn recover_offline(&self) -> io::Result<()> {
        crate::legacy_account_secret::require_system()?;
        self.recover_registered()
    }

    #[cfg(feature = "legacy-dev-trial")]
    fn recover_registered(&self) -> io::Result<()> {
        if self.cleanup_clear()? {
            return Ok(());
        }
        let boot = crate::legacy_boot::current()?;
        if !crate::legacy_namespace::from_earlier_boot(&self._root, boot)? {
            return Err(io::Error::other(
                "Legacy recovery requires a full Windows restart",
            ));
        }
        crate::legacy_registration::Registration::validate_scoped_installation(&self._root)?;
        legacy_identity::verify_local_account(&self.worker, &self.worker_sid)?;
        // The exclusive configuration handle rules out another controller.
        // Pin the authenticated registered workspace identity before restoring
        // any file from the durable journal.
        let _workspace =
            crate::legacy_namespace::pin_recovery_workspace(&self._root, &self.caller, boot)?;
        let mut records = std::fs::read_dir(&self.record_path)?;
        if let Some(entry) = records.next().transpose()? {
            crate::legacy_namespace::require_completed_creation(&self._root)?;
            if records.next().transpose()?.is_some() {
                return Err(invalid("multiple pending Legacy run records"));
            }
            let name = entry.file_name();
            let lease = name
                .to_str()
                .and_then(|name| name.strip_suffix(".run"))
                .filter(|stem| stem.len() == 32)
                .and_then(|stem| u128::from_str_radix(stem, 16).ok())
                .filter(|id| *id != 0)
                .ok_or_else(|| invalid("unrecognized pending Legacy run record"))?;
            let journal = crate::legacy_run_record::TrustedRunJournal::new(&self.records);
            let record = journal.read(lease)?;
            if record.fence.account != self.worker || record.fence.sid != self.worker_sid {
                return Err(invalid("pending Legacy run belongs to another worker"));
            }
            journal.restore_files_after_reap(&record)?;
            crate::legacy_network::RetainedFenceKeys::from_journal_words(record.fence.keys)?
                .retire_after_reap()?;
            journal.remove_after_cleanup(&record)?;
        }
        let install_path = self
            .record_path
            .parent()
            .ok_or_else(|| invalid("missing Legacy install path"))?;
        crate::legacy_namespace::recover(
            &self._root,
            install_path,
            &self.caller,
            &self.worker_sid,
            boot,
        )
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn installed_worker(&self) -> (&str, &str) {
        (&self.worker, &self.worker_sid)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn worker_sid(&self) -> &str {
        &self.worker_sid
    }

    /// Credentials are read by the trusted service, never sent over IPC.
    pub(crate) fn open_worker_primary(
        &self,
        peer: &crate::legacy_local_pipe::AuthenticatedPeer,
    ) -> io::Result<std::os::windows::io::OwnedHandle> {
        self.verify_status_peer(peer)?;
        crate::legacy_account_secret::logon_worker(&self._root, &self.worker, &self.worker_sid)
    }

    pub(crate) fn scratch_parent(&self) -> io::Result<&Path> {
        self.record_path
            .parent()
            .ok_or_else(|| io::Error::other("missing Legacy install root"))
    }

    #[cfg(test)]
    pub(crate) fn arm_registered<'a>(
        &'a self,
        peer: &crate::legacy_local_pipe::AuthenticatedPeer,
        intent: &crate::legacy_run_request::RunIntent,
        trusted_policy_hash: &str,
        capability: [u32; 4],
        plan: impl FnOnce(
            &crate::legacy_registration::RegisteredIntent,
            &[u8; 28],
            [u32; 4],
        ) -> io::Result<PlannedAcl>,
    ) -> io::Result<crate::legacy_run_guard::RegisteredLegacyRun<'a>> {
        let registration = self.prepare_registered_intent(peer, intent, trusted_policy_hash)?;
        let guard = self.arm_test_peer(peer.token(), capability, |sid, key| {
            plan(&registration, sid, key)
        })?;
        Ok(crate::legacy_run_guard::RegisteredLegacyRun {
            guard,
            registration,
        })
    }

    #[cfg(test)]
    pub(crate) fn arm_test_peer(
        &self,
        peer: BorrowedHandle<'_>,
        capability: [u32; 4],
        plan: impl FnOnce(&[u8; 28], [u32; 4]) -> io::Result<PlannedAcl>,
    ) -> io::Result<crate::legacy_run_guard::LegacyRunGuard<'_>> {
        let (journal, name, sid) = self.authorize_local_peer(peer)?;
        crate::legacy_run_guard::LegacyRunGuard::arm(journal, name, sid, capability, plan)
    }

    pub(crate) fn arm_lease(
        &self,
        peer: &crate::legacy_local_pipe::AuthenticatedPeer,
        capability: [u32; 4],
        plan: impl FnOnce(&[u8; 28], [u32; 4]) -> io::Result<PlannedAcl>,
    ) -> io::Result<LegacyRunLease<'_>> {
        let (journal, name, sid) = self.authorize_local_peer(peer.token())?;
        LegacyRunLease::arm(journal, name, sid, capability, plan)
    }
}

pub(crate) fn program_data() -> io::Result<PathBuf> {
    default_known_folder(&FOLDERID_ProgramData)
}

pub(crate) fn program_files() -> io::Result<PathBuf> {
    default_known_folder(&FOLDERID_ProgramFiles)
}

fn default_known_folder(folder: &GUID) -> io::Result<PathBuf> {
    let mut p = null_mut();
    // SAFETY: OS-known default directory, no environment or project parameter.
    let hr =
        unsafe { SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT_PATH as u32, null_mut(), &mut p) };
    if hr < 0 {
        return Err(io::Error::other(format!(
            "cannot resolve default Windows known folder: {hr:#x}"
        )));
    }
    let p = NonNull::new(p).ok_or_else(|| invalid("OS returned no Windows known folder path"))?;
    let mut len = 0;
    // SAFETY: successfully allocated, NUL-terminated Windows COM string.
    let result = unsafe {
        while *p.as_ptr().add(len) != 0 {
            len += 1;
        }
        let path = OsString::from_wide(std::slice::from_raw_parts(p.as_ptr(), len));
        CoTaskMemFree(p.as_ptr().cast());
        path
    };
    Ok(PathBuf::from(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_foreign_duplicate_or_unframed_identity() {
        let mut binding = InstallRecord {
            account: "hslegacy".into(),
            account_sid: "S-1-5-21-11-12-13-1001".into(),
            caller_sid: "S-1-5-21-11-12-13-1002".into(),
            runs: JournalDirId {
                volume_serial: 33,
                file_index: 61,
            },
        };
        let wire = binding.encode().unwrap();
        assert_eq!(InstallRecord::decode(wire.as_bytes()).unwrap(), binding);
        assert!(InstallRecord::decode(wire.trim_end().as_bytes()).is_err());
        binding.caller_sid = binding.account_sid.clone();
        assert!(binding.encode().is_err());
        binding.caller_sid = "S-1-5-21-13-13-13-1002".into();
        assert!(binding.encode().is_err());
    }
}
