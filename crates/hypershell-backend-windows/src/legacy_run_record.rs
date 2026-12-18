//! A single flushed, protected recovery record binds exact file changes and
//! WFP keys to one run. It contains neither credentials nor untrusted paths.
use crate::{
    legacy_acl::{AclMode, AclUndoEntry, FileIdentity, MAX_TARGETS},
    legacy_journal::{FenceRecord, MAX_RECORD_BYTES},
    legacy_journal_dir::{TrustedJournalDir, verify_record_security},
    legacy_journal_io::{self, JournalOpen},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle},
    ptr::null,
};

const OLD_MAGIC: &[u8; 8] = b"HSLRUN1\0";
const MAGIC: &[u8; 8] = b"HSLRUN2\0";
const MAX_PATH_BYTES: usize = 8192;
// Limit each pair of ACLs and the aggregate storage before allocating/parsing.
const MAX_ACE_BYTES: usize = 16 * 1024;
const MAX_RUN_BYTES: usize = 1 << 20;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RunRecord {
    pub(crate) fence: FenceRecord,
    pub(crate) files: Vec<AclUndoEntry>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let (taken, tail) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| invalid("truncated run record"))?;
        self.0 = tail;
        Ok(taken)
    }
    fn num<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn bytes(&mut self, cap: usize) -> io::Result<Vec<u8>> {
        let len = usize::from(u16::from_le_bytes(self.num()?));
        if len > cap {
            return Err(invalid("run field exceeds configured bound"));
        }
        Ok(self.take(len)?.to_vec())
    }
}

fn field(out: &mut Vec<u8>, bytes: &[u8], cap: usize) -> io::Result<()> {
    if bytes.len() > cap || out.len() + 2 + bytes.len() > MAX_RUN_BYTES {
        return Err(invalid("run recovery record exceeds configured bound"));
    }
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

impl RunRecord {
    fn encode(&self) -> io::Result<Vec<u8>> {
        if self.files.is_empty() || self.files.len() > MAX_TARGETS {
            return Err(invalid("invalid recovery file count"));
        }
        let mut out = MAGIC.to_vec();
        field(
            &mut out,
            self.fence.encode()?.as_bytes(),
            MAX_RECORD_BYTES as usize,
        )?;
        out.push(self.files.len() as u8);
        for (i, entry) in self.files.iter().enumerate() {
            if self.files[..i].iter().any(|prior| prior.file == entry.file) {
                return Err(invalid("duplicate recovery file"));
            }
            if entry.original.len() > MAX_ACE_BYTES || entry.replacement.len() > MAX_ACE_BYTES {
                return Err(invalid("run recovery ACL exceeds configured bound"));
            }
            entry.verify()?;
            out.extend_from_slice(&entry.file.volume_serial.to_le_bytes());
            out.extend_from_slice(&entry.file.file_index.to_le_bytes());
            // Bits 0..2: ACL revision (verify accepts only 2 and 4);
            // bits 3..5: DACL mode; bit 6: deletion allowed; bit 7: object kind.
            out.push(
                entry.revision
                    | ((entry.mode as u8) << 3)
                    | if entry.delete_allowed { 0x40 } else { 0 }
                    | if entry.file.directory { 0x80 } else { 0 },
            );
            field(&mut out, &entry.owner, 68)?;
            field(&mut out, &entry.original, MAX_ACE_BYTES)?;
            field(&mut out, &entry.replacement, MAX_ACE_BYTES)?;
            field(
                &mut out,
                entry
                    .original_path
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
                MAX_PATH_BYTES,
            )?;
        }
        Ok(out)
    }

    fn decode(bytes: &[u8], lease: u128) -> io::Result<Self> {
        if bytes.len() > MAX_RUN_BYTES {
            return Err(invalid("oversized run recovery record"));
        }
        let mut reader = Reader(bytes);
        let with_paths = match reader.take(MAGIC.len())? {
            signature if signature == MAGIC => true,
            signature if signature == OLD_MAGIC => false,
            _ => return Err(invalid("invalid run recovery record format")),
        };
        let fence = FenceRecord::decode(&reader.bytes(MAX_RECORD_BYTES as usize)?, lease)?;
        let count = usize::from(reader.num::<1>()?[0]);
        if count == 0 || count > MAX_TARGETS {
            return Err(invalid("invalid recovery file count"));
        }
        let mut files: Vec<AclUndoEntry> = Vec::with_capacity(count);
        for _ in 0..count {
            let volume_serial = u32::from_le_bytes(reader.num()?);
            let file_index = u64::from_le_bytes(reader.num()?);
            let wire_revision = reader.num::<1>()?[0];
            let file = FileIdentity {
                volume_serial,
                file_index,
                directory: wire_revision & 0x80 != 0,
            };
            if files.iter().any(|entry| entry.file == file) {
                return Err(invalid("duplicate recovery file"));
            }
            let mut entry = AclUndoEntry {
                file,
                revision: wire_revision & 0x07,
                mode: AclMode::from_wire((wire_revision >> 3) & 0x07)?,
                delete_allowed: wire_revision & 0x40 != 0,
                original_path: None,
                owner: reader.bytes(68)?,
                original: reader.bytes(MAX_ACE_BYTES)?,
                replacement: reader.bytes(MAX_ACE_BYTES)?,
            };
            if with_paths {
                let path = String::from_utf8(reader.bytes(MAX_PATH_BYTES)?)
                    .map_err(|_| invalid("invalid recovery diagnostic path encoding"))?;
                entry.original_path = (!path.is_empty()).then_some(path);
            }
            entry.verify()?;
            files.push(entry);
        }
        if !reader.0.is_empty() {
            return Err(invalid("unexpected run record trailer"));
        }
        Ok(Self { fence, files })
    }
}

pub(crate) struct TrustedRunJournal<'a>(&'a TrustedJournalDir);

impl<'a> TrustedRunJournal<'a> {
    pub(crate) fn new(dir: &'a TrustedJournalDir) -> Self {
        Self(dir)
    }

    fn open(&self, lease: u128, mode: JournalOpen) -> io::Result<File> {
        let file = legacy_journal_io::open_run_record(self.0.as_handle(), lease, mode)?;
        verify_record_security(&file)?;
        Ok(file)
    }

    pub(crate) fn write_before_install(&self, record: &RunRecord) -> io::Result<()> {
        let data = record.encode()?;
        let mut file = self.open(record.fence.lease_id, JournalOpen::CreateNew)?;
        file.write_all(&data)?;
        file.sync_all()
    }

    pub(crate) fn read(&self, lease: u128) -> io::Result<RunRecord> {
        Self::read_file(self.open(lease, JournalOpen::Read)?, lease)
    }

    fn read_file(file: impl Read, lease: u128) -> io::Result<RunRecord> {
        let mut data = Vec::new();
        file.take((MAX_RUN_BYTES + 1) as u64)
            .read_to_end(&mut data)?;
        RunRecord::decode(&data, lease)
    }

    /// Repair only ACLs on the trusted directory's pinned volume. The caller
    /// must have stopped the specific recorded run and excluded concurrent
    /// authorization/restore. This operation deliberately cannot retire WFP.
    pub(crate) fn restore_files_after_reap(&self, record: &RunRecord) -> io::Result<()> {
        let from_disk = self.read(record.fence.lease_id)?;
        if &from_disk != record {
            return Err(invalid("refusing to restore files of a different run"));
        }
        // Reopen exact NTFS identities before any mutation. A moved name
        // still selects the original object. A replacement with the same
        // name is never a recovery target.
        let files = record
            .files
            .iter()
            .map(|entry| match self.reopen(entry.file) {
                Ok(file) => Ok(Some(file)),
                Err(error) if entry.delete_allowed && may_be_deleted(&error) => {
                    match absence_confirmed(self.0, entry.file) {
                        Ok(true) => Ok(None),
                        Ok(false) => Err(recovery_error(entry, error)),
                        Err(proof) => Err(recovery_error(entry, proof)),
                    }
                }
                Err(error) => Err(recovery_error(entry, error)),
            })
            .collect::<io::Result<Vec<_>>>()?;
        for (entry, file) in record.files.iter().zip(files.iter()).rev() {
            if let Some(file) = file {
                entry
                    .restore_confirmed(file)
                    .map_err(|error| recovery_error(entry, error))?;
            }
        }
        Ok(())
    }

    fn reopen(&self, identity: FileIdentity) -> io::Result<File> {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
        };
        open_by_id(
            self.0,
            identity,
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
        )
    }

    pub(crate) fn remove_after_cleanup(&self, record: &RunRecord) -> io::Result<()> {
        let lease = record.fence.lease_id;
        let mut file = self.open(lease, JournalOpen::Retire)?;
        if &Self::read_file(&mut file, lease)? != record {
            return Err(invalid("refusing to delete a different run record"));
        }
        legacy_journal_io::retire_record(file)
    }
}

fn may_be_deleted(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER};
    matches!(
        error.raw_os_error().map(|status| status as u32),
        Some(ERROR_FILE_NOT_FOUND | ERROR_INVALID_PARAMETER)
    )
}

const MFT_ORDINAL_MASK: u64 = 0x0000_ffff_ffff_ffff;

fn absence_confirmed(directory: &TrustedJournalDir, identity: FileIdentity) -> io::Result<bool> {
    use std::{
        mem::{offset_of, size_of},
        os::windows::fs::OpenOptionsExt,
    };
    use windows_sys::Win32::{
        Foundation::GENERIC_READ,
        Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE},
        System::{
            IO::DeviceIoControl,
            Ioctl::{
                FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA, NTFS_EXTENDED_VOLUME_DATA,
                NTFS_FILE_RECORD_OUTPUT_BUFFER, NTFS_VOLUME_DATA_BUFFER,
            },
        },
    };

    if identity.volume_serial != directory.volume_serial() || identity.file_index == 0 {
        return Err(invalid(
            "Legacy deletion proof requires the pinned recovery volume",
        ));
    }
    // The directory provides a canonical volume GUID from its still-live
    // handle. Opening the volume this way avoids resolving a drive letter or
    // any path editable by the workload.
    let volume = std::fs::OpenOptions::new()
        .access_mode(GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(format!(r"\\?\Volume{{{}}}", directory.volume_guid()))?;

    let ioctl = |code, input: &[u8], output: &mut [u8]| -> io::Result<usize> {
        let mut bytes = 0;
        // SAFETY: the volume and both bounded buffers remain live throughout
        // the synchronous call. Null input is used for no-input queries.
        if unsafe {
            DeviceIoControl(
                volume.as_raw_handle(),
                code,
                if input.is_empty() {
                    null()
                } else {
                    input.as_ptr().cast()
                },
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output.len() as u32,
                &mut bytes,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let bytes = bytes as usize;
        if bytes > output.len() {
            return Err(invalid("Legacy NTFS response exceeded its buffer"));
        }
        Ok(bytes)
    };

    let mut geometry =
        [0; size_of::<NTFS_VOLUME_DATA_BUFFER>() + size_of::<NTFS_EXTENDED_VOLUME_DATA>()];
    let bytes = ioctl(FSCTL_GET_NTFS_VOLUME_DATA, &[], &mut geometry)?;
    let ext = size_of::<NTFS_VOLUME_DATA_BUFFER>();
    // The MFT segment reference and record header examined below are defined
    // for NTFS 3.0 and 3.1 only.
    if bytes < ext + 8
        || u32::from_le_bytes(geometry[ext..ext + 4].try_into().unwrap()) < 8
        || u16::from_le_bytes(geometry[ext + 4..ext + 6].try_into().unwrap()) != 3
        || u16::from_le_bytes(geometry[ext + 6..ext + 8].try_into().unwrap()) > 1
    {
        return Err(invalid("Legacy deletion proof requires NTFS 3.0 or 3.1"));
    }
    let offset = offset_of!(NTFS_VOLUME_DATA_BUFFER, BytesPerFileRecordSegment);
    let size = u32::from_le_bytes(geometry[offset..offset + 4].try_into().unwrap()) as usize;
    if !(512..=65_536).contains(&size) || !size.is_power_of_two() {
        return Err(invalid("Unexpected NTFS file record size"));
    }

    // This query walks down to the first in-use MFT record at or below
    // the requested ordinal. A smaller returned ordinal proves the
    // requested record is free. If NTFS reused the same ordinal, the
    // sequence in the actual segment header identifies that newer file.
    let requested = identity.file_index & MFT_ORDINAL_MASK;
    let mut output = vec![0; size_of::<NTFS_FILE_RECORD_OUTPUT_BUFFER>() + size - 1];
    let bytes = ioctl(
        FSCTL_GET_NTFS_FILE_RECORD,
        &requested.to_le_bytes(),
        &mut output,
    )?;
    inspect_mft_record(identity.file_index, size, &output[..bytes])
}

fn inspect_mft_record(identity: u64, record_size: usize, output: &[u8]) -> io::Result<bool> {
    use std::mem::offset_of;
    use windows_sys::Win32::System::Ioctl::NTFS_FILE_RECORD_OUTPUT_BUFFER;

    let start = offset_of!(NTFS_FILE_RECORD_OUTPUT_BUFFER, FileRecordBuffer);
    if output.len() < start || record_size < 24 || output.len() - start < record_size {
        return Err(invalid("Truncated NTFS file record"));
    }
    let ordinal = u64::from_le_bytes(output[..8].try_into().unwrap()) & MFT_ORDINAL_MASK;
    let size = u32::from_le_bytes(output[8..12].try_into().unwrap()) as usize;
    let requested = identity & MFT_ORDINAL_MASK;
    let record = &output[start..start + record_size];
    let sequence = u16::from_le_bytes(record[16..18].try_into().unwrap());
    let flags = u16::from_le_bytes(record[22..24].try_into().unwrap());
    if size != record_size || ordinal > requested || &record[..4] != b"FILE" || flags & 1 == 0 {
        return Err(invalid("Unexpected NTFS in-use file record"));
    }

    let expected_sequence = (identity >> 48) as u16;
    if expected_sequence == 0 {
        return Err(invalid(
            "Legacy deletion proof requires an exact NTFS sequence",
        ));
    }
    Ok(ordinal < requested || sequence != expected_sequence)
}

fn recovery_error(entry: &AclUndoEntry, error: io::Error) -> io::Error {
    let object = match &entry.original_path {
        Some(path) => format!("{path:?} (original path)"),
        None => format!(
            "volume {:08x}, object {:016x}",
            entry.file.volume_serial, entry.file.file_index
        ),
    };
    io::Error::new(
        error.kind(),
        format!(
            "Legacy ACL recovery failed for {object}: {error}. Workspace is blocked. Restart Windows to retry recovery."
        ),
    )
}

pub(crate) fn open_by_id(
    directory: &TrustedJournalDir,
    identity: FileIdentity,
    access: u32,
) -> io::Result<File> {
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR,
            FILE_ID_DESCRIPTOR_0, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType, OpenFileById,
        },
    };
    if identity.volume_serial != directory.volume_serial() || identity.file_index == 0 {
        return Err(invalid(
            "run file identity does not match trusted recovery volume",
        ));
    }
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: identity.file_index as i64,
        },
    };
    // SAFETY: the verified directory handle pins the volume independently
    // of drive letter and the descriptor selects an exact NTFS file.
    let raw = unsafe {
        OpenFileById(
            directory.as_handle().as_raw_handle(),
            &descriptor,
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            FILE_FLAG_OPEN_REPARSE_POINT
                | if identity.directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_handle(raw) };
    if FileIdentity::inspect(&file)? != identity {
        return Err(invalid("reopened Legacy recovery file identity differs"));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_kind_survives_recovery_framing() {
        let mut record = example();
        record.files[0].file.directory = true;
        assert_eq!(
            RunRecord::decode(&record.encode().unwrap(), 1).unwrap(),
            record
        );
    }

    #[test]
    fn records_deletion_permission_only_for_scoped_objects() {
        let mut record = example();
        record.files[0].delete_allowed = true;
        assert!(record.encode().is_err());
        record.files[0].mode = AclMode::Inherited;
        record.files[0].original_path = Some(r"C:\test\old".into());
        assert_eq!(
            RunRecord::decode(&record.encode().unwrap(), 1).unwrap(),
            record
        );
    }

    #[test]
    fn old_record_preserves_optional_deletion_authority_without_diagnostic_path() {
        let mut record = example();
        record.files[0].mode = AclMode::Inherited;
        record.files[0].delete_allowed = true;
        let mut old = record.encode().unwrap();
        old[..MAGIC.len()].copy_from_slice(OLD_MAGIC);
        old.truncate(old.len() - 2); // Remove the new empty path field.
        assert_eq!(RunRecord::decode(&old, 1).unwrap(), record);
    }

    #[test]
    fn mft_proof_requires_absent_ordinal_or_reused_sequence() {
        use std::mem::offset_of;
        use windows_sys::Win32::System::Ioctl::NTFS_FILE_RECORD_OUTPUT_BUFFER;

        let start = offset_of!(NTFS_FILE_RECORD_OUTPUT_BUFFER, FileRecordBuffer);
        let size = 1024usize;
        let mut output = vec![0; start + size];
        output[..8].copy_from_slice(&5u64.to_le_bytes());
        output[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        output[start..start + 4].copy_from_slice(b"FILE");
        output[start + 16..start + 18].copy_from_slice(&2u16.to_le_bytes());
        output[start + 22..start + 24].copy_from_slice(&1u16.to_le_bytes());
        assert!(!inspect_mft_record(2 << 48 | 5, size, &output).unwrap());
        assert!(inspect_mft_record(1 << 48 | 5, size, &output).unwrap());
        assert!(inspect_mft_record(2 << 48 | 6, size, &output).unwrap());
        assert!(inspect_mft_record(2 << 48 | 4, size, &output).is_err());
        assert!(inspect_mft_record(5, size, &output).is_err());
        output[start + 22] = 0;
        assert!(inspect_mft_record(2 << 48 | 6, size, &output).is_err());
    }

    fn example() -> RunRecord {
        // One ordinary allow ACE with SYSTEM SID, and a distinct baseline.
        let ace = vec![0, 0, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        RunRecord {
            fence: FenceRecord {
                lease_id: 1,
                account: "hsqual-test".into(),
                sid: "S-1-5-21-11-12-13-1001".into(),
                keys: [1, 2, 3, 4, 5],
            },
            files: vec![AclUndoEntry {
                file: FileIdentity {
                    volume_serial: 7,
                    file_index: 23,
                    directory: false,
                },
                owner: vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
                revision: 2,
                mode: AclMode::Exact,
                delete_allowed: false,
                original_path: None,
                original: vec![],
                replacement: ace,
            }],
        }
    }

    #[test]
    fn run_record_binds_network_and_file_undo_and_rejects_partial_writes() {
        let mut record = example();
        let full = record.encode().unwrap();
        assert_eq!(RunRecord::decode(&full, 1).unwrap(), record);
        assert!(RunRecord::decode(&full, 2).is_err());
        for split in 0..full.len() {
            assert!(RunRecord::decode(&full[..split], 1).is_err());
        }
        let mut bad = full.clone();
        bad.push(0);
        assert!(RunRecord::decode(&bad, 1).is_err());
        record.files[0].replacement[2] = 8;
        assert!(record.encode().is_err());
    }
}
