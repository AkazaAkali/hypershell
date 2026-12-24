//! A protected manifest and ordered ACL segments bind undo data and WFP keys
//! to one run. Diagnostic paths never authorize recovery.
use crate::{
    legacy_acl::{AclMode, AclUndoEntry, FileIdentity, ACL_BATCH, MAX_TARGETS},
    legacy_journal::{FenceRecord, MAX_RECORD_BYTES},
    legacy_journal_dir::{verify_record_security, TrustedJournalDir},
    legacy_journal_io::{self, JournalOpen},
};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle},
    path::Path,
    ptr::null,
};

const MAGIC_V3: &[u8; 8] = b"HSLRUN3\0";
const SEGMENT_MAGIC: &[u8; 8] = b"HSLACL1\0";
const MAX_PATH_BYTES: usize = 8192;
// Limit each pair of ACLs and the aggregate storage before allocating/parsing.
const MAX_ACE_BYTES: usize = 16 * 1024;
const MAX_RUN_BYTES: usize = 1 << 20;
// Each member has a 13-byte header and four length-prefixed fields.
const MAX_SEGMENT_BYTES: usize =
    12 + ACL_BATCH * (13 + 4 * 2 + 68 + 2 * MAX_ACE_BYTES + MAX_PATH_BYTES);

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

fn field(out: &mut Vec<u8>, bytes: &[u8], cap: usize, total: usize) -> io::Result<()> {
    if bytes.len() > cap || out.len() + 2 + bytes.len() > total {
        return Err(invalid("run recovery record exceeds configured bound"));
    }
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn encode_entry(out: &mut Vec<u8>, entry: &AclUndoEntry) -> io::Result<()> {
    if entry.original.len() > MAX_ACE_BYTES || entry.replacement.len() > MAX_ACE_BYTES {
        return Err(invalid("run recovery ACL exceeds configured bound"));
    }
    entry.verify()?;
    out.extend_from_slice(&entry.file.volume_serial.to_le_bytes());
    out.extend_from_slice(&entry.file.file_index.to_le_bytes());
    out.push(
        entry.revision
            | ((entry.mode as u8) << 3)
            | if entry.delete_allowed { 0x40 } else { 0 }
            | if entry.file.directory { 0x80 } else { 0 },
    );
    field(out, &entry.owner, 68, MAX_SEGMENT_BYTES)?;
    field(out, &entry.original, MAX_ACE_BYTES, MAX_SEGMENT_BYTES)?;
    field(out, &entry.replacement, MAX_ACE_BYTES, MAX_SEGMENT_BYTES)?;
    field(
        out,
        entry
            .original_path
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
        MAX_PATH_BYTES,
        MAX_SEGMENT_BYTES,
    )
}

fn decode_entry(
    reader: &mut Reader<'_>,
    files: &mut Vec<AclUndoEntry>,
    seen: &mut HashSet<(u32, u64)>,
) -> io::Result<()> {
    let volume_serial = u32::from_le_bytes(reader.num()?);
    let file_index = u64::from_le_bytes(reader.num()?);
    let wire_revision = reader.num::<1>()?[0];
    let file = FileIdentity {
        volume_serial,
        file_index,
        directory: wire_revision & 0x80 != 0,
    };
    if !seen.insert((volume_serial, file_index)) {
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
    let path = String::from_utf8(reader.bytes(MAX_PATH_BYTES)?)
        .map_err(|_| invalid("invalid recovery diagnostic path encoding"))?;
    entry.original_path = (!path.is_empty()).then_some(path);
    entry.verify()?;
    files.push(entry);
    Ok(())
}

impl RunRecord {
    fn segments_for(file_count: usize) -> io::Result<u16> {
        u16::try_from(file_count.div_ceil(ACL_BATCH))
            .map_err(|_| invalid("too many recovery segments"))
    }

    fn segment_count(&self) -> io::Result<u16> {
        Self::segments_for(self.files.len())
    }

    fn encode_manifest(&self) -> io::Result<Vec<u8>> {
        if self.files.is_empty() || self.files.len() > MAX_TARGETS {
            return Err(invalid("invalid recovery file count"));
        }
        let mut seen = HashSet::with_capacity(self.files.len());
        for entry in &self.files {
            if !seen.insert((entry.file.volume_serial, entry.file.file_index)) {
                return Err(invalid("duplicate recovery file"));
            }
            entry.verify()?;
        }
        let segments = self.segment_count()?;
        let mut out = MAGIC_V3.to_vec();
        field(
            &mut out,
            self.fence.encode()?.as_bytes(),
            MAX_RECORD_BYTES as usize,
            MAX_RUN_BYTES,
        )?;
        out.extend_from_slice(&(self.files.len() as u32).to_le_bytes());
        out.extend_from_slice(&segments.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        Ok(out)
    }

    fn encode_segment(&self, index: u16) -> io::Result<Vec<u8>> {
        let start = index as usize * ACL_BATCH;
        let chunk = self
            .files
            .get(start..self.files.len().min(start + ACL_BATCH))
            .ok_or_else(|| invalid("recovery segment is out of range"))?;
        let mut out = SEGMENT_MAGIC.to_vec();
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        for entry in chunk {
            encode_entry(&mut out, entry)?;
        }
        Ok(out)
    }

    fn decode(
        bytes: &[u8],
        lease: u128,
        mut load: impl FnMut(u16) -> io::Result<Vec<u8>>,
    ) -> io::Result<Self> {
        if bytes.len() > MAX_RUN_BYTES {
            return Err(invalid("oversized run recovery record"));
        }
        let mut reader = Reader(bytes);
        if reader.take(MAGIC_V3.len())? != MAGIC_V3 {
            return Err(invalid("unsupported recovery manifest version"));
        }
        let fence = FenceRecord::decode(&reader.bytes(MAX_RECORD_BYTES as usize)?, lease)?;
        let count = u32::from_le_bytes(reader.num()?) as usize;
        let segments = u16::from_le_bytes(reader.num()?);
        let reserved = u16::from_le_bytes(reader.num()?);
        if count == 0
            || reserved != 0
            || !reader.0.is_empty()
            || count > MAX_TARGETS
            || segments != Self::segments_for(count)?
        {
            return Err(invalid("invalid recovery manifest"));
        }
        let mut files = Vec::with_capacity(count);
        let mut seen = HashSet::with_capacity(count);
        for index in 0..segments {
            let bytes = load(index)?;
            let expected_count = (count - files.len()).min(ACL_BATCH);
            Self::decode_segment(&bytes, index, expected_count, &mut files, &mut seen)?;
        }
        Ok(Self { fence, files })
    }

    fn decode_segment(
        bytes: &[u8],
        expected: u16,
        expected_count: usize,
        files: &mut Vec<AclUndoEntry>,
        seen: &mut HashSet<(u32, u64)>,
    ) -> io::Result<()> {
        if bytes.len() > MAX_SEGMENT_BYTES {
            return Err(invalid("oversized recovery segment"));
        }
        let mut reader = Reader(bytes);
        if reader.take(SEGMENT_MAGIC.len())? != SEGMENT_MAGIC {
            return Err(invalid("invalid recovery segment format"));
        }
        let index = u16::from_le_bytes(reader.num()?);
        let count = u16::from_le_bytes(reader.num()?) as usize;
        if index != expected || count != expected_count {
            return Err(invalid("invalid recovery segment header"));
        }
        for _ in 0..count {
            decode_entry(&mut reader, files, seen)?;
        }
        if !reader.0.is_empty() {
            return Err(invalid("unexpected recovery segment trailer"));
        }
        Ok(())
    }
}

pub(crate) struct TrustedRunJournal<'a>(&'a TrustedJournalDir);

impl<'a> TrustedRunJournal<'a> {
    pub(crate) fn new(dir: &'a TrustedJournalDir) -> Self {
        Self(dir)
    }

    pub(crate) fn is_empty(path: &Path) -> io::Result<bool> {
        Ok(std::fs::read_dir(path)?.next().transpose()?.is_none())
    }

    #[cfg(any(test, feature = "legacy-dev-trial"))]
    fn pending_manifest(names: &std::collections::BTreeSet<String>) -> io::Result<Option<u128>> {
        if names.is_empty() {
            return Ok(None);
        }
        let lease = names
            .iter()
            .find_map(|name| name.strip_suffix(".run"))
            .and_then(|stem| u128::from_str_radix(stem, 16).ok())
            .filter(|lease| *lease != 0)
            .ok_or_else(|| invalid("missing or invalid Legacy recovery manifest"))?;
        let segments =
            u16::try_from(names.len() - 1).map_err(|_| invalid("too many recovery segments"))?;
        if !names.contains(&legacy_journal_io::run_record_name(lease))
            || !(0..segments)
                .all(|i| names.contains(&legacy_journal_io::run_segment_name(lease, i)))
        {
            return Err(invalid("mismatched Legacy recovery records"));
        }
        Ok(Some(lease))
    }

    /// Enumerate only the pinned directory's path. Check creation receipts
    /// after validating the names but before opening any pending record.
    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn read_pending(
        &self,
        path: &Path,
        require_creation: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Option<RunRecord>> {
        let limit = 1 + usize::from(RunRecord::segments_for(MAX_TARGETS)?);
        let mut names = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(path)? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| invalid("unrecognized pending Legacy run record"))?;
            if !names.insert(name) || names.len() > limit {
                return Err(invalid("unexpected Legacy recovery directory contents"));
            }
        }
        let Some(lease) = Self::pending_manifest(&names)? else {
            return Ok(None);
        };
        require_creation()?;
        let record = self.read(lease)?;
        if names.len() != 1 + usize::from(record.segment_count()?) {
            return Err(invalid("unexpected Legacy recovery segment count"));
        }
        Ok(Some(record))
    }

    fn open(&self, lease: u128, mode: JournalOpen) -> io::Result<File> {
        let file = legacy_journal_io::open_run_record(self.0.as_handle(), lease, mode)?;
        verify_record_security(&file)?;
        Ok(file)
    }

    pub(crate) fn write_before_install(&self, record: &RunRecord) -> io::Result<()> {
        let data = record.encode_manifest()?;
        let mut file = self.open(record.fence.lease_id, JournalOpen::CreateNew)?;
        file.write_all(&data)?;
        file.sync_all()?;
        for index in 0..record.segment_count()? {
            let bytes = record.encode_segment(index)?;
            let mut segment = legacy_journal_io::open_run_segment(
                self.0.as_handle(),
                record.fence.lease_id,
                index,
                JournalOpen::CreateNew,
            )?;
            verify_record_security(&segment)?;
            segment.write_all(&bytes)?;
            segment.sync_all()?;
        }
        Ok(())
    }

    pub(crate) fn read(&self, lease: u128) -> io::Result<RunRecord> {
        let mut manifest = Vec::new();
        self.open(lease, JournalOpen::Read)?
            .take((MAX_RUN_BYTES + 1) as u64)
            .read_to_end(&mut manifest)?;
        RunRecord::decode(&manifest, lease, |index| {
            let file = legacy_journal_io::open_run_segment(
                self.0.as_handle(),
                lease,
                index,
                JournalOpen::Read,
            )?;
            verify_record_security(&file)?;
            let mut data = Vec::new();
            file.take((MAX_SEGMENT_BYTES + 1) as u64)
                .read_to_end(&mut data)?;
            Ok(data)
        })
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
        let observed = self.read(lease)?;
        if &observed != record {
            return Err(invalid("refusing to delete a different run record"));
        }
        for index in 0..record.segment_count()? {
            match legacy_journal_io::open_run_segment(
                self.0.as_handle(),
                lease,
                index,
                JournalOpen::Retire,
            ) {
                Ok(file) => {
                    verify_record_security(&file)?;
                    legacy_journal_io::retire_record(file)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let file = self.open(lease, JournalOpen::Retire)?;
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
            Ioctl::{
                FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA, NTFS_EXTENDED_VOLUME_DATA,
                NTFS_FILE_RECORD_OUTPUT_BUFFER, NTFS_VOLUME_DATA_BUFFER,
            },
            IO::DeviceIoControl,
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
            FileIdType, OpenFileById, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_SHARE_READ, FILE_SHARE_WRITE,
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
    fn rejects_orphaned_mixed_or_skipped_acl_segments() {
        let mut names = std::collections::BTreeSet::new();
        assert_eq!(TrustedRunJournal::pending_manifest(&names).unwrap(), None);
        names.insert(format!("{:032x}.0000.acl", 1));
        assert!(TrustedRunJournal::pending_manifest(&names).is_err());
        names.insert(format!("{:032x}.run", 1));
        assert_eq!(
            TrustedRunJournal::pending_manifest(&names).unwrap(),
            Some(1)
        );
        for extra in [
            format!("{:032x}.0002.acl", 1),
            format!("{:032x}.0001.acl", 2),
            format!("{:032x}.run", 2),
        ] {
            names.insert(extra.clone());
            assert!(TrustedRunJournal::pending_manifest(&names).is_err());
            names.remove(&extra);
        }
    }

    #[test]
    fn directory_kind_survives_recovery_framing() {
        let mut record = example();
        record.files[0].file.directory = true;
        assert_eq!(roundtrip(&record).unwrap(), record);
    }

    #[test]
    fn records_deletion_permission_only_for_scoped_objects() {
        let mut record = example();
        record.files[0].delete_allowed = true;
        assert!(record.encode_manifest().is_err());
        record.files[0].mode = AclMode::Inherited;
        record.files[0].original_path = Some(r"C:\test\old".into());
        assert_eq!(roundtrip(&record).unwrap(), record);
    }

    fn roundtrip(record: &RunRecord) -> io::Result<RunRecord> {
        RunRecord::decode(&record.encode_manifest()?, 1, |i| record.encode_segment(i))
    }

    #[test]
    fn rejects_duplicate_identity_across_segments() {
        let mut record = example();
        for i in 1..=ACL_BATCH {
            let mut entry = example().files.pop().unwrap();
            entry.file.file_index += i as u64;
            record.files.push(entry);
        }
        assert_eq!(roundtrip(&record).unwrap(), record);
        let manifest = record.encode_manifest().unwrap();
        record.files[ACL_BATCH].file = record.files[0].file;
        assert!(RunRecord::decode(&manifest, 1, |i| record.encode_segment(i)).is_err());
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
        let mut manifest = record.encode_manifest().unwrap();
        let segment = record.encode_segment(0).unwrap();
        assert_eq!(roundtrip(&record).unwrap(), record);
        assert!(RunRecord::decode(&manifest, 2, |_| Ok(segment.clone())).is_err());
        for split in 0..manifest.len() {
            assert!(RunRecord::decode(&manifest[..split], 1, |_| Ok(segment.clone())).is_err());
        }
        for split in 0..segment.len() {
            assert!(RunRecord::decode(&manifest, 1, |_| Ok(segment[..split].to_vec())).is_err());
        }
        manifest.push(0);
        assert!(RunRecord::decode(&manifest, 1, |_| Ok(segment.clone())).is_err());
        record.files[0].replacement[2] = 8;
        assert!(record.encode_manifest().is_err());
    }
}
