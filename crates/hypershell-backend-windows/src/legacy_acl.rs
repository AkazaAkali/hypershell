//! Exact, disposable-object ACL transactions; not a workspace provisioner.
//! The trusted caller must supply independently verified, controller-owned
//! objects in a private namespace and serialize access to their ACLs. Protected
//! objects stay pinned. Deletable objects are unpinned once their recovery record
//! is durable and their ACLs are applied.
//! Scoped caller-owned objects additionally admit usual allow/deny inheritance.

use std::{
    ffi::c_void,
    fs::File,
    io,
    mem::size_of,
    os::windows::io::AsRawHandle,
    path::Path,
    ptr::{null, null_mut},
    slice,
};
use windows_sys::Wdk::Storage::FileSystem::NtSetSecurityObject;
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree, RtlNtStatusToDosError},
    Security::{
        ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, AddAccessAllowedAceEx,
        AddAccessDeniedAceEx, AddAce,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetLengthSid,
        GetSecurityDescriptorControl, InitializeAcl, IsValidAcl, IsValidSid,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
        SE_DACL_AUTO_INHERIT_REQ, SE_DACL_AUTO_INHERITED, SE_DACL_DEFAULTED, SE_DACL_PRESENT,
        SE_DACL_PROTECTED, SE_SELF_RELATIVE, SECURITY_DESCRIPTOR_RELATIVE,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS,
        FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        GetFileInformationByHandle, GetFileType, WRITE_DAC, WRITE_OWNER,
    },
};

pub(crate) const MAX_TARGETS: usize = 64;
const DENY_SECURITY_CHANGE: u32 = WRITE_DAC | WRITE_OWNER;
const DENY_ADMIN: u32 = DELETE | DENY_SECURITY_CHANGE;
const DENY_MUTATION: u32 =
    DENY_ADMIN | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_DATA | FILE_WRITE_EA;

fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FileIdentity {
    pub(crate) volume_serial: u32,
    pub(crate) file_index: u64,
    pub(crate) directory: bool,
}

impl FileIdentity {
    pub(crate) fn inspect(file: &File) -> io::Result<Self> {
        let raw = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: an open file and valid out pointer are live across these checks.
        if unsafe { GetFileType(raw) } != FILE_TYPE_DISK {
            return Err(unsupported("Legacy ACL supports disk files only"));
        }
        if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        let directory = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (!directory && info.nNumberOfLinks != 1)
            || file_index == 0
        {
            return Err(unsupported(
                "Legacy ACL requires an ordinary directory or single-link file with a stable ID",
            ));
        }
        Ok(Self {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
            directory,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ExactAccess {
    ReadWrite,
    ReadWriteDelete,
    ReadOnly,
    Deny,
    DirectoryCreate,
    DirectoryCreateDelete,
    DirectoryReadOnly,
}

impl ExactAccess {
    fn allows_delete(self) -> bool {
        matches!(self, Self::ReadWriteDelete | Self::DirectoryCreateDelete)
    }

    fn allows_create(self) -> bool {
        matches!(self, Self::DirectoryCreate | Self::DirectoryCreateDelete)
    }
}

pub(crate) struct ExactTarget {
    /// Open with FILE_FLAG_OPEN_REPARSE_POINT and without FILE_SHARE_DELETE.
    pub(crate) file: File,
    pub(crate) _parent_pins: Vec<File>,
    pub(crate) expected: FileIdentity,
    pub(crate) access: ExactAccess,
}

struct Sid {
    words: [u32; 17],
    len: usize,
}

impl Sid {
    fn new(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < 8
            || bytes[0] != 1
            || bytes[1] > 15
            || bytes.len() != 8 + 4 * usize::from(bytes[1])
        {
            return Err(unsupported("invalid Legacy ACL SID"));
        }
        let mut sid = Self {
            words: [0; 17],
            len: bytes.len(),
        };
        for (word, value) in sid.words.iter_mut().zip(bytes.chunks_exact(4)) {
            *word = u32::from_le_bytes(value.try_into().expect("four-byte chunk"));
        }
        // SAFETY: the validated SID byte length fits aligned live storage.
        if unsafe { IsValidSid(sid.ptr()) } == 0 {
            return Err(unsupported("invalid Legacy ACL SID"));
        }
        Ok(sid)
    }

    fn ptr(&self) -> PSID {
        self.words.as_ptr().cast_mut().cast()
    }
}

/// Journal wire modes. Mode zero is byte-for-byte compatible with prior
/// SYSTEM-owned exact-file recovery records.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum AclMode {
    #[default]
    Exact = 0,
    Inherited = 1,
    AutoInherited = 2,
    ScopedProtected = 3,
    ScopedProtectedAuto = 4,
}

impl AclMode {
    pub(crate) fn from_wire(value: u8) -> io::Result<Self> {
        match value {
            0 => Ok(Self::Exact),
            1 => Ok(Self::Inherited),
            2 => Ok(Self::AutoInherited),
            3 => Ok(Self::ScopedProtected),
            4 => Ok(Self::ScopedProtectedAuto),
            _ => Err(unsupported("invalid Legacy recovery ACL mode")),
        }
    }

    fn from_control(control: u16, scoped: bool) -> io::Result<Self> {
        let protected = control & SE_DACL_PROTECTED != 0;
        let auto = control & SE_DACL_AUTO_INHERITED != 0;
        if !scoped {
            if protected {
                return Ok(Self::Exact);
            }
            return Err(unsupported("Legacy ACL requires an already protected DACL"));
        }
        if control & (SE_DACL_AUTO_INHERIT_REQ | SE_DACL_DEFAULTED) != 0 {
            return Err(unsupported(
                "Legacy ACL refuses unsupported DACL control flags",
            ));
        }
        Ok(match (protected, auto) {
            (false, false) => Self::Inherited,
            (false, true) => Self::AutoInherited,
            (true, false) => Self::ScopedProtected,
            (true, true) => Self::ScopedProtectedAuto,
        })
    }

    fn scoped(self) -> bool {
        self != Self::Exact
    }

    fn valid_flags(self, flags: u8) -> bool {
        // OBJECT_INHERIT, CONTAINER_INHERIT, NO_PROPAGATE, INHERIT_ONLY,
        // INHERITED. Ignore none of these when comparing recovery receipts.
        flags & !(if self.scoped() { 0x1f } else { 0 }) == 0
    }

    fn native_control(self) -> u16 {
        let auto = matches!(self, Self::AutoInherited | Self::ScopedProtectedAuto);
        let protected = matches!(self, Self::ScopedProtected | Self::ScopedProtectedAuto);
        SE_SELF_RELATIVE
            | SE_DACL_PRESENT
            | if auto {
                SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ
            } else {
                0
            }
            | if protected { SE_DACL_PROTECTED } else { 0 }
    }
}

struct Snapshot {
    descriptor: *mut c_void,
    dacl: *const ACL,
    owner: Vec<u8>,
    control: u16,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        // SAFETY: the allocation came from successful GetSecurityInfo.
        unsafe {
            LocalFree(self.descriptor);
        }
    }
}

impl Snapshot {
    fn of(file: &File, require_protected: bool) -> io::Result<Self> {
        let mut descriptor = null_mut();
        let mut owner = null_mut();
        let mut dacl = null_mut();
        // SAFETY: success supplies a LocalFree-owned descriptor and interior pointers.
        win32(unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        })?;
        let mut snapshot = Self {
            descriptor,
            dacl,
            owner: Vec::new(),
            control: 0,
        };
        if descriptor.is_null() || owner.is_null() || dacl.is_null() {
            return Err(unsupported("Legacy ACL refuses missing owner or NULL DACL"));
        }
        // SAFETY: pointers are live for the descriptor's lifetime and non-null.
        if unsafe { IsValidSid(owner) } == 0 || unsafe { IsValidAcl(dacl) } == 0 {
            return Err(unsupported(
                "Legacy ACL refuses an invalid security descriptor",
            ));
        }
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: all pointer outputs and the native descriptor are live.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if require_protected && control & SE_DACL_PROTECTED == 0 {
            return Err(unsupported("Legacy ACL requires an already protected DACL"));
        }
        snapshot.control = control;
        // SAFETY: a validated SID lives in descriptor storage; only copy its bytes.
        snapshot.owner =
            unsafe { slice::from_raw_parts(owner.cast(), GetLengthSid(owner) as usize) }.to_vec();
        Ok(snapshot)
    }

    fn entries(&self, mode: AclMode) -> io::Result<Vec<u8>> {
        // SAFETY: this descriptor owns a live, validated ACL.
        unsafe { acl_entries(self.dacl, mode) }
    }
}

/// Check the protected owner and exact ACE bytes against the descriptor used
/// at creation. This neither grants rights nor accepts a caller-supplied ACL.
pub(crate) unsafe fn has_creation_descriptor(
    file: &File,
    expected: *mut core::ffi::c_void,
) -> io::Result<bool> {
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: caller holds the converted, native security descriptor alive;
    // these output pointers and all descriptor interior data are live here.
    if unsafe {
        GetSecurityDescriptorOwner(expected, &mut owner, &mut defaulted) == 0
            || GetSecurityDescriptorDacl(expected, &mut present, &mut dacl, &mut defaulted) == 0
            || owner.is_null()
            || present == 0
            || dacl.is_null()
            || IsValidSid(owner) == 0
            || IsValidAcl(dacl) == 0
    } {
        return Err(unsupported("invalid Legacy directory creation descriptor"));
    }
    let observed = Snapshot::of(file, true)?;
    let mode = AclMode::from_control(observed.control, true)?;
    // SAFETY: owner and DACL were validated above and the descriptor is live.
    let owner: &[u8] = unsafe { slice::from_raw_parts(owner.cast(), GetLengthSid(owner) as usize) };
    Ok(observed.owner == owner && observed.entries(mode)? == unsafe { acl_entries(dacl, mode)? })
}

pub(crate) fn inspect_owner(file: &File) -> io::Result<Vec<u8>> {
    FileIdentity::inspect(file)?;
    Ok(Snapshot::of(file, true)?.owner.clone())
}

pub(crate) fn inspect_workspace_owner(file: &File) -> io::Result<Vec<u8>> {
    FileIdentity::inspect(file)?;
    Ok(Snapshot::of(file, false)?.owner.clone())
}

#[cfg(test)]
pub(crate) fn witness_scoped_acl(file: &File) -> io::Result<(Vec<u8>, u16, Vec<u8>)> {
    let snapshot = Snapshot::of(file, false)?;
    let mode = AclMode::from_control(snapshot.control, true)?;
    Ok((
        snapshot.owner.clone(),
        snapshot.control,
        snapshot.entries(mode)?,
    ))
}

fn win32(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

/// The ACL must be valid, and the pointer must remain live for the call.
unsafe fn acl_entries(dacl: *const ACL, mode: AclMode) -> io::Result<Vec<u8>> {
    let mut info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let header = size_of::<ACL>();
    let used = info.AclBytesInUse as usize;
    if used < header || used > usize::from(unsafe { (*dacl).AclSize }) {
        return Err(unsupported("Legacy ACL returned invalid DACL bounds"));
    }
    {
        for index in 0..info.AceCount {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return Err(unsupported("Legacy ACL could not inspect an existing ACE"));
            }
            let header = unsafe { *ace.cast::<ACE_HEADER>() };
            // Ordinary allow and deny only. Never reinterpret conditional or object ACEs.
            if !matches!(header.AceType, 0 | 1) || !mode.valid_flags(header.AceFlags) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "Legacy ACL refuses unsupported allow/deny ACE shape (type {}, flags 0x{:02x})",
                        header.AceType, header.AceFlags,
                    ),
                ));
            }
        }
    }
    Ok(unsafe { slice::from_raw_parts(dacl.cast::<u8>().add(header), used - header) }.to_vec())
}

struct NewAcl(Vec<u32>);

impl NewAcl {
    fn ptr(&self) -> *const ACL {
        self.0.as_ptr().cast()
    }

    fn for_file(
        prior: &Snapshot,
        mode: AclMode,
        access: ExactAccess,
        account: &Sid,
        task: &Sid,
        owner: &Sid,
    ) -> io::Result<Self> {
        let existing = prior.entries(mode)?;
        let (deny, grant) = match access {
            ExactAccess::ReadWrite => (DENY_ADMIN, FILE_GENERIC_READ | FILE_GENERIC_WRITE),
            ExactAccess::ReadWriteDelete => (
                DENY_SECURITY_CHANGE,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE,
            ),
            ExactAccess::ReadOnly => (DENY_MUTATION, FILE_GENERIC_READ),
            ExactAccess::Deny => (FILE_ALL_ACCESS, 0),
            ExactAccess::DirectoryCreate | ExactAccess::DirectoryCreateDelete => {
                let delete = if access.allows_delete() {
                    DELETE | FILE_WRITE_ATTRIBUTES
                } else {
                    0
                };
                (
                    (DENY_ADMIN | FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA)
                        & !delete,
                    FILE_GENERIC_READ
                        | FILE_GENERIC_EXECUTE
                        | FILE_ADD_FILE
                        | FILE_ADD_SUBDIRECTORY
                        | delete,
                )
            }
            ExactAccess::DirectoryReadOnly => (
                DENY_MUTATION | FILE_DELETE_CHILD,
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            ),
        };
        // Each ordinary ACE adds its header and mask followed by the SID.
        let bytes = size_of::<ACL>()
            + existing.len()
            + 2 * (16 + account.len + task.len)
            + if mode.scoped() && access.allows_create() {
                20 + 8 + owner.len
            } else {
                0
            };
        if bytes > u16::MAX as usize {
            return Err(unsupported("Legacy ACL exceeds native bound"));
        }
        let mut entries = Self(vec![0; bytes.div_ceil(4)]);
        let acl: *mut ACL = entries.0.as_mut_ptr().cast();
        // SAFETY: both validated SIDs and the ACL buffers remain live; access
        // masks are object-specific, and no ACE inherits to another object.
        unsafe {
            let revision = u32::from((*prior.dacl).AclRevision);
            let require = |ok| {
                if ok == 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            };
            require(InitializeAcl(acl, (entries.0.len() * 4) as u32, revision))?;
            for sid in [account, task] {
                require(AddAccessDeniedAceEx(acl, revision, 0, deny, sid.ptr()))?;
            }
            if !existing.is_empty() {
                require(AddAce(
                    acl,
                    revision,
                    u32::MAX,
                    existing.as_ptr().cast(),
                    existing.len() as u32,
                ))?;
            }
            for sid in [account, task].into_iter().filter(|_| grant != 0) {
                require(AddAccessAllowedAceEx(acl, revision, 0, grant, sid.ptr()))?;
            }
            if mode.scoped() && access.allows_create() {
                // The Windows default token DACL is not used if an object
                // inherits an ACL. Let only the actual creator use new output
                // directories and files. CREATOR OWNER substitutes the true
                // owner on inheritance; it is not a grant to our worker SID
                // on unrelated caller-created artifacts. The handle-local set
                // does not propagate to existing descendants.
                let creator_owner = Sid::new(&[1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0])?;
                const OBJECT_AND_CONTAINER_INHERIT_ONLY: u32 = 0x01 | 0x02 | 0x08;
                require(AddAccessAllowedAceEx(
                    acl,
                    revision,
                    OBJECT_AND_CONTAINER_INHERIT_ONLY,
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
                    creator_owner.ptr(),
                ))?;
                // The broker runs under a distinct account. New outputs must
                // remain usable by the owner of the authorized workspace even
                // when NTFS does not otherwise copy the caller's inherited ACL
                // to a file created by that different account. This grant is
                // inherit-only; it does not edit any existing descendant.
                require(AddAccessAllowedAceEx(
                    acl,
                    revision,
                    OBJECT_AND_CONTAINER_INHERIT_ONLY,
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
                    owner.ptr(),
                ))?;
            }
            require(IsValidAcl(acl))?;
        }
        Ok(entries)
    }
}

fn install(file: &File, acl: *const ACL, mode: AclMode) -> io::Result<()> {
    if mode.scoped() {
        // The checked ACL bytes plus a self-relative DACL-only header.
        // Do not use SetSecurityInfo here: it can propagate to other objects
        // and can silently rewrite the AUTO_INHERITED bit on this object.
        let header_size = size_of::<SECURITY_DESCRIPTOR_RELATIVE>();
        // SAFETY: callers pass a live checked ACL descriptor.
        let acl_len = usize::from(unsafe { (*acl).AclSize });
        let mut raw = vec![0u32; (header_size + acl_len).div_ceil(4)];
        let base = raw.as_mut_ptr().cast::<u8>();
        let header = SECURITY_DESCRIPTOR_RELATIVE {
            Revision: 1,
            Sbz1: 0,
            Control: mode.native_control(),
            Owner: 0,
            Group: 0,
            Sacl: 0,
            Dacl: header_size as u32,
        };
        // SAFETY: live, aligned allocation sized for both the header and ACL.
        // DACL_SECURITY_INFORMATION limits the update to this object's DACL.
        let status = unsafe {
            base.cast::<SECURITY_DESCRIPTOR_RELATIVE>().write(header);
            std::ptr::copy_nonoverlapping(acl.cast::<u8>(), base.add(header_size), acl_len);
            // NTFS may otherwise infer a protected DACL when a plain
            // unprotected file receives additional explicit ACEs. Keep its
            // original protection state explicit on both apply and restore.
            let inheritance = if mode.native_control() & SE_DACL_PROTECTED != 0 {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION
            };
            NtSetSecurityObject(
                file.as_raw_handle(),
                DACL_SECURITY_INFORMATION | inheritance,
                base.cast(),
            )
        };
        return if status < 0 {
            Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ))
        } else {
            Ok(())
        };
    }
    // SAFETY: file and ACL live across the call. Preflight and recovery
    // only accept all-explicit ACEs with no propagation flags.
    win32(unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        )
    })
}

struct Change {
    target: ExactTarget,
    original: Snapshot,
    mode: AclMode,
    original_entries: Vec<u8>,
    replacement: NewAcl,
    replacement_entries: Vec<u8>,
    original_path: Option<String>,
}

pub(crate) struct AppliedAcl {
    changes: Vec<Change>,
}

impl AppliedAcl {
    /// Retain object pins after a durable journal takes ownership of rollback.
    pub(crate) fn into_journal_pins(mut self) -> Vec<ExactTarget> {
        std::mem::take(&mut self.changes)
            .into_iter()
            .map(|change| change.target)
            .collect()
    }

    /// Release delete-excluding handles without changing ACL state. Only call
    /// after the run journal contains all entries and remains live for recovery.
    pub(crate) fn release_for_journal_recovery(mut self) {
        self.changes.clear()
    }

    /// Confirm cleanup explicitly. A concurrent owner or DACL change is left
    /// intact and reported, not overwritten by blind restoration.
    pub(crate) fn restore(mut self) -> io::Result<()> {
        self.rollback()
    }

    fn rollback(&mut self) -> io::Result<()> {
        let mut errors = Vec::new();
        while let Some(change) = self.changes.pop() {
            if let Err(error) = change.restore() {
                errors.push(error.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "Legacy ACL rollback was not confirmed: {}",
                errors.join("; ")
            )))
        }
    }
}

impl Drop for AppliedAcl {
    fn drop(&mut self) {
        let _ = self.rollback();
    }
}

impl Change {
    fn current(&self) -> io::Result<Vec<u8>> {
        if FileIdentity::inspect(&self.target.file)? != self.target.expected {
            return Err(unsupported("Legacy ACL file identity changed"));
        }
        let observed = Snapshot::of(&self.target.file, !self.mode.scoped())?;
        let observed_mode = AclMode::from_control(observed.control, self.mode.scoped())?;
        // SAFETY: both snapshots own validated ACLs.
        let revisions = unsafe {
            (
                (*self.original.dacl).AclRevision,
                (*observed.dacl).AclRevision,
            )
        };
        if observed.owner != self.original.owner
            || observed_mode != self.mode
            || revisions.0 != revisions.1
        {
            return Err(unsupported(&format!(
                "Legacy ACL receipt changed for {:?} object {:016x}: owner_equal={}, mode {:?}->{observed_mode:?}, revision {}->{}",
                self.target.access,
                self.target.expected.file_index,
                observed.owner == self.original.owner,
                self.mode,
                revisions.0,
                revisions.1,
            )));
        }
        observed.entries(self.mode)
    }

    fn restore(self) -> io::Result<()> {
        let current = self.current()?;
        if current == self.original_entries {
            return Ok(());
        }
        if current != self.replacement_entries {
            return Err(unsupported(
                "Legacy ACL encountered an unexpected ACL; left untouched",
            ));
        }
        install(&self.target.file, self.original.dacl, self.mode)?;
        if self.current()? != self.original_entries {
            return Err(unsupported("Legacy ACL original ACL was not restored"));
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct AclUndoEntry {
    pub(crate) file: FileIdentity,
    pub(crate) owner: Vec<u8>,
    pub(crate) revision: u8,
    pub(crate) mode: AclMode,
    pub(crate) delete_allowed: bool,
    /// For diagnostics only. Recovery never reopens this path.
    pub(crate) original_path: Option<String>,
    pub(crate) original: Vec<u8>,
    pub(crate) replacement: Vec<u8>,
}

impl AclUndoEntry {
    pub(crate) fn verify(&self) -> io::Result<()> {
        if self.file.file_index == 0
            || self.original == self.replacement
            || (self.delete_allowed && !self.mode.scoped())
        {
            return Err(unsupported("invalid file recovery entry"));
        }
        Sid::new(&self.owner)?;
        NewAcl::from_undo_bytes(self.revision, &self.original, self.mode)?;
        NewAcl::from_undo_bytes(self.revision, &self.replacement, self.mode)?;
        Ok(())
    }

    /// Called only after the trusted controller has established that the whole
    /// job is gone. The caller reopens the pin by its trusted volume/file
    /// identity, never a workload-supplied path. An unexpected change is not
    /// overwritten, even if other entries can safely be retried.
    pub(crate) fn restore_confirmed(&self, file: &File) -> io::Result<()> {
        let inspect = || -> io::Result<Vec<u8>> {
            if FileIdentity::inspect(file)? != self.file {
                return Err(unsupported("Legacy ACL recovery identity differs"));
            }
            let state = Snapshot::of(file, !self.mode.scoped())?;
            // SAFETY: Snapshot owns the already validated DACL.
            if state.owner != self.owner
                || unsafe { (*state.dacl).AclRevision } != self.revision
                || AclMode::from_control(state.control, self.mode.scoped())? != self.mode
            {
                return Err(unsupported("Legacy ACL recovery owner or revision differs"));
            }
            state.entries(self.mode)
        };
        let current = inspect()?;
        if current == self.original {
            return Ok(());
        }
        if current != self.replacement {
            return Err(unsupported(
                "Legacy ACL recovery found an unrelated ACL; left untouched",
            ));
        }
        let original = NewAcl::from_undo_bytes(self.revision, &self.original, self.mode)?;
        install(file, original.ptr(), self.mode)?;
        if inspect()? != self.original {
            return Err(unsupported(
                "Legacy ACL recovery did not restore the original ACL",
            ));
        }
        Ok(())
    }
}

impl NewAcl {
    fn from_undo_bytes(revision: u8, entries: &[u8], mode: AclMode) -> io::Result<Self> {
        // Validate the input framing ourselves before passing its variable-size
        // records to Win32. Only the same plain ACEs accepted by preflight qualify.
        let mut rest = entries;
        while !rest.is_empty() {
            let head = rest
                .get(..8)
                .ok_or_else(|| unsupported("short recovery ACE"))?;
            let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
            if !matches!(head[0], 0 | 1)
                || !mode.valid_flags(head[1])
                || len < 16
                || len > rest.len()
            {
                return Err(unsupported("unsupported recovery ACE"));
            }
            Sid::new(&rest[8..len])?;
            rest = &rest[len..];
        }
        let bytes = size_of::<ACL>() + entries.len();
        if !matches!(revision, 2 | 4) || bytes > u16::MAX as usize {
            return Err(unsupported("Legacy recovery ACL exceeds native bound"));
        }
        let mut acl = Self(vec![0u32; bytes.div_ceil(4)]);
        let raw: *mut ACL = acl.0.as_mut_ptr().cast();
        // SAFETY: initialized aligned storage; every ACE extent and SID was checked.
        unsafe {
            if InitializeAcl(raw, bytes as u32, u32::from(revision)) == 0
                || (!entries.is_empty()
                    && AddAce(
                        raw,
                        u32::from(revision),
                        u32::MAX,
                        entries.as_ptr().cast(),
                        entries.len() as u32,
                    ) == 0)
                || IsValidAcl(raw) == 0
            {
                return Err(io::Error::last_os_error());
            }
            if acl_entries(raw, mode)? != entries {
                return Err(unsupported("Legacy recovery ACL is not canonical"));
            }
        }
        Ok(acl)
    }
}

pub(crate) struct PlannedAcl {
    changes: Vec<Change>,
    binding: ([u8; 28], [u32; 4]),
}

impl PlannedAcl {
    pub(crate) fn matches_task(&self, sid: &[u8; 28], capability: [u32; 4]) -> bool {
        self.binding == (*sid, capability)
    }

    pub(crate) fn verify_recovery_volume(
        &self,
        directory: &crate::legacy_journal_dir::TrustedJournalDir,
    ) -> io::Result<()> {
        for change in &self.changes {
            if change.target.expected.volume_serial != directory.volume_serial()
                || !directory.on_same_volume(&change.target.file)?
            {
                return Err(unsupported(
                    "Legacy ACL recovery requires the journal's pinned volume",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn label_target(&mut self, identity: FileIdentity, path: &Path) {
        if let Some(change) = self
            .changes
            .iter_mut()
            .find(|change| change.target.expected == identity)
        {
            change.original_path = Some(path.to_string_lossy().into_owned());
        }
    }

    pub(crate) fn recovery_entries(&self) -> Vec<AclUndoEntry> {
        self.changes
            .iter()
            .map(|change| AclUndoEntry {
                file: change.target.expected,
                owner: change.original.owner.clone(),
                // SAFETY: Change owns a live checked original security descriptor.
                revision: unsafe { (*change.original.dacl).AclRevision },
                mode: change.mode,
                delete_allowed: change.target.access.allows_delete(),
                original_path: change.original_path.clone(),
                original: change.original_entries.clone(),
                replacement: change.replacement_entries.clone(),
            })
            .collect()
    }

    pub(crate) fn apply_after(
        self,
        persist: impl FnOnce(&[AclUndoEntry]) -> io::Result<()>,
    ) -> io::Result<AppliedAcl> {
        // No file ACLs are changed if the caller cannot durably record the plan.
        persist(&self.recovery_entries())?;
        let mut applied = commit(self.changes, |_| Ok(()))?;
        // Once a workload can start, held descendant handles would prevent
        // recursive deletion or make NTFS defer removing a name. Keep only
        // pins for ACLs that the workload cannot delete. Deletable ACLs are
        // recovered by their exact file ID from the durable record.
        applied
            .changes
            .retain(|change| !change.target.access.allows_delete());
        Ok(applied)
    }
}

pub(crate) fn plan_exact_files(
    targets: Vec<ExactTarget>,
    trusted_owner: &[u8],
    dedicated_account: &[u8],
    task_capability: [u32; 4],
) -> io::Result<PlannedAcl> {
    plan_with_owner(
        targets,
        trusted_owner,
        dedicated_account,
        task_capability,
        false,
    )
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn plan_scoped_files(
    targets: Vec<ExactTarget>,
    caller: &[u8; 28],
    dedicated_account: &[u8],
    task_capability: [u32; 4],
) -> io::Result<PlannedAcl> {
    plan_with_owner(targets, caller, dedicated_account, task_capability, true)
}

fn plan_with_owner(
    targets: Vec<ExactTarget>,
    trusted_owner: &[u8],
    dedicated_account: &[u8],
    task_capability: [u32; 4],
    scoped: bool,
) -> io::Result<PlannedAcl> {
    Ok(PlannedAcl {
        changes: preflight(
            targets,
            trusted_owner,
            dedicated_account,
            task_capability,
            scoped,
        )?,
        binding: (
            dedicated_account
                .try_into()
                .map_err(|_| unsupported("invalid Legacy account binding"))?,
            task_capability,
        ),
    })
}

#[cfg(test)]
pub(crate) fn apply_exact_files(
    targets: Vec<ExactTarget>,
    trusted_owner: &[u8],
    dedicated_account: &[u8],
    task_capability: [u32; 4],
) -> io::Result<AppliedAcl> {
    plan_exact_files(targets, trusted_owner, dedicated_account, task_capability)?
        .apply_after(|_| Ok(()))
}

fn preflight(
    mut targets: Vec<ExactTarget>,
    trusted_owner: &[u8],
    dedicated_account: &[u8],
    task_capability: [u32; 4],
    scoped: bool,
) -> io::Result<Vec<Change>> {
    if targets.is_empty()
        || targets.len() > MAX_TARGETS
        || trusted_owner == dedicated_account
        || dedicated_account.len() != 28
        || !dedicated_account.starts_with(&[1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0])
        || task_capability == [0; 4]
    {
        return Err(unsupported(
            "invalid Legacy ACL target set, owner, account or capability",
        ));
    }
    let owner = Sid::new(trusted_owner)?;
    let account = Sid::new(dedicated_account)?;
    let mut task_bytes = vec![1, 4, 0, 0, 0, 0, 0, 9];
    task_bytes.extend(task_capability.into_iter().flat_map(u32::to_le_bytes));
    let task = Sid::new(&task_bytes)?;
    targets.sort_by_key(|target| {
        let writable = matches!(
            target.access,
            ExactAccess::ReadWrite
                | ExactAccess::ReadWriteDelete
                | ExactAccess::DirectoryCreate
                | ExactAccess::DirectoryCreateDelete
        );
        // NTFS may report inherited children as protected while their
        // parent's inheritable rules are temporarily different, even when
        // their ACEs are unchanged. Authorize protected leaves first, and
        // within each group apply deeper objects before ancestors. The
        // journal's reverse order restores writable ancestors first.
        (writable, std::cmp::Reverse(target._parent_pins.len()))
    });
    let mut changes: Vec<Change> = Vec::with_capacity(targets.len());
    for target in targets {
        if FileIdentity::inspect(&target.file)? != target.expected
            || changes
                .iter()
                .any(|entry| entry.target.expected == target.expected)
        {
            return Err(unsupported(
                "Legacy ACL expected file identity mismatch or duplicate",
            ));
        }
        let directory = matches!(
            target.access,
            ExactAccess::DirectoryCreate
                | ExactAccess::DirectoryCreateDelete
                | ExactAccess::DirectoryReadOnly
        );
        if !matches!(target.access, ExactAccess::Deny) && target.expected.directory != directory {
            return Err(unsupported(
                "Legacy ACL object kind does not match its access",
            ));
        }
        let original = Snapshot::of(&target.file, !scoped)?;
        let mode = AclMode::from_control(original.control, scoped)?;
        if original.owner != trusted_owner {
            return Err(unsupported(
                "Legacy ACL file is not owned by the trusted controller",
            ));
        }
        let original_entries = original.entries(mode).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "{} on baseline {:?} object {}",
                    error, target.access, target.expected.file_index
                ),
            )
        })?;
        let replacement =
            NewAcl::for_file(&original, mode, target.access, &account, &task, &owner)?;
        // SAFETY: the validated ACL lives inside replacement.
        let replacement_entries =
            unsafe { acl_entries(replacement.ptr(), mode) }.map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "{} on planned {:?} object {}",
                        error, target.access, target.expected.file_index
                    ),
                )
            })?;
        changes.push(Change {
            target,
            original,
            mode,
            original_entries,
            replacement,
            replacement_entries,
            original_path: None,
        });
    }
    Ok(changes)
}

fn commit(
    changes: Vec<Change>,
    before_install: impl Fn(usize) -> io::Result<()>,
) -> io::Result<AppliedAcl> {
    let mut applied = AppliedAcl {
        changes: Vec::new(),
    };
    let result = (|| {
        for (index, change) in changes.into_iter().enumerate() {
            before_install(index)?;
            let before = change
                .current()
                .map_err(|error| io::Error::other(format!("before scoped ACL write: {error}")))?;
            if before != change.original_entries {
                return Err(unsupported("Legacy ACL file changed since preflight"));
            }
            applied.changes.push(change);
            let change = applied.changes.last().expect("just appended");
            install(&change.target.file, change.replacement.ptr(), change.mode)?;
            let after = change
                .current()
                .map_err(|error| io::Error::other(format!("after scoped ACL write: {error}")))?;
            if after != change.replacement_entries {
                return Err(unsupported("Legacy ACL replacement could not be confirmed"));
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        return match applied.rollback() {
            Ok(()) => Err(error),
            Err(rollback) => Err(io::Error::other(format!("{error}; {rollback}"))),
        };
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, OpenOptions},
        os::windows::fs::OpenOptionsExt,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        READ_CONTROL,
    };

    const ACCOUNT: [u8; 28] = [
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 41, 0, 0, 0,
    ];

    struct Temp(PathBuf);
    impl Temp {
        fn create() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p =
                std::env::temp_dir().join(format!("hypershell-acl-{}-{stamp}", std::process::id()));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open(path: &Path) -> File {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .unwrap()
    }

    fn fixture(root: &Path, name: &str) -> (PathBuf, File) {
        let path = root.join(name);
        fs::write(&path, b"fixture").unwrap();
        let file = open(&path);
        let existing = Snapshot::of(&file, false).unwrap();
        // Build a known private fixture DACL rather than relying on inherited
        // host ACL flags, then run the production adapter without resetting it.
        let owner = Sid::new(&existing.owner).unwrap();
        let mut memory = [0u32; 32];
        let acl: *mut ACL = memory.as_mut_ptr().cast();
        unsafe {
            assert_ne!(
                InitializeAcl(acl, std::mem::size_of_val(&memory) as u32, 2),
                0
            );
            assert_ne!(
                AddAccessAllowedAceEx(acl, 2, 0, FILE_ALL_ACCESS, owner.ptr()),
                0
            );
        }
        install(&file, acl, AclMode::Exact).unwrap();
        (path, file)
    }

    #[test]
    fn force_delete_only_grants_attributes_on_deletable_objects() {
        let root = Temp::create();
        let (_, file) = fixture(&root.0, "baseline.txt");
        let original = Snapshot::of(&file, true).unwrap();
        let account = Sid::new(&ACCOUNT).unwrap();
        let owner = Sid::new(&original.owner).unwrap();
        let mut cap = vec![1, 4, 0, 0, 0, 0, 0, 9];
        cap.extend([1u32, 2, 3, 4].into_iter().flat_map(u32::to_le_bytes));
        let cap = Sid::new(&cap).unwrap();
        for (access, deletable, directory) in [
            (ExactAccess::ReadOnly, false, false),
            (ExactAccess::DirectoryCreateDelete, true, true),
            (ExactAccess::DirectoryCreate, false, true),
            (ExactAccess::DirectoryReadOnly, false, true),
        ] {
            let plan = NewAcl::for_file(&original, AclMode::Exact, access, &account, &cap, &owner)
                .unwrap();
            let entries = unsafe { acl_entries(plan.ptr(), AclMode::Exact).unwrap() };
            let mut remaining = entries.as_slice();
            let mut grant = 0;
            let mut deny = 0;
            while !remaining.is_empty() {
                let len = u16::from_le_bytes(remaining[2..4].try_into().unwrap()) as usize;
                let (ace, rest) = remaining.split_at(len);
                if ace[8..] == ACCOUNT {
                    let mask = u32::from_le_bytes(ace[4..8].try_into().unwrap());
                    if ace[0] == 0 {
                        grant |= mask;
                    } else {
                        deny |= mask;
                    }
                }
                remaining = rest;
            }
            let deletion = DELETE | FILE_WRITE_ATTRIBUTES;
            assert_eq!(grant & deletion, if deletable { deletion } else { 0 });
            assert_eq!(deny & deletion, if deletable { 0 } else { deletion });
            assert_eq!(
                grant & (WRITE_DAC | WRITE_OWNER | FILE_WRITE_EA | FILE_DELETE_CHILD),
                0
            );
            if !directory {
                assert_eq!(grant & (FILE_WRITE_DATA | FILE_APPEND_DATA), 0);
            }
        }
    }

    #[test]
    fn failed_persistence_never_changes_a_file() {
        let root = Temp::create();
        let (path, file) = fixture(&root.0, "persist.txt");
        let before = Snapshot::of(&file, true).unwrap();
        let plan = plan_exact_files(
            vec![ExactTarget {
                _parent_pins: Vec::new(),
                expected: FileIdentity::inspect(&file).unwrap(),
                file,
                access: ExactAccess::ReadWrite,
            }],
            &before.owner,
            &ACCOUNT,
            [1, 2, 3, 4],
        )
        .unwrap();
        assert!(
            plan.apply_after(|entries| {
                assert_eq!(entries.len(), 1);
                assert_eq!(
                    Snapshot::of(&open(&path), true)?.entries(AclMode::Exact)?,
                    entries[0].original
                );
                Err(io::Error::other("fixture failed to persist"))
            })
            .is_err()
        );
        assert_eq!(
            Snapshot::of(&open(&path), true)
                .unwrap()
                .entries(AclMode::Exact)
                .unwrap(),
            before.entries(AclMode::Exact).unwrap()
        );
    }

    #[test]
    fn undo_entry_restores_reopened_file_and_rejects_wrong_identity() {
        let root = Temp::create();
        let (path, file) = fixture(&root.0, "undo.txt");
        let (_, other) = fixture(&root.0, "other.txt");
        let before = Snapshot::of(&file, true).unwrap();
        let plan = plan_exact_files(
            vec![ExactTarget {
                _parent_pins: Vec::new(),
                expected: FileIdentity::inspect(&file).unwrap(),
                file,
                access: ExactAccess::ReadWrite,
            }],
            &before.owner,
            &ACCOUNT,
            [1, 2, 3, 4],
        )
        .unwrap();
        let mut recorded = plan.recovery_entries();
        let mut active = plan
            .apply_after(|entries| {
                assert_eq!(entries, recorded.as_slice());
                Ok(())
            })
            .unwrap();
        // Simulate discarding the old controller's handles without invoking rollback.
        // Only the recovery plan and a separately reopened file are used below.
        active.changes.clear();
        drop(active);
        let record = recorded.pop().unwrap();
        assert!(record.restore_confirmed(&other).is_err());
        let file = open(&path);
        let changed = Snapshot::of(&file, true)
            .unwrap()
            .entries(AclMode::Exact)
            .unwrap();
        assert_eq!(changed, record.replacement);
        let unrelated = NewAcl::from_undo_bytes(record.revision, &[], AclMode::Exact).unwrap();
        install(&file, unrelated.ptr(), AclMode::Exact).unwrap();
        assert!(record.restore_confirmed(&file).is_err());
        assert_eq!(
            Snapshot::of(&file, true)
                .unwrap()
                .entries(AclMode::Exact)
                .unwrap(),
            Vec::<u8>::new()
        );
        let expected = NewAcl::from_undo_bytes(record.revision, &changed, AclMode::Exact).unwrap();
        install(&file, expected.ptr(), AclMode::Exact).unwrap();
        record.restore_confirmed(&file).unwrap();
        record.restore_confirmed(&file).unwrap();
        assert_eq!(
            Snapshot::of(&file, true)
                .unwrap()
                .entries(AclMode::Exact)
                .unwrap(),
            before.entries(AclMode::Exact).unwrap()
        );
    }

    #[test]
    fn exact_write_is_changed_and_restored() {
        let temp = Temp::create();
        let (path, file) = fixture(&temp.0, "owned.txt");
        let before = Snapshot::of(&file, true)
            .unwrap()
            .entries(AclMode::Exact)
            .unwrap();
        let owner = inspect_owner(&file).unwrap();
        let expected = FileIdentity::inspect(&file).unwrap();
        let lease = apply_exact_files(
            vec![ExactTarget {
                _parent_pins: Vec::new(),
                file,
                expected,
                access: ExactAccess::ReadWrite,
            }],
            &owner,
            &ACCOUNT,
            [1, 2, 3, 4],
        )
        .unwrap();
        assert_ne!(
            Snapshot::of(&open(&path), true)
                .unwrap()
                .entries(AclMode::Exact)
                .unwrap(),
            before
        );
        lease.restore().unwrap();
        assert_eq!(
            Snapshot::of(&open(&path), true)
                .unwrap()
                .entries(AclMode::Exact)
                .unwrap(),
            before
        );
    }

    #[test]
    fn runtime_failure_restores_prior_deny_before_grant() {
        let temp = Temp::create();
        let (write_path, writable) = fixture(&temp.0, "write.txt");
        let (protect_path, protected) = fixture(&temp.0, "protected.txt");
        let write_before = Snapshot::of(&writable, true)
            .unwrap()
            .entries(AclMode::Exact)
            .unwrap();
        let protected_before = Snapshot::of(&protected, true)
            .unwrap()
            .entries(AclMode::Exact)
            .unwrap();
        let owner = inspect_owner(&writable).unwrap();
        let changes = preflight(
            vec![
                ExactTarget {
                    _parent_pins: Vec::new(),
                    expected: FileIdentity::inspect(&writable).unwrap(),
                    file: writable,
                    access: ExactAccess::ReadWrite,
                },
                ExactTarget {
                    _parent_pins: Vec::new(),
                    expected: FileIdentity::inspect(&protected).unwrap(),
                    file: protected,
                    access: ExactAccess::ReadOnly,
                },
            ],
            &owner,
            &ACCOUNT,
            [1, 2, 3, 4],
            false,
        )
        .unwrap();
        let outcome = commit(changes, |index| {
            if index == 0 {
                return Ok(());
            }
            assert_eq!(
                Snapshot::of(&open(&write_path), true)
                    .unwrap()
                    .entries(AclMode::Exact)
                    .unwrap(),
                write_before
            );
            assert_ne!(
                Snapshot::of(&open(&protect_path), true)
                    .unwrap()
                    .entries(AclMode::Exact)
                    .unwrap(),
                protected_before
            );
            Err(io::Error::other("injected fixture cancellation"))
        });
        assert!(
            matches!(outcome, Err(error) if error.to_string().contains("injected fixture cancellation"))
        );
        assert_eq!(
            Snapshot::of(&open(&protect_path), true)
                .unwrap()
                .entries(AclMode::Exact)
                .unwrap(),
            protected_before
        );
    }

    #[test]
    fn wrong_identity_writes_nothing() {
        let temp = Temp::create();
        let (one, file) = fixture(&temp.0, "one.txt");
        let (_, other) = fixture(&temp.0, "other.txt");
        let before = Snapshot::of(&file, true)
            .unwrap()
            .entries(AclMode::Exact)
            .unwrap();
        let owner = inspect_owner(&file).unwrap();
        let outcome = apply_exact_files(
            vec![ExactTarget {
                _parent_pins: Vec::new(),
                expected: FileIdentity::inspect(&other).unwrap(),
                file,
                access: ExactAccess::Deny,
            }],
            &owner,
            &ACCOUNT,
            [1, 2, 3, 4],
        );
        assert!(matches!(outcome, Err(error) if error.to_string().contains("identity mismatch")));
        assert_eq!(
            Snapshot::of(&open(&one), true)
                .unwrap()
                .entries(AclMode::Exact)
                .unwrap(),
            before
        );
    }
}
