//! Read-only preflight for explicit Windows Legacy authorization.
//! A successful plan is not enforcement: the provisioner must protect against
//! namespace/ACL races while applying and verifying the plan before launch.

use hypershell_core::{
    execution::ExecutionError,
    policy::{v1::WINDOWS_LEGACY_BACKEND, PolicySnapshot},
};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Globalization::{CompareStringOrdinal, CSTR_EQUAL},
    Storage::FileSystem::{
        FileCaseSensitiveInfo, GetDriveTypeW, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFileType, GetVolumeInformationW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_CASE_SENSITIVE_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_TRAVERSE, FILE_TYPE_DISK,
    },
    System::{SystemInformation::GetSystemDirectoryW, WindowsProgramming::DRIVE_FIXED},
};

const MAX_OBJECTS: usize = 16_384;
const MAX_PATH_COMPONENTS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileIdentity {
    pub(crate) volume_serial: u32,
    pub(crate) file_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedObject {
    pub(crate) path: PathBuf,
    pub(crate) identity: FileIdentity,
    pub(crate) directory: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LegacyFilePlan {
    /// The provisioner must create this exact absent leaf exclusively with a
    /// protected ACL, and re-check the parent by handle before creation.
    pub(crate) create_scratch: PathBuf,
    pub(crate) workspace: PathBuf,
    pub(crate) read_only: Vec<PathBuf>,
    /// These paths are optional only while absent. Re-check before launch.
    pub(crate) absent_optional: Vec<PathBuf>,
    /// For revalidation only: a snapshot is not a substitute for protected
    /// parent directories, handle-based mutation or serialization.
    pub(crate) workspace_objects: Vec<VerifiedObject>,
    pub(crate) writable_roots: Vec<PathBuf>,
}

pub(crate) fn plan(snapshot: &PolicySnapshot) -> Result<LegacyFilePlan, ExecutionError> {
    if snapshot.declaration().runtime.backend != WINDOWS_LEGACY_BACKEND {
        return Err(ExecutionError::Unsupported(
            "Legacy file plan requires an explicit windows.legacy policy".into(),
        ));
    }
    let policy = snapshot.fs();
    if !policy.deny().is_empty() || !policy.missing_denies().is_empty() {
        return Err(refused(
            "installed Legacy does not support explicit deny rules",
            snapshot.workspace_root(),
        ));
    }
    plan_paths(
        snapshot.workspace_root(),
        snapshot.job_scratch_root(),
        policy.writable(),
        policy.readonly(),
        policy.missing_readonly_if_exists(),
    )
}

fn refused(message: &str, path: &Path) -> ExecutionError {
    ExecutionError::Unsupported(format!("Legacy filesystem: {message}: {}", path.display()))
}

fn inspect_failed(path: &Path, error: io::Error) -> ExecutionError {
    io::Error::new(
        error.kind(),
        format!("Legacy filesystem: {}: {error}", path.display()),
    )
    .into()
}

#[derive(Debug)]
struct LocalPath {
    drive: u8,
    parts: Vec<Vec<u16>>,
}

fn local(path: &Path) -> Result<LocalPath, ExecutionError> {
    let invalid = || refused("expected a normalized local drive path", path);
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(invalid());
    };
    let drive = match prefix.kind() {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive.to_ascii_uppercase(),
        _ => return Err(invalid()),
    };
    if components.next() != Some(Component::RootDir) {
        return Err(invalid());
    }
    let mut parts = Vec::new();
    for component in components {
        let Component::Normal(component) = component else {
            return Err(invalid());
        };
        let part = component.encode_wide().collect::<Vec<_>>();
        if parts.len() >= MAX_PATH_COMPONENTS
            || part.is_empty()
            || part.len() > 255
            || part.last().is_some_and(|end| matches!(*end, 0x20 | 0x2e))
            || part.iter().any(|unit| {
                matches!(
                    *unit,
                    0..=31 | 0x22 | 0x2a | 0x3a | 0x3c | 0x3e | 0x3f | 0x7c
                )
            })
        {
            return Err(invalid());
        }
        // Avoid DOS device aliases, including file extensions on these names.
        let text = component.to_string_lossy().to_ascii_uppercase();
        let base = text
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ');
        if matches!(base, "AUX" | "CON" | "CONIN$" | "CONOUT$" | "NUL" | "PRN")
            || ["COM", "LPT"].iter().any(|prefix| {
                base.strip_prefix(prefix).is_some_and(|suffix| {
                    matches!(
                        suffix,
                        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
            })
        {
            return Err(invalid());
        }
        parts.push(part);
    }
    Ok(LocalPath { drive, parts })
}

fn equivalent_component(a: &[u16], b: &[u16]) -> bool {
    // SAFETY: both counted strings are valid buffers for each API call.
    unsafe {
        CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1)
            == CSTR_EQUAL
    }
}

impl LocalPath {
    fn within(&self, parent: &Self) -> bool {
        self.drive == parent.drive
            && self.parts.len() >= parent.parts.len()
            && self
                .parts
                .iter()
                .zip(&parent.parts)
                .all(|(a, b)| equivalent_component(a, b))
    }

    fn same(&self, other: &Self) -> bool {
        self.parts.len() == other.parts.len() && self.within(other)
    }
}

fn require_ntfs(path: &Path, key: &LocalPath) -> Result<(), ExecutionError> {
    let drive = [u16::from(key.drive), b':' as u16, b'\\' as u16, 0];
    let mut name = [0u16; 32];
    // SAFETY: a NUL-terminated drive root and the bounded out buffer are live.
    let fixed = unsafe { GetDriveTypeW(drive.as_ptr()) } == DRIVE_FIXED;
    let ok = fixed
        && unsafe {
            GetVolumeInformationW(
                drive.as_ptr(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            ) != 0
        };
    if !ok || &name[..5] != [b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16, 0] {
        return Err(refused("only fixed NTFS volumes are qualified", path));
    }
    Ok(())
}

fn system_powershell() -> Option<PathBuf> {
    let mut system = [0u16; 260];
    // SAFETY: the buffer is writable for the supplied number of UTF-16 units.
    let len = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    (len > 0 && len < system.len()).then(|| {
        PathBuf::from(std::ffi::OsString::from_wide(&system[..len]))
            .join(r"WindowsPowerShell\v1.0\powershell.exe")
    })
}

fn is_system_powershell(key: &LocalPath) -> bool {
    system_powershell()
        .and_then(|path| local(&path).ok())
        .is_some_and(|system_shell| key.same(&system_shell))
}

fn inspect(path: &Path, allow_image_links: bool) -> Result<VerifiedObject, ExecutionError> {
    // Open for attributes, not data or write access. Do not follow a final
    // reparse point. The planner also checks every existing ancestor.
    let handle = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|error| inspect_failed(path, error))?;
    inspect_handle_with_links(&handle, path, allow_image_links)
}

fn inspect_handle(handle: &File, path: &Path) -> Result<VerifiedObject, ExecutionError> {
    inspect_handle_with_links(handle, path, false)
}

fn inspect_handle_with_links(
    handle: &File,
    path: &Path,
    allow_image_links: bool,
) -> Result<VerifiedObject, ExecutionError> {
    let raw = handle.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle is open; destination is a writable native struct.
    if unsafe { GetFileType(raw) } != FILE_TYPE_DISK {
        return Err(refused("not a regular disk object", path));
    }
    if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
        return Err(inspect_failed(path, io::Error::last_os_error()));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refused("reparse point is not qualified", path));
    }
    let directory = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    if directory {
        let mut case: FILE_CASE_SENSITIVE_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the native call receives a live directory handle and a
        // suitably sized writable output buffer.
        if unsafe {
            GetFileInformationByHandleEx(
                raw,
                FileCaseSensitiveInfo,
                (&mut case as *mut FILE_CASE_SENSITIVE_INFO).cast(),
                std::mem::size_of_val(&case) as u32,
            )
        } == 0
        {
            return Err(inspect_failed(path, io::Error::last_os_error()));
        }
        if case.Flags != 0 {
            return Err(refused(
                "case-sensitive directory or unknown directory name policy",
                path,
            ));
        }
    }

    if !directory && (info.nNumberOfLinks == 0 || (info.nNumberOfLinks > 1 && !allow_image_links)) {
        return Err(refused("file has multiple or unknown hard links", path));
    }
    let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if file_index == 0 {
        return Err(refused("file identity unavailable", path));
    }
    Ok(VerifiedObject {
        path: path.to_path_buf(),
        identity: FileIdentity {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
        },
        directory,
    })
}

fn checked_existing(
    path: &Path,
    key: &LocalPath,
    allow_image_links: bool,
) -> Result<VerifiedObject, ExecutionError> {
    // Outside-to-inside ordering ensures an already present reparse ancestor
    // is observed without first inspecting the object it points to.
    let ancestors = path.ancestors().collect::<Vec<_>>();
    let mut object = None;
    for ancestor in ancestors.into_iter().rev().filter(|p| p.has_root()) {
        let inspected = inspect(ancestor, ancestor == path && allow_image_links)?;
        if ancestor != path && !inspected.directory {
            return Err(refused("non-directory ancestor", ancestor));
        }
        object = Some(inspected);
    }
    let canonical = fs::canonicalize(path).map_err(|error| inspect_failed(path, error))?;
    if !key.same(&local(&canonical)?) {
        return Err(refused("noncanonical alias or redirected path", path));
    }
    object.ok_or_else(|| refused("object unavailable", path))
}

/// Read-only identity preflight; a successful observation does not hold
/// the namespace stable or authorize execution.
#[cfg(test)]
fn inspect_job_object(path: &Path) -> Result<VerifiedObject, ExecutionError> {
    let key = local(path)?;
    if key.parts.is_empty() {
        return Err(refused("volume root cannot be a job object", path));
    }
    require_ntfs(path, &key)?;
    // Servicing may link the exact System32 PowerShell image into WinSxS.
    checked_existing(path, &key, is_system_powershell(&key))
}

pub(crate) struct PinnedObject {
    pub(crate) object: VerifiedObject,
    _chain: Vec<File>,
}

impl PinnedObject {
    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self._chain.last().expect("pinned object").as_handle()
    }

    /// Ownership can change while the directory is pinned in the admission queue.
    pub(crate) fn verify_workspace_owner(
        &self,
        caller: &[u8; 28],
    ) -> io::Result<crate::legacy_acl::FileIdentity> {
        let file = self._chain.last().expect("pinned object");
        let identity = crate::legacy_acl::FileIdentity::inspect(file)?;
        if !identity.directory
            || identity.volume_serial != self.object.identity.volume_serial
            || identity.file_index != self.object.identity.file_index
            || crate::legacy_acl::inspect_workspace_owner(file)? != caller
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Legacy workspace is outside the authenticated caller scope",
            ));
        }
        Ok(identity)
    }
}

/// Walk an exact local path one component at a time under native held
/// handles. The chain and final data reader remain pinned for the receipt.
pub(crate) fn same_local_path(left: &Path, right: &Path) -> io::Result<bool> {
    Ok(local(left)
        .map_err(io::Error::other)?
        .same(&local(right).map_err(io::Error::other)?))
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn local_path_within(path: &Path, parent: &Path) -> io::Result<bool> {
    Ok(local(path)
        .map_err(io::Error::other)?
        .within(&local(parent).map_err(io::Error::other)?))
}

pub(crate) fn pin_trusted_image(path: &Path) -> io::Result<PinnedObject> {
    pin_with_final_access(path, false, None, None, true).map_err(io::Error::other)
}

fn pin_with_final_access(
    path: &Path,
    is_directory: bool,
    acl_rights: Option<u32>,
    workspace_root_depth: Option<usize>,
    trusted_install: bool,
) -> Result<PinnedObject, ExecutionError> {
    let key = local(path)?;
    if key.parts.is_empty() {
        return Err(refused("volume root cannot be a job object", path));
    }
    require_ntfs(path, &key)?;
    let mut prefix = PathBuf::from(format!("{}:\\", key.drive as char));
    let inspect_security = if trusted_install {
        windows_sys::Win32::Storage::FileSystem::READ_CONTROL
    } else {
        0
    };
    let drive = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE | inspect_security)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(&prefix)
        .map_err(|e| inspect_failed(&prefix, e))?;
    let root = inspect_handle(&drive, &prefix)?;
    if !root.directory {
        return Err(refused("invalid volume root handle", &prefix));
    }
    if trusted_install {
        crate::legacy_journal_dir::verify_trusted_install_security(&drive, true)?;
    }
    let mut chain = vec![drive];
    let mut object = root.clone();
    for (index, component) in key.parts.iter().enumerate() {
        prefix.push(std::ffi::OsString::from_wide(component));
        let expect_dir = is_directory || index + 1 < key.parts.len();
        // A cross-directory rename opens its destination directory for
        // FILE_ADD_FILE. Share writes at the admitted workspace root so its
        // own DACL can decide that access. The native open still excludes
        // delete sharing and keeps the root identity pinned.
        let rights = acl_rights
            .filter(|_| index + 1 == key.parts.len())
            .or_else(|| (workspace_root_depth == Some(index + 1)).then_some(FILE_TRAVERSE));
        let handle = if let Some(rights) = rights {
            crate::legacy_journal_io::open_component(
                chain.last().expect("pinned drive").as_handle(),
                component,
                expect_dir,
                Some(rights),
            )
        } else {
            crate::legacy_journal_io::pin_component(
                chain.last().expect("pinned drive").as_handle(),
                component,
                expect_dir,
                trusted_install,
            )
        }
        .map_err(|e| inspect_failed(&prefix, e))?;
        // Git for Windows may hardlink machine-wide executables. Every
        // link shares the verified NTFS file owner and DACL. Workspace files
        // remain restricted to one link.
        let allow_image_links = !expect_dir
            && (trusted_install || (acl_rights.is_none() && is_system_powershell(&key)));
        object = inspect_handle_with_links(&handle, &prefix, allow_image_links)?;
        if object.directory != expect_dir
            || object.identity.volume_serial != root.identity.volume_serial
        {
            return Err(refused(
                "job path escaped its expected object type or volume",
                &prefix,
            ));
        }
        if trusted_install {
            crate::legacy_journal_dir::verify_trusted_install_security(&handle, false)?;
        }
        chain.push(handle);
    }
    let actual = fs::canonicalize(&prefix).map_err(|e| inspect_failed(&prefix, e))?;
    if !key.same(&local(&actual)?) {
        return Err(refused("noncanonical alias or redirected job path", path));
    }
    Ok(PinnedObject {
        object,
        _chain: chain,
    })
}

/// Pin a caller-selected workspace from the volume root. The directory must
/// be a local NTFS object owned by the authenticated caller.
pub(crate) fn pin_job_workspace(path: &Path, caller: &[u8; 28]) -> io::Result<PinnedObject> {
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
    let pin = pin_with_final_access(path, true, Some(FILE_TRAVERSE | READ_CONTROL), None, false)
        .map_err(io::Error::other)?;
    pin.verify_workspace_owner(caller)?;
    Ok(pin)
}

/// Pin a caller-selected executable. Relative paths, reparse points and
/// unexpected hard links are refused except the built-in system PowerShell.
pub(crate) fn pin_job_image(path: &Path) -> io::Result<PinnedObject> {
    let key = local(path).map_err(io::Error::other)?;
    if key.parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy refused a volume-root executable",
        ));
    }
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy launch requires an explicit .exe image",
        ));
    }
    pin_with_final_access(path, false, None, None, false).map_err(io::Error::other)
}

/// Open a single scoped ACL target relative to a held native ancestor chain.
#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn open_scoped_acl_target(
    path: &Path,
    directory: bool,
    root: &Path,
    root_id: FileIdentity,
    rights: u32,
) -> io::Result<(File, Vec<File>)> {
    let child = local(path).map_err(io::Error::other)?;
    let root_key = local(root).map_err(io::Error::other)?;
    if root_key.parts.is_empty() || !child.within(&root_key) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy ACL target is outside the admitted root",
        ));
    }
    let mut pinned = pin_with_final_access(
        path,
        directory,
        Some(rights),
        Some(root_key.parts.len()),
        false,
    )
    .map_err(io::Error::other)?;
    let anchor =
        inspect_handle(&pinned._chain[root_key.parts.len()], root).map_err(io::Error::other)?;
    if anchor.identity != root_id || !anchor.directory {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy admitted workspace identity changed",
        ));
    }
    let target = pinned._chain.pop().expect("pinned target");
    Ok((target, pinned._chain))
}

fn require_absent(path: &Path) -> Result<(), ExecutionError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(inspect_failed(path, error)),
        Ok(_) => Err(refused(
            "a path that must remain absent already exists",
            path,
        )),
    }
}

fn walk_workspace(root: VerifiedObject) -> Result<Vec<VerifiedObject>, ExecutionError> {
    let mut objects = vec![root];
    let mut i = 0;
    while i < objects.len() {
        if objects[i].directory {
            let entries = fs::read_dir(&objects[i].path)
                .map_err(|error| inspect_failed(&objects[i].path, error))?;
            for entry in entries {
                let path = entry
                    .map_err(|error| inspect_failed(&objects[i].path, error))?
                    .path();
                if objects.len() >= MAX_OBJECTS {
                    return Err(refused("workspace exceeds bounded inspection", &path));
                }
                local(&path)?;
                objects.push(inspect(&path, false)?);
            }
        }
        i += 1;
    }
    objects.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(objects)
}

fn plan_paths(
    workspace: &Path,
    scratch: &Path,
    writable: &[PathBuf],
    readonly: &[PathBuf],
    optional_absent: &[PathBuf],
) -> Result<LegacyFilePlan, ExecutionError> {
    let work_key = local(workspace)?;
    let scratch_key = local(scratch)?;
    if work_key.parts.is_empty()
        || scratch_key.parts.is_empty()
        || work_key.within(&scratch_key)
        || scratch_key.within(&work_key)
    {
        return Err(refused(
            "workspace and scratch must be distinct non-root paths",
            workspace,
        ));
    }
    require_ntfs(workspace, &work_key)?;
    require_ntfs(scratch, &scratch_key)?;
    let root = checked_existing(workspace, &work_key, false)?;
    let scratch_root = scratch
        .parent()
        .ok_or_else(|| refused("missing scratch parent", scratch))?;
    let scratch_parent = checked_existing(scratch_root, &local(scratch_root)?, false)?;
    if !root.directory || !scratch_parent.directory {
        return Err(refused(
            "expected workspace and scratch parent directories",
            workspace,
        ));
    }
    require_absent(scratch)?;

    let mut saw_workspace = false;
    let mut saw_scratch = false;
    for path in writable {
        let key = local(path)?;
        saw_workspace |= key.same(&work_key);
        saw_scratch |= key.same(&scratch_key);
    }
    if !saw_workspace || !saw_scratch {
        return Err(refused(
            "writable grants must include the workspace and scratch",
            workspace,
        ));
    }
    let mut writable_roots = vec![workspace.to_path_buf()];
    let mut objects = walk_workspace(root)?;
    for path in writable {
        let key = local(path)?;
        if key.same(&work_key) || key.same(&scratch_key) {
            continue;
        }
        if key.within(&work_key) || work_key.within(&key) || key.within(&scratch_key) {
            return Err(refused(
                "external writable roots must not overlap the workspace or scratch",
                path,
            ));
        }
        require_ntfs(path, &key)?;
        let external = checked_existing(path, &key, false)?;
        if !external.directory {
            return Err(refused("external writable root must be a directory", path));
        }
        writable_roots.push(path.to_path_buf());
        objects.extend(walk_workspace(external)?);
    }
    objects.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    objects.dedup_by(|a, b| a.path == b.path);

    let inside_work = |path: &Path| {
        let key = local(path)?;
        if !key.within(&work_key) || key.same(&work_key) {
            return Err(refused(
                "protected path must be a proper workspace descendant",
                path,
            ));
        }
        Ok(key)
    };
    for path in readonly {
        checked_existing(path, &inside_work(path)?, false)?;
    }
    for path in optional_absent {
        inside_work(path)?;
        require_absent(path)?;
    }
    let sorted = |paths: &[PathBuf]| {
        let mut paths = paths.to_vec();
        paths.sort_unstable();
        paths
    };
    let read_only = sorted(readonly);
    let absent_optional = sorted(optional_absent);
    Ok(LegacyFilePlan {
        create_scratch: scratch.to_path_buf(),
        workspace: workspace.to_path_buf(),
        read_only,
        absent_optional,
        workspace_objects: objects,
        writable_roots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypershell_core::policy::{CompileContext, PolicyCompiler};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root =
                std::env::temp_dir().join(format!("legacy-plan-{}-{stamp}", std::process::id()));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn policy(root: &Path, extra_deny: Option<&str>) -> PolicySnapshot {
        let workspace = root.join("workspace");
        fs::create_dir_all(workspace.join(".agents")).unwrap();
        fs::write(workspace.join(".agents").join("protected"), "fixture").unwrap();
        let context = CompileContext {
            workspace,
            job_scratch: root.to_path_buf(),
            agent_root: root.to_path_buf(),
            uid: 0,
        };
        let source = include_str!("../../../profiles/windows/legacy-tool-execution.toml");
        let patched =
            extra_deny.map(|rule| source.replace("deny = []", &format!("deny = [\"{rule}\"]")));
        PolicyCompiler::new(None)
            .compile_source(
                "windows-legacy",
                patched.as_deref().unwrap_or(source),
                &context,
                None,
            )
            .unwrap()
    }

    #[test]
    fn admitted_root_shares_destination_write_but_stays_pinned() {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ADD_FILE, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
        };

        let temp = TestDir::new();
        let workspace = temp.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let moved = temp.0.join("moved");
        let pin = pin_with_final_access(
            &workspace,
            true,
            Some(FILE_TRAVERSE | windows_sys::Win32::Storage::FileSystem::READ_CONTROL),
            None,
            false,
        )
        .unwrap();
        assert!(pin.verify_workspace_owner(&[0; 28]).is_err());
        let owner = crate::legacy_acl::inspect_workspace_owner(pin._chain.last().unwrap()).unwrap();
        if let Ok(caller) = owner.try_into() {
            let authorized = pin_job_workspace(&workspace, &caller).unwrap();
            let identity = authorized.verify_workspace_owner(&caller).unwrap();
            assert_eq!(identity.file_index, pin.object.identity.file_index);
        }
        let writer = OpenOptions::new()
            .access_mode(FILE_ADD_FILE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&workspace)
            .unwrap();
        drop(writer);
        assert!(fs::rename(&workspace, &moved).is_err());
        drop(pin);
        fs::rename(&workspace, &moved).unwrap();
    }

    #[test]
    fn explicit_job_preserves_readonly_and_never_creates_scratch() {
        let root = TestDir::new();
        let snapshot = policy(&root.0, None);
        let plan = plan(&snapshot).unwrap();
        let workspace = snapshot.workspace_root();
        assert_eq!(plan.workspace, workspace);
        assert_eq!(plan.read_only, [workspace.join(".agents")]);
        assert_eq!(plan.absent_optional, [workspace.join(".codex")]);
        assert_eq!(plan.create_scratch, snapshot.job_scratch_root());
        assert!(!plan.create_scratch.exists());
        assert!(plan
            .workspace_objects
            .iter()
            .any(|object| object.path == workspace.join(".agents").join("protected")));
    }

    #[test]
    fn generic_workspace_does_not_require_agents_or_codex() {
        let root = TestDir::new();
        let workspace = root.0.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let context = CompileContext {
            workspace: workspace.clone(),
            job_scratch: root.0.clone(),
            agent_root: root.0.clone(),
            uid: 0,
        };
        let source = include_str!("../../../profiles/windows/legacy-tool-execution.toml")
            .replace("\r\n", "\n")
            .replace(
                "read_only_if_exists = [\n    \"${WORKSPACE}/.agents\",\n    \"${WORKSPACE}/.codex\",\n]",
                "read_only_if_exists = []",
            );
        assert!(source.contains("read_only_if_exists = []"));
        let snapshot = PolicyCompiler::new(None)
            .compile_source("windows-legacy", &source, &context, None)
            .unwrap();
        let plan = plan(&snapshot).unwrap();
        assert!(plan.read_only.is_empty());
        assert!(plan.absent_optional.is_empty());
        assert_eq!(plan.workspace, workspace);
    }

    #[test]
    fn rejects_existing_and_missing_explicit_denies() {
        let root = TestDir::new();
        fs::create_dir_all(root.0.join("workspace").join("deny")).unwrap();
        for rule in ["${WORKSPACE}/deny", "${WORKSPACE}/absent"] {
            assert!(plan(&policy(&root.0, Some(rule)))
                .unwrap_err()
                .to_string()
                .contains("does not support explicit deny rules"));
        }
    }

    #[test]
    fn rejects_hardlink_to_an_object_outside_workspace() {
        let root = TestDir::new();
        let snapshot = policy(&root.0, None);
        let outside = root.0.join("unshared");
        fs::write(&outside, "fixture").unwrap();
        let shell_lookalike = snapshot.workspace_root().join("powershell.exe");
        fs::hard_link(&outside, &shell_lookalike).unwrap();
        assert!(inspect_job_object(&shell_lookalike).is_err());
        assert!(pin_job_image(&shell_lookalike).is_err());
        assert!(plan(&snapshot)
            .unwrap_err()
            .to_string()
            .contains("hard links"));
    }

    #[test]
    fn system_powershell_can_be_observed_and_pinned() {
        let path = system_powershell().expect("native system directory");
        let observed = inspect_job_object(&path).unwrap();
        let pinned = pin_job_image(&path).unwrap();
        assert!(!observed.directory);
        assert_eq!(observed.identity, pinned.object.identity);
    }

    #[test]
    fn windows_matching_handles_case_and_prefix_but_not_siblings() {
        let root = local(Path::new(r"C:\Work")).unwrap();
        assert!(local(Path::new(r"\\?\c:\WORK\child"))
            .unwrap()
            .within(&root));
        assert!(!local(Path::new(r"C:\Workspace")).unwrap().within(&root));
        for invalid in [
            r"\\host\Share",
            r"C:\Work\x:stream",
            r"C:\Work\NUL.txt",
            r"C:\Work\parent\..\x",
        ] {
            assert!(local(Path::new(invalid)).is_err(), "{invalid}");
        }
    }
}
