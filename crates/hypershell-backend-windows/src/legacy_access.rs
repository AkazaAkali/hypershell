//! Caller and worker access checks against pinned Legacy objects.
//! Identification-level pipe tokens are never used to impersonate a read.
use std::{
    ffi::OsStr,
    fs::OpenOptions,
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, BorrowedHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_SUCCESS},
    Security::{
        Authorization::{
            AuthzAccessCheck, AuthzFreeContext, AuthzFreeResourceManager,
            AuthzInitializeContextFromSid, AuthzInitializeResourceManager, GetNamedSecurityInfoW,
            AUTHZ_ACCESS_REPLY, AUTHZ_ACCESS_REQUEST, AUTHZ_RM_FLAG_NO_AUDIT,
            SE_FILE_OBJECT,
        },
        RevertToSelf, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
        ImpersonateLoggedOnUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    },
    Storage::FileSystem::{
        FILE_EXECUTE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    },
};

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }
}

fn object_descriptor(path: &Path) -> io::Result<Descriptor> {
    let mut descriptor = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS || descriptor.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(Descriptor(descriptor))
}

fn sid_allows(sid: &[u8; 28], path: &Path, desired: u32) -> io::Result<()> {
    let descriptor = object_descriptor(path)?;
    let mut manager = null_mut();
    if unsafe {
        AuthzInitializeResourceManager(
            AUTHZ_RM_FLAG_NO_AUDIT,
            None,
            None,
            None,
            OsStr::new("HyperShellLegacy")
                .encode_wide()
                .chain([0])
                .collect::<Vec<_>>()
                .as_ptr(),
            &mut manager,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    struct Manager(*mut core::ffi::c_void);
    impl Drop for Manager {
        fn drop(&mut self) {
            unsafe {
                AuthzFreeResourceManager(self.0);
            }
        }
    }
    let manager = Manager(manager);
    let mut context = null_mut();
    if unsafe {
        AuthzInitializeContextFromSid(
            0,
            sid.as_ptr().cast_mut().cast(),
            manager.0,
            null(),
            Default::default(),
            null_mut(),
            &mut context,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    struct Context(*mut core::ffi::c_void);
    impl Drop for Context {
        fn drop(&mut self) {
            unsafe {
                AuthzFreeContext(self.0);
            }
        }
    }
    let context = Context(context);
    let request = AUTHZ_ACCESS_REQUEST {
        DesiredAccess: desired,
        PrincipalSelfSid: null_mut(),
        ObjectTypeList: null_mut(),
        ObjectTypeListLength: 0,
        OptionalArguments: null_mut(),
    };
    let mut granted = 0u32;
    let mut error = 0u32;
    let mut reply = AUTHZ_ACCESS_REPLY {
        ResultListLength: 1,
        GrantedAccessMask: &mut granted,
        SaclEvaluationResults: null_mut(),
        Error: &mut error,
    };
    if unsafe {
        AuthzAccessCheck(
            0,
            context.0,
            &request,
            null_mut(),
            descriptor.0,
            null(),
            0,
            &mut reply,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if error != ERROR_SUCCESS || granted & desired != desired {
        return Err(denied(
            "Legacy caller lacks execute or traverse rights on a pinned object",
        ));
    }
    Ok(())
}

fn ancestors(path: &Path) -> Vec<PathBuf> {
    let mut chain = Vec::new();
    let mut current = path.parent();
    while let Some(parent) = current {
        if parent.as_os_str().is_empty() {
            break;
        }
        chain.push(parent.to_path_buf());
        if parent.parent() == Some(parent) {
            break;
        }
        current = parent.parent();
    }
    chain
}

/// Confirm the authenticated caller can traverse to and execute the pinned image
/// and can traverse into the selected workspace. SYSTEM readability is not enough.
pub(crate) fn caller_may_launch(
    caller: &[u8; 28],
    program: &Path,
    workspace: &Path,
) -> io::Result<()> {
    for directory in ancestors(program).into_iter().chain(ancestors(workspace)) {
        sid_allows(caller, &directory, FILE_TRAVERSE | FILE_READ_ATTRIBUTES)?;
    }
    sid_allows(
        caller,
        program,
        FILE_READ_DATA | FILE_EXECUTE | FILE_READ_ATTRIBUTES,
    )?;
    sid_allows(
        caller,
        workspace,
        FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
    )?;
    Ok(())
}

/// Confirm the caller can traverse into an extra writable root before ACL changes.
pub(crate) fn caller_may_use_directory(caller: &[u8; 28], directory: &Path) -> io::Result<()> {
    for ancestor in ancestors(directory) {
        sid_allows(caller, &ancestor, FILE_TRAVERSE | FILE_READ_ATTRIBUTES)?;
    }
    sid_allows(
        caller,
        directory,
        FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
    )?;
    Ok(())
}

struct WorkerImpersonation;

impl WorkerImpersonation {
    fn begin(token: BorrowedHandle<'_>) -> io::Result<Self> {
        if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self)
    }
}

impl Drop for WorkerImpersonation {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// After workspace ACLs are in place, prove the restricted worker can open the
/// image and working directory. Restore the service identity before returning.
pub(crate) fn worker_may_launch(
    token: BorrowedHandle<'_>,
    program: &Path,
    workspace: &Path,
) -> io::Result<()> {
    let _impersonation = WorkerImpersonation::begin(token)?;
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(program)
        .map_err(|_| denied("Legacy worker cannot read the pinned executable"))?;
    OpenOptions::new()
        .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(workspace)
        .map_err(|_| denied("Legacy worker cannot enter the authorized workspace"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    fn current_sid() -> [u8; 28] {
        let mut token = HANDLE::default();
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            0
        );
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut needed = 0;
        unsafe {
            GetTokenInformation(token.as_handle().as_raw_handle(), TokenUser, null_mut(), 0, &mut needed);
        }
        let mut buffer = vec![0u8; needed as usize];
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.as_handle().as_raw_handle(),
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            },
            0
        );
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        let mut sid = [0u8; 28];
        let length = unsafe { windows_sys::Win32::Security::GetLengthSid(user.User.Sid) } as usize;
        assert!(length <= sid.len());
        unsafe {
            std::ptr::copy_nonoverlapping(user.User.Sid.cast::<u8>(), sid.as_mut_ptr(), length);
        }
        sid
    }

    #[test]
    fn current_user_can_launch_system_cmd_from_a_temp_workspace() {
        let program = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\cmd.exe");
        let workspace = std::env::temp_dir();
        caller_may_launch(&current_sid(), &program, &workspace).unwrap();
    }
}
