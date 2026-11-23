//! Anonymous, finite stdin with no child-visible write capability.
use std::os::fd::{AsRawFd, FromRawFd};
use std::{
    fs::File,
    io::{self, Write},
    os::fd::OwnedFd,
};

pub(super) fn stdin_file(bytes: &[u8]) -> io::Result<OwnedFd> {
    sealed_bytes(bytes)
}

pub(crate) fn sealed_bytes(bytes: &[u8]) -> io::Result<OwnedFd> {
    use std::io::{Seek, SeekFrom};
    // SAFETY: a static NUL-terminated name and supported Linux memfd flags.
    let raw = unsafe {
        libc::memfd_create(
            c"hypershell-sealed".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful memfd_create returned a fresh owned descriptor.
    let owned = super::internal_fd(unsafe { OwnedFd::from_raw_fd(raw) })?;
    let mut file = File::from(owned);
    // SAFETY: file owns a live descriptor; restrict its initially executable mode.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } < 0 {
        return Err(io::Error::last_os_error());
    }
    file.write_all(bytes)?;
    file.seek(SeekFrom::Start(0))?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: file owns a live sealable memfd, with no writable mappings.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        os::{fd::AsRawFd, unix::fs::MetadataExt},
    };

    #[test]
    fn stdin_is_private_anonymous_and_immutable() {
        let bytes = b"\0hello\xff\n";
        let mut file = File::from(stdin_file(bytes).unwrap());
        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.nlink(), 0);
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert!(file.write(b"x").is_err());
        assert!(file.set_len(0).is_err());
        assert!(file.set_len(8192).is_err());
        let mut actual = Vec::new();
        file.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, bytes);
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) },
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE
        );
    }

    #[test]
    fn empty_stdin_is_eof() {
        let mut file = File::from(stdin_file(&[]).unwrap());
        assert_eq!(file.read(&mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn stdin_write_failure_leaves_no_file() {
        const CHILD: &str = "HYPERSHELL_STDIN_FAILURE_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let limit = libc::rlimit {
                rlim_cur: 4,
                rlim_max: 4,
            };
            // SAFETY: only this disposable test subprocess receives the limit and signal disposition.
            unsafe {
                assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            for _ in 0..3 {
                assert_eq!(
                    stdin_file(&[0; 8192]).unwrap_err().raw_os_error(),
                    Some(libc::EFBIG)
                );
            }
            assert_eq!(std::fs::read_dir(std::env::temp_dir()).unwrap().count(), 0);
            return;
        }
        let directory =
            std::env::temp_dir().join(format!("hypershell-stdin-failure-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "enforcement::input::tests::stdin_write_failure_leaves_no_file",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("TMPDIR", &directory)
            .output()
            .unwrap();
        let count = std::fs::read_dir(&directory).unwrap().count();
        std::fs::remove_dir(&directory).unwrap();
        assert_eq!(count, 0);
        assert!(output.status.success(), "{output:?}");
    }
}
