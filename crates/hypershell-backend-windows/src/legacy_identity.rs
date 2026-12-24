//! Validate a provisioned Windows Legacy account against its pinned local identity.
//! The SID and account name must come from the trusted installer/controller,
//! never from task input, environment variables, or the account being queried.
use std::{
    ffi::c_void,
    io,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    NetworkManagement::NetManagement::{
        NetApiBufferFree, NetUserGetInfo, UF_ACCOUNTDISABLE, UF_NORMAL_ACCOUNT, USER_INFO_4,
        USER_PRIV_USER,
    },
    Security::{
        Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        GetLengthSid, IsValidSid,
    },
};

pub(crate) fn random_marker() -> io::Result<[u8; 16]> {
    let mut marker = [0u8; 16];
    // SAFETY: the bounded writable buffer is live; the system selects its RNG.
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            marker.as_mut_ptr(),
            marker.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
        || marker == [0; 16]
    {
        return Err(io::Error::other(
            "Legacy could not generate a recovery marker",
        ));
    }
    Ok(marker)
}

struct SamBuffer(*mut u8);
impl Drop for SamBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: NetUserGetInfo owns the returned buffer through NetApiBufferFree.
            unsafe {
                NetApiBufferFree(self.0.cast::<c_void>());
            }
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn local_name(name: &str) -> io::Result<Vec<u16>> {
    if name.is_empty()
        || name.len() > 20
        || !name.as_bytes()[0].is_ascii_alphabetic()
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(invalid("expected an unqualified local Legacy account name"));
    }
    Ok(name.encode_utf16().chain([0]).collect())
}

pub(crate) fn pinned_sid(text: &str) -> io::Result<[u8; 28]> {
    let mut fields = text
        .strip_prefix("S-1-5-21-")
        .ok_or_else(|| invalid("expected a canonical provisioned account SID"))?
        .split('-');
    let mut sid = [0; 28];
    sid[..12].copy_from_slice(&[1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]);
    for field in sid[12..].chunks_exact_mut(4) {
        let value = fields
            .next()
            .ok_or_else(|| invalid("short provisioned account SID"))?;
        let number = value
            .parse::<u32>()
            .map_err(|_| invalid("invalid provisioned account SID field"))?;
        if value != number.to_string() {
            return Err(invalid("noncanonical provisioned account SID field"));
        }
        field.copy_from_slice(&number.to_le_bytes());
    }
    if fields.next().is_some() || u32::from_le_bytes(sid[24..].try_into().unwrap()) < 1000 {
        return Err(invalid("invalid dedicated account RID or SID length"));
    }
    Ok(sid)
}

pub(crate) fn validate_binding(name: &str, expected_sid: &str) -> io::Result<()> {
    local_name(name)?;
    pinned_sid(expected_sid)?;
    Ok(())
}

/// Read the local SAM only; verify the exact installation-pinned identity.
/// This does not authenticate, load a profile, or substitute for validating
/// the primary token's user, group membership and integrity before launch.
pub(crate) fn verify_local_account(name: &str, expected_sid: &str) -> io::Result<[u8; 28]> {
    let name = local_name(name)?;
    let expected = pinned_sid(expected_sid)?;
    let mut raw = null_mut();
    // SAFETY: null server means local SAM, name is NUL-terminated, and raw
    // is an owned output slot until the local API returns.
    let status = unsafe { NetUserGetInfo(null(), name.as_ptr(), 4, &mut raw) };
    let buffer = SamBuffer(raw);
    if status != 0 {
        return Err(io::Error::other(format!(
            "cannot verify local Legacy account: NetAPI status {status}"
        )));
    }
    if buffer.0.is_null() {
        return Err(invalid("empty local Legacy account record"));
    }
    // SAFETY: a successful level-4 NetAPI response contains this structure
    // and keeps its SID valid until the owning buffer is freed.
    let user = unsafe { &*buffer.0.cast::<USER_INFO_4>() };
    if user.usri4_priv != USER_PRIV_USER
        || user.usri4_flags & UF_NORMAL_ACCOUNT == 0
        || user.usri4_flags & UF_ACCOUNTDISABLE != 0
        || user.usri4_user_sid.is_null()
        || unsafe { IsValidSid(user.usri4_user_sid) } == 0
        || unsafe { GetLengthSid(user.usri4_user_sid) } as usize != expected.len()
    {
        return Err(invalid(
            "expected an enabled, dedicated standard local Legacy account",
        ));
    }
    let actual =
        unsafe { std::slice::from_raw_parts(user.usri4_user_sid.cast::<u8>(), expected.len()) };
    if actual != expected {
        return Err(invalid(
            "local account SID does not match the trusted Legacy installation",
        ));
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_canonical_local_accounts() {
        assert!(local_name("hsqual012345").is_ok());
        for name in ["", ".", "MACHINE\\user", "someone@example.test", " user"] {
            assert!(local_name(name).is_err());
        }
        let sid = pinned_sid("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(
            sid[12..],
            [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 233, 3, 0, 0]
        );
        for bad in [
            "S-1-5-32-544",
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-01-2-3-1000",
            "S-1-5-21-1-2-3-1000-4",
        ] {
            assert!(pinned_sid(bad).is_err(), "{bad}");
        }
    }
}
