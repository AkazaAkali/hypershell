//! Layout shared by the native build script and the fixed probe helper.
use std::{ffi::c_char, io};

pub const MAX_PROFILE: usize = 1_048_576;

#[repr(C)]
pub struct Profile {
    pub builtin: *mut c_char,
    pub data: *const u8,
    pub size: usize,
}

pub fn kernel_build() -> io::Result<Vec<u8>> {
    let mut value = [0_u8; 256];
    let mut size = value.len();
    if unsafe {
        libc::sysctlbyname(
            c"kern.osversion".as_ptr(),
            value.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if size == 0 || size > value.len() || value[size - 1] != 0 {
        return Err(io::Error::other("invalid kernel build identifier"));
    }
    Ok(value[..size].to_vec())
}
