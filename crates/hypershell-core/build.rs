#[cfg(target_os = "macos")]
#[path = "src/enforcement/macos/compiled.rs"]
mod compiled;

fn main() {
    println!("cargo:rerun-if-changed=src/enforcement/macos/probe.sb");
    println!("cargo:rerun-if-changed=src/enforcement/macos/compiled.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    assert_eq!(
        std::env::var_os("HOST"),
        std::env::var_os("TARGET"),
        "the compiled Seatbelt probe requires a native macOS target"
    );
    #[cfg(target_os = "macos")]
    build_probe().expect("compile fixed Seatbelt probe on the native macOS host");
    #[cfg(not(target_os = "macos"))]
    panic!("the compiled Seatbelt probe requires a native macOS build host");
}

#[cfg(target_os = "macos")]
fn build_probe() -> std::io::Result<()> {
    use std::{
        ffi::{c_char, CStr, CString},
        fs, io,
        path::PathBuf,
        ptr,
    };
    #[link(name = "sandbox")]
    unsafe extern "C" {
        fn sandbox_compile_string(
            source: *const c_char,
            params: *mut std::ffi::c_void,
            error: *mut *mut c_char,
        ) -> *mut compiled::Profile;
        fn sandbox_free_profile(profile: *mut compiled::Profile);
        fn sandbox_free_error(error: *mut c_char);
    }
    println!("cargo:rerun-if-changed=/System/Library/CoreServices/SystemVersion.plist");
    let source = CString::new(include_bytes!("src/enforcement/macos/probe.sb").as_slice())?;
    let mut error = ptr::null_mut();
    let profile = unsafe { sandbox_compile_string(source.as_ptr(), ptr::null_mut(), &mut error) };
    let message =
        (!error.is_null()).then(|| unsafe { CStr::from_ptr(error).to_string_lossy().into_owned() });
    unsafe {
        sandbox_free_error(error);
    }
    if profile.is_null() {
        return Err(io::Error::other(
            message.unwrap_or_else(|| "Seatbelt compilation failed".into()),
        ));
    }
    let result = (|| {
        let profile = unsafe { &*profile };
        if profile.data.is_null() || profile.size == 0 || profile.size > compiled::MAX_PROFILE {
            return Err(io::Error::other("invalid compiled Seatbelt profile"));
        }
        let output = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        fs::write(output.join("probe.bin"), unsafe {
            std::slice::from_raw_parts(profile.data, profile.size)
        })?;
        fs::write(output.join("probe.kernel"), compiled::kernel_build()?)
    })();
    unsafe {
        sandbox_free_profile(profile);
    }
    result
}
