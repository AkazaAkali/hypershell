#[cfg(target_os = "macos")]
#[path = "src/compiled.rs"]
mod compiled;

fn main() {
    println!("cargo:rerun-if-changed=src/probe.sb");
    println!("cargo:rerun-if-changed=src/compiled.rs");
    println!("cargo:rustc-check-cfg=cfg(native_seatbelt_probe)");
    // Cross-target checks compile the Rust mechanism without a probe image.
    // Execution requires a probe compiled by the native macOS sandbox library.
    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var_os("HOST") == std::env::var_os("TARGET")
    {
        build_probe().expect("compile fixed Seatbelt probe on the native macOS host");
        println!("cargo:rustc-cfg=native_seatbelt_probe");
    }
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
    let source = CString::new(include_bytes!("src/probe.sb").as_slice())?;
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
