#[cfg(any(target_os = "linux", target_os = "macos"))]
mod check_json;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod cli_control;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod connection;
#[cfg(target_os = "linux")]
include!("linux_main.rs");
#[cfg(target_os = "macos")]
include!("macos_main.rs");
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("unsupported platform");
    std::process::exit(126);
}
