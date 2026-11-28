//! Dedicated entry point for the Windows HID keyboard service and relay.

#[cfg(target_os = "windows")]
fn main() -> std::process::ExitCode {
    match openlogi_inject::windows_hid_service_entry() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("OpenLogi HID relay: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
