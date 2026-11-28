//! Build script for openlogi-agent: embeds the Windows exe resources — the
//! app icon and a VERSIONINFO block — so Task Manager and Explorer identify
//! the background agent instead of showing a generic blank binary.
//!
//! Kept in sync with the twin in `crates/openlogi-desktop/build.rs` — only the
//! description/filename strings differ. `embed-resource` is pinned to the
//! exact version already in Cargo.lock as gpui's own build-dependency, so it
//! adds an edge, not a crate, and cannot move the pinned gpui rev.

#![expect(
    clippy::expect_used,
    reason = "a build script fails by panicking, so expect — whose message surfaces in the build log — is the idiomatic error path"
)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::{env, fs};

fn main() {
    // `rust_i18n::i18n!` in `main.rs` reads `../openlogi-ui/locales` at macro
    // expansion time, and Cargo does not track a proc macro's file reads. Without
    // this, editing a catalog leaves the embedded translations stale until an
    // unrelated change happens to recompile this crate.
    println!("cargo:rerun-if-changed=../openlogi-ui/locales");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    // rc.exe treats `\` in string literals as escapes; forward slashes are
    // accepted by every resource compiler embed-resource can drive.
    let icon = manifest_dir
        .join("../../design/icon/openlogi.ico")
        .display()
        .to_string()
        .replace('\\', "/");
    println!("cargo:rerun-if-changed={icon}");

    let (major, minor, patch) = (
        env::var("CARGO_PKG_VERSION_MAJOR").expect("CARGO_PKG_VERSION_MAJOR"),
        env::var("CARGO_PKG_VERSION_MINOR").expect("CARGO_PKG_VERSION_MINOR"),
        env::var("CARGO_PKG_VERSION_PATCH").expect("CARGO_PKG_VERSION_PATCH"),
    );
    let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");
    let rc = format!(
        r#"1 ICON "{icon}"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEOS 0x40004L
FILETYPE 0x1L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "AprilNEA"
            VALUE "FileDescription", "OpenLogi Background Agent"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "openlogi-agent"
            VALUE "OriginalFilename", "openlogi-agent.exe"
            VALUE "ProductName", "OpenLogi"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    );
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    embed_windows_hid_package(&out);
    let rc_path = out.join("openlogi-agent.rc");
    fs::write(&rc_path, rc).expect("write generated .rc into OUT_DIR");
    // manifest_optional: a missing resource compiler downgrades to a cargo
    // warning (icon-less but working exe) instead of failing dev builds on
    // machines without the Windows SDK; release builds run on CI runners that
    // always carry rc.exe.
    embed_resource::compile(&rc_path, embed_resource::NONE)
        .manifest_optional()
        .expect("compile Windows resources");
}

/// Embed the architecture-specific driver package in the Agent. The helper
/// stages these exact files inside its administrator-only driver staging folder.
fn embed_windows_hid_package(out: &std::path::Path) {
    const PACKAGE: &str = "OPENLOGI_WINDOWS_HID_DRIVER_DIR";
    const TEST: &str = "OPENLOGI_WINDOWS_HID_ALLOW_TEST_CERTIFICATE";
    const RELAY: &str = "OPENLOGI_WINDOWS_HID_RELAY_EXE";
    const TEST_CERTIFICATE: &str = "OpenLogiHidTest.cer";
    println!("cargo:rerun-if-env-changed={PACKAGE}");
    println!("cargo:rerun-if-env-changed={TEST}");
    println!("cargo:rerun-if-env-changed={RELAY}");
    let mut source = String::from("const DRIVER_FILES: &[(&str, &[u8])] = &[\n");
    let mut certificate = String::from("None");
    if let Some(directory) = env::var_os(PACKAGE).map(PathBuf::from) {
        for name in [
            "WinUHidDriver.inf",
            "WinUHidDriver.dll",
            "WinUHidDriver.cat",
        ] {
            let file = directory.join(name);
            println!("cargo:rerun-if-changed={}", file.display());
            fs::copy(file, out.join(name)).expect("copy required WinUHid driver package file");
            writeln!(source, "    ({name:?}, include_bytes!({name:?})),")
                .expect("write driver manifest entry");
        }
        let test_certificate = directory.join(TEST_CERTIFICATE);
        println!("cargo:rerun-if-changed={}", test_certificate.display());
        if test_certificate.is_file() {
            assert_eq!(
                env::var(TEST).as_deref(),
                Ok("1"),
                "a test root certificate can only be bundled in an explicit test build"
            );
            fs::copy(test_certificate, out.join(TEST_CERTIFICATE))
                .expect("copy WinUHid test certificate");
            certificate = format!("Some(include_bytes!({TEST_CERTIFICATE:?}))");
        }
    }
    writeln!(
        source,
        "];\nconst TEST_CERTIFICATE: Option<&[u8]> = {certificate};"
    )
    .expect("write driver certificate entry");
    let relay = if let Some(path) = env::var_os(RELAY).map(PathBuf::from) {
        println!("cargo:rerun-if-changed={}", path.display());
        fs::copy(path, out.join("openlogi-hid-relay.exe")).expect("copy the Windows HID relay");
        r#"include_bytes!("openlogi-hid-relay.exe")"#
    } else {
        "&[]"
    };
    writeln!(source, "pub(crate) const HID_RELAY: &[u8] = {relay};")
        .expect("write HID relay entry");
    fs::write(out.join("windows_hid_payload.rs"), source).expect("write bundled WinUHid manifest");
}
