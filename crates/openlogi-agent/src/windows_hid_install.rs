//! Install the bundled, signed WinUHid package from the elevated HID helper.
#![expect(
    unsafe_code,
    reason = "Windows owns driver setup and certificate trust"
)]

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DICD_GENERATE_ID, DIF_REGISTERDEVICE, DIF_REMOVE, DiInstallDriverW, HDEVINFO, SP_DEVINFO_DATA,
    SPDRP_HARDWAREID, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoList,
    SetupDiCreateDeviceInfoW, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDeviceRegistryPropertyW, SetupDiSetDeviceRegistryPropertyW,
};
use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS_REBOOT_REQUIRED,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_STORE_ADD_USE_EXISTING, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CertAddEncodedCertificateToStore, CertCloseStore,
    CertOpenStore, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::{
    Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_YESNO, MessageBoxW,
};
use windows_sys::core::GUID;

include!(concat!(env!("OUT_DIR"), "/windows_hid_payload.rs"));

const DEVICE_CLASS: GUID = GUID::from_u128(0x4d36e97d_e325_11ce_bfc1_08002be10318);
const HARDWARE_ID: &str = r"ROOT\WinUHid";
const INF: &str = "WinUHidDriver.inf";

pub(crate) fn install() -> io::Result<()> {
    if DRIVER_FILES.is_empty() {
        return Err(win_error(ERROR_FILE_NOT_FOUND));
    }
    let staging = Staging::create()?;
    for &(name, contents) in DRIVER_FILES {
        fs::write(staging.0.join(name), contents)?;
    }
    if let Some(certificate) = TEST_CERTIFICATE {
        confirm_test_certificate(certificate)?;
    }

    let existing = DeviceList::find_existing()?;
    let registered = if existing {
        None
    } else {
        Some(DeviceList::register()?)
    };
    let inf_path = wide(staging.0.join(INF).as_os_str());
    let mut reboot = 0;
    // SAFETY: the absolute INF path is NUL terminated and reboot is writable.
    let installed = unsafe { DiInstallDriverW(null_mut(), inf_path.as_ptr(), 0, &raw mut reboot) };
    if let Err(error) = checked(installed) {
        if let Some((devices, device)) = registered {
            // Roll back only the device node created by this attempt.
            // SAFETY: device information belongs to the live set.
            unsafe { SetupDiCallClassInstaller(DIF_REMOVE, devices.0, &raw const device) };
        }
        return Err(error);
    }
    if reboot != 0 {
        return Err(win_error(ERROR_SUCCESS_REBOOT_REQUIRED));
    }
    Ok(())
}

struct Staging(PathBuf);

impl Staging {
    fn create() -> io::Result<Self> {
        let mut buffer = vec![0_u16; 32768];
        // SAFETY: the buffer capacity matches the supplied character count.
        let length = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), 32768) };
        if length == 0 || length >= 32768 {
            return Err(io::Error::last_os_error());
        }
        let windows = PathBuf::from(std::ffi::OsString::from_wide(
            &buffer[..usize::try_from(length).map_err(io::Error::other)?],
        ));
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let directory = windows
            .join("Temp")
            .join(format!("OpenLogiHid-{}-{unique}", std::process::id()));
        let descriptor_string = utf16("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: Windows allocates a descriptor from the NUL-terminated string.
        checked(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor_string.as_ptr(),
                1,
                &raw mut descriptor,
                null_mut(),
            )
        })?;
        let security = SECURITY_ATTRIBUTES {
            nLength: size_u32::<SECURITY_ATTRIBUTES>()?,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let directory_name = wide(directory.as_os_str());
        // SAFETY: the path and descriptor remain live until creation returns.
        let result =
            checked(unsafe { CreateDirectoryW(directory_name.as_ptr(), &raw const security) });
        // SAFETY: ConvertStringSecurityDescriptorToSecurityDescriptorW allocated this descriptor.
        unsafe { LocalFree(descriptor) };
        result?;
        Ok(Self(directory))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        for &(name, _) in DRIVER_FILES {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

struct DeviceList(HDEVINFO);

impl DeviceList {
    fn find_existing() -> io::Result<bool> {
        // SAFETY: the GUID names the System setup class and the optional inputs are null.
        let devices = Self::checked(unsafe {
            SetupDiGetClassDevsW(std::ptr::from_ref(&DEVICE_CLASS), null(), null_mut(), 0)
        })?;
        let mut device = new_device()?;
        for index in 0..u32::MAX {
            // SAFETY: the set is live and device is initialized with its cbSize.
            if unsafe { SetupDiEnumDeviceInfo(devices.0, index, &raw mut device) } == 0 {
                let error = io::Error::last_os_error();
                return if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_MORE_ITEMS)
                {
                    Ok(false)
                } else {
                    Err(error)
                };
            }

            let mut buffer = [0_u16; 1024];
            // SAFETY: the property buffer is a writable, correctly sized MULTI_SZ buffer.
            let result = unsafe {
                SetupDiGetDeviceRegistryPropertyW(
                    devices.0,
                    &raw const device,
                    SPDRP_HARDWAREID,
                    null_mut(),
                    buffer.as_mut_ptr().cast(),
                    2048,
                    null_mut(),
                )
            };
            if result != 0
                && buffer.split(|&unit| unit == 0).any(|part| {
                    std::ffi::OsString::from_wide(part)
                        .to_string_lossy()
                        .eq_ignore_ascii_case(HARDWARE_ID)
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn register() -> io::Result<(Self, SP_DEVINFO_DATA)> {
        // SAFETY: the supplied GUID names the System setup class.
        let devices = Self::checked(unsafe {
            SetupDiCreateDeviceInfoList(std::ptr::from_ref(&DEVICE_CLASS), null_mut())
        })?;
        let name = utf16("WinUHid");
        let description = utf16("WinUHid Virtual HID Enumerator");
        let mut id = utf16(HARDWARE_ID);
        id.push(0);
        let mut device = new_device()?;
        // SAFETY: all input strings, the GUID and writable device info remain live.
        checked(unsafe {
            SetupDiCreateDeviceInfoW(
                devices.0,
                name.as_ptr(),
                std::ptr::from_ref(&DEVICE_CLASS),
                description.as_ptr(),
                null_mut(),
                DICD_GENERATE_ID,
                &raw mut device,
            )
        })?;
        let bytes = u32::try_from(id.len() * size_of::<u16>()).map_err(io::Error::other)?;
        // SAFETY: id is a writable-length, double-NUL-terminated MULTI_SZ.
        checked(unsafe {
            SetupDiSetDeviceRegistryPropertyW(
                devices.0,
                &raw mut device,
                SPDRP_HARDWAREID,
                id.as_ptr().cast(),
                bytes,
            )
        })?;
        // SAFETY: device info belongs to the live set created above.
        checked(unsafe {
            SetupDiCallClassInstaller(DIF_REGISTERDEVICE, devices.0, &raw const device)
        })?;
        Ok((devices, device))
    }

    fn checked(handle: HDEVINFO) -> io::Result<Self> {
        if handle == INVALID_HANDLE_VALUE as isize {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for DeviceList {
    fn drop(&mut self) {
        // SAFETY: the device information set was acquired successfully.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn new_device() -> io::Result<SP_DEVINFO_DATA> {
    Ok(SP_DEVINFO_DATA {
        cbSize: size_u32::<SP_DEVINFO_DATA>()?,
        ..Default::default()
    })
}

fn confirm_test_certificate(certificate: &[u8]) -> io::Result<()> {
    let caption = utf16("OpenLogi HID test driver");
    let description = utf16(
        "This test package uses a local test signature. Install its OpenLogi HID Test \
         code-signing certificate in this computer's trusted stores to install the bundled WinUHid \
         driver? Choose No to leave the driver and trust stores unchanged.",
    );
    // SAFETY: both strings are NUL terminated and retained for the call.
    if unsafe {
        MessageBoxW(
            null_mut(),
            description.as_ptr(),
            caption.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND,
        )
    } != IDYES
    {
        return Err(win_error(ERROR_CANCELLED));
    }
    for store_name in ["ROOT", "TrustedPublisher"] {
        let name = utf16(store_name);
        // SAFETY: the provider interprets pvpara as a NUL-terminated store name.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
                name.as_ptr().cast(),
            )
        };
        if store.is_null() {
            return Err(io::Error::last_os_error());
        }
        let length = u32::try_from(certificate.len()).map_err(io::Error::other)?;
        // SAFETY: the certificate bytes and store are live and Windows copies the data.
        let result = checked(unsafe {
            CertAddEncodedCertificateToStore(
                store,
                X509_ASN_ENCODING,
                certificate.as_ptr(),
                length,
                CERT_STORE_ADD_USE_EXISTING,
                null_mut(),
            )
        });
        // SAFETY: the opened store has no outstanding context references.
        unsafe { CertCloseStore(store, 0) };
        result?;
    }
    Ok(())
}

fn utf16(text: &str) -> Vec<u16> {
    wide(OsStr::new(text))
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn size_u32<T>() -> io::Result<u32> {
    u32::try_from(size_of::<T>()).map_err(io::Error::other)
}

fn checked(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn win_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code.cast_signed())
}
