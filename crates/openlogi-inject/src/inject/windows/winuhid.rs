//! Client for the WinUHid v1 driver interface.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::System::IO::DeviceIoControl;

use super::hid_report::{DESCRIPTOR, KeyboardReport};

// WinUHid Driver/Public.h defines these as buffered IOCTLs on an unknown
// device with FILE_WRITE_DATA access, except the interface-version query.
const SET_DEVICE_INFO: u32 = 0x22_a000;
const SET_REPORT_DESCRIPTOR: u32 = 0x22_a004;
const CREATE_DEVICE: u32 = 0x22_a010;
const START_DEVICE: u32 = 0x22_a014;
const GET_INTERFACE_VERSION: u32 = 0x22_2024;
const INTERFACE_VERSION: u32 = 1;
const FILE_SHARE: u32 = 7; // Read, write and delete sharing, as in the WinUHid SDK.

pub(super) struct WinUhid(File);

impl WinUhid {
    pub(super) fn connect() -> io::Result<Self> {
        let mut keyboard = Self(
            OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(FILE_SHARE)
                .open(r"\\.\WinUHid")?,
        );
        if keyboard.driver_interface_version()? != INTERFACE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported WinUHid driver interface",
            ));
        }

        // InterfaceVersion, SupportedEvents, VID/PID/version and ContainerId.
        // No read or output events are needed for an input-only collection.
        let mut info = [0; 32];
        info[..4].copy_from_slice(&INTERFACE_VERSION.to_le_bytes());
        keyboard.ioctl(SET_DEVICE_INFO, &info, &mut [])?;
        keyboard.ioctl(SET_REPORT_DESCRIPTOR, DESCRIPTOR, &mut [])?;
        keyboard.ioctl(CREATE_DEVICE, &[], &mut [])?;
        keyboard.ioctl(START_DEVICE, &[], &mut [])?;
        keyboard.send(&KeyboardReport::default().bytes())?;
        Ok(keyboard)
    }

    pub(super) fn driver_interface_version(&self) -> io::Result<u32> {
        let mut output = [0; 4];
        if self.ioctl(GET_INTERFACE_VERSION, &[], &mut output)? != 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short WinUHid driver interface version",
            ));
        }
        Ok(u32::from_le_bytes(output))
    }

    pub(super) fn send(&mut self, report: &[u8]) -> io::Result<()> {
        if self.0.write(report)? != report.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short WinUHid input report",
            ));
        }
        Ok(())
    }

    fn ioctl(&self, method: u32, data: &[u8], reply: &mut [u8]) -> io::Result<u32> {
        let input_size = u32::try_from(data.len()).map_err(io::Error::other)?;
        let output_size = u32::try_from(reply.len()).map_err(io::Error::other)?;
        let mut transferred = 0;
        // SAFETY: the handle belongs to the open file. The buffers and returned
        // byte count are valid for the duration of this synchronous request.
        let result = unsafe {
            DeviceIoControl(
                self.0.as_raw_handle(),
                method,
                data.as_ptr().cast(),
                input_size,
                reply.as_mut_ptr().cast(),
                output_size,
                &raw mut transferred,
                null_mut(),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(transferred)
    }
}
