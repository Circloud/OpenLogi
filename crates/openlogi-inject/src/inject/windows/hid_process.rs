//! The elevated HID process serves one verified local Agent connection.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, ERROR_PIPE_NOT_CONNECTED,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{
    GetProcessId, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use super::hid_report::{CONSUMER_ID, KeyboardReport, report_size};
use super::winuhid::WinUhid;

const SWITCH: &str = "--windows-hid-keyboard";
const PIPE_PREFIX: &str = r"\\.\pipe\openlogi-hid-keyboard-";
const START: u8 = 0xf0;
const READY: u8 = 0xf1;
const FAILED: u8 = 0xf2;
const STOP: u8 = 0xf3;
const START_TIMEOUT: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(15);

pub(super) struct HidProcess {
    pipe: File,
    process: OwnedHandle,
}

impl HidProcess {
    pub(super) fn launch() -> io::Result<Self> {
        let name = pipe_name()?;
        let executable = std::env::current_exe()?;
        let pipe = create_pipe(&name)?;
        let process = elevate(&executable, &name)?;
        let child = Self { pipe, process };
        child.connect()?;
        Ok(child)
    }

    pub(super) fn start(&mut self) -> io::Result<()> {
        self.send(&[START])?;
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            let waiting = self.waiting()?;
            if waiting > 0 {
                let mut reply = [0];
                self.pipe.read_exact(&mut reply)?;
                return match reply[0] {
                    READY => Ok(()),
                    FAILED => {
                        self.wait_for_bytes(4, deadline)?;
                        let mut code = [0; 4];
                        self.pipe.read_exact(&mut code)?;
                        Err(io::Error::from_raw_os_error(i32::from_le_bytes(code)))
                    }
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid HID helper reply",
                    )),
                };
            }
            self.wait_until(deadline)?;
        }
    }

    fn wait_for_bytes(&self, count: u32, deadline: Instant) -> io::Result<()> {
        while self.waiting()? < count {
            self.wait_until(deadline)?;
        }
        Ok(())
    }

    fn wait_until(&self, deadline: Instant) -> io::Result<()> {
        if self.exited() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HID helper exited",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HID helper timed out",
            ));
        }
        thread::sleep(POLL);
        Ok(())
    }

    fn connect(&self) -> io::Result<()> {
        // SAFETY: the process handle remains owned for the entire call.
        let expected = unsafe { GetProcessId(self.process.as_raw_handle()) };
        if expected == 0 {
            return Err(io::Error::last_os_error());
        }
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            match connected_client(&self.pipe)? {
                Some(pid) if pid == expected => return Ok(()),
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "unexpected HID helper process",
                    ));
                }
                None => self.wait_until(deadline)?,
            }
        }
    }

    fn exited(&self) -> bool {
        // SAFETY: the owned process handle is valid.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    pub(super) fn check(&self) -> io::Result<()> {
        self.waiting().map(|_| ())
    }

    fn waiting(&self) -> io::Result<u32> {
        let mut bytes = 0;
        // SAFETY: the pipe is open, and PeekNamedPipe only writes the count.
        if unsafe {
            PeekNamedPipe(
                self.pipe.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &raw mut bytes,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(bytes)
    }

    pub(super) fn send(&mut self, report: &[u8]) -> io::Result<()> {
        let written = match self.pipe.write(report) {
            Err(error) if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_DATA) => 0,
            result => result?,
        };
        if written != report.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "HID helper pipe is full",
            ));
        }
        Ok(())
    }

    pub(super) fn stop(mut self) {
        if self.send(&[STOP]).is_err() {
            drop(self.pipe);
        }
        // SAFETY: the process handle remains owned through the bounded wait.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 1000) };
    }
}

/// Handle a helper invocation before starting any of the agent's ordinary services.
pub fn helper_entry(install: impl FnOnce() -> io::Result<()>) -> Option<io::Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new(SWITCH)) {
        return None;
    }
    Some(serve(
        args.next().as_deref(),
        args.next().as_deref(),
        install,
    ))
}

fn serve(
    name: Option<&OsStr>,
    agent_pid: Option<&OsStr>,
    install: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let name = name
        .and_then(OsStr::to_str)
        .and_then(|value| {
            value
                .strip_prefix(PIPE_PREFIX)
                .map(|suffix| (value, suffix))
        })
        .filter(|(_, suffix)| suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|(value, _)| value)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid HID helper pipe"))?;
    let agent_pid: u32 = agent_pid
        .and_then(OsStr::to_str)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid HID agent process"))?;
    // An elevated pipe client must not lend its token to the pipe server.
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name)?;
    if peer_pid(&pipe, false)? != agent_pid || !same_executable(agent_pid)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected OpenLogi agent",
        ));
    }
    let mut command = [0];
    pipe.read_exact(&mut command)?;
    if command[0] != START {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HID helper start",
        ));
    }
    match WinUhid::connect().or_else(|first| {
        if matches!(first.kind(), io::ErrorKind::NotFound) {
            install()?;
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                match WinUhid::connect() {
                    Err(error)
                        if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(100));
                    }
                    result => break result,
                }
            }
        } else {
            Err(first)
        }
    }) {
        Ok(mut keyboard) => {
            pipe.write_all(&[READY])?;
            let result = forward(&mut pipe, &mut keyboard);
            let _ = keyboard.send(&KeyboardReport::default().bytes());
            let _ = keyboard.send(&[CONSUMER_ID, 0, 0]);
            result
        }
        Err(error) => {
            let code = error.raw_os_error().unwrap_or(1).to_le_bytes();
            pipe.write_all(&[FAILED, code[0], code[1], code[2], code[3]])?;
            Err(error)
        }
    }
}

fn forward(pipe: &mut File, keyboard: &mut WinUhid) -> io::Result<()> {
    let mut report = [0; 18];
    loop {
        match pipe.read_exact(&mut report[..1]) {
            Err(error)
                if error.kind() == io::ErrorKind::UnexpectedEof
                    || error.kind() == io::ErrorKind::BrokenPipe =>
            {
                return Ok(());
            }
            result => result?,
        }
        if report[0] == STOP {
            return Ok(());
        }
        let size = report_size(report[0]).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "unexpected HID report ID")
        })?;
        pipe.read_exact(&mut report[1..size])?;
        keyboard.send(&report[..size])?;
    }
}

fn pipe_name() -> io::Result<String> {
    use std::fmt::Write as _;
    let mut nonce = [0_u8; 16];
    // SAFETY: BCrypt writes exactly the requested 16 bytes.
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            nonce.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(io::Error::other("could not generate HID pipe name"));
    }
    let mut name = String::from(PIPE_PREFIX);
    for byte in nonce {
        write!(&mut name, "{byte:02x}").map_err(io::Error::other)?;
    }
    Ok(name)
}

fn create_pipe(name: &str) -> io::Result<File> {
    let name = wide(OsStr::new(name))?;
    // SAFETY: the name is NUL-terminated and the system owns the default ACL.
    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            null(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateNamedPipeW returned a fresh owned file handle.
    Ok(unsafe { File::from_raw_handle(pipe) })
}

fn elevate(executable: &Path, pipe: &str) -> io::Result<OwnedHandle> {
    let verb = wide(OsStr::new("runas"))?;
    let executable = wide(executable.as_os_str())?;
    let arguments = format!("{SWITCH} {pipe} {}", std::process::id());
    let arguments = wide(OsStr::new(&arguments))?;
    let mut info = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>())
            .map_err(io::Error::other)?,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: executable.as_ptr(),
        lpParameters: arguments.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: input strings stay valid for the synchronous shell operation.
    if unsafe { ShellExecuteExW(&raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.hProcess.is_null() {
        return Err(io::Error::other("Windows returned no HID helper process"));
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS transfers the handle to the caller.
    Ok(unsafe { OwnedHandle::from_raw_handle(info.hProcess) })
}

fn connected_client(pipe: &File) -> io::Result<Option<u32>> {
    // SAFETY: the file owns this server pipe in nonblocking mode.
    if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } == 0 {
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(i32::cast_unsigned) {
            Some(ERROR_PIPE_LISTENING) => return Ok(None),
            Some(ERROR_PIPE_CONNECTED) => {}
            _ => return Err(error),
        }
    }
    // A first nonblocking connect can succeed simply by entering listening mode.
    match peer_pid(pipe, true) {
        Ok(pid) => Ok(Some(pid)),
        Err(error) => match error.raw_os_error().map(i32::cast_unsigned) {
            Some(ERROR_PIPE_LISTENING | ERROR_PIPE_NOT_CONNECTED) => Ok(None),
            _ => Err(error),
        },
    }
}

fn peer_pid(pipe: &File, server: bool) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: each query makes a single write to the valid PID buffer.
    let result = unsafe {
        if server {
            GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid)
        } else {
            GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut pid)
        }
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

fn same_executable(pid: u32) -> io::Result<bool> {
    use std::os::windows::ffi::OsStringExt as _;
    // SAFETY: OpenProcess needs no input pointers.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcess returned an owned process handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut buffer = vec![0_u16; 32768];
    let mut length = 32768;
    // SAFETY: the buffer has the supplied capacity and the process is open.
    if unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &raw mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let image = OsString::from_wide(&buffer[..usize::try_from(length).map_err(io::Error::other)?]);
    Ok(std::fs::canonicalize(Path::new(&image))?
        == std::fs::canonicalize(std::env::current_exe()?)?)
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut text: Vec<_> = value.encode_wide().collect();
    if text.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows path",
        ));
    }
    text.push(0);
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonblocking_pipe_waits_for_a_client_and_reports_its_pid() -> io::Result<()> {
        let name = pipe_name()?;
        let server = create_pipe(&name)?;
        assert_eq!(connected_client(&server)?, None);
        let _client = OpenOptions::new().read(true).write(true).open(name)?;
        assert_eq!(connected_client(&server)?, Some(std::process::id()));
        Ok(())
    }
}
