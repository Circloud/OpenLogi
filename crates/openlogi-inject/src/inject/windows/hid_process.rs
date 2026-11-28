//! Connect the ordinary Agent to the enrolled HID relay. Elevation is only
//! used for the explicit provisioning request.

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
    ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
    ERROR_PIPE_NOT_CONNECTED, ERROR_SERVICE_DOES_NOT_EXIST, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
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

mod service;

const SWITCH: &str = "--windows-hid-keyboard";
const PIPE_PREFIX: &str = r"\\.\pipe\openlogi-hid-keyboard-";
const START: u8 = 0xf0;
const READY: u8 = 0xf1;
const FAILED: u8 = 0xf2;
const STOP: u8 = 0xf3;
const START_TIMEOUT: Duration = Duration::from_secs(120);
const RELAY_TIMEOUT: Duration = Duration::from_secs(8);
const POLL: Duration = Duration::from_millis(15);

pub(super) struct HidProcess {
    pipe: File,
    provisioner: Option<OwnedHandle>,
}

impl HidProcess {
    pub(super) fn launch(
        may_provision: bool,
        still_requested: impl Fn() -> bool,
    ) -> io::Result<Self> {
        connect_or_provision(
            may_provision,
            || {
                if !still_requested() {
                    return Err(activation_cancelled());
                }
                Self::relay()
            },
            || Self::provision(&still_requested),
        )
    }

    fn relay() -> io::Result<Self> {
        let control_name = pipe_name()?;
        let worker_name = pipe_name()?;
        let mut control = Self {
            pipe: create_pipe(&control_name)?,
            provisioner: None,
        };
        let mut worker = Self {
            pipe: create_pipe(&worker_name)?,
            provisioner: None,
        };
        let deadline = Instant::now() + RELAY_TIMEOUT;
        control.connect(service::start(&control_name, &worker_name)?, deadline)?;
        let mut pid = [0; 4];
        control.wait_for_bytes(4, deadline)?;
        control.pipe.read_exact(&mut pid)?;
        worker.connect(u32::from_le_bytes(pid), deadline)?;
        worker.start(deadline)?;
        Ok(worker)
    }

    fn provision(still_requested: impl Fn() -> bool) -> io::Result<()> {
        let name = pipe_name()?;
        let executable = std::env::current_exe()?;
        let pipe = create_pipe(&name)?;
        let process = elevate(&executable, &name)?;
        // SAFETY: the process handle is owned for the entire query.
        let pid = unsafe { GetProcessId(process.as_raw_handle()) };
        let mut child = Self {
            pipe,
            provisioner: Some(process),
        };
        let deadline = Instant::now() + START_TIMEOUT;
        child.connect(pid, deadline)?;
        if !still_requested() {
            return Err(activation_cancelled());
        }
        child.start(deadline)
    }

    fn start(&mut self, deadline: Instant) -> io::Result<()> {
        self.send(&[START])?;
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

    fn connect(&self, expected: u32, deadline: Instant) -> io::Result<()> {
        if expected == 0 {
            return Err(io::Error::other("Windows returned no HID relay process ID"));
        }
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
        self.provisioner.as_ref().is_some_and(|process| {
            // SAFETY: the provisioner process handle is owned.
            unsafe { WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
        })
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
        let _ = self.send(&[STOP]);
    }
}

fn activation_cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "HID activation canceled")
}

fn connect_or_provision<T>(
    may_provision: bool,
    mut connect: impl FnMut() -> io::Result<T>,
    provision: impl FnOnce() -> io::Result<()>,
) -> io::Result<T> {
    match connect() {
        Err(error) if may_provision && requires_provisioning(&error) => {
            provision()?;
            connect()
        }
        result => result,
    }
}

fn requires_provisioning(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(i32::cast_unsigned),
        Some(ERROR_SERVICE_DOES_NOT_EXIST | ERROR_FILE_NOT_FOUND)
    )
}

/// Handle a helper invocation before starting any of the agent's ordinary services.
pub fn helper_entry(
    install: impl FnOnce() -> io::Result<()>,
    relay_image: &[u8],
) -> Option<io::Result<()>> {
    let mut args = std::env::args_os().skip(1);
    let arg = args.next()?;
    if arg != OsStr::new(SWITCH) {
        return None;
    }
    Some((|| {
        let name = parse_pipe(args.next().as_deref())?;
        let agent = parse_agent_pid(args.next().as_deref())?;
        let mut pipe = connect_agent(&name, agent)?;
        if !same_executable(agent)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected OpenLogi agent",
            ));
        }
        read_start(&mut pipe)?;
        let result = connect_keyboard(install).and_then(|_| service::install(agent, relay_image));
        reply(&mut pipe, result)
    })())
}

/// Enter the dedicated Windows service or its console-session relay.
pub fn service_entry() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args
        .next()
        .ok_or_else(|| io::Error::other("missing HID service mode"))?;
    service::entry(&mode, args).ok_or_else(|| io::Error::other("invalid HID service mode"))?
}

fn parse_pipe(name: Option<&OsStr>) -> io::Result<String> {
    name.and_then(OsStr::to_str)
        .and_then(|value| {
            value
                .strip_prefix(PIPE_PREFIX)
                .map(|suffix| (value, suffix))
        })
        .filter(|(_, suffix)| suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|(value, _)| value.to_owned())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid HID helper pipe"))
}

fn parse_agent_pid(agent_pid: Option<&OsStr>) -> io::Result<u32> {
    agent_pid
        .and_then(OsStr::to_str)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid HID agent process"))
}

fn connect_agent(name: &str, agent_pid: u32) -> io::Result<File> {
    // An elevated pipe client must not lend its token to the pipe server.
    let pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name)?;
    if peer_pid(&pipe, false)? != agent_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected OpenLogi agent",
        ));
    }
    Ok(pipe)
}

fn read_start(pipe: &mut File) -> io::Result<()> {
    let mut command = [0];
    pipe.read_exact(&mut command)?;
    if command[0] != START {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HID helper start",
        ));
    }
    Ok(())
}

fn connect_keyboard(install: impl FnOnce() -> io::Result<()>) -> io::Result<WinUhid> {
    WinUhid::connect().or_else(|first| {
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
    })
}

fn reply(pipe: &mut File, result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => pipe.write_all(&[READY]),
        Err(error) => {
            let code = error.raw_os_error().unwrap_or(1).to_le_bytes();
            pipe.write_all(&[FAILED, code[0], code[1], code[2], code[3]])?;
            Err(error)
        }
    }
}

fn serve_keyboard(pipe: &mut File, allow_report: impl Fn() -> bool) -> io::Result<()> {
    read_start(pipe)?;
    let mut keyboard = match WinUhid::connect() {
        Ok(keyboard) => keyboard,
        Err(error) => return reply(pipe, Err(error)),
    };
    reply(pipe, Ok(()))?;
    let result = forward(pipe, &mut keyboard, &allow_report);
    release_keys(&mut keyboard);
    result
}

fn release_keys(keyboard: &mut WinUhid) {
    let _ = keyboard.send(&KeyboardReport::default().bytes());
    let _ = keyboard.send(&[CONSUMER_ID, 0, 0]);
}

fn forward(
    pipe: &mut File,
    keyboard: &mut WinUhid,
    allow_report: &impl Fn() -> bool,
) -> io::Result<()> {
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
        if allow_report() {
            keyboard.send(&report[..size])?;
        } else {
            release_keys(keyboard);
        }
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
    use std::cell::Cell;

    #[test]
    fn boot_restore_has_no_elevation_path() {
        let result = connect_or_provision(
            false,
            || {
                Err::<(), _>(io::Error::from_raw_os_error(
                    ERROR_SERVICE_DOES_NOT_EXIST.cast_signed(),
                ))
            },
            || panic!("restoring at startup must never request consent"),
        );
        assert_eq!(
            result.unwrap_err().raw_os_error(),
            Some(ERROR_SERVICE_DOES_NOT_EXIST.cast_signed())
        );
        assert_eq!(
            connect_or_provision(false, || Ok(3), || panic!("service is ready")).unwrap(),
            3
        );
    }

    #[test]
    fn explicit_activation_provisions_and_reconnects_only_when_needed() {
        let installed = Cell::new(false);
        let result = connect_or_provision(
            true,
            || {
                if installed.get() {
                    Ok(3)
                } else {
                    Err(io::Error::from_raw_os_error(
                        ERROR_SERVICE_DOES_NOT_EXIST.cast_signed(),
                    ))
                }
            },
            || {
                installed.set(true);
                Ok(())
            },
        );
        assert_eq!(result.unwrap(), 3);
        let result = connect_or_provision(
            true,
            || {
                Err::<(), _>(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "relay disconnected",
                ))
            },
            || panic!("a disconnected relay does not justify installing it"),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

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
