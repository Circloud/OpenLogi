//! Demand-start a protected HID relay. SCM runs in session 0; the relay
//! checks the requesting user's console desktop before forwarding reports.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_EXISTS, HANDLE, LUID,
    LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
    DuplicateTokenEx, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_PRIVILEGE_ENABLED, SE_TCB_NAME, SecurityImpersonation, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenPrimary, TokenSessionId,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{DELETE, WRITE_DAC};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, RegisterServiceCtrlHandlerW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_READOBJECTS, GetUserObjectInformationW, OpenInputDesktop, UOI_NAME,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::core::{BOOL, PCWSTR};

use super::{
    PIPE_PREFIX, POLL, connect_agent, parse_agent_pid, parse_pipe, pipe_name, serve_keyboard, wide,
};

const DISPATCH: &str = "--windows-hid-service";
const WORKER: &str = "--windows-hid-service-worker";
const SERVICE_NAME: &str = "OpenLogiHidKeyboardV1";
const START_LIMIT: Duration = Duration::from_secs(8);
static STOP: AtomicBool = AtomicBool::new(false);

pub(super) fn entry(
    arg: &OsStr,
    mut args: impl Iterator<Item = OsString>,
) -> Option<io::Result<()>> {
    if arg == OsStr::new(DISPATCH) {
        return Some(dispatch());
    }
    if arg == OsStr::new(WORKER) {
        return Some((|| {
            let name = parse_pipe(args.next().as_deref())?;
            let agent = parse_agent_pid(args.next().as_deref())?;
            let owner = args.next().ok_or_else(invalid_request)?;
            let mut pipe = authenticate(&name, agent, &owner)?;
            let session = console_session(agent)?;
            serve_keyboard(&mut pipe, || desktop_is_default(session))
        })());
    }
    None
}

struct Service(SC_HANDLE);

impl Service {
    fn checked(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: each owned SCM handle is closed exactly once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> io::Result<Service> {
    // SAFETY: null names select the local machine's active database.
    Service::checked(unsafe { OpenSCManagerW(null(), null(), access) })
}

fn name(owner: &str) -> io::Result<Vec<u16>> {
    wide(OsStr::new(&format!("{SERVICE_NAME}-{owner}")))
}

pub(super) fn install(agent: u32, relay_image: &[u8]) -> io::Result<()> {
    if relay_image.is_empty() {
        return Err(io::Error::other(
            "this build does not include the Windows HID relay",
        ));
    }
    let owner = sid(Some(agent))?;
    let name = name(&owner)?;
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let image = service_image()?;
    if !image.try_exists()? {
        let nonce = pipe_name()?;
        let stage = image.with_extension(&nonce[PIPE_PREFIX.len()..]);
        let mut destination = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage)?;
        let result = destination
            .write_all(relay_image)
            .and_then(|()| destination.sync_all());
        drop(destination);
        let result = result.and_then(|()| match fs::hard_link(&stage, &image) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        });
        let _ = fs::remove_file(stage);
        result?;
    }
    let command = wide(OsStr::new(&format!(
        "\"{}\" {DISPATCH} {owner}",
        image.to_string_lossy()
    )))?;
    let display = wide(OsStr::new(&format!(
        "OpenLogi Virtual HID Keyboard ({owner})"
    )))?;
    // SAFETY: names and image are NUL-terminated, optional arguments are null.
    let service = Service::checked(unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            display.as_ptr(),
            WRITE_DAC | DELETE,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    });
    let service = match service {
        Err(error)
            if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_SERVICE_EXISTS) =>
        {
            // SAFETY: the service name and the local manager are live.
            let existing =
                Service::checked(unsafe { OpenServiceW(manager.0, name.as_ptr(), WRITE_DAC) })?;
            return authorize(&existing, &owner);
        }
        service => service?,
    };
    if let Err(error) = authorize(&service, &owner) {
        // SAFETY: the newly created service handle has DELETE access.
        unsafe { DeleteService(service.0) };
        return Err(error);
    }
    Ok(())
}

fn authorize(service: &Service, owner: &str) -> io::Result<()> {
    let acl = wide(OsStr::new(&format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRP;;;{owner})"
    )))?;
    let mut descriptor = null_mut();
    // SAFETY: Windows allocates the descriptor from the terminated input.
    checked(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            1,
            &raw mut descriptor,
            null_mut(),
        )
    })?;
    // SAFETY: both the service handle and descriptor are live.
    let result = checked(unsafe {
        SetServiceObjectSecurity(service.0, DACL_SECURITY_INFORMATION, descriptor)
    });
    // SAFETY: the conversion above allocated the descriptor with LocalAlloc.
    unsafe { LocalFree(descriptor) };
    result
}

fn service_image() -> io::Result<PathBuf> {
    let mut path = [0_u16; 260];
    // SAFETY: capacity matches the writable buffer.
    let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), 260) } as usize;
    if length == 0 || length >= path.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&path[..length])).join("OpenLogiHidKeyboardV1.exe"))
}

pub(super) fn start(control: &str, worker: &str) -> io::Result<u32> {
    let name = name(&sid(None)?)?;
    let manager = manager(SC_MANAGER_CONNECT)?;
    // SAFETY: manager and terminated name are live.
    let service = Service::checked(unsafe {
        OpenServiceW(
            manager.0,
            name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_START,
        )
    })?;
    let control = wide(OsStr::new(control))?;
    let worker = wide(OsStr::new(worker))?;
    let agent = wide(OsStr::new(&std::process::id().to_string()))?;
    let args = [control.as_ptr(), worker.as_ptr(), agent.as_ptr()];
    let deadline = Instant::now() + START_LIMIT;
    loop {
        // SAFETY: args points to three live, terminated strings.
        let result = checked(unsafe { StartServiceW(service.0, 3, args.as_ptr()) });
        match result {
            Err(error)
                if error.raw_os_error().map(i32::cast_unsigned)
                    == Some(ERROR_SERVICE_ALREADY_RUNNING)
                    && Instant::now() < deadline =>
            {
                thread::sleep(POLL);
            }
            result => {
                result?;
                break;
            }
        }
    }
    loop {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        // SAFETY: status is the correctly sized output for this information level.
        checked(unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                size_of::<SERVICE_STATUS_PROCESS>()
                    .try_into()
                    .map_err(io::Error::other)?,
                &raw mut needed,
            )
        })?;
        if status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId != 0 {
            return Ok(status.dwProcessId);
        }
        if status.dwCurrentState == SERVICE_STOPPED || Instant::now() >= deadline {
            return Err(io::Error::other(
                "Windows HID keyboard service did not start",
            ));
        }
        thread::sleep(POLL);
    }
}

fn dispatch() -> io::Result<()> {
    let mut name = name(&enrollment()?)?;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the name and terminated table remain live for the dispatcher.
    checked(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
}

fn enrollment() -> io::Result<String> {
    std::env::args()
        .nth(2)
        .filter(|owner| {
            owner.starts_with("S-1-") && owner[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
        })
        .ok_or_else(invalid_request)
}

unsafe extern "system" fn service_main(count: u32, args: *mut *mut u16) {
    let Ok(owner) = enrollment() else { return };
    let Ok(name) = name(&owner) else { return };
    // SAFETY: the name is the terminated name passed to the dispatcher.
    let status = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), Some(control)) };
    if status.is_null() {
        return;
    }
    publish_status(status, SERVICE_RUNNING, 0);
    let result = (|| {
        if count != 4 || args.is_null() {
            return Err(invalid_request());
        }
        // SAFETY: SCM passed four pointers to terminated argument strings.
        let args = unsafe { std::slice::from_raw_parts(args, 4) };
        // SAFETY: these non-null entries belong to the SCM argument array.
        let (pipe, worker, agent) =
            unsafe { (from_wide(args[1]), from_wide(args[2]), from_wide(args[3])) };
        let pipe = parse_pipe(Some(&pipe))?;
        let worker = parse_pipe(Some(&worker))?;
        let agent = parse_agent_pid(Some(&agent))?;
        let mut channel = authenticate(&pipe, agent, OsStr::new(&owner))?;
        let (child, pid) = spawn_worker(&worker, agent, &owner)?;
        let announced = channel.write_all(&pid.to_le_bytes());
        // SAFETY: the child handle is valid for the bounded waits or termination.
        unsafe {
            while announced.is_ok() && !STOP.load(Ordering::Relaxed) {
                if WaitForSingleObject(child.as_raw_handle(), 250) == WAIT_OBJECT_0 {
                    return Ok(());
                }
            }
            TerminateProcess(child.as_raw_handle(), 1);
            WaitForSingleObject(child.as_raw_handle(), 1000);
        }
        announced
    })();
    publish_status(status, SERVICE_STOPPED, u32::from(result.is_err()));
}

extern "system" fn control(code: u32) {
    if code == SERVICE_CONTROL_STOP {
        STOP.store(true, Ordering::Relaxed);
    }
}

fn publish_status(handle: SERVICE_STATUS_HANDLE, state: u32, error: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: error,
        ..Default::default()
    };
    // SAFETY: SCM copies the status through its registered handle.
    unsafe { SetServiceStatus(handle, &raw const status) };
}

fn spawn_worker(pipe: &str, agent: u32, owner: &str) -> io::Result<(OwnedHandle, u32)> {
    let session = console_session(agent)?;
    let restricted = console_token(session)?;
    let image = service_image()?;
    let file = wide(image.as_os_str())?;
    let mut command = wide(OsStr::new(&format!(
        "\"{}\" {WORKER} {pipe} {agent} {owner}",
        image.to_string_lossy()
    )))?;
    let mut desktop = wide(OsStr::new(r"winsta0\default"))?;
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>()
            .try_into()
            .map_err(io::Error::other)?,
        lpDesktop: desktop.as_mut_ptr(),
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: command is writable, input strings are terminated and process is writable.
    checked(unsafe {
        CreateProcessAsUserW(
            restricted.as_raw_handle(),
            file.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW,
            null(),
            null(),
            &raw const startup,
            &raw mut process,
        )
    })?;
    // SAFETY: both handles are fresh transfers from CreateProcessAsUserW.
    let child = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
    // SAFETY: the thread handle is distinct from the process handle.
    drop(unsafe { OwnedHandle::from_raw_handle(process.hThread) });
    Ok((child, process.dwProcessId))
}

fn console_token(session: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the pseudo-handle refers to the calling service process.
    let source = token(
        unsafe { GetCurrentProcess() },
        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
    )?;
    let mut primary = null_mut();
    // SAFETY: source is live, optional attributes are null and primary is writable.
    checked(unsafe {
        DuplicateTokenEx(
            source.as_raw_handle(),
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &raw mut primary,
        )
    })?;
    // SAFETY: DuplicateTokenEx transferred a fresh token handle.
    let primary = unsafe { OwnedHandle::from_raw_handle(primary) };
    let mut privilege = LUID::default();
    // SAFETY: the local privilege name is terminated and privilege is writable.
    checked(unsafe { LookupPrivilegeValueW(null(), SE_TCB_NAME, &raw mut privilege) })?;
    let requested = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: privilege,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let mut previous = TOKEN_PRIVILEGES::default();
    let mut size = 0;
    // SAFETY: both privilege structures have space for one entry.
    checked(unsafe {
        AdjustTokenPrivileges(
            source.as_raw_handle(),
            0,
            &raw const requested,
            size_of::<TOKEN_PRIVILEGES>()
                .try_into()
                .map_err(io::Error::other)?,
            &raw mut previous,
            &raw mut size,
        )
    })?;
    // SAFETY: TokenSessionId takes a pointer to a DWORD.
    let session_result = checked(unsafe {
        SetTokenInformation(
            primary.as_raw_handle(),
            TokenSessionId,
            (&raw const session).cast(),
            4,
        )
    });
    // SAFETY: previous was initialized and filled by the enable call above.
    checked(unsafe {
        AdjustTokenPrivileges(
            source.as_raw_handle(),
            0,
            &raw const previous,
            0,
            null_mut(),
            null_mut(),
        )
    })?;
    session_result?;
    let mut restricted = null_mut();
    // SAFETY: primary is owned, no list entries were supplied and restricted is writable.
    checked(unsafe {
        CreateRestrictedToken(
            primary.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &raw mut restricted,
        )
    })?;
    // SAFETY: CreateRestrictedToken transferred a fresh token handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(restricted) })
}

fn authenticate(pipe: &str, agent: u32, owner: &OsStr) -> io::Result<File> {
    let peer = connect_agent(pipe, agent)?;
    if owner != OsStr::new(&sid(Some(agent))?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "wrong HID keyboard user",
        ));
    }
    console_session(agent)?;
    Ok(peer)
}

fn console_session(pid: u32) -> io::Result<u32> {
    let mut session = 0;
    // SAFETY: session is a writable DWORD.
    checked(unsafe { ProcessIdToSessionId(pid, &raw mut session) })?;
    // SAFETY: the console query takes no arguments.
    if session == 0 || session != unsafe { WTSGetActiveConsoleSessionId() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HID requires the active console",
        ));
    }
    Ok(session)
}

fn desktop_is_default(session: u32) -> bool {
    // SAFETY: the console query takes no arguments.
    if session != unsafe { WTSGetActiveConsoleSessionId() } {
        return false;
    }
    // SAFETY: requests read-only access to identify the input desktop.
    let desktop = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if desktop.is_null() {
        return false;
    }
    let mut name = [0_u16; 32];
    let mut needed = 0;
    // SAFETY: the handle and output buffers are live, with 64 bytes for name.
    let result = unsafe {
        GetUserObjectInformationW(
            desktop,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            64,
            &raw mut needed,
        )
    };
    // SAFETY: OpenInputDesktop transferred this handle.
    unsafe { CloseDesktop(desktop) };
    let end = name
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(name.len());
    result != 0 && String::from_utf16_lossy(&name[..end]).eq_ignore_ascii_case("Default")
}

fn sid(pid: Option<u32>) -> io::Result<String> {
    let process;
    let handle = if let Some(pid) = pid {
        // SAFETY: OpenProcess takes no pointer arguments.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OpenProcess transferred a fresh process handle.
        process = unsafe { OwnedHandle::from_raw_handle(raw) };
        process.as_raw_handle()
    } else {
        // SAFETY: this is a borrowed pseudo-handle, never closed.
        unsafe { GetCurrentProcess() }
    };
    let token = token(handle, TOKEN_QUERY)?;
    let mut length = 0;
    // SAFETY: a zero-sized buffer only requests the necessary size.
    let result = checked(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            null_mut(),
            0,
            &raw mut length,
        )
    });
    if result
        .as_ref()
        .err()
        .and_then(io::Error::raw_os_error)
        .map(i32::cast_unsigned)
        != Some(ERROR_INSUFFICIENT_BUFFER)
    {
        return Err(result.err().unwrap_or_else(invalid_request));
    }
    let mut buffer = vec![0_usize; (length as usize).div_ceil(size_of::<usize>())];
    // SAFETY: the buffer has the requested size and is aligned for TOKEN_USER.
    checked(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &raw mut length,
        )
    })?;
    let mut text = null_mut();
    // SAFETY: the returned TOKEN_USER and SID remain live in buffer.
    checked(unsafe {
        ConvertSidToStringSidW(
            (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            &raw mut text,
        )
    })?;
    // SAFETY: conversion returned a NUL-terminated SID.
    let owner = unsafe { from_wide(text) };
    // SAFETY: the conversion allocated the string with LocalAlloc.
    unsafe { LocalFree(text.cast()) };
    owner.into_string().map_err(|_| invalid_request())
}

fn token(process: HANDLE, access: u32) -> io::Result<OwnedHandle> {
    let mut raw = null_mut();
    // SAFETY: process is valid and raw is a writable output handle.
    checked(unsafe { OpenProcessToken(process, access, &raw mut raw) })?;
    // SAFETY: OpenProcessToken transferred a fresh token handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

unsafe fn from_wide(string: PCWSTR) -> OsString {
    let mut length = 0;
    // SAFETY: the caller provides a valid, NUL-terminated wide string.
    unsafe {
        while *string.add(length) != 0 {
            length += 1;
        }
        OsString::from_wide(std::slice::from_raw_parts(string, length))
    }
}

fn checked(result: BOOL) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn invalid_request() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid Windows HID service request",
    )
}
