//! Windows virtual keyboard routing. An enabled but unavailable HID device
//! still owns keyboard output, so a failed report never becomes SendInput.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use super::super::{HELD_OUTPUT, HeldKey, KeyPhase};
use super::hid_process::HidProcess;
use super::hid_report::{ConsumerControl, KeyboardReport};

static OUTPUT: Mutex<Output> = Mutex::new(Output::Software);
static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(1);

enum Output {
    Software,
    Unavailable,
    Starting(u64),
    Hid(HidProcess, KeyboardReport),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsKeyboardStatus {
    Disabled,
    Unavailable,
    Starting,
    Active,
}

fn output() -> std::sync::MutexGuard<'static, Output> {
    OUTPUT.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(in crate::inject) fn needs_configuration(enabled: bool) -> bool {
    !matches!(
        (&*output(), enabled),
        (Output::Software, false)
            | (
                Output::Unavailable | Output::Starting(_) | Output::Hid(..),
                true
            )
    )
}

/// The caller releases the old controller's held keys before changing routes.
pub(in crate::inject) fn configure(enabled: bool) {
    let next = if enabled {
        Output::Unavailable
    } else {
        Output::Software
    };
    if let Output::Hid(process, _) = std::mem::replace(&mut *output(), next) {
        process.stop();
    }
}

/// Whether this connection may trigger an explicit UAC prompt.
#[derive(Clone, Copy)]
pub enum WindowsHidActivation {
    /// Restore a previously authorized service without prompting.
    Restore,
    /// The user just enabled the feature or selected Retry.
    UserRequested,
}

/// Use the enrolled service, provisioning it only for an explicit request.
pub fn activate(activation: WindowsHidActivation) -> io::Result<()> {
    let attempt = NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed);
    {
        let mut output = output();
        if !matches!(*output, Output::Unavailable) {
            return Ok(());
        }
        *output = Output::Starting(attempt);
    }
    let process = HidProcess::launch(
        matches!(activation, WindowsHidActivation::UserRequested),
        || matches!(*output(), Output::Starting(id) if id == attempt),
    );

    let mut held = HELD_OUTPUT.lock().unwrap_or_else(PoisonError::into_inner);
    let mut output = output();
    if !matches!(*output, Output::Starting(id) if id == attempt) {
        return Ok(());
    }
    match process {
        Ok(process) => {
            held.invalidate_windows_holds();
            *output = Output::Hid(process, KeyboardReport::default());
            Ok(())
        }
        Err(error) => {
            *output = Output::Unavailable;
            Err(error)
        }
    }
}

pub(in crate::inject) fn status() -> WindowsKeyboardStatus {
    let mut output = output();
    if let Output::Hid(device, _) = &mut *output
        && let Err(error) = device.check()
    {
        disconnect(&mut output, &error);
    }
    match &*output {
        Output::Software => WindowsKeyboardStatus::Disabled,
        Output::Unavailable => WindowsKeyboardStatus::Unavailable,
        Output::Starting(_) => WindowsKeyboardStatus::Starting,
        Output::Hid(..) => WindowsKeyboardStatus::Active,
    }
}

/// Return whether HID owns this action, regardless of delivery.
fn route(
    output: &mut Output,
    emit: impl FnOnce(&mut HidProcess, &mut KeyboardReport) -> io::Result<()>,
) -> bool {
    match output {
        Output::Software => false,
        Output::Unavailable | Output::Starting(_) => true,
        Output::Hid(device, report) => {
            if let Err(error) = emit(device, report) {
                disconnect(output, &error);
            }
            true
        }
    }
}

fn disconnect(output: &mut Output, error: &std::io::Error) {
    tracing::warn!(%error, "Windows virtual keyboard stopped responding");
    // Closing the file removes the device even if the release report fails.
    if let Output::Hid(device, _) = output {
        let _ = device.send(&KeyboardReport::default().bytes());
    }
    *output = Output::Unavailable;
}

pub(super) fn owns_keyboard() -> bool {
    !matches!(*output(), Output::Software)
}

pub(super) fn hold(keys: &[HeldKey], phase: KeyPhase) -> bool {
    route(&mut output(), |device, report| {
        match phase {
            KeyPhase::Down => {
                for &key in keys {
                    edge(device, report, key, phase)?;
                }
            }
            KeyPhase::Up => {
                for &key in keys.iter().rev() {
                    edge(device, report, key, phase)?;
                }
            }
        }
        Ok(())
    })
}

pub(super) fn tap(keys: &[HeldKey]) -> bool {
    route(&mut output(), |device, report| {
        let mut pressed = Vec::new();
        for &key in keys {
            if report.set(key, KeyPhase::Down) {
                device.send(&report.bytes())?;
                pressed.push(key);
            }
        }
        for key in pressed.into_iter().rev() {
            edge(device, report, key, KeyPhase::Up)?;
        }
        Ok(())
    })
}

pub(super) fn consumer(control: ConsumerControl) -> bool {
    route(&mut output(), |device, _| {
        device.send(&control.bytes(KeyPhase::Down))?;
        device.send(&control.bytes(KeyPhase::Up))
    })
}

fn edge(
    device: &mut HidProcess,
    report: &mut KeyboardReport,
    key: HeldKey,
    phase: KeyPhase,
) -> std::io::Result<()> {
    if report.set(key, phase) {
        device.send(&report.bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unavailable_hid_keyboard_consumes_actions_without_sending_software_input() {
        assert!(route(&mut Output::Unavailable, |_, _| {
            panic!("an unavailable device cannot emit reports")
        }));
        assert!(!route(&mut Output::Software, |_, _| {
            panic!("software input does not use the HID device")
        }));
    }
}
