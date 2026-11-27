//! Reports for OpenLogi's Windows virtual HID keyboard and consumer controls.

use super::super::HeldKey;
use crate::inject::KeyPhase;
use openlogi_core::binding::{KeyboardUsage, MediaKey};

pub(super) const KEYBOARD_ID: u8 = 1;
pub(super) const CONSUMER_ID: u8 = 2;
const KEYBOARD_BYTES: usize = 16;

pub(super) const fn report_size(id: u8) -> Option<usize> {
    match id {
        KEYBOARD_ID => Some(KEYBOARD_BYTES + 2),
        CONSUMER_ID => Some(3),
        _ => None,
    }
}

/// An independent key bitmap supports concurrent holds without the six-key
/// limit of a USB boot keyboard. Consumer controls have their own collection.
pub(super) const DESCRIPTOR: &[u8] = &[
    0x05,
    0x01, // Generic Desktop
    0x09,
    0x06, // Keyboard
    0xa1,
    0x01, // Application
    0x85,
    KEYBOARD_ID,
    0x05,
    0x07, // Keyboard/Keypad
    0x19,
    0xe0, // Left Control
    0x29,
    0xe7, // Right GUI
    0x15,
    0x00,
    0x25,
    0x01,
    0x75,
    0x01,
    0x95,
    0x08,
    0x81,
    0x02, // Eight modifier bits
    0x19,
    0x00,
    0x29,
    0x7f,
    0x95,
    0x80,
    0x81,
    0x02, // One bit per ordinary usage
    0xc0,
    0x05,
    0x0c, // Consumer
    0x09,
    0x01, // Consumer Control
    0xa1,
    0x01, // Application
    0x85,
    CONSUMER_ID,
    0x19,
    0x00,
    0x2a,
    0x9c,
    0x02,
    0x15,
    0x00,
    0x26,
    0x9c,
    0x02,
    0x75,
    0x10,
    0x95,
    0x01,
    0x81,
    0x00, // One 16-bit usage, zero on release
    0xc0,
];

#[derive(Debug, Default)]
pub(super) struct KeyboardReport {
    modifiers: u8,
    keys: [u8; KEYBOARD_BYTES],
}

impl KeyboardReport {
    /// Apply a physical edge and report whether it changed the device state.
    pub(super) fn set(&mut self, key: HeldKey, phase: KeyPhase) -> bool {
        let (byte, mask) = match key {
            HeldKey::Control => (&mut self.modifiers, 1 << 0),
            HeldKey::Shift => (&mut self.modifiers, 1 << 1),
            HeldKey::Alt => (&mut self.modifiers, 1 << 2),
            HeldKey::Super => (&mut self.modifiers, 1 << 3),
            HeldKey::RightControl => (&mut self.modifiers, 1 << 4),
            HeldKey::RightShift => (&mut self.modifiers, 1 << 5),
            HeldKey::RightAlt => (&mut self.modifiers, 1 << 6),
            HeldKey::RightSuper => (&mut self.modifiers, 1 << 7),
            HeldKey::Key(usage) => {
                let value = usize::from(usage.code());
                let Some(byte) = self.keys.get_mut(value / 8) else {
                    return false;
                };
                (byte, 1 << (value % 8))
            }
        };
        let old = *byte;
        *byte = match phase {
            KeyPhase::Down => old | mask,
            KeyPhase::Up => old & !mask,
        };
        old != *byte
    }

    pub(super) fn bytes(&self) -> [u8; KEYBOARD_BYTES + 2] {
        let mut report = [0; KEYBOARD_BYTES + 2];
        report[0] = KEYBOARD_ID;
        report[1] = self.modifiers;
        report[2..].copy_from_slice(&self.keys);
        report
    }
}

#[derive(Clone, Copy)]
pub(super) enum ConsumerControl {
    BrowserBack,
    BrowserForward,
    Media(MediaKey),
}

impl ConsumerControl {
    pub(super) fn bytes(self, phase: KeyPhase) -> [u8; 3] {
        let usage: u16 = match (self, phase) {
            (_, KeyPhase::Up) => 0,
            (Self::BrowserBack, KeyPhase::Down) => 0x0224,
            (Self::BrowserForward, KeyPhase::Down) => 0x0225,
            (Self::Media(MediaKey::PlayPause), KeyPhase::Down) => 0x00cd,
            (Self::Media(MediaKey::NextTrack), KeyPhase::Down) => 0x00b5,
            (Self::Media(MediaKey::PrevTrack), KeyPhase::Down) => 0x00b6,
            (Self::Media(MediaKey::VolumeUp), KeyPhase::Down) => 0x00e9,
            (Self::Media(MediaKey::VolumeDown), KeyPhase::Down) => 0x00ea,
            (Self::Media(MediaKey::Mute), KeyPhase::Down) => 0x00e2,
        };
        let [lo, hi] = usage.to_le_bytes();
        [CONSUMER_ID, lo, hi]
    }
}

pub(super) fn key(usage: u8) -> Option<HeldKey> {
    KeyboardUsage::try_new(usage).ok().map(HeldKey::Key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn left_and_right_modifiers_have_independent_press_and_release_edges() {
        let mut report = KeyboardReport::default();
        assert!(report.set(HeldKey::RightAlt, KeyPhase::Down));
        assert_eq!(report.bytes()[1], 0x40);
        assert!(report.set(HeldKey::Alt, KeyPhase::Down));
        assert_eq!(report.bytes()[1], 0x44);
        assert!(report.set(HeldKey::RightAlt, KeyPhase::Up));
        assert_eq!(report.bytes()[1], 0x04);
        assert!(report.set(HeldKey::Alt, KeyPhase::Up));
        assert_eq!(report.bytes(), KeyboardReport::default().bytes());
    }

    #[test]
    fn ordinary_key_release_keeps_the_held_modifier() {
        let mut report = KeyboardReport::default();
        assert!(report.set(HeldKey::RightControl, KeyPhase::Down));
        let space = key(0x2c).expect("Space has a keyboard usage");
        assert!(report.set(space, KeyPhase::Down));
        assert_eq!(report.bytes()[1], 0x10);
        assert_eq!(report.bytes()[7], 0x10);
        assert!(report.set(space, KeyPhase::Up));
        assert_eq!(report.bytes()[1], 0x10);
        assert_eq!(report.bytes()[7], 0);
    }
}
