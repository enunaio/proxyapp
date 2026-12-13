//! Starting the interface with the user's session.
//!
//! This is about the *window*, not about protection. The service is
//! registered with the service manager as automatic, so the kill switch and
//! auto-connect work whether or not anyone has logged in. All this decides is
//! whether the window appears on its own.
//!
//! The entry goes under `HKEY_CURRENT_USER`, which is right for two reasons:
//! it belongs to the person who ticked the box rather than to the machine,
//! and writing it needs no elevation, so the interface can manage it itself
//! without asking the service for a favour it has no business granting.

use std::io;

use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "proxyapp";

fn run_key(access: u32) -> io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, access)
}

/// Argument that makes a launch stay in the notification area.
pub const MINIMIZED_FLAG: &str = "--minimized";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Autostart {
    pub enabled: bool,
    /// Start hidden in the tray rather than with the window open. Stored as an
    /// argument of the command itself, so it only affects launches at sign-in:
    /// opening the program by hand always shows the window.
    pub minimized: bool,
}

/// Reads a stored `Run` command back.
///
/// A command pointing anywhere but at this executable counts as "off": it
/// would start a program that is no longer there.
fn parse(stored: &str, this_exe: &str) -> Autostart {
    let Some((exe, rest)) = stored
        .trim()
        .strip_prefix('"')
        .and_then(|tail| tail.split_once('"'))
    else {
        return Autostart::default();
    };
    if !exe.eq_ignore_ascii_case(this_exe) {
        return Autostart::default();
    }
    Autostart {
        enabled: true,
        minimized: rest.split_whitespace().any(|a| a == MINIMIZED_FLAG),
    }
}

/// The command Windows should run, quoted, because the path contains spaces
/// under `C:\Program Files`.
fn command_for(this_exe: &str, minimized: bool) -> String {
    if minimized {
        format!("\"{this_exe}\" {MINIMIZED_FLAG}")
    } else {
        format!("\"{this_exe}\"")
    }
}

fn this_exe() -> io::Result<String> {
    Ok(std::env::current_exe()?.display().to_string())
}

pub fn read() -> Autostart {
    let (Ok(key), Ok(exe)) = (run_key(KEY_READ), this_exe()) else {
        return Autostart::default();
    };
    match key.get_value::<String, _>(VALUE_NAME) {
        Ok(stored) => parse(&stored, &exe),
        Err(_) => Autostart::default(),
    }
}

pub fn write(enabled: bool, minimized: bool) -> io::Result<()> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey_with_flags(RUN_KEY, KEY_READ | KEY_WRITE)?
        .0;

    if enabled {
        key.set_value(VALUE_NAME, &command_for(&this_exe()?, minimized))
    } else {
        match key.delete_value(VALUE_NAME) {
            Ok(()) => Ok(()),
            // Already absent is the desired state, not a failure.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = r"C:\Program Files\proxyapp\proxyapp.exe";

    #[test]
    fn both_forms_of_the_command_are_read_back() {
        for minimized in [false, true] {
            assert_eq!(
                parse(&command_for(EXE, minimized), EXE),
                Autostart { enabled: true, minimized }
            );
        }
    }

    #[test]
    fn a_command_for_another_place_is_off() {
        let other = command_for(r"D:\old\proxyapp.exe", true);
        assert_eq!(parse(&other, EXE), Autostart::default());
        assert_eq!(parse("мусор", EXE), Autostart::default());
    }

    /// Turning it on and off must leave the registry as it was found.
    #[test]
    fn enabling_then_disabling_is_a_round_trip() {
        // The raw value, not `read()`: an entry that points at the installed
        // program reads as "off" from the test binary, and restoring by
        // meaning would delete the real entry of whoever runs the tests.
        let was: Option<String> = run_key(KEY_READ)
            .ok()
            .and_then(|key| key.get_value(VALUE_NAME).ok());

        write(true, true).unwrap();
        assert_eq!(read(), Autostart { enabled: true, minimized: true });

        write(false, false).unwrap();
        assert!(!read().enabled, "после выключения запись осталась");
        // Disabling twice must not fail.
        write(false, false).unwrap();

        if let Some(value) = was {
            run_key(KEY_WRITE)
                .unwrap()
                .set_value(VALUE_NAME, &value)
                .unwrap();
        }
    }
}
