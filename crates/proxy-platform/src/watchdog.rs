//! A dead man's switch for anything that engages the lockdown on purpose.
//!
//! The kill switch is built to outlive the program that installed it. That
//! is the point of it, and it is also exactly how a test that dies halfway
//! leaves a machine without a network. This module is the counterweight:
//! before a lockdown is engaged for an experiment, a task is registered with
//! the Windows scheduler that will take it off again at a fixed time, whatever
//! has happened to the experiment, its parent process or its console by then.
//!
//! A scheduled task is used rather than a detached child process because a
//! child belongs to the session's process tree and is killed with it. That is
//! not a theoretical worry: it is how a test once left a machine offline with
//! the watchdog dead beside it.
//!
//! The scheduler is driven through the `ScheduledTasks` cmdlets rather than
//! `schtasks.exe`. The latter wants a start date in the machine's locale
//! format, and without a date a time that has already passed today simply
//! never fires, which is wrong precisely around midnight.

use std::path::Path;
use std::process::Command;

use crate::{PlatformError, Result};

pub const TASK_NAME: &str = "proxyapp-killswitch-watchdog";

/// Quotes a value for a PowerShell single-quoted string.
///
/// Inside single quotes the only special character is the quote itself,
/// written twice. Nothing else is interpreted, which is why this form is
/// used for values that came from a path.
fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Strips the `\\?\` prefix that `Path::canonicalize` puts on Windows paths.
///
/// The scheduler accepts a task whose program path carries it and then fails
/// to start the task, so registration succeeds and the watchdog silently
/// never fires — the worst way for a safety net to fail.
fn plain_path(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

/// The script that registers the task. Pure, so it can be tested without
/// touching the scheduler.
fn arm_script(command: &Path, arguments: &str, minutes: u32) -> String {
    let exe = plain_path(command);
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $at = (Get-Date).AddMinutes({minutes}); \
         $action = New-ScheduledTaskAction -Execute {exe} -Argument {args}; \
         $trigger = New-ScheduledTaskTrigger -Once -At $at; \
         $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' \
             -LogonType ServiceAccount -RunLevel Highest; \
         $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable \
             -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries \
             -ExecutionTimeLimit (New-TimeSpan -Minutes 5); \
         Register-ScheduledTask -TaskName {name} -Action $action \
             -Trigger $trigger -Principal $principal -Settings $settings \
             -Force | Out-Null; \
         $at.ToString('HH:mm:ss')",
        minutes = minutes.max(1),
        exe = ps_quote(&exe),
        args = ps_quote(arguments),
        name = ps_quote(TASK_NAME),
    )
}

/// Registers the watchdog. Returns the wall-clock time it will fire at.
///
/// `command` is run as SYSTEM with `arguments`, and is expected to take the
/// lockdown off. `StartWhenAvailable` means a machine that was asleep at the
/// deadline runs it on waking instead of skipping it.
pub fn arm(command: &Path, arguments: &str, minutes: u32) -> Result<String> {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(arm_script(command, arguments, minutes))
        .output()?;

    if !output.status.success() {
        return Err(PlatformError::Os {
            operation: "регистрация сторожа в планировщике",
            code: output.status.code().unwrap_or(-1) as u32,
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Removes the watchdog after a clean run, so a stale task does not fire
/// later and surprise somebody. Absence is not an error.
pub fn disarm() {
    let _ = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "Unregister-ScheduledTask -TaskName {} -Confirm:$false \
                 -ErrorAction SilentlyContinue",
                ps_quote(TASK_NAME)
            ),
        ])
        .output();
}

/// Result of the last run, as the scheduler recorded it.
///
/// `None` if the task does not exist. `Some(0)` means it ran and succeeded;
/// `Some(267011)` (0x41303) means it has not run yet.
pub fn last_result() -> Option<i64> {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "(Get-ScheduledTaskInfo -TaskName {} -ErrorAction Stop).LastTaskResult",
                ps_quote(TASK_NAME)
            ),
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn a_quote_in_a_path_cannot_end_the_string_early() {
        // A directory called O'Brien must not turn into a command.
        let quoted = ps_quote(r"C:\Users\O'Brien\x.exe");
        assert_eq!(quoted, r"'C:\Users\O''Brien\x.exe'");
    }

    #[test]
    fn a_hostile_path_stays_inside_its_quotes() {
        let nasty = r"C:\x'; Remove-Item C:\ -Recurse; '";
        let quoted = ps_quote(nasty);
        // Every quote inside is doubled, so the only unpaired ones are the
        // outer pair.
        let inner = &quoted[1..quoted.len() - 1];
        assert!(!inner.replace("''", "").contains('\''));
    }

    #[test]
    fn the_script_runs_as_system_with_the_highest_level() {
        let script = arm_script(&PathBuf::from(r"C:\x\lab.exe"), "release", 2);
        assert!(script.contains("-UserId 'SYSTEM'"));
        assert!(script.contains("-RunLevel Highest"));
    }

    /// The reason for using the cmdlets: the trigger is built from a full
    /// date and time, so a deadline just after midnight still fires.
    #[test]
    fn the_trigger_is_an_absolute_moment_not_a_bare_time_of_day() {
        let script = arm_script(&PathBuf::from(r"C:\x\lab.exe"), "release", 2);
        assert!(script.contains("(Get-Date).AddMinutes(2)"));
        assert!(script.contains("New-ScheduledTaskTrigger -Once -At $at"));
    }

    #[test]
    fn a_machine_that_slept_through_the_deadline_still_runs_it() {
        let script = arm_script(&PathBuf::from(r"C:\x\lab.exe"), "release", 2);
        assert!(script.contains("-StartWhenAvailable"));
    }

    #[test]
    fn the_extended_length_prefix_never_reaches_the_task() {
        let script = arm_script(&PathBuf::from(r"\\?\C:\x\lab.exe"), "release", 2);
        assert!(!script.contains(r"\\?\"), "префикс попал в задачу: {script}");
        assert!(script.contains(r"'C:\x\lab.exe'"));
    }

    #[test]
    fn a_zero_delay_is_raised_to_one_minute() {
        let script = arm_script(&PathBuf::from(r"C:\x\lab.exe"), "release", 0);
        assert!(script.contains("AddMinutes(1)"));
    }
}
