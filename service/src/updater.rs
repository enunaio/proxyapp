//! Watching for a new version and handing it over for installation.
//!
//! The service cannot replace itself: the installer stops it first. So it
//! downloads and verifies the package, then registers a one-shot task that
//! runs `apply-update.ps1` from outside, which installs, checks that the new
//! service answers and puts the old one back if it does not.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use proxy_update::{Staged, Version};

use crate::orchestrator::Handle;
use crate::store::Store;

/// Shipped inside the signed executable rather than taken from the download,
/// so the script that does the replacing is the one this version was tested
/// with.
const APPLY_SCRIPT: &str = include_str!("../apply-update.ps1");

const FIRST_CHECK: Duration = Duration::from_secs(60);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// After a failed check: the line may simply have been down.
const RETRY_AFTER: Duration = Duration::from_secs(15 * 60);
const TICK: Duration = Duration::from_secs(30);

/// Version waiting to be installed, shared with the status answers.
pub type Pending = Arc<Mutex<Option<String>>>;

pub fn current_version() -> Version {
    Version::parse(crate::VERSION).unwrap_or(Version(0, 0, 0))
}

fn attempted_path(store: &Store) -> PathBuf {
    store.dir().join("updates").join("attempted.txt")
}

/// A version that was handed to the installer and did not take: trying it
/// again would only repeat the failure, every half minute.
fn already_failed(store: &Store, version: Version) -> bool {
    std::fs::read_to_string(attempted_path(store))
        .ok()
        .and_then(|t| Version::parse(&t))
        == Some(version)
}

/// Nothing is connected, nothing is blocked and nothing asks to be. Updating
/// otherwise would drop the tunnel, or bring a block back with nobody to lift
/// it.
fn idle(store: &Store, handle: &Handle) -> bool {
    let status = handle.status();
    status.state.kind == "disconnected"
        && !status.lockdown_active
        && !store.state().lockdown_wanted
}

pub async fn run(store: Arc<Store>, handle: Handle, pending: Pending) {
    let target = store.dir().join("updates").join("staged");
    let mut staged: Option<Staged> = None;
    let mut next_check = Instant::now() + FIRST_CHECK;

    loop {
        tokio::time::sleep(TICK).await;
        if !store.settings().auto_update {
            continue;
        }

        if staged.is_none() && Instant::now() >= next_check {
            next_check = Instant::now() + CHECK_EVERY;
            match fetch(&target).await {
                Ok(Some(found)) if !already_failed(&store, found.version) => {
                    tracing::info!(version = %found.version, "обновление скачано и проверено");
                    if let Ok(mut slot) = pending.lock() {
                        *slot = Some(found.version.to_string());
                    }
                    staged = Some(found);
                }
                Ok(_) => tracing::debug!("обновлений нет"),
                // Normal when offline, or when strict mode blocks the network.
                Err(e) => {
                    next_check = Instant::now() + RETRY_AFTER;
                    tracing::info!(error = %format!("{e:#}"), "проверить обновления не удалось");
                }
            }
        }

        if let Some(update) = &staged {
            if idle(&store, &handle) {
                if let Err(e) = hand_over(&store, update) {
                    tracing::error!(error = %e, "запустить установку обновления не удалось");
                }
                // Either the installer is about to stop this process, or it
                // failed and the next check will start over.
                staged = None;
            }
        }
    }
}

/// Finds, downloads and verifies a newer release, without installing it.
pub async fn fetch(target: &Path) -> Result<Option<Staged>> {
    let current = current_version();
    let Some(available) = proxy_update::check(current).await? else {
        return Ok(None);
    };
    tracing::info!(version = %available.version, "есть новая версия, скачиваю");
    Ok(Some(
        proxy_update::download(&available, current, target).await?,
    ))
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn hand_over(store: &Store, update: &Staged) -> Result<()> {
    let dir = store.dir().join("updates");
    let script = dir.join("apply-update.ps1");
    // With a byte order mark: Windows PowerShell reads the Russian text in
    // the script as ANSI without one.
    std::fs::write(&script, format!("\u{feff}{}", APPLY_SCRIPT.trim_start_matches('\u{feff}')))?;
    std::fs::write(attempted_path(store), update.version.to_string())?;

    let arguments = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\" -PackageRoot \"{}\" -Version {}",
        script.display(),
        update.root.display(),
        update.version
    );
    let register = format!(
        "$ErrorActionPreference = 'Stop'; \
         $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument {}; \
         $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; \
         $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries \
             -ExecutionTimeLimit (New-TimeSpan -Minutes 10); \
         Register-ScheduledTask -TaskName 'proxyapp-update' -Action $a -Principal $p -Settings $s -Force | Out-Null; \
         Start-ScheduledTask -TaskName 'proxyapp-update'",
        ps_quote(&arguments)
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &register])
        .output()
        .context("не запустить PowerShell")?;
    if !output.status.success() {
        bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
    }
    tracing::info!(version = %update.version, "установка обновления запущена");
    Ok(())
}
