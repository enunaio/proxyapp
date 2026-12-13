//! Starting, watching and stopping the sing-box process.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::{Child, Command};

use crate::{EngineError, Result};

/// Where the engine and its companion files live.
#[derive(Clone, Debug)]
pub struct EnginePaths {
    /// Directory holding `sing-box.exe`, `wintun.dll` and `manifest.json`.
    pub vendor_dir: PathBuf,
    /// Writable directory for the generated configuration and the cache.
    pub work_dir: PathBuf,
}

impl EnginePaths {
    pub fn binary(&self) -> PathBuf {
        self.vendor_dir.join("sing-box.exe")
    }
    pub fn manifest(&self) -> PathBuf {
        self.vendor_dir.join("manifest.json")
    }
    pub fn config(&self) -> PathBuf {
        self.work_dir.join("engine.json")
    }
    pub fn cache(&self) -> PathBuf {
        self.work_dir.join("engine-cache.db")
    }
    pub fn log(&self) -> PathBuf {
        self.work_dir.join("engine.log")
    }
}

/// A running engine.
pub struct EngineHandle {
    child: Child,
    config_path: PathBuf,
    pid: u32,
}

impl EngineHandle {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Deletes the configuration file now that the engine has read it.
    ///
    /// The file holds the proxy password in the clear, because that is the
    /// only form sing-box accepts. Deleting it on a clean stop is not
    /// enough: a service that is killed — by Task Manager, by a crash, by
    /// the machine losing power — never gets to run its teardown, and the
    /// password sits on disk until someone notices. sing-box reads the
    /// configuration once at startup and never reopens it, so the file can
    /// go as soon as the tunnel is up.
    pub fn forget_config(&mut self) {
        match std::fs::remove_file(&self.config_path) {
            Ok(()) => tracing::debug!("файл конфигурации удалён, пароль больше не на диске"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(error = %e, "не удалось удалить файл конфигурации"),
        }
    }

    /// Whether the process is still running.
    ///
    /// Asks the OS instead of assuming: a crashed engine is exactly the case
    /// the kill switch exists for, and noticing it late means a longer
    /// outage, not a leak.
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Reads the exit code if the process has already finished.
    pub fn exit_code(&mut self) -> Option<i32> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            _ => None,
        }
    }

    /// Stops the engine and removes the configuration file, which holds the
    /// proxy password in the clear because sing-box accepts no other form.
    pub async fn stop(mut self) -> Result<()> {
        let _ = self.child.start_kill();

        // Wait briefly for the process to go away. The tunnel adapter belongs
        // to the process, so Windows tears it down with it; routes that point
        // at a vanished interface are dropped by the OS as well.
        let deadline = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
        if deadline.is_err() {
            tracing::warn!(pid = self.pid, "ядро не завершилось за 5 секунд");
        }

        if let Err(e) = std::fs::remove_file(&self.config_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(error = %e, "не удалось удалить файл конфигурации");
            }
        }
        Ok(())
    }
}

/// Starts sing-box against an already written configuration file.
///
/// The caller is expected to have verified the binary first; this function
/// does not do it, so that the check cannot be accidentally skipped by
/// calling a different entry point. [`crate::Engine`] wires the two together.
pub async fn spawn(paths: &EnginePaths, config_path: &Path) -> Result<EngineHandle> {
    let binary = paths.binary();
    if !binary.exists() {
        return Err(EngineError::Missing(format!(
            "нет файла {}; выполните scripts\\fetch-vendor.ps1",
            binary.display()
        )));
    }

    std::fs::create_dir_all(&paths.work_dir).map_err(EngineError::Io)?;

    let mut command = Command::new(&binary);
    command
        .arg("run")
        .arg("-c")
        .arg(config_path)
        // sing-box resolves relative paths and looks for wintun.dll against
        // its working directory.
        .current_dir(&paths.vendor_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        // Keeps a console window from flashing up when the service, or the
        // UI during a connection test, starts the engine.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = command.spawn().map_err(|e| {
        EngineError::Spawn(format!("не удалось запустить {}: {e}", binary.display()))
    })?;

    let pid = child.id().unwrap_or(0);

    // Drain stderr into the log. Without this the pipe fills up and the
    // engine blocks on its own diagnostics.
    if let Some(stderr) = child.stderr.take() {
        let log_path = paths.log();
        tokio::spawn(async move { drain_stderr(stderr, log_path).await });
    }

    tracing::info!(pid, "сетевое ядро запущено");

    Ok(EngineHandle {
        child,
        config_path: config_path.to_path_buf(),
        pid,
    })
}

async fn drain_stderr(stderr: tokio::process::ChildStderr, log_path: PathBuf) {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let mut lines = BufReader::new(stderr).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        tracing::warn!(target: "singbox", "{line}");
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            use std::io::Write;
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Checks that a configuration is acceptable without starting a tunnel.
///
/// Used by the "test connection" button and by the test suite, so that a
/// configuration mistake surfaces as a message rather than as a tunnel that
/// comes up and immediately dies.
pub async fn check_config(paths: &EnginePaths, config_path: &Path) -> Result<()> {
    let output = Command::new(paths.binary())
        .arg("check")
        .arg("-c")
        .arg(config_path)
        .current_dir(&paths.vendor_dir)
        .output()
        .await
        .map_err(|e| EngineError::Spawn(format!("не удалось проверить конфигурацию: {e}")))?;

    if output.status.success() {
        return Ok(());
    }
    let message = String::from_utf8_lossy(&output.stderr);
    Err(EngineError::Config(message.trim().to_string()))
}

/// Version string the engine reports about itself.
pub async fn engine_version(paths: &EnginePaths) -> Result<String> {
    let output = Command::new(paths.binary())
        .arg("version")
        .current_dir(&paths.vendor_dir)
        .output()
        .await
        .map_err(|e| EngineError::Spawn(format!("не удалось получить версию: {e}")))?;
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string())
}
