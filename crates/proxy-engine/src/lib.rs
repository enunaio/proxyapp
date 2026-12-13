//! The network engine: configuring, verifying, launching and watching
//! sing-box, plus the probes that decide whether the proxy is really working.
//!
//! Nothing in this crate touches the firewall. The service decides when the
//! lockdown goes on and off; this crate only reports facts.

use std::time::Duration;

use proxy_core::{ProxyProfile, Secret};
use thiserror::Error;

pub mod config;
pub mod health;
pub mod integrity;
pub mod process;

pub use config::{EngineConfig, TUN_INTERFACE_NAME};
pub use integrity::Manifest;
pub use process::{EngineHandle, EnginePaths};

pub type Result<T> = std::result::Result<T, EngineError>;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("сетевое ядро не прошло проверку: {0}")]
    Integrity(String),

    #[error("{0}")]
    Missing(String),

    #[error("не удалось запустить сетевое ядро: {0}")]
    Spawn(String),

    #[error("конфигурация отвергнута ядром: {0}")]
    Config(String),

    #[error("прокси недоступен: {0}")]
    Probe(String),

    #[error("прокси не принял имя пользователя или пароль")]
    Auth,

    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
}

impl EngineError {
    /// Whether retrying could plausibly help.
    ///
    /// The distinction matters: a wrong password will not fix itself, so
    /// hammering the server for hours is pointless and may get the address
    /// blocked. A timeout, on the other hand, is exactly what the reconnect
    /// loop exists for.
    pub fn is_transient(&self) -> bool {
        match self {
            EngineError::Probe(_) | EngineError::Spawn(_) | EngineError::Io(_) => true,
            EngineError::Auth
            | EngineError::Config(_)
            | EngineError::Integrity(_)
            | EngineError::Missing(_) => false,
        }
    }
}

/// Ties the pieces together so that a caller cannot start the engine without
/// having verified it first.
pub struct Engine {
    paths: EnginePaths,
    manifest: Manifest,
}

impl Engine {
    pub fn new(paths: EnginePaths) -> Result<Self> {
        let manifest = Manifest::load(&paths.manifest())?;
        let engine = Self { paths, manifest };
        // A configuration file left over from a run that was killed still
        // holds the password in the clear. Sweep it before doing anything
        // else, so the window is "until the service next starts" rather
        // than "until somebody notices".
        engine.sweep_stale_config();
        Ok(engine)
    }

    /// Removes a configuration file left behind by a previous run.
    fn sweep_stale_config(&self) {
        for path in [self.paths.config(), self.paths.work_dir.join("check.json")] {
            match std::fs::remove_file(&path) {
                Ok(()) => tracing::warn!(
                    path = %path.display(),
                    "удалён файл конфигурации от прошлого запуска: в нём был пароль"
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(error = %e, "не удалось удалить старую конфигурацию"),
            }
        }
    }

    pub fn paths(&self) -> &EnginePaths {
        &self.paths
    }

    pub fn version(&self) -> Option<&str> {
        self.manifest.version_of("sing-box")
    }

    /// Verifies the binaries, writes the configuration and starts the engine.
    pub async fn start(&self, config: &EngineConfig) -> Result<EngineHandle> {
        self.manifest.verify(&self.paths.vendor_dir)?;

        let config_path = self.paths.config();
        config::write_config(&config_path, config)?;
        process::check_config(&self.paths, &config_path).await?;
        process::spawn(&self.paths, &config_path).await
    }

    /// Validates a configuration without starting anything.
    pub async fn check(&self, config: &EngineConfig) -> Result<()> {
        self.manifest.verify(&self.paths.vendor_dir)?;
        let path = self.paths.work_dir.join("check.json");
        config::write_config(&path, config)?;
        let result = process::check_config(&self.paths, &path).await;
        let _ = std::fs::remove_file(&path);
        result
    }

    pub async fn engine_version(&self) -> Result<String> {
        process::engine_version(&self.paths).await
    }
}

/// Convenience wrapper over [`health::probe`].
pub async fn probe_profile(
    profile: &ProxyProfile,
    password: Option<&Secret>,
    timeout: Duration,
) -> Result<Duration> {
    health::probe(profile, password, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_failure_is_not_worth_retrying() {
        assert!(!EngineError::Auth.is_transient());
        assert!(!EngineError::Config("x".into()).is_transient());
        assert!(!EngineError::Integrity("x".into()).is_transient());
    }

    #[test]
    fn a_timeout_is_worth_retrying() {
        assert!(EngineError::Probe("нет ответа".into()).is_transient());
    }

    /// Error text is shown to the user and written to the log, so it must
    /// never grow a password field by accident.
    #[test]
    fn error_text_has_no_placeholders_for_secrets() {
        let messages = [
            EngineError::Auth.to_string(),
            EngineError::Probe("нет ответа".into()).to_string(),
            EngineError::Config("плохое поле".into()).to_string(),
        ];
        for m in messages {
            assert!(!m.contains("password"));
            assert!(!m.contains("пароль:"));
        }
    }
}
