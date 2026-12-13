//! Profiles, settings and the one flag that has to survive a power cut.
//!
//! Everything lives under `C:\ProgramData\proxyapp`, which the installer
//! locks down to SYSTEM and administrators. Passwords are not in these files
//! at all: they go to the credential store, keyed by profile id.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use proxy_core::{ProxyProfile, Secret, Settings};
use proxy_platform::secrets::SecretStore;
use serde::{Deserialize, Serialize};

/// Written on every state change, read once at startup.
///
/// The purpose is narrow: after a crash or a power cut, the service has to
/// know whether it is supposed to be holding the lockdown. Everything else
/// here is convenience.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    /// True while a lockdown is meant to be in place. Checked before the
    /// firewall is even consulted, so that a service that cannot start for
    /// some other reason still knows what it owes the user.
    pub lockdown_wanted: bool,
    /// Profile that was active when the service last stopped.
    pub active_profile: Option<String>,
    /// Whether the user had asked to be connected. Drives auto-connect.
    pub connect_wanted: bool,
    /// Last address each profile's host resolved to, keyed by profile id.
    ///
    /// This exists because of an order-of-operations trap. In strict mode the
    /// lockdown is in place before the service tries to connect, and the
    /// lockdown blocks DNS. A profile written as a name would therefore be
    /// unresolvable exactly when it needs resolving, and the machine could
    /// never reconnect after a restart. Remembering the previous answer
    /// breaks the circle: it is used only when a fresh lookup fails, and it
    /// is refreshed on every success.
    #[serde(default)]
    pub resolved_hosts: BTreeMap<String, String>,
}

pub struct Store {
    dir: PathBuf,
    secrets: SecretStore,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("не создать каталог {}", dir.display()))?;
        let secrets = SecretStore::open(&dir.join("secrets"))
            .context("не открыть хранилище паролей")?;
        Ok(Self {
            dir: dir.to_path_buf(),
            secrets,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn profiles_path(&self) -> PathBuf {
        self.dir.join("profiles.json")
    }
    fn settings_path(&self) -> PathBuf {
        self.dir.join("settings.json")
    }
    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    // ── Profiles ────────────────────────────────────────────────────────────

    pub fn profiles(&self) -> Vec<ProxyProfile> {
        read_json(&self.profiles_path()).unwrap_or_default()
    }

    pub fn profile(&self, id: &str) -> Option<ProxyProfile> {
        self.profiles().into_iter().find(|p| p.id == id)
    }

    /// Adds or replaces a profile. A `None` password leaves the stored one
    /// untouched, so editing a port does not silently wipe the credentials.
    pub fn save_profile(&self, mut profile: ProxyProfile, password: Option<Secret>) -> Result<ProxyProfile> {
        profile.validate()?;

        if profile.id.trim().is_empty() {
            profile.id = new_id();
        }

        if let Some(secret) = password {
            if secret.is_empty() {
                self.secrets.remove(&profile.id)?;
            } else {
                self.secrets.put(&profile.id, &secret)?;
            }
        }
        profile.has_password = self.secrets.contains(&profile.id)?;

        let mut all = self.profiles();
        match all.iter_mut().find(|p| p.id == profile.id) {
            Some(existing) => *existing = profile.clone(),
            None => all.push(profile.clone()),
        }
        write_json(&self.profiles_path(), &all)?;
        Ok(profile)
    }

    pub fn delete_profile(&self, id: &str) -> Result<()> {
        let mut all = self.profiles();
        all.retain(|p| p.id != id);
        write_json(&self.profiles_path(), &all)?;
        // Remove the password too: leaving it behind would keep a secret for
        // a server the user believes they have deleted.
        self.secrets.remove(id)?;
        Ok(())
    }

    pub fn password(&self, id: &str) -> Result<Option<Secret>> {
        Ok(self.secrets.get(id)?)
    }

    // ── Settings ────────────────────────────────────────────────────────────

    pub fn settings(&self) -> Settings {
        read_json(&self.settings_path()).unwrap_or_default()
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        settings.validate()?;
        write_json(&self.settings_path(), settings)
    }

    // ── State ───────────────────────────────────────────────────────────────

    pub fn state(&self) -> PersistedState {
        read_json(&self.state_path()).unwrap_or_default()
    }

    pub fn save_state(&self, state: &PersistedState) -> Result<()> {
        write_json(&self.state_path(), state)
    }
}

/// Reads a JSON file, treating anything unreadable as "not there".
///
/// A corrupted settings file must not stop the service from starting: it
/// would leave the machine either unprotected or unreachable, and neither is
/// an acceptable answer to a stray byte on disk.
fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let raw = std::fs::read_to_string(path).ok()?;
    // Notepad and PowerShell both write UTF-8 with a byte order mark, and a
    // JSON parser rejects it. Without this, editing settings.json by hand
    // silently reverts every setting to its default — which, for the kill
    // switch, is a change the person did not ask for and would not notice.
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    match serde_json::from_str(raw) {
        Ok(value) => Some(value),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "файл повреждён, беру значения по умолчанию");
            None
        }
    }
}

/// Writes through a temporary file so that an interrupted write cannot leave
/// a half-written file behind.
fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, json)
        .with_context(|| format!("не записать {}", temp.display()))?;
    std::fs::rename(&temp, path)
        .with_context(|| format!("не переименовать во {}", path.display()))?;
    Ok(())
}

/// Identifier for a new profile: the current time in nanoseconds, in hex.
///
/// Enough for a list a person types by hand, and it keeps a UUID dependency
/// out of the tree.
fn new_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_core::ProxyKind;

    fn temp_store(tag: &str) -> (Store, PathBuf) {
        let dir = std::env::temp_dir().join(format!("proxyapp-store-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        (store, dir)
    }

    fn profile() -> ProxyProfile {
        ProxyProfile {
            id: String::new(),
            name: "VPS".into(),
            kind: ProxyKind::Socks5,
            host: "203.0.113.10".into(),
            port: 1080,
            username: Some("alice".into()),
            has_password: false,
        }
    }

    #[test]
    fn saving_assigns_an_id() {
        let (store, dir) = temp_store("id");
        let saved = store.save_profile(profile(), Some(Secret::new("pw"))).unwrap();
        assert!(!saved.id.is_empty());
        assert!(saved.has_password);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn editing_without_a_password_keeps_the_old_one() {
        let (store, dir) = temp_store("keep");
        let mut saved = store.save_profile(profile(), Some(Secret::new("тайна"))).unwrap();
        saved.port = 24901;
        let edited = store.save_profile(saved, None).unwrap();
        assert!(edited.has_password);
        assert_eq!(store.password(&edited.id).unwrap().unwrap().expose(), "тайна");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_empty_password_clears_it() {
        let (store, dir) = temp_store("clear");
        let saved = store.save_profile(profile(), Some(Secret::new("pw"))).unwrap();
        let cleared = store.save_profile(saved, Some(Secret::new(""))).unwrap();
        assert!(!cleared.has_password);
        assert!(store.password(&cleared.id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Deleting a profile must take its password with it.
    #[test]
    fn deleting_removes_the_password_too() {
        let (store, dir) = temp_store("delete");
        let saved = store.save_profile(profile(), Some(Secret::new("pw"))).unwrap();
        store.delete_profile(&saved.id).unwrap();
        assert!(store.profile(&saved.id).is_none());
        assert!(store.password(&saved.id).unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_profile_is_refused() {
        let (store, dir) = temp_store("invalid");
        let mut bad = profile();
        bad.port = 0;
        assert!(store.save_profile(bad, None).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_survive_a_round_trip() {
        let (store, dir) = temp_store("settings");
        let s = Settings {
            health_interval_secs: 20,
            auto_connect: false,
            ..Settings::default()
        };
        store.save_settings(&s).unwrap();
        let back = store.settings();
        assert_eq!(back.health_interval_secs, 20);
        assert!(!back.auto_connect);
        assert!(!back.strict_kill_switch);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The flag the kill switch depends on after a crash.
    #[test]
    fn lockdown_intent_survives_restart() {
        let dir = std::env::temp_dir().join("proxyapp-store-intent");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let store = Store::open(&dir).unwrap();
            store
                .save_state(&PersistedState {
                    lockdown_wanted: true,
                    active_profile: Some("p1".into()),
                    connect_wanted: true,
                    ..PersistedState::default()
                })
                .unwrap();
        }
        let reopened = Store::open(&dir).unwrap();
        let state = reopened.state();
        assert!(state.lockdown_wanted);
        assert_eq!(state.active_profile.as_deref(), Some("p1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Remembered addresses must survive an ordinary status write, or the
    /// fallback that makes strict mode usable with a hostname would be
    /// erased on the next state change.
    #[test]
    fn remembered_addresses_survive_a_state_write() {
        let dir = std::env::temp_dir().join("proxyapp-store-hosts");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();

        let mut state = PersistedState::default();
        state
            .resolved_hosts
            .insert("p1".into(), "203.0.113.10".into());
        store.save_state(&state).unwrap();

        let reopened = Store::open(&dir).unwrap();
        assert_eq!(
            reopened.state().resolved_hosts.get("p1").map(String::as_str),
            Some("203.0.113.10")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An older state file has no such field; it must still load.
    #[test]
    fn older_state_file_without_remembered_hosts_loads() {
        let dir = std::env::temp_dir().join("proxyapp-store-oldstate");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            r#"{"lockdown_wanted": true, "connect_wanted": false}"#,
        )
        .unwrap();
        let state = store.state();
        assert!(state.lockdown_wanted);
        assert!(state.resolved_hosts.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file saved by Notepad or PowerShell starts with a byte order mark.
    /// Treating that as damage would quietly reset every setting — including
    /// turning the kill switch back on behind the user's back, or off.
    #[test]
    fn a_byte_order_mark_does_not_reset_settings() {
        let (store, dir) = temp_store("bom");
        let json = r#"{"strict_kill_switch": true, "health_interval_secs": 42}"#;
        std::fs::write(dir.join("settings.json"), format!("\u{feff}{json}")).unwrap();
        let settings = store.settings();
        assert!(settings.strict_kill_switch, "BOM сбросил настройки");
        assert_eq!(settings.health_interval_secs, 42);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A damaged file must not stop the service: unprotected or unreachable
    /// are both worse answers than "defaults".
    #[test]
    fn a_corrupt_file_falls_back_to_defaults() {
        let (store, dir) = temp_store("corrupt");
        std::fs::write(dir.join("settings.json"), "{не json").unwrap();
        std::fs::write(dir.join("profiles.json"), "мусор").unwrap();
        assert_eq!(store.settings(), Settings::default());
        assert!(store.profiles().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn profiles_file_never_contains_the_password() {
        let (store, dir) = temp_store("nopw");
        store
            .save_profile(profile(), Some(Secret::new("OchenSekretniy")))
            .unwrap();
        let raw = std::fs::read_to_string(dir.join("profiles.json")).unwrap();
        assert!(!raw.contains("OchenSekretniy"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
