use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Mode {
    /// Block IPv6 outright. The honest default: a SOCKS5 proxy reached over
    /// IPv4 cannot carry IPv6, so anything that escapes over IPv6 is a leak.
    Block,
    /// Hand IPv6 to the tunnel and let the engine translate it. Only sound
    /// when the proxy itself can serve IPv6 destinations.
    Tunnel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    Dark,
    Light,
    System,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Kept for compatibility with saved files; nothing reads it.
    ///
    /// Autostart turned out to be two different questions with two different
    /// answers. The service starts with Windows because protection has to
    /// exist before anyone logs in, and that is decided by the service
    /// manager, not by a setting. Whether the *window* opens with the
    /// session belongs to the person who logged in, so it lives in their own
    /// registry hive and the interface manages it directly.
    pub launch_at_startup: bool,
    pub auto_connect: bool,
    /// Keeps the OS-level block in place even while disconnected, reboots
    /// included.
    ///
    /// Off by default, by the owner's decision: its behaviour across a reboot
    /// has not been tested, and someone who has just installed the program
    /// should not find the internet gone after pressing «Отключиться». The
    /// block while a connection is wanted does not depend on this setting.
    pub strict_kill_switch: bool,
    pub auto_reconnect: bool,
    pub health_interval_secs: u32,
    /// 0 means keep retrying forever. The lockdown holds throughout either way.
    pub max_reconnect_attempts: u32,
    pub dns_protection: bool,
    pub ipv6_mode: Ipv6Mode,
    /// Let the machine keep talking to printers, NAS and other local hosts.
    pub allow_lan: bool,
    pub notifications: bool,
    /// Fetch new releases and install them while nothing is connected.
    pub auto_update: bool,
    pub theme: Theme,
    pub active_profile: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            launch_at_startup: true,
            auto_connect: true,
            strict_kill_switch: false,
            auto_reconnect: true,
            health_interval_secs: 10,
            max_reconnect_attempts: 0,
            dns_protection: true,
            ipv6_mode: Ipv6Mode::Block,
            allow_lan: true,
            notifications: true,
            auto_update: true,
            theme: Theme::Dark,
            active_profile: None,
        }
    }
}

impl Settings {
    pub const HEALTH_INTERVAL_MIN: u32 = 3;
    pub const HEALTH_INTERVAL_MAX: u32 = 300;

    pub fn validate(&self) -> Result<()> {
        if !(Self::HEALTH_INTERVAL_MIN..=Self::HEALTH_INTERVAL_MAX).contains(&self.health_interval_secs)
        {
            return Err(CoreError::InvalidField {
                field: "health_interval_secs",
                reason: format!(
                    "интервал проверки должен быть от {} до {} секунд",
                    Self::HEALTH_INTERVAL_MIN,
                    Self::HEALTH_INTERVAL_MAX
                ),
            });
        }
        if self.max_reconnect_attempts > 1000 {
            return Err(CoreError::InvalidField {
                field: "max_reconnect_attempts",
                reason: "не больше 1000 попыток".into(),
            });
        }
        Ok(())
    }

    /// Delay before retry number `attempt`, counting from 1.
    ///
    /// Exponential with a ceiling, so a server that is down overnight is
    /// polled every half minute instead of thousands of times a second.
    pub fn backoff_for(&self, attempt: u32) -> std::time::Duration {
        const BASE_MS: u64 = 1_000;
        const CEILING_MS: u64 = 30_000;
        let shift = attempt.saturating_sub(1).min(16);
        let ms = BASE_MS.saturating_mul(1u64 << shift).min(CEILING_MS);
        std::time::Duration::from_millis(ms)
    }

    pub fn retries_exhausted(&self, attempt: u32) -> bool {
        self.max_reconnect_attempts != 0 && attempt >= self.max_reconnect_attempts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_mode_is_off_by_default() {
        let s = Settings::default();
        assert!(!s.strict_kill_switch);
        assert_eq!(s.ipv6_mode, Ipv6Mode::Block);
        assert!(s.dns_protection);
        s.validate().unwrap();
    }

    #[test]
    fn backoff_grows_and_stops_growing() {
        let s = Settings::default();
        assert_eq!(s.backoff_for(1).as_millis(), 1_000);
        assert_eq!(s.backoff_for(2).as_millis(), 2_000);
        assert_eq!(s.backoff_for(3).as_millis(), 4_000);
        assert_eq!(s.backoff_for(6).as_millis(), 30_000);
        assert_eq!(s.backoff_for(9_999).as_millis(), 30_000);
    }

    #[test]
    fn unlimited_retries_never_exhaust() {
        let s = Settings::default();
        assert!(!s.retries_exhausted(1_000_000));
    }

    #[test]
    fn limited_retries_exhaust() {
        let s = Settings {
            max_reconnect_attempts: 3,
            ..Settings::default()
        };
        assert!(!s.retries_exhausted(2));
        assert!(s.retries_exhausted(3));
    }

    #[test]
    fn rejects_silly_health_interval() {
        let s = Settings {
            health_interval_secs: 1,
            ..Settings::default()
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn unknown_fields_fall_back_to_defaults() {
        // An older state file must not stop the service from starting.
        let s: Settings = serde_json::from_str(r#"{"auto_connect": false}"#).unwrap();
        assert!(!s.auto_connect);
        assert!(!s.strict_kill_switch);
    }
}
