//! What the interface and the service say to each other.
//!
//! The vocabulary is deliberately small and closed. Every request names an
//! operation the service already knows how to do; none of them carries a
//! command line, a file path or anything else the service would have to
//! interpret. A compromised interface process can therefore ask for a
//! connection to a saved profile, but it cannot ask the service to run
//! something.

use proxy_core::{ConnectionState, ProxyProfile, Settings};
use proxy_core::diagnostics::{DiagnosticsReport, TrafficStats};
use serde::{Deserialize, Serialize};

/// Bumped when the shape below changes incompatibly. The service refuses a
/// client that speaks a different number, which is what stops a stale
/// interface left over from an update from misreading the answers.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest line either side will accept. Generous for the payloads here, and
/// small enough that a confused or hostile peer cannot exhaust memory.
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Protocol handshake. Must be the first message on a connection.
    Hello { version: u32 },

    Status,
    Connect { profile_id: String },
    Disconnect,

    ListProfiles,
    /// `password` is only sent when it is being set or changed; `None` leaves
    /// whatever is already in the credential store alone.
    SaveProfile {
        profile: ProxyProfile,
        password: Option<String>,
    },
    /// Creates a profile from a pasted connection string. The parsing
    /// happens in the service, so the interface never has to understand the
    /// format, and the password goes straight into the credential store.
    AddProfileFromUrl { name: String, url: String },
    DeleteProfile { id: String },
    /// Tries the proxy without touching the tunnel or the firewall.
    TestProfile { id: String },

    GetSettings,
    SaveSettings { settings: Settings },

    Diagnostics,
    /// Tail of the service log, for the diagnostics page.
    Logs { lines: u32 },

    /// Takes the lockdown off on purpose. Separate from `Disconnect` because
    /// in strict mode disconnecting keeps the block, and lifting it is a
    /// decision the person has to make explicitly.
    ReleaseLockdown,
}

/// Adjacent tagging, not internal tagging.
///
/// With `tag` alone, serde cannot serialise a variant whose payload is a
/// sequence — `Profiles` and `Logs` both are — and fails at run time rather
/// than at compile time. The `content` field gives the payload somewhere to
/// live, so every shape works.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result", content = "data", rename_all = "snake_case")]
pub enum Response {
    Hello {
        version: u32,
        service_version: String,
        engine_version: Option<String>,
    },
    Status(Box<StatusSnapshot>),
    Profiles(Vec<ProxyProfile>),
    Settings(Settings),
    Diagnostics(Box<DiagnosticsReport>),
    Logs(Vec<String>),
    /// Round-trip latency to the proxy, in milliseconds.
    TestResult { latency_ms: u64 },
    Done,
    Error { message: String },
}

impl Response {
    pub fn error(message: impl Into<String>) -> Self {
        Response::Error {
            message: message.into(),
        }
    }
}

/// Everything the dashboard needs, in one answer.
///
/// Sent whole rather than as a set of fields the interface would have to ask
/// for separately: a dashboard that shows "connected" next to a stale IP
/// address from two seconds ago is worse than one that shows nothing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub state: ConnectionStateDto,
    pub active_profile: Option<ProxyProfile>,
    /// Address the world sees, as last measured. `None` until it is known.
    pub public_ip: Option<String>,
    /// The proxy server's address as the service resolved it, while a
    /// connection is wanted. What `public_ip` is compared against: the
    /// profile's host may be a name, and a name never equals an address.
    pub server_ip: Option<String>,
    /// A verified newer version waiting for the tunnel to be off.
    #[serde(default)]
    pub update_available: Option<String>,
    pub lockdown_active: bool,
    pub lockdown_filter_count: u32,
    pub strict_kill_switch: bool,
    pub dns_protected: bool,
    pub ipv6_blocked: bool,
    pub tunnel_up: bool,
    pub stats: TrafficStats,
    /// Why the last attempt failed, if it did. Never contains a password.
    pub last_error: Option<String>,
    pub reconnect_attempt: u32,
}

/// Serialisation-friendly mirror of [`ConnectionState`].
///
/// The interface needs a plain tag it can switch on, and a human-readable
/// line it can show without knowing the state machine.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectionStateDto {
    pub kind: String,
    pub label: String,
    pub attempt: u32,
}

impl Default for ConnectionStateDto {
    fn default() -> Self {
        ConnectionStateDto::from(&ConnectionState::Disconnected)
    }
}

impl From<&ConnectionState> for ConnectionStateDto {
    fn from(state: &ConnectionState) -> Self {
        let (kind, label, attempt) = match state {
            ConnectionState::Disconnected => ("disconnected", "Отключено".to_string(), 0),
            ConnectionState::Connecting => ("connecting", "Подключение…".to_string(), 0),
            ConnectionState::Connected => ("connected", "Подключено".to_string(), 0),
            ConnectionState::Reconnecting { attempt } => (
                "reconnecting",
                format!("Переподключение, попытка {attempt}"),
                *attempt,
            ),
            ConnectionState::Disconnecting => ("disconnecting", "Отключение…".to_string(), 0),
            ConnectionState::Failed { reason } => {
                ("failed", format!("Ошибка: {reason}"), 0)
            }
        };
        ConnectionStateDto {
            kind: kind.to_string(),
            label,
            attempt,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        let cases = vec![
            Request::Hello { version: 1 },
            Request::Status,
            Request::Connect {
                profile_id: "p1".into(),
            },
            Request::Disconnect,
            Request::DeleteProfile { id: "p1".into() },
            Request::Logs { lines: 100 },
            Request::ReleaseLockdown,
        ];
        for request in cases {
            let text = serde_json::to_string(&request).unwrap();
            let back: Request = serde_json::from_str(&text).unwrap();
            assert_eq!(
                serde_json::to_string(&back).unwrap(),
                text,
                "запрос не пережил сериализацию: {text}"
            );
        }
    }

    /// Every response shape must survive serialisation. Written after a
    /// variant holding a list turned out to fail only at run time, and only
    /// once a client asked for it.
    #[test]
    fn every_response_variant_round_trips() {
        let profile = ProxyProfile {
            id: "p1".into(),
            name: "VPS".into(),
            kind: proxy_core::ProxyKind::Socks5,
            host: "203.0.113.10".into(),
            port: 1080,
            username: None,
            has_password: false,
        };
        let responses = vec![
            Response::Hello {
                version: PROTOCOL_VERSION,
                service_version: "0.1.0".into(),
                engine_version: Some("1.14.8".into()),
            },
            Response::Status(Box::default()),
            Response::Profiles(vec![profile]),
            Response::Profiles(vec![]),
            Response::Settings(Settings::default()),
            Response::Diagnostics(Box::default()),
            Response::Logs(vec!["строка".into(), "ещё".into()]),
            Response::Logs(vec![]),
            Response::TestResult { latency_ms: 235 },
            Response::Done,
            Response::error("что-то пошло не так"),
        ];

        for response in responses {
            let text = serde_json::to_string(&response)
                .unwrap_or_else(|e| panic!("не сериализуется {response:?}: {e}"));
            let back: Response = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("не читается обратно {text}: {e}"));
            assert_eq!(
                serde_json::to_string(&back).unwrap(),
                text,
                "ответ изменился после обхода"
            );
        }
    }

    #[test]
    fn unknown_operation_is_rejected_not_guessed() {
        let bad = r#"{"op":"format_disk"}"#;
        assert!(serde_json::from_str::<Request>(bad).is_err());
    }

    /// The interface is not trusted to send a well-formed anything.
    #[test]
    fn malformed_input_does_not_panic() {
        for bad in ["", "{", "null", "[]", r#"{"op":42}"#, "\u{0}"] {
            let _ = serde_json::from_str::<Request>(bad);
        }
    }

    #[test]
    fn state_labels_are_human_readable() {
        let dto = ConnectionStateDto::from(&ConnectionState::Reconnecting { attempt: 3 });
        assert_eq!(dto.kind, "reconnecting");
        assert!(dto.label.contains('3'));
        assert_eq!(dto.attempt, 3);
    }

    #[test]
    fn failure_reason_reaches_the_interface() {
        let dto = ConnectionStateDto::from(&ConnectionState::Failed {
            reason: "сервер не отвечает".into(),
        });
        assert_eq!(dto.kind, "failed");
        assert!(dto.label.contains("сервер не отвечает"));
    }

    /// A saved profile travels over the wire; a password must not ride along
    /// inside it.
    #[test]
    fn profile_carries_no_password_field() {
        let profile = ProxyProfile {
            id: "p1".into(),
            name: "VPS".into(),
            kind: proxy_core::ProxyKind::Socks5,
            host: "203.0.113.10".into(),
            port: 1080,
            username: Some("alice".into()),
            has_password: true,
        };
        let text = serde_json::to_string(&profile).unwrap();
        assert!(text.contains("has_password"));
        assert!(!text.contains("\"password\""));
    }
}
