use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// A password or any other value that must never reach a log line, an error
/// message or the UI. `Debug` and `Display` print a fixed placeholder, so a
/// stray `{:?}` cannot leak it. Reading the real value takes an explicit
/// `expose()` call, which is easy to grep for during review.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    Socks5,
    Http,
}

impl ProxyKind {
    pub fn scheme(self) -> &'static str {
        match self {
            ProxyKind::Socks5 => "socks5",
            ProxyKind::Http => "http",
        }
    }
}

impl fmt::Display for ProxyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.scheme())
    }
}

/// One saved proxy server.
///
/// The password is deliberately not part of this struct: it lives in the OS
/// credential store under `id`, so that the profile list can be serialised to
/// disk, sent over IPC and shown in the UI without any special care.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfile {
    pub id: String,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// True when a password is stored for this profile in the credential store.
    #[serde(default)]
    pub has_password: bool,
}

impl ProxyProfile {
    pub fn endpoint(&self) -> String {
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]:{}", self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }

    /// True when the host is already a literal IP address, meaning the
    /// bootstrap firewall rule can be pinned to it without a DNS lookup.
    pub fn host_ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(CoreError::InvalidField {
                field: "name",
                reason: "название не может быть пустым".into(),
            });
        }
        if self.name.chars().count() > 64 {
            return Err(CoreError::InvalidField {
                field: "name",
                reason: "название длиннее 64 символов".into(),
            });
        }
        validate_host(&self.host)?;
        if self.port == 0 {
            return Err(CoreError::InvalidField {
                field: "port",
                reason: "порт должен быть от 1 до 65535".into(),
            });
        }
        if let Some(user) = &self.username {
            if user.len() > 255 {
                return Err(CoreError::InvalidField {
                    field: "username",
                    reason: "имя пользователя длиннее 255 символов".into(),
                });
            }
            // SOCKS5 username/password auth (RFC 1929) is byte oriented and
            // the length field is a single octet; control characters would
            // also let a crafted value break out of the generated JSON config.
            if user.chars().any(|c| c.is_control()) {
                return Err(CoreError::InvalidField {
                    field: "username",
                    reason: "имя пользователя содержит управляющие символы".into(),
                });
            }
        }
        Ok(())
    }
}

/// Parsed result of the connection string the user pastes into the UI.
#[derive(Clone, Debug)]
pub struct ParsedProxyUrl {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<Secret>,
}

/// Parses `socks5://user:pass@host:port` and the HTTP variants.
///
/// Written by hand rather than with a URL crate because the accepted shape is
/// tiny and because a general parser would happily accept paths, queries and
/// fragments that have no meaning here and would silently be dropped.
pub fn parse_proxy_url(input: &str) -> Result<ParsedProxyUrl> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(CoreError::InvalidProxyUrl("строка пустая".into()));
    }

    // The scheme is optional. People paste what their provider gave them,
    // and that is as often `user:pass@host:port` as it is a full URL. SOCKS5
    // is the assumption when it is missing: it is what this program is for,
    // and an HTTP proxy that gets probed as SOCKS5 fails immediately and
    // visibly rather than silently doing the wrong thing.
    let (kind, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => {
            let kind = match scheme.to_ascii_lowercase().as_str() {
                "socks5" | "socks5h" | "socks" => ProxyKind::Socks5,
                "http" | "https" => ProxyKind::Http,
                other => {
                    return Err(CoreError::InvalidProxyUrl(format!(
                        "схема «{other}» не поддерживается, нужны socks5 или http"
                    )))
                }
            };
            (kind, rest)
        }
        None => (ProxyKind::Socks5, raw),
    };

    if rest.contains('/') {
        return Err(CoreError::InvalidProxyUrl(
            "после адреса и порта не должно быть пути".into(),
        ));
    }

    // Split on the last '@' so that a password containing '@' still works.
    let (credentials, authority) = match rest.rsplit_once('@') {
        Some((creds, auth)) => (Some(creds), auth),
        None => (None, rest),
    };

    let (username, password) = match credentials {
        None => (None, None),
        Some(creds) => {
            let (user, pass) = match creds.split_once(':') {
                Some((u, p)) => (u, Some(p)),
                None => (creds, None),
            };
            if user.is_empty() {
                return Err(CoreError::InvalidProxyUrl("имя пользователя пустое".into()));
            }
            (
                Some(percent_decode(user)?),
                match pass {
                    Some(p) if !p.is_empty() => Some(Secret::new(percent_decode(p)?)),
                    _ => None,
                },
            )
        }
    };

    let (host, port) = split_authority(authority)?;

    let parsed = ParsedProxyUrl {
        kind,
        host,
        port,
        username,
        password,
    };
    validate_host(&parsed.host)?;
    Ok(parsed)
}

fn split_authority(authority: &str) -> Result<(String, u16)> {
    if authority.is_empty() {
        return Err(CoreError::InvalidProxyUrl("не указан адрес сервера".into()));
    }

    // Bracketed IPv6 literal: [2001:db8::1]:1080
    if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| CoreError::InvalidProxyUrl("не закрыта скобка в адресе IPv6".into()))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| CoreError::InvalidProxyUrl("после адреса IPv6 нужен порт".into()))?;
        return Ok((host.to_string(), parse_port(port)?));
    }

    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| CoreError::InvalidProxyUrl("не указан порт, ожидается адрес:порт".into()))?;
    if host.is_empty() {
        return Err(CoreError::InvalidProxyUrl("не указан адрес сервера".into()));
    }
    Ok((host.to_string(), parse_port(port)?))
}

fn parse_port(value: &str) -> Result<u16> {
    let port: u32 = value
        .parse()
        .map_err(|_| CoreError::InvalidProxyUrl(format!("порт «{value}» не число")))?;
    if port == 0 || port > 65535 {
        return Err(CoreError::InvalidProxyUrl(
            "порт должен быть от 1 до 65535".into(),
        ));
    }
    Ok(port as u16)
}

fn percent_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CoreError::InvalidProxyUrl(
                    "незавершённая последовательность %XX".into(),
                ));
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| CoreError::InvalidProxyUrl("неверная последовательность %XX".into()))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| CoreError::InvalidProxyUrl("неверная последовательность %XX".into()))?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| CoreError::InvalidProxyUrl("данные не в кодировке UTF-8".into()))
}

/// Accepts an IPv4/IPv6 literal or a DNS name. Rejects anything that could
/// end up as an injected token in the generated sing-box configuration.
pub fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() {
        return Err(CoreError::InvalidField {
            field: "host",
            reason: "адрес не может быть пустым".into(),
        });
    }
    if host.len() > 253 {
        return Err(CoreError::InvalidField {
            field: "host",
            reason: "адрес длиннее 253 символов".into(),
        });
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let valid = host
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    if !valid {
        return Err(CoreError::InvalidField {
            field: "host",
            reason: "не похоже ни на IP-адрес, ни на доменное имя".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_socks5_url() {
        let p = parse_proxy_url("socks5://alice:s3cret@203.0.113.10:24901").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!(p.host, "203.0.113.10");
        assert_eq!(p.port, 24901);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.password.unwrap().expose(), "s3cret");
    }

    #[test]
    fn parses_without_credentials() {
        let p = parse_proxy_url("socks5://vpn.example.com:1080").unwrap();
        assert_eq!(p.host, "vpn.example.com");
        assert!(p.username.is_none());
        assert!(p.password.is_none());
    }

    #[test]
    fn password_may_contain_at_sign() {
        let p = parse_proxy_url("socks5://bob:p@ss@198.51.100.4:1080").unwrap();
        assert_eq!(p.username.as_deref(), Some("bob"));
        assert_eq!(p.password.unwrap().expose(), "p@ss");
        assert_eq!(p.host, "198.51.100.4");
    }

    #[test]
    fn percent_escapes_are_decoded() {
        let p = parse_proxy_url("socks5://u%40x:a%3Ab@10.0.0.1:1080").unwrap();
        assert_eq!(p.username.as_deref(), Some("u@x"));
        assert_eq!(p.password.unwrap().expose(), "a:b");
    }

    #[test]
    fn parses_bracketed_ipv6() {
        let p = parse_proxy_url("socks5://[2001:db8::1]:1080").unwrap();
        assert_eq!(p.host, "2001:db8::1");
        assert_eq!(p.port, 1080);
    }

    /// People paste what their provider sent them, and that is usually not
    /// a full URL.
    #[test]
    fn scheme_may_be_omitted() {
        let p = parse_proxy_url("alice:s3cret@203.0.113.10:24901").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!(p.host, "203.0.113.10");
        assert_eq!(p.port, 24901);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.password.unwrap().expose(), "s3cret");
    }

    #[test]
    fn bare_address_and_port_is_accepted() {
        let p = parse_proxy_url("203.0.113.10:1080").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert!(p.username.is_none());
    }

    #[test]
    fn an_explicit_scheme_still_wins() {
        assert_eq!(
            parse_proxy_url("http://203.0.113.10:8080").unwrap().kind,
            ProxyKind::Http
        );
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "",
            "ftp://203.0.113.10:1080",
            "socks5://203.0.113.10",
            "socks5://203.0.113.10:0",
            "socks5://203.0.113.10:99999",
            "socks5://203.0.113.10:1080/path",
            "socks5://:pass@203.0.113.10:1080",
            // No port: there is no sensible default for a private proxy.
            "203.0.113.10",
            "vpn.example.com",
        ] {
            assert!(parse_proxy_url(bad).is_err(), "должно быть отвергнуто: {bad}");
        }
    }

    #[test]
    fn secret_never_prints_itself() {
        let s = Secret::new("hunter2");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert!(!format!("{s:?} {s}").contains("hunter2"));
    }

    #[test]
    fn profile_validation() {
        let mut p = ProxyProfile {
            id: "1".into(),
            name: "VPS".into(),
            kind: ProxyKind::Socks5,
            host: "203.0.113.10".into(),
            port: 24901,
            username: Some("alice".into()),
            has_password: true,
        };
        assert!(p.validate().is_ok());
        assert_eq!(p.endpoint(), "203.0.113.10:24901");

        p.name = "  ".into();
        assert!(p.validate().is_err());
    }

    #[test]
    fn ipv6_endpoint_is_bracketed() {
        let p = ProxyProfile {
            id: "1".into(),
            name: "VPS".into(),
            kind: ProxyKind::Socks5,
            host: "2001:db8::1".into(),
            port: 1080,
            username: None,
            has_password: false,
        };
        assert_eq!(p.endpoint(), "[2001:db8::1]:1080");
    }
}
