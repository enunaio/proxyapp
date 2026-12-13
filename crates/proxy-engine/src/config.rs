//! Generation of the sing-box configuration.
//!
//! The configuration is built as a `serde_json::Value` rather than by
//! formatting text, so a password containing a quote or a backslash cannot
//! break out of its field. Nothing from the user is ever concatenated into
//! the document.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use proxy_core::{ProxyKind, ProxyProfile, Secret};
use serde_json::{json, Value};

/// Name of the tunnel adapter, as it appears in Windows network settings.
/// The service looks the interface up by this name to find its LUID for the
/// firewall rules, so the two must agree.
pub const TUN_INTERFACE_NAME: &str = "proxyapp";

/// Addresses on the tunnel itself. Picked from a range that home networks
/// essentially never use, so the tunnel does not collide with the LAN.
pub const TUN_ADDRESS_V4: &str = "172.19.0.1/30";
pub const TUN_ADDRESS_V6: &str = "fdfe:dcba:9876::1/126";

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub profile: ProxyProfile,
    pub password: Option<Secret>,
    /// Address of the proxy server, already resolved to a literal.
    ///
    /// The engine is never handed a hostname. If it were, it would have to
    /// look the name up, and that lookup is the one thing the lockdown
    /// cannot allow: the firewall permits exactly one remote address, so the
    /// query would be blocked and the tunnel could never come up. The
    /// service resolves the name before engaging the lockdown and pins the
    /// result in both places at once.
    pub resolved_server: IpAddr,
    /// Resolvers to use, reached through the proxy.
    pub dns_servers: Vec<IpAddr>,
    /// Hand IPv6 to the tunnel instead of blocking it outright.
    pub ipv6: bool,
    pub log_path: PathBuf,
    pub cache_path: PathBuf,
}

impl EngineConfig {
    /// Builds the document sing-box will be started with.
    pub fn render(&self) -> Value {
        json!({
            "log": self.log(),
            "dns": self.dns(),
            "inbounds": [self.tun_inbound()],
            "outbounds": self.outbounds(),
            "route": self.route(),
            "experimental": self.experimental(),
        })
    }

    pub fn render_string(&self) -> String {
        serde_json::to_string_pretty(&self.render()).expect("конфигурация сериализуема")
    }

    fn log(&self) -> Value {
        json!({
            // "info" would record every connection, which is both a privacy
            // problem on a shared machine and a steady stream of disk writes.
            "level": "warn",
            "output": self.log_path.to_string_lossy(),
            "timestamp": true,
        })
    }

    fn dns(&self) -> Value {
        let servers: Vec<Value> = self
            .dns_servers
            .iter()
            .enumerate()
            .map(|(i, ip)| {
                json!({
                    "type": "tls",
                    "tag": format!("dns-{i}"),
                    "server": ip.to_string(),
                    // Every query leaves through the proxy. Without `detour`
                    // the resolver would be reached directly and the ISP
                    // would see every name looked up.
                    "detour": "proxy",
                })
            })
            .collect();

        json!({
            "servers": servers,
            "final": "dns-0",
            "strategy": if self.ipv6 { "prefer_ipv4" } else { "ipv4_only" },
        })
    }

    /// The server's address as a host route: /32 for IPv4, /128 for IPv6.
    fn server_route_exclusion(&self) -> String {
        match self.resolved_server {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        }
    }

    fn tun_inbound(&self) -> Value {
        let mut address = vec![json!(TUN_ADDRESS_V4)];
        if self.ipv6 {
            address.push(json!(TUN_ADDRESS_V6));
        }

        json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": TUN_INTERFACE_NAME,
            "address": address,
            "mtu": 1420,
            "auto_route": true,
            // Keep the proxy server itself off the tunnel's routes.
            //
            // The engine's own connection to the server is handled by
            // `auto_detect_interface`, but any *other* process that talks to
            // the server — the service's health probe, for one — would
            // otherwise be routed into the tunnel, proxied through the proxy
            // to the proxy, and reset by the far end. The service would then
            // read that reset as a dead tunnel and tear down a working
            // connection, over and over.
            "route_exclude_address": [self.server_route_exclusion()],
            // Without strict_route a program that binds to a specific
            // interface can sidestep the tunnel.
            "strict_route": true,
            "stack": "mixed",
        })
    }

    fn outbounds(&self) -> Value {
        let mut proxy = json!({
            "type": match self.profile.kind {
                ProxyKind::Socks5 => "socks",
                ProxyKind::Http => "http",
            },
            "tag": "proxy",
            "server": self.resolved_server.to_string(),
            "server_port": self.profile.port,
        });

        if self.profile.kind == ProxyKind::Socks5 {
            proxy["version"] = json!("5");
        }
        if let Some(user) = &self.profile.username {
            proxy["username"] = json!(user);
            if let Some(password) = &self.password {
                proxy["password"] = json!(password.expose());
            }
        }

        json!([proxy, { "type": "direct", "tag": "direct" }])
    }

    fn route(&self) -> Value {
        json!({
            "rules": [
                // Read the protocol off the first packets so that DNS and TLS
                // can be routed by name rather than by address.
                { "action": "sniff" },
                // Any DNS query, to any server, is answered by the engine and
                // therefore travels through the proxy. This is what closes
                // the leak where a program hardcodes 8.8.8.8.
                { "protocol": "dns", "action": "hijack-dns" },
                // Printers, NAS and the router stay reachable directly; the
                // firewall rules permit exactly the same set.
                { "ip_is_private": true, "outbound": "direct" },
            ],
            "final": "proxy",
            // Required since sing-box 1.12 even when every dial target is a
            // literal address. Pointing it at the tunnelled resolver means
            // that if a name ever does need looking up, the lookup goes
            // through the proxy rather than to the ISP.
            "default_domain_resolver": "dns-0",
            // Lets the engine's own connection to the proxy server leave over
            // the real adapter instead of being swallowed by its own tunnel.
            "auto_detect_interface": true,
        })
    }

    fn experimental(&self) -> Value {
        // No control API. sing-box can expose an HTTP controller, and an
        // earlier version of this file switched one on, bound to loopback and
        // guarded by a secret. Nothing ever called it: traffic figures come
        // from the operating system's interface counters, and health from a
        // probe of the proxy. An authenticated control socket that is not
        // used is only a surface — any local process that learned the secret
        // could steer the engine — so it is not opened at all.
        json!({
            "cache_file": {
                "enabled": true,
                "path": self.cache_path.to_string_lossy(),
            },
        })
    }
}

/// Writes the configuration next to the other service state.
///
/// The file contains the proxy password in the clear, because that is the
/// only form sing-box accepts. Two things keep that honest: the directory is
/// readable by SYSTEM and administrators only, and the file is deleted as
/// soon as the engine stops.
pub fn write_config(path: &Path, config: &EngineConfig) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, config.render_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> ProxyProfile {
        ProxyProfile {
            id: "test".into(),
            name: "VPS".into(),
            kind: ProxyKind::Socks5,
            host: "203.0.113.10".into(),
            port: 24901,
            username: Some("alice".into()),
            has_password: true,
        }
    }

    fn config() -> EngineConfig {
        EngineConfig {
            profile: profile(),
            password: Some(Secret::new("s3cret")),
            resolved_server: "203.0.113.10".parse().unwrap(),
            dns_servers: vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
            ipv6: false,
            log_path: PathBuf::from(r"C:\ProgramData\proxyapp\logs\engine.log"),
            cache_path: PathBuf::from(r"C:\ProgramData\proxyapp\cache.db"),
        }
    }

    #[test]
    fn outbound_carries_credentials() {
        let v = config().render();
        let out = &v["outbounds"][0];
        assert_eq!(out["type"], "socks");
        assert_eq!(out["server"], "203.0.113.10");
        assert_eq!(out["server_port"], 24901);
        assert_eq!(out["username"], "alice");
        assert_eq!(out["password"], "s3cret");
    }

    /// The engine must never be handed a name to resolve: the lockdown
    /// permits one address, so a lookup would be blocked.
    #[test]
    fn server_is_always_a_literal_address() {
        let mut c = config();
        c.profile.host = "vpn.example.com".into();
        c.resolved_server = "198.51.100.7".parse().unwrap();
        let v = c.render();
        assert_eq!(v["outbounds"][0]["server"], "198.51.100.7");
        assert!(!c.render_string().contains("vpn.example.com"));
    }

    #[test]
    fn http_proxy_has_no_socks_version() {
        let mut c = config();
        c.profile.kind = ProxyKind::Http;
        let v = c.render();
        assert_eq!(v["outbounds"][0]["type"], "http");
        assert!(v["outbounds"][0].get("version").is_none());
    }

    /// Every resolver must be reached through the proxy, or the ISP sees the
    /// names even while the traffic itself is tunnelled.
    #[test]
    fn every_resolver_goes_through_the_proxy() {
        let v = config().render();
        let servers = v["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 2);
        for s in servers {
            assert_eq!(s["detour"], "proxy", "резолвер идёт мимо туннеля");
            assert_eq!(s["type"], "tls", "резолвер отвечает открытым текстом");
        }
    }

    #[test]
    fn dns_queries_are_intercepted() {
        let v = config().render();
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["protocol"] == "dns" && r["action"] == "hijack-dns"),
            "запросы DNS не перехватываются"
        );
    }

    #[test]
    fn everything_unmatched_goes_to_the_proxy() {
        let v = config().render();
        assert_eq!(v["route"]["final"], "proxy");
    }

    /// Without this the service's own health probe is routed into the
    /// tunnel and reset by the server, and a healthy tunnel is torn down.
    #[test]
    fn the_proxy_server_is_excluded_from_the_tunnel_routes() {
        let v = config().render();
        let excluded = v["inbounds"][0]["route_exclude_address"].as_array().unwrap();
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0], "203.0.113.10/32");
    }

    #[test]
    fn an_ipv6_server_is_excluded_with_a_host_prefix() {
        let mut c = config();
        c.resolved_server = "2001:db8::7".parse().unwrap();
        let v = c.render();
        assert_eq!(v["inbounds"][0]["route_exclude_address"][0], "2001:db8::7/128");
    }

    #[test]
    fn strict_route_is_on() {
        let v = config().render();
        assert_eq!(v["inbounds"][0]["strict_route"], true);
        assert_eq!(v["inbounds"][0]["auto_route"], true);
        assert_eq!(v["inbounds"][0]["interface_name"], TUN_INTERFACE_NAME);
    }

    #[test]
    fn ipv4_only_when_ipv6_is_off() {
        let v = config().render();
        assert_eq!(v["dns"]["strategy"], "ipv4_only");
        let addresses = v["inbounds"][0]["address"].as_array().unwrap();
        assert_eq!(addresses.len(), 1, "адрес IPv6 выдан при выключенном IPv6");
    }

    #[test]
    fn ipv6_adds_a_tunnel_address() {
        let mut c = config();
        c.ipv6 = true;
        let v = c.render();
        assert_eq!(v["inbounds"][0]["address"].as_array().unwrap().len(), 2);
    }

    /// The engine must expose no control surface at all: nothing uses one,
    /// and an unused authenticated socket is still a way in.
    #[test]
    fn the_engine_opens_no_control_api() {
        let rendered = config().render_string();
        for needle in ["clash_api", "external_controller", "external_ui", "v2ray_api", "secret"] {
            assert!(!rendered.contains(needle), "в конфигурации появилось «{needle}»");
        }
    }

    /// A password with JSON metacharacters has to survive intact; this is the
    /// reason the document is built as a value and not as text.
    #[test]
    fn awkward_password_survives() {
        let mut c = config();
        c.password = Some(Secret::new("a\"b\\c\nd'e"));
        let rendered = c.render_string();
        let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["outbounds"][0]["password"], "a\"b\\c\nd'e");
    }

    #[test]
    fn profile_without_credentials_omits_them() {
        let mut c = config();
        c.profile.username = None;
        c.password = None;
        let v = c.render();
        assert!(v["outbounds"][0].get("username").is_none());
        assert!(v["outbounds"][0].get("password").is_none());
    }
}
