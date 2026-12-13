//! The service's side of the named pipe.
//!
//! Every request is checked here before it reaches the orchestrator. The
//! interface is treated as untrusted input: it runs as an ordinary user, it
//! renders web content, and it is the most likely thing on the machine to be
//! compromised. What it can ask for is limited to the vocabulary in
//! `proxy-ipc`, and each entry is validated again on arrival.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use proxy_core::diagnostics::{CheckResult, DiagnosticsReport};
use proxy_core::{parse_proxy_url, Secret};
use proxy_engine::health;
use proxy_ipc::protocol::{Request, Response, PROTOCOL_VERSION};
use proxy_ipc::transport::{self, PIPE_NAME};
use proxy_platform::{NativePlatform, PlatformNetwork};
use tokio::io::BufReader;

use crate::orchestrator::Handle;
use crate::store::Store;

pub struct Server {
    pub store: Arc<Store>,
    pub platform: Arc<NativePlatform>,
    pub orchestrator: Handle,
    pub service_version: String,
    pub engine_version: Option<String>,
    pub pending_update: crate::updater::Pending,
}

impl Server {
    /// Accepts clients forever, one task each.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let mut server = transport::create_server(PIPE_NAME, true)?;
        tracing::info!(pipe = PIPE_NAME, "канал управления открыт");

        loop {
            server.connect().await?;
            // Create the next instance before handling this one, so a client
            // that connects while we are busy is not turned away.
            let next = transport::create_server(PIPE_NAME, false)?;
            let connected = std::mem::replace(&mut server, next);

            let handler = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(e) = handler.handle_client(connected).await {
                    tracing::debug!(error = %e, "клиент отключился");
                }
            });
        }
    }

    async fn handle_client(
        &self,
        pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> Result<()> {
        let (read_half, mut write_half) = tokio::io::split(pipe);
        let mut reader = BufReader::new(read_half);
        let mut greeted = false;

        while let Some(line) = transport::read_message(&mut reader).await? {
            if line.is_empty() {
                continue;
            }

            let request: Request = match serde_json::from_str(&line) {
                Ok(r) => r,
                Err(e) => {
                    // The text that failed to parse is not echoed back: it
                    // could contain a password the interface was sending.
                    tracing::warn!(error = %e, "непонятный запрос от интерфейса");
                    let response = Response::error("запрос не разобран");
                    transport::write_message(&mut write_half, &serde_json::to_string(&response)?)
                        .await?;
                    continue;
                }
            };

            // Nothing happens before the versions are known to agree.
            if !greeted {
                match &request {
                    Request::Hello { version } => {
                        if *version != PROTOCOL_VERSION {
                            let response = Response::error(format!(
                                "интерфейс говорит на версии {version}, служба — на {PROTOCOL_VERSION}; обновите программу целиком"
                            ));
                            transport::write_message(
                                &mut write_half,
                                &serde_json::to_string(&response)?,
                            )
                            .await?;
                            return Ok(());
                        }
                        greeted = true;
                        let response = Response::Hello {
                            version: PROTOCOL_VERSION,
                            service_version: self.service_version.clone(),
                            engine_version: self.engine_version.clone(),
                        };
                        transport::write_message(
                            &mut write_half,
                            &serde_json::to_string(&response)?,
                        )
                        .await?;
                        continue;
                    }
                    _ => {
                        let response = Response::error("сначала нужно приветствие");
                        transport::write_message(
                            &mut write_half,
                            &serde_json::to_string(&response)?,
                        )
                        .await?;
                        return Ok(());
                    }
                }
            }

            let response = self.dispatch(request).await;
            transport::write_message(&mut write_half, &serde_json::to_string(&response)?).await?;
        }
        Ok(())
    }

    async fn dispatch(&self, request: Request) -> Response {
        match request {
            Request::Hello { .. } => Response::error("приветствие уже состоялось"),

            Request::Status => {
                let mut status = self.orchestrator.status();
                status.update_available =
                    self.pending_update.lock().ok().and_then(|v| v.clone());
                Response::Status(Box::new(status))
            }

            Request::Connect { profile_id } => {
                if self.store.profile(&profile_id).is_none() {
                    return Response::error("профиль не найден");
                }
                match self.orchestrator.connect(profile_id).await {
                    Ok(()) => Response::Done,
                    Err(e) => Response::error(e.to_string()),
                }
            }

            Request::Disconnect => match self.orchestrator.disconnect().await {
                Ok(()) => Response::Done,
                Err(e) => Response::error(e.to_string()),
            },

            Request::ListProfiles => Response::Profiles(self.store.profiles()),

            Request::SaveProfile { profile, password } => {
                // Re-validate here rather than trusting the interface to
                // have done it: this is the trust boundary.
                if let Err(e) = profile.validate() {
                    return Response::error(e.to_string());
                }
                let secret = password.map(Secret::new);
                match self.store.save_profile(profile, secret) {
                    Ok(_) => Response::Profiles(self.store.profiles()),
                    Err(e) => Response::error(e.to_string()),
                }
            }

            Request::AddProfileFromUrl { name, url } => {
                match profile_from_url(&name, &url) {
                    Ok((profile, password)) => match self.store.save_profile(profile, password) {
                        Ok(_) => Response::Profiles(self.store.profiles()),
                        Err(e) => Response::error(e.to_string()),
                    },
                    Err(e) => Response::error(e),
                }
            }

            Request::DeleteProfile { id } => match self.store.delete_profile(&id) {
                Ok(()) => Response::Profiles(self.store.profiles()),
                Err(e) => Response::error(e.to_string()),
            },

            Request::TestProfile { id } => {
                let Some(profile) = self.store.profile(&id) else {
                    return Response::error("профиль не найден");
                };
                let password = self.store.password(&id).ok().flatten();
                match health::probe(&profile, password.as_ref(), Duration::from_secs(10)).await {
                    Ok(elapsed) => Response::TestResult {
                        latency_ms: elapsed.as_millis() as u64,
                    },
                    Err(e) => Response::error(e.to_string()),
                }
            }

            Request::GetSettings => Response::Settings(self.store.settings()),

            Request::SaveSettings { settings } => {
                if let Err(e) = settings.validate() {
                    return Response::error(e.to_string());
                }
                match self.store.save_settings(&settings) {
                    Ok(()) => {
                        self.orchestrator.settings_changed().await;
                        Response::Settings(self.store.settings())
                    }
                    Err(e) => Response::error(e.to_string()),
                }
            }

            Request::Diagnostics => Response::Diagnostics(Box::new(self.diagnose().await)),

            Request::Logs { lines } => Response::Logs(self.tail_log(lines.min(2000) as usize)),

            Request::ReleaseLockdown => match self.orchestrator.release_lockdown().await {
                Ok(()) => Response::Done,
                Err(e) => Response::error(e.to_string()),
            },
        }
    }

    /// Builds the diagnostics page's contents.
    ///
    /// The governing rule: a check that could not be performed reports
    /// `Unknown`, never `Pass`. A green tick that means "we did not look" is
    /// worse than no tick at all.
    async fn diagnose(&self) -> DiagnosticsReport {
        let mut report = DiagnosticsReport {
            generated_at_ms: now_ms(),
            ..DiagnosticsReport::default()
        };
        let status = self.orchestrator.status();
        let settings = self.store.settings();
        report.expected_exit_ip = status.active_profile.as_ref().map(|p| p.host.clone());

        // Lockdown.
        match self.platform.lockdown_state() {
            Ok(state) if state.active => report.push(
                "Блокировка трафика",
                CheckResult::pass(format!("включена, фильтров {}", state.filter_count)),
            ),
            Ok(_) if settings.strict_kill_switch => report.push(
                "Блокировка трафика",
                CheckResult::fail("строгий режим включён, но фильтров в системе нет"),
            ),
            Ok(_) => report.push(
                "Блокировка трафика",
                CheckResult::warn("выключена: строгий режим отключён в настройках"),
            ),
            Err(e) => report.push("Блокировка трафика", CheckResult::unknown(e.to_string())),
        }

        // Tunnel.
        match self
            .platform
            .find_interface(proxy_engine::TUN_INTERFACE_NAME)
        {
            Ok(Some(iface)) => report.push(
                "Интерфейс туннеля",
                CheckResult::pass(format!("«{}» поднят", iface.alias)),
            ),
            Ok(None) if status.state.kind == "connected" => report.push(
                "Интерфейс туннеля",
                CheckResult::fail("состояние «подключено», но интерфейса нет"),
            ),
            Ok(None) => report.push("Интерфейс туннеля", CheckResult::warn("не создан")),
            Err(e) => report.push("Интерфейс туннеля", CheckResult::unknown(e.to_string())),
        }

        // What the internet sees.
        match health::public_ip_direct(Duration::from_secs(10)).await {
            Ok(ip) => {
                if let std::net::IpAddr::V4(v4) = ip {
                    report.public_ipv4 = Some(v4);
                }
                let connected = status.state.kind == "connected";
                report.push(
                    "Внешний адрес",
                    exit_ip_check(connected, &ip.to_string(), status.server_ip.as_deref()),
                );
            }
            Err(e) => {
                let connected = status.state.kind == "connected";
                report.push(
                    "Внешний адрес",
                    unreachable_exit_check(connected, status.lockdown_active, &e.to_string()),
                );
            }
        }

        // Resolvers configured on the machine.
        match self.platform.system_dns_servers() {
            Ok(servers) => {
                let outside: Vec<String> = servers
                    .iter()
                    .filter(|ip| !ip.is_loopback())
                    .map(|ip| ip.to_string())
                    .collect();
                let listed = if outside.is_empty() {
                    "нет".to_string()
                } else {
                    outside.join(", ")
                };
                let connected = status.state.kind == "connected";
                // Measured, not inferred: only while a tunnel is up is there
                // an interception to measure, so the lookup is skipped
                // otherwise rather than spend three seconds proving nothing.
                let intercepted = if connected && settings.dns_protection {
                    Some(health::dns_is_intercepted(Duration::from_secs(3)).await)
                } else {
                    None
                };
                report.push(
                    "Защита DNS",
                    dns_check(
                        settings.dns_protection,
                        connected,
                        status.lockdown_active,
                        &listed,
                        intercepted,
                    ),
                );
            }
            Err(e) => report.push("Защита DNS", CheckResult::unknown(e.to_string())),
        }

        // IPv6: try to actually leave over it.
        let ipv6_reachable = health::ipv6_can_leave(Duration::from_secs(3)).await;
        report.push(
            "IPv6",
            ipv6_check(
                matches!(settings.ipv6_mode, proxy_core::Ipv6Mode::Block),
                status.state.kind == "connected",
                status.lockdown_active,
                ipv6_reachable,
            ),
        );

        // The proxy itself.
        if let Some(profile) = &status.active_profile {
            let password = self.store.password(&profile.id).ok().flatten();
            match health::probe(profile, password.as_ref(), Duration::from_secs(8)).await {
                Ok(elapsed) => report.push(
                    "Прокси-сервер",
                    CheckResult::pass(format!("отвечает за {} мс", elapsed.as_millis())),
                ),
                Err(e) => report.push("Прокси-сервер", CheckResult::fail(e.to_string())),
            }
        } else {
            report.push("Прокси-сервер", CheckResult::unknown("профиль не выбран"));
        }

        if let Some(error) = status.last_error {
            report.push("Последняя ошибка", CheckResult::warn(error));
        }

        report
    }

    fn tail_log(&self, lines: usize) -> Vec<String> {
        let dir = self.store.dir().join("logs");
        let Some(path) = newest_log(&dir) else {
            return vec![format!("журналов нет в {}", dir.display())];
        };
        let Ok(content) = std::fs::read_to_string(&path) else {
            return vec![format!("журнал не прочитан: {}", path.display())];
        };
        let all: Vec<&str> = content.lines().collect();
        all.iter()
            .rev()
            .take(lines)
            .rev()
            .map(|s| s.to_string())
            .collect()
    }
}

/// Verdict for the "DNS protection" row.
///
/// The page may claim that something is blocked only when something is
/// actually blocking it, and may call interception working only when
/// interception was seen working. A tick in settings is an intention, not a
/// fact about the machine. `intercepted` is the result of asking a resolver
/// that cannot exist: an answer from it proves the tunnel caught the query.
fn dns_check(
    protection_on: bool,
    connected: bool,
    lockdown_active: bool,
    listed: &str,
    intercepted: Option<bool>,
) -> CheckResult {
    if !protection_on {
        CheckResult::warn("защита DNS выключена в настройках")
    } else if connected {
        match intercepted {
            Some(true) => CheckResult::pass(
                "перехват подтверждён измерением: запрос к несуществующему серверу \
                 192.0.2.1 получил ответ, значит запросы к любому адресу идут через туннель",
            ),
            Some(false) => CheckResult::fail(
                "перехват не сработал: запрос к несуществующему серверу 192.0.2.1 остался \
                 без ответа, программа с зашитым адресом DNS может обойти туннель",
            ),
            None => CheckResult::unknown("перехват не измерялся"),
        }
    } else if lockdown_active {
        CheckResult::warn(format!(
            "в системе прописаны: {listed}; запросы к ним сейчас заблокированы"
        ))
    } else {
        CheckResult::warn(format!(
            "в системе прописаны: {listed}; защита не действует, пока нет ни \
             туннеля, ни блокировки"
        ))
    }
}

/// Verdict for the "IPv6" row.
///
/// `reachable` is a real connection attempt over IPv6. A failed attempt is
/// good news only when this program is the reason: with no tunnel and no
/// lockdown, IPv6 may simply be unavailable on the line, and calling that a
/// protection would take credit for something nobody did.
fn ipv6_check(block_mode: bool, connected: bool, lockdown_active: bool, reachable: bool) -> CheckResult {
    if !block_mode {
        return if reachable {
            CheckResult::warn("направлен в туннель; соединение по IPv6 проходит — убедитесь, что VPS его выпускает")
        } else {
            CheckResult::warn("направлен в туннель, но соединение по IPv6 не проходит: проверьте поддержку на VPS")
        };
    }
    match (reachable, connected || lockdown_active) {
        (true, true) => CheckResult::fail(
            "утечка: соединение по IPv6 проходит напрямую, хотя защита включена",
        ),
        (true, false) => CheckResult::warn("IPv6 свободен: пока нет ни туннеля, ни блокировки, защиты нет"),
        (false, true) => CheckResult::pass("соединение по IPv6 наружу не устанавливается (проверено попыткой)"),
        (false, false) => CheckResult::warn(
            "соединение по IPv6 не устанавливается, но не из-за приложения: защиты сейчас нет",
        ),
    }
}

/// Newest `service.log*` in the directory.
///
/// The logger rolls daily and appends the date to the name, so there is no
/// file called plain `service.log` to open. Names embed an ISO date, which
/// sorts the same way as time does, so the greatest name is the newest.
fn newest_log(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("service.log")
        })
        .map(|entry| entry.path())
        .max()
}

/// Verdict for "external address" when an address was obtained.
///
/// The address the world sees is compared with the server's *resolved*
/// address, never with the profile's host: a host may be a name, and a name
/// never equals an address, which once made a correctly working tunnel
/// report a leak.
///
/// A mismatch is a warning rather than a failure. A proxy may leave the
/// internet from a different address than the one it listens on, so the
/// difference proves nothing either way — it only means this check cannot
/// vouch for the result, and says so.
fn exit_ip_check(connected: bool, seen: &str, server_ip: Option<&str>) -> CheckResult {
    if !connected {
        return CheckResult::warn(format!("{seen} — туннель не подключён"));
    }
    match server_ip {
        Some(expected) if expected == seen => {
            CheckResult::pass(format!("{seen} — адрес сервера"))
        }
        Some(expected) => CheckResult::warn(format!(
            "{seen}, а адрес сервера {expected}. Бывает, если прокси выходит в интернет \
             с другого адреса; убедитесь, что это не ваш домашний"
        )),
        None => CheckResult::unknown(format!("{seen}; адрес сервера службе неизвестен")),
    }
}

/// Verdict for "external address" when the address could not be fetched.
///
/// Being unreachable is good news only when we are the reason. Otherwise the
/// internet is merely broken, and taking credit for that would be a lie.
fn unreachable_exit_check(connected: bool, lockdown_active: bool, error: &str) -> CheckResult {
    if connected {
        CheckResult::fail(format!("узнать не удалось: {error}"))
    } else if lockdown_active {
        CheckResult::pass("недоступен — трафик заблокирован")
    } else {
        CheckResult::warn(format!("узнать не удалось: {error}"))
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Parses a pasted connection string into the fields a profile needs.
///
/// Lives here because it is the interface's convenience feature, and the
/// parsing has to happen on this side of the boundary anyway.
pub fn profile_from_url(
    name: &str,
    url: &str,
) -> Result<(proxy_core::ProxyProfile, Option<Secret>), String> {
    let parsed = parse_proxy_url(url).map_err(|e| e.to_string())?;
    let profile = proxy_core::ProxyProfile {
        id: String::new(),
        name: name.to_string(),
        kind: parsed.kind,
        host: parsed.host,
        port: parsed.port,
        username: parsed.username,
        has_password: parsed.password.is_some(),
    };
    Ok((profile, parsed.password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pasted_url_becomes_a_profile() {
        let (profile, password) =
            profile_from_url("VPS", "socks5://alice:s3cret@203.0.113.10:24901").unwrap();
        assert_eq!(profile.name, "VPS");
        assert_eq!(profile.host, "203.0.113.10");
        assert_eq!(profile.port, 24901);
        assert_eq!(password.unwrap().expose(), "s3cret");
    }

    #[test]
    fn a_pasted_url_without_a_scheme_works_too() {
        let (profile, _) = profile_from_url("VPS", "alice:pw@203.0.113.10:1080").unwrap();
        assert_eq!(profile.kind, proxy_core::ProxyKind::Socks5);
    }

    /// The page may say "blocked" only when something is blocking.
    #[test]
    fn dns_row_never_claims_a_block_that_is_not_there() {
        let verdict = dns_check(true, false, false, "192.168.1.1", None);
        let text = match &verdict {
            CheckResult::Warn { detail } => detail.clone(),
            other => panic!("ожидалось предупреждение, получено {other:?}"),
        };
        assert!(
            !text.contains("заблокированы"),
            "обещана блокировка, которой нет: {text}"
        );
        assert!(text.contains("не действует"));
    }

    #[test]
    fn dns_row_reports_a_real_block() {
        match dns_check(true, false, true, "192.168.1.1", None) {
            CheckResult::Warn { detail } => assert!(detail.contains("заблокированы")),
            other => panic!("получено {other:?}"),
        }
    }

    /// Green needs an interception that was actually seen.
    #[test]
    fn dns_row_passes_only_when_interception_was_measured() {
        assert!(dns_check(true, true, true, "—", Some(true)).is_pass());
        assert!(!dns_check(true, true, true, "—", None).is_pass(), "не измеряли, а зелёное");
        assert!(!dns_check(true, true, true, "—", Some(false)).is_pass());
        assert!(matches!(
            dns_check(true, true, true, "—", Some(false)),
            CheckResult::Fail { .. }
        ));
        assert!(!dns_check(true, false, true, "—", Some(true)).is_pass());
        assert!(!dns_check(false, true, true, "—", Some(true)).is_pass());
    }

    #[test]
    fn ipv6_leak_is_a_failure_when_protection_is_on() {
        assert!(matches!(ipv6_check(true, true, true, true), CheckResult::Fail { .. }));
        assert!(matches!(ipv6_check(true, false, true, true), CheckResult::Fail { .. }));
    }

    #[test]
    fn ipv6_is_a_pass_only_when_this_program_is_the_reason() {
        assert!(ipv6_check(true, true, true, false).is_pass());
        assert!(ipv6_check(true, false, true, false).is_pass());
        // Nothing of ours is in the way: not our achievement.
        assert!(!ipv6_check(true, false, false, false).is_pass());
    }

    #[test]
    fn ipv6_open_without_protection_is_a_warning() {
        assert!(matches!(ipv6_check(true, false, false, true), CheckResult::Warn { .. }));
    }

    #[test]
    fn ipv6_in_tunnel_mode_is_never_green() {
        assert!(!ipv6_check(false, true, true, true).is_pass());
        assert!(!ipv6_check(false, true, true, false).is_pass());
    }

    /// An unreachable internet counts in our favour only when we caused it.
    #[test]
    fn unreachable_counts_as_a_pass_only_under_a_lockdown() {
        assert!(unreachable_exit_check(false, true, "таймаут").is_pass());
        assert!(!unreachable_exit_check(false, false, "таймаут").is_pass());
        assert!(matches!(
            unreachable_exit_check(true, true, "таймаут"),
            CheckResult::Fail { .. }
        ));
    }

    /// A hostname never equals an address, so comparing the two reported a
    /// leak on a perfectly healthy tunnel.
    #[test]
    fn exit_address_is_compared_with_the_resolved_server() {
        assert!(exit_ip_check(true, "203.0.113.10", Some("203.0.113.10")).is_pass());
    }

    #[test]
    fn a_different_exit_address_is_a_warning_not_a_failure() {
        let verdict = exit_ip_check(true, "198.51.100.9", Some("203.0.113.10"));
        assert!(matches!(verdict, CheckResult::Warn { .. }), "{verdict:?}");
    }

    #[test]
    fn exit_address_without_a_known_server_is_unknown_not_a_pass() {
        let verdict = exit_ip_check(true, "203.0.113.10", None);
        assert!(matches!(verdict, CheckResult::Unknown { .. }), "{verdict:?}");
    }

    #[test]
    fn exit_address_is_never_a_pass_while_disconnected() {
        assert!(!exit_ip_check(false, "203.0.113.10", Some("203.0.113.10")).is_pass());
    }

    #[test]
    fn the_newest_dated_log_is_chosen() {
        let dir = std::env::temp_dir().join("proxyapp-newest-log");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["service.log.2026-12-05", "service.log.2026-12-07", "service.log.2026-12-06", "other.txt"] {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        let picked = newest_log(&dir).unwrap();
        assert_eq!(picked.file_name().unwrap(), "service.log.2026-12-07");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_log_directory_is_not_a_panic() {
        assert!(newest_log(std::path::Path::new(r"C:\нет\такого\каталога")).is_none());
    }

    #[test]
    fn nonsense_is_rejected_with_a_readable_message() {
        let err = profile_from_url("VPS", "не адрес вовсе").unwrap_err();
        assert!(!err.is_empty());
    }
}
