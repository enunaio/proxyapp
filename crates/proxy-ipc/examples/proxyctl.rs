//! A command-line client for the service, for testing and for diagnosing a
//! machine where the interface will not start.
//!
//!   proxyctl status
//!   proxyctl profiles
//!   proxyctl add "VPS" socks5://user:pass@host:port
//!   proxyctl delete <id>
//!   proxyctl connect <id>
//!   proxyctl disconnect
//!   proxyctl test <id>
//!   proxyctl diagnose
//!   proxyctl settings
//!   proxyctl logs [строк]
//!   proxyctl release
//!
//! A connection string may also come from `PROXYAPP_TEST_URL`, which keeps a
//! password out of the shell history. Nothing here ever prints one.

use std::time::Duration;

use proxy_ipc::protocol::{Request, Response, PROTOCOL_VERSION};
use proxy_ipc::transport::{self, PIPE_NAME};
use tokio::io::BufReader;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("status");

    let request = match build_request(command, &args) {
        Some(r) => r,
        None => {
            eprintln!("Неизвестная команда: {command}");
            eprintln!("status, profiles, add, delete, connect, disconnect, test, diagnose, settings, logs, release");
            std::process::exit(2);
        }
    };

    match talk(request).await {
        Ok(response) => {
            print_response(&response);
            if matches!(response, Response::Error { .. }) {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn build_request(command: &str, args: &[String]) -> Option<Request> {
    Some(match command {
        "status" => Request::Status,
        "profiles" => Request::ListProfiles,
        "add" => {
            let name = args.get(1).cloned().unwrap_or_else(|| "VPS".to_string());
            let url = args
                .get(2)
                .cloned()
                .or_else(|| std::env::var("PROXYAPP_TEST_URL").ok())
                .unwrap_or_else(|| {
                    eprintln!("Нужен адрес: proxyctl add \"имя\" socks5://…");
                    eprintln!("или положите его в PROXYAPP_TEST_URL");
                    std::process::exit(2);
                });
            Request::AddProfileFromUrl { name, url }
        }
        "delete" => Request::DeleteProfile {
            id: require_arg(args, 1, "нужен идентификатор профиля"),
        },
        "connect" => Request::Connect {
            profile_id: require_arg(args, 1, "нужен идентификатор профиля"),
        },
        "disconnect" => Request::Disconnect,
        "test" => Request::TestProfile {
            id: require_arg(args, 1, "нужен идентификатор профиля"),
        },
        "diagnose" => Request::Diagnostics,
        "settings" => Request::GetSettings,
        "logs" => Request::Logs {
            lines: args.get(1).and_then(|s| s.parse().ok()).unwrap_or(40),
        },
        "release" => Request::ReleaseLockdown,
        _ => return None,
    })
}

fn require_arg(args: &[String], index: usize, message: &str) -> String {
    match args.get(index) {
        Some(value) => value.clone(),
        None => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    }
}

async fn talk(request: Request) -> Result<Response, String> {
    let client = transport::connect(PIPE_NAME)
        .await
        .map_err(|e| e.to_string())?;
    let (read_half, mut write_half) = tokio::io::split(client);
    let mut reader = BufReader::new(read_half);

    // Handshake first: the service answers nothing else until versions match.
    send(
        &mut write_half,
        &Request::Hello {
            version: PROTOCOL_VERSION,
        },
    )
    .await?;
    match receive(&mut reader).await? {
        Response::Hello {
            service_version,
            engine_version,
            ..
        } => {
            eprintln!(
                "служба {service_version}, ядро {}",
                engine_version.unwrap_or_else(|| "?".into())
            );
        }
        Response::Error { message } => return Err(message),
        other => return Err(format!("неожиданный ответ на приветствие: {other:?}")),
    }

    send(&mut write_half, &request).await?;
    // Connecting runs a probe and waits for the tunnel, so the client has to
    // be more patient than it would be for a plain query.
    tokio::time::timeout(Duration::from_secs(90), receive(&mut reader))
        .await
        .map_err(|_| "служба не ответила вовремя".to_string())?
}

async fn send<W>(writer: &mut W, request: &Request) -> Result<(), String>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let text = serde_json::to_string(request).map_err(|e| e.to_string())?;
    transport::write_message(writer, &text)
        .await
        .map_err(|e| e.to_string())
}

async fn receive<R>(reader: &mut BufReader<R>) -> Result<Response, String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let line = transport::read_message(reader)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "служба закрыла канал".to_string())?;
    serde_json::from_str(&line).map_err(|e| format!("ответ не разобран: {e}"))
}

fn print_response(response: &Response) {
    match response {
        Response::Status(status) => {
            println!("состояние:    {}", status.state.label);
            println!(
                "профиль:      {}",
                status
                    .active_profile
                    .as_ref()
                    .map(|p| format!("{} ({})", p.name, p.endpoint()))
                    .unwrap_or_else(|| "не выбран".into())
            );
            println!(
                "блокировка:   {}, фильтров {}",
                if status.lockdown_active { "стоит" } else { "снята" },
                status.lockdown_filter_count
            );
            println!("строгий режим: {}", yes_no(status.strict_kill_switch));
            println!("туннель:      {}", yes_no(status.tunnel_up));
            println!("защита DNS:   {}", yes_no(status.dns_protected));
            println!("IPv6 закрыт:  {}", yes_no(status.ipv6_blocked));
            if let Some(ip) = &status.public_ip {
                println!("внешний IP:   {ip}");
            }
            println!(
                "трафик:       принято {}, отдано {}",
                human_bytes(status.stats.downlink_bytes),
                human_bytes(status.stats.uplink_bytes)
            );
            if let Some(error) = &status.last_error {
                println!("ошибка:       {error}");
            }
        }
        Response::Profiles(profiles) => {
            if profiles.is_empty() {
                println!("профилей нет");
            }
            for p in profiles {
                println!(
                    "{}  {}  {}  {}",
                    p.id,
                    p.name,
                    p.endpoint(),
                    if p.has_password {
                        "пароль сохранён"
                    } else {
                        "без пароля"
                    }
                );
            }
        }
        Response::Settings(settings) => {
            println!("{}", serde_json::to_string_pretty(settings).unwrap_or_default());
        }
        Response::Diagnostics(report) => {
            for (name, result) in &report.checks {
                let (mark, detail) = match result {
                    proxy_core::diagnostics::CheckResult::Pass { detail } => ("[ок]  ", detail),
                    proxy_core::diagnostics::CheckResult::Warn { detail } => ("[!]   ", detail),
                    proxy_core::diagnostics::CheckResult::Fail { detail } => ("[ОШ]  ", detail),
                    proxy_core::diagnostics::CheckResult::Unknown { detail } => ("[?]   ", detail),
                };
                println!("{mark}{name}: {detail}");
            }
            println!(
                "\nвсе проверки пройдены: {}",
                yes_no(report.all_clear())
            );
        }
        Response::Logs(lines) => {
            for line in lines {
                println!("{line}");
            }
        }
        Response::TestResult { latency_ms } => {
            println!("прокси ответил за {latency_ms} мс");
        }
        Response::Done => println!("готово"),
        Response::Hello { .. } => println!("приветствие"),
        Response::Error { message } => eprintln!("ОШИБКА: {message}"),
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "да"
    } else {
        "нет"
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
