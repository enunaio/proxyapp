//! A bench for the network engine: renders a configuration, has sing-box
//! validate it, probes a real proxy and can bring a tunnel up by hand.
//!
//!   cargo run -p proxy-engine --example engine_lab -- render
//!   cargo run -p proxy-engine --example engine_lab -- check
//!   cargo run -p proxy-engine --example engine_lab -- probe socks5://user:pass@host:port
//!   cargo run -p proxy-engine --example engine_lab -- version
//!
//! The connection string is read from the command line or, better, from the
//! `PROXYAPP_TEST_URL` environment variable, so a password does not end up in
//! the shell history. Nothing here ever prints it.

use std::path::PathBuf;
use std::time::Duration;

use proxy_core::{parse_proxy_url, ProxyProfile, Secret};
use proxy_engine::{config::EngineConfig, health, Engine, EnginePaths};

// `tunnel` ниже требует зависимости на платформенный слой.

fn paths() -> EnginePaths {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    EnginePaths {
        vendor_dir: root.join("vendor"),
        work_dir: std::env::temp_dir().join("proxyapp-engine-lab"),
    }
}

fn demo_config(profile: ProxyProfile, password: Option<Secret>) -> EngineConfig {
    let paths = paths();
    let resolved = resolve_first(&profile);
    EngineConfig {
        profile,
        password,
        resolved_server: resolved,
        dns_servers: vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
        ipv6: false,
        log_path: paths.log(),
        cache_path: paths.cache(),
    }
}

/// Turns the profile's host into a literal, the way the service will.
fn resolve_first(profile: &ProxyProfile) -> std::net::IpAddr {
    use std::net::ToSocketAddrs;
    if let Ok(ip) = profile.host.parse() {
        return ip;
    }
    match (profile.host.as_str(), profile.port).to_socket_addrs() {
        Ok(mut addrs) => match addrs.next() {
            Some(addr) => addr.ip(),
            None => {
                eprintln!("имя {} ни во что не разрешилось", profile.host);
                std::process::exit(1);
            }
        },
        Err(e) => {
            eprintln!("имя {} разрешить не удалось: {e}", profile.host);
            std::process::exit(1);
        }
    }
}

fn demo_profile() -> ProxyProfile {
    ProxyProfile {
        id: "lab".into(),
        name: "Проверка".into(),
        kind: proxy_core::ProxyKind::Socks5,
        host: "203.0.113.10".into(),
        port: 1080,
        username: Some("user".into()),
        has_password: true,
    }
}

/// Reads the connection string without letting it reach the terminal.
fn read_url(args: &[String]) -> Option<(ProxyProfile, Option<Secret>)> {
    let raw = args
        .get(1)
        .cloned()
        .or_else(|| std::env::var("PROXYAPP_TEST_URL").ok())?;

    let parsed = match parse_proxy_url(&raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Адрес разобрать не удалось: {e}");
            std::process::exit(2);
        }
    };
    let profile = ProxyProfile {
        id: "lab".into(),
        name: "Проверка".into(),
        kind: parsed.kind,
        host: parsed.host,
        port: parsed.port,
        username: parsed.username,
        has_password: parsed.password.is_some(),
    };
    Some((profile, parsed.password))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("render");

    match command {
        "render" => {
            println!("{}", demo_config(demo_profile(), Some(Secret::new("демо"))).render_string());
        }

        "version" => {
            let engine = match Engine::new(paths()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            println!("manifest: {}", engine.version().unwrap_or("?"));
            match engine.engine_version().await {
                Ok(v) => println!("бинарник: {v}"),
                Err(e) => println!("бинарник не ответил: {e}"),
            }
        }

        "check" => {
            let engine = match Engine::new(paths()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            println!("Проверяю хеши и конфигурацию…");
            let (profile, password) = read_url(&args)
                .unwrap_or_else(|| (demo_profile(), Some(Secret::new("демо"))));
            match engine.check(&demo_config(profile, password)).await {
                Ok(()) => println!("Конфигурация принята sing-box."),
                Err(e) => {
                    eprintln!("ОТКЛОНЕНА: {e}");
                    std::process::exit(1);
                }
            }
        }

        "probe" => {
            let Some((profile, password)) = read_url(&args) else {
                eprintln!("Укажите адрес: ... -- probe socks5://user:pass@host:port");
                eprintln!("или положите его в переменную PROXYAPP_TEST_URL");
                std::process::exit(2);
            };
            println!(
                "Проверяю {} на {} …",
                profile.kind,
                profile.endpoint()
            );
            match health::probe(&profile, password.as_ref(), Duration::from_secs(10)).await {
                Ok(elapsed) => {
                    println!("Прокси ответил за {} мс.", elapsed.as_millis());
                    match health::public_ip_through_proxy(
                        &profile,
                        password.as_ref(),
                        Duration::from_secs(15),
                    )
                    .await
                    {
                        Ok(ip) => println!("Внешний адрес через прокси: {ip}"),
                        Err(e) => println!("Внешний адрес узнать не удалось: {e}"),
                    }
                    match health::public_ip_direct(Duration::from_secs(15)).await {
                        Ok(ip) => println!("Внешний адрес напрямую:     {ip}"),
                        Err(e) => println!("Прямой адрес узнать не удалось: {e}"),
                    }
                }
                Err(e) => {
                    eprintln!("ОШИБКА: {e}");
                    eprintln!(
                        "Повторять имеет смысл: {}",
                        if e.is_transient() { "да" } else { "нет" }
                    );
                    std::process::exit(1);
                }
            }
        }

        "tunnel" => tunnel(&args, false).await,
        "failover" => tunnel(&args, true).await,

        other => {
            eprintln!("неизвестная команда: {other}");
            eprintln!("доступны: render, check, probe, version, tunnel, failover");
            std::process::exit(2);
        }
    }
}

// ── Полный цикл: туннель вместе с блокировкой ───────────────────────────────

/// Brings the whole thing up the way the service will, and measures what the
/// internet sees.
///
/// Order matters and is the point of the exercise: the lockdown goes on
/// *before* the engine starts, so there is no window in which traffic could
/// leave directly. The tunnel is added to the permitted set only once the
/// adapter actually exists.
/// With `kill_mid_flight`, the engine is killed outright once the tunnel
/// is carrying traffic, which is what a VPS going away looks like from this
/// machine. Nothing may fall back to the direct connection.
async fn tunnel(args: &[String], kill_mid_flight: bool) {
    use proxy_platform::{BootstrapAllow, LockdownPolicy, NativePlatform, PlatformNetwork, Protocol};

    let platform = NativePlatform::new();
    if !platform.is_elevated() {
        eprintln!("Нужны права администратора.");
        std::process::exit(1);
    }

    let Some((profile, password)) = read_url(args) else {
        eprintln!("Укажите адрес или задайте PROXYAPP_TEST_URL");
        std::process::exit(2);
    };

    let paths = paths();
    let engine = match Engine::new(paths.clone()) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    println!("\n=== Туннель вместе с Kill Switch ===\n");

    // 1. Resolve the server before anything is blocked. Once the lockdown is
    //    on, a DNS lookup for the server's own name would be refused.
    let server_ip = resolve_first(&profile);
    println!("1. Сервер {} → {server_ip}", profile.host);

    let direct_ip = health::public_ip_direct(Duration::from_secs(10)).await.ok();
    match &direct_ip {
        Some(ip) => println!("   внешний адрес без туннеля: {ip}"),
        None => println!("   внешний адрес без туннеля узнать не удалось"),
    }

    // 2. The safety net: a detached process that lifts the lockdown whatever
    //    happens here.
    spawn_watchdog(3);

    let bootstrap = BootstrapAllow {
        app_path: paths.binary(),
        remote_ip: server_ip,
        remote_port: profile.port,
        protocol: Protocol::Tcp,
    };
    let base_policy = LockdownPolicy {
        tunnel_interface_luid: None,
        bootstrap: vec![bootstrap.clone()],
        allow_lan: true,
        allow_dhcp: true,
        block_ipv6: true,
        block_plain_dns: true,
        boot_time: false,
    };

    println!("\n2. Ставлю блокировку до запуска ядра.");
    if let Err(e) = platform.engage_lockdown(&base_policy) {
        eprintln!("не удалось: {e}");
        std::process::exit(1);
    }
    println!("   наружу разрешено только {} → {server_ip}:{}", 
             paths.binary().file_name().unwrap().to_string_lossy(), profile.port);

    // 3. Start the engine.
    println!("\n3. Запускаю сетевое ядро.");
    let config = EngineConfig {
        profile: profile.clone(),
        password: password.clone(),
        resolved_server: server_ip,
        dns_servers: vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
        ipv6: false,
        log_path: paths.log(),
        cache_path: paths.cache(),
    };
    let mut handle = match engine.start(&config).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("не удалось запустить ядро: {e}");
            let _ = platform.release_lockdown();
            std::process::exit(1);
        }
    };
    println!("   pid {}", handle.pid());

    // 4. Wait for the adapter, then widen the lockdown to allow it.
    println!("\n4. Жду появления интерфейса «{}».", proxy_engine::TUN_INTERFACE_NAME);
    let mut tun = None;
    for attempt in 0..40 {
        if !handle.is_alive() {
            eprintln!("   ядро завершилось, код {:?}", handle.exit_code());
            eprintln!("   журнал: {}", paths.log().display());
            let _ = platform.release_lockdown();
            std::process::exit(1);
        }
        if let Ok(Some(found)) = platform.find_interface(proxy_engine::TUN_INTERFACE_NAME) {
            println!("   появился через {} мс, LUID {:#x}", attempt * 250, found.luid);
            tun = Some(found);
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let Some(tun) = tun else {
        eprintln!("   интерфейс так и не появился");
        eprintln!("   журнал: {}", paths.log().display());
        let _ = handle.stop().await;
        let _ = platform.release_lockdown();
        std::process::exit(1);
    };

    println!("\n5. Добавляю туннель в список разрешённого.");
    let full_policy = LockdownPolicy {
        tunnel_interface_luid: Some(tun.luid),
        ..base_policy.clone()
    };
    if let Err(e) = platform.engage_lockdown(&full_policy) {
        eprintln!("не удалось: {e}");
        let _ = handle.stop().await;
        let _ = platform.release_lockdown();
        std::process::exit(1);
    }
    match platform.lockdown_state() {
        Ok(s) => println!("   фильтров: {}", s.filter_count),
        Err(e) => println!("   состояние: {e}"),
    }

    // 5. What does the internet see now?
    println!("\n6. Смотрю, что видит интернет.");
    tokio::time::sleep(Duration::from_secs(2)).await;

    let mut tunnel_ip = None;
    for attempt in 1..=5 {
        match health::public_ip_direct(Duration::from_secs(10)).await {
            Ok(ip) => {
                tunnel_ip = Some(ip);
                break;
            }
            Err(e) => {
                println!("   попытка {attempt}: {e}");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    match &tunnel_ip {
        Some(ip) => println!("   внешний адрес через туннель: {ip}"),
        None => println!("   внешний адрес через туннель узнать не удалось"),
    }

    // DNS has to work, and has to work through the tunnel.
    let dns_ok = tokio::task::spawn_blocking(|| {
        use std::net::ToSocketAddrs;
        ("example.com", 443).to_socket_addrs().is_ok()
    })
    .await
    .unwrap_or(false);
    println!(
        "   разрешение имён: {}",
        if dns_ok { "работает" } else { "НЕ РАБОТАЕТ" }
    );

    // 6a. The failure that matters: the tunnel dies while traffic is flowing.
    let mut leaked_after_crash: Option<bool> = None;
    let mut filters_after_crash: Option<u32> = None;
    if kill_mid_flight {
        println!("\n6a. Убиваю ядро на ходу — так выглядит пропавший VPS.");
        let pid = handle.pid();
        #[cfg(windows)]
        {
            // taskkill /F, not a graceful stop: the point is an abrupt death
            // with no chance for anything to tidy up after itself.
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .output();
        }
        tokio::time::sleep(Duration::from_secs(2)).await;

        let state = platform.lockdown_state().ok();
        filters_after_crash = state.as_ref().map(|s| s.filter_count);
        println!(
            "   фильтров осталось: {}",
            filters_after_crash
                .map(|c| c.to_string())
                .unwrap_or_else(|| "?".into())
        );

        let leaked = health::public_ip_direct(Duration::from_secs(6)).await.ok();
        leaked_after_crash = Some(leaked.is_some());
        match leaked {
            Some(ip) => println!("   ПРОСОЧИЛОСЬ: интернет доступен, виден адрес {ip}"),
            None => println!("   интернет недоступен — утечки нет"),
        }
    }

    // 7. Tear down.
    println!("\n7. Останавливаю ядро и снимаю блокировку.");
    let _ = handle.stop().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    if let Err(e) = platform.release_lockdown() {
        eprintln!("   не удалось снять блокировку: {e}");
        eprintln!("   выполните вручную: killswitch_lab.exe release");
        std::process::exit(1);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let restored = health::public_ip_direct(Duration::from_secs(10)).await.ok();
    println!(
        "   после снятия внешний адрес: {}",
        restored.map(|ip| ip.to_string()).unwrap_or_else(|| "не получен".into())
    );

    // The lockdown is off and the machine is back; the safety net has done
    // its job by not being needed.
    proxy_platform::watchdog::disarm();

    // ── Verdict ─────────────────────────────────────────────────────────────
    println!("\n=== Итог ===");
    let mut failures: Vec<String> = Vec::new();

    match tunnel_ip {
        Some(ip) if ip == server_ip => {
            println!("  • интернет видит адрес VPS, а не домашний");
        }
        Some(ip) => failures.push(format!(
            "через туннель виден адрес {ip}, а должен быть {server_ip}"
        )),
        None => failures.push("через туннель внешний адрес получить не удалось".into()),
    }
    if let (Some(direct), Some(_)) = (direct_ip, tunnel_ip) {
        if direct == server_ip {
            failures.push("домашний адрес совпал с адресом VPS — проверка бессмысленна".into());
        }
    }
    if !dns_ok {
        failures.push("разрешение имён через туннель не работает".into());
    }
    if restored.is_none() {
        failures.push("после снятия блокировки связь не вернулась".into());
    }
    if let Some(leaked) = leaked_after_crash {
        if leaked {
            failures
                .push("после гибели туннеля трафик пошёл напрямую — это та самая утечка".into());
        } else {
            println!("  • после гибели туннеля трафик наружу не пошёл");
        }
        match filters_after_crash {
            Some(count) if count > 0 => {
                println!("  • блокировка пережила гибель ядра ({count} фильтров)")
            }
            _ => failures.push("после гибели ядра фильтры исчезли".into()),
        }
    }

    if failures.is_empty() {
        println!("  • имена разрешаются через туннель");
        println!("  • после отключения связь возвращается");
        println!("\nВсе проверки пройдены.");
    } else {
        for f in &failures {
            println!("  ✗ {f}");
        }
        std::process::exit(1);
    }
}

/// Arms the dead man's switch before the lockdown goes on.
///
/// A scheduled task, not a child process: a child dies with the session that
/// started it, and a test once left a machine offline exactly that way. If
/// the watchdog cannot be armed, nothing is blocked.
fn spawn_watchdog(minutes: u32) {
    let lab = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/examples/killswitch_lab.exe");
    let lab = match lab.canonicalize() {
        Ok(p) => p,
        Err(_) => {
            println!("   сторож недоступен: соберите killswitch_lab");
            println!("   БЕЗ СТОРОЖА блокировку не ставим");
            std::process::exit(1);
        }
    };
    match proxy_platform::watchdog::arm(&lab, "release", minutes) {
        Ok(at) => println!(
            "   сторож в планировщике Windows: снимет блокировку в {at}, \
             даже если эта программа и её родитель погибнут"
        ),
        Err(e) => {
            println!("   сторожа поставить не удалось: {e}");
            println!("   БЕЗ СТОРОЖА блокировку не ставим");
            std::process::exit(1);
        }
    }
}
