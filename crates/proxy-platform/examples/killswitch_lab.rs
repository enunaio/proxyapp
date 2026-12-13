//! A bench for the kill switch: applies the real rules to this machine,
//! measures what actually gets through, and takes them off again.
//!
//! Running it costs the machine its internet connection for a few seconds, so
//! it protects itself in three ways: a detached watchdog process lifts the
//! lockdown after a deadline no matter what happens here, a panic hook lifts
//! it if this process dies on its own, and the lockdown window is kept short.
//!
//!   cargo run -p proxy-platform --example killswitch_lab -- state
//!   cargo run -p proxy-platform --example killswitch_lab -- selftest
//!   cargo run -p proxy-platform --example killswitch_lab -- release
//!
//! `release` is the manual way out if anything ever goes wrong.

use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use proxy_platform::{BootstrapAllow, LockdownPolicy, NativePlatform, PlatformNetwork, Protocol};

const PROBE_TIMEOUT: Duration = Duration::from_millis(2500);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("state");

    let platform = NativePlatform::new();

    match command {
        "state" => show_state(&platform),
        "engage" => {
            require_elevation(&platform);
            let policy = test_policy(None);
            match platform.engage_lockdown(&policy) {
                Ok(()) => {
                    println!("Блокировка установлена. Интернета на этой машине больше нет.");
                    println!();
                    println!("  СНЯТЬ:  \"{}\" release", std::env::current_exe()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| "killswitch_lab.exe".into()));
                    println!();
                }
                Err(e) => fail(&format!("не удалось установить блокировку: {e}")),
            }
        }
        "release" => match platform.release_lockdown() {
            Ok(()) => println!("Блокировка снята."),
            Err(e) => fail(&format!("не удалось снять блокировку: {e}")),
        },
        "selftest" => selftest(&platform),
        "dryrun" => dryrun(&platform),
        "pipe-acl" => pipe_acl(),
        "watchdog-test" => watchdog_test(&platform, args.get(1).map(String::as_str) == Some("--unlock")),
        "crashtest" => crashtest(&platform),
        "engage-and-abort" => {
            // Engage, then die the way a crash kills a process: no unwinding,
            // no destructors, no chance to clean up after itself.
            require_elevation(&platform);
            if platform.engage_lockdown(&test_policy(None)).is_err() {
                std::process::exit(1);
            }
            std::process::abort();
        }
        other => {
            eprintln!("неизвестная команда: {other}");
            eprintln!("доступны: state, engage, release, selftest");
            std::process::exit(2);
        }
    }
}

fn fail(message: &str) -> ! {
    eprintln!("ОШИБКА: {message}");
    std::process::exit(1);
}

/// Bails out of the bench *after* taking the lockdown off.
///
/// `std::process::exit` does not unwind, so it skips every destructor,
/// including the guard that would otherwise restore connectivity. Anything
/// that gives up once the rules are installed has to come through here.
fn abort_locked(platform: &NativePlatform, message: &str) -> ! {
    eprintln!("ОШИБКА: {message}");
    match platform.release_lockdown() {
        Ok(()) => eprintln!("Блокировка снята, связь должна восстановиться."),
        Err(e) => eprintln!(
            "Снять блокировку не удалось: {e}
             Выполните вручную: killswitch_lab.exe release"
        ),
    }
    std::process::exit(1);
}

fn require_elevation(platform: &NativePlatform) {
    if !platform.is_elevated() {
        fail("нужны права администратора: запустите из консоли, открытой от имени администратора");
    }
}

fn show_state(platform: &NativePlatform) {
    match platform.lockdown_state() {
        Ok(state) => println!(
            "Блокировка: {}, фильтров: {}, переживает перезагрузку: {}",
            if state.active { "включена" } else { "выключена" },
            state.filter_count,
            if state.persistent { "да" } else { "нет" }
        ),
        Err(e) => fail(&format!("не удалось прочитать состояние: {e}")),
    }
}

fn test_policy(bootstrap: Option<BootstrapAllow>) -> LockdownPolicy {
    LockdownPolicy {
        tunnel_interface_luid: None,
        bootstrap: bootstrap.into_iter().collect(),
        allow_lan: true,
        allow_dhcp: true,
        block_ipv6: true,
        block_plain_dns: true,
        // Never from the bench: boot-time filters would survive a reboot and
        // leave the machine offline before anyone could intervene.
        boot_time: false,
    }
}

// ── Probes ──────────────────────────────────────────────────────────────────

struct Probe {
    label: &'static str,
    target: SocketAddr,
}

fn probes() -> Vec<Probe> {
    vec![
        Probe {
            label: "TCP 1.1.1.1:443 (интернет)",
            target: "1.1.1.1:443".parse().unwrap(),
        },
        Probe {
            label: "TCP 8.8.8.8:53 (DNS наружу)",
            target: "8.8.8.8:53".parse().unwrap(),
        },
        Probe {
            label: "TCP 9.9.9.9:443 (интернет)",
            target: "9.9.9.9:443".parse().unwrap(),
        },
    ]
}

fn reaches(target: SocketAddr) -> bool {
    TcpStream::connect_timeout(&target, PROBE_TIMEOUT).is_ok()
}

/// Loopback must keep working throughout: a kill switch that cuts a machine
/// off from itself breaks the engine's own control channel.
fn loopback_works() -> bool {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return false,
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let handle = std::thread::spawn(move || listener.accept().is_ok());
    let connected = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok();
    connected && handle.join().unwrap_or(false)
}

fn measure(stage: &str) -> Vec<(String, bool)> {
    let mut results: Vec<(String, bool)> = Vec::new();
    for probe in probes() {
        let started = Instant::now();
        let ok = reaches(probe.target);
        println!(
            "   [{stage}] {:<32} {}  ({} мс)",
            probe.label,
            if ok { "прошёл" } else { "заблокирован" },
            started.elapsed().as_millis()
        );
        results.push((probe.label.to_string(), ok));
    }
    let lo = loopback_works();
    println!(
        "   [{stage}] {:<32} {}",
        "петля 127.0.0.1",
        if lo { "прошла" } else { "ЗАБЛОКИРОВАНА" }
    );
    results.push(("петля".to_string(), lo));
    results
}

// ── The test itself ─────────────────────────────────────────────────────────

fn selftest(platform: &NativePlatform) {
    require_elevation(platform);
    let _ = std::io::stdout().flush();

    println!("\n=== Проверка Kill Switch ===\n");
    println!("Внимание: на несколько секунд пропадёт интернет.\n");

    println!("1. До блокировки:");
    let before = measure("до");
    let reachable_before: Vec<&String> = before
        .iter()
        .filter(|(label, ok)| *ok && label != "петля")
        .map(|(label, _)| label)
        .collect();
    if reachable_before.is_empty() {
        fail("интернет недоступен ещё до блокировки — проверять нечего");
    }

    // The safety net. It runs even if this process is killed outright.
    spawn_watchdog(2);
    // And one more, in case the process dies before the watchdog starts.
    let guard = ReleaseOnDrop;

    println!("\n2. Ставлю блокировку без туннеля и без исключений.");
    if let Err(e) = platform.engage_lockdown(&test_policy(None)) {
        abort_locked(platform, &format!("не удалось установить блокировку: {e}"));
    }
    match platform.lockdown_state() {
        Ok(s) => println!("   фильтров в системе: {}", s.filter_count),
        Err(e) => println!("   состояние прочитать не удалось: {e}"),
    }

    println!("\n3. Во время блокировки:");
    let during = measure("во время");

    println!("\n4. Ставлю исключение только для этой программы к 1.1.1.1:443.");
    let own_exe: PathBuf = std::env::current_exe().expect("путь к своему файлу");
    let pinned = BootstrapAllow {
        app_path: own_exe.clone(),
        remote_ip: "1.1.1.1".parse::<IpAddr>().unwrap(),
        remote_port: 443,
        protocol: Protocol::Tcp,
    };
    if let Err(e) = platform.engage_lockdown(&test_policy(Some(pinned))) {
        abort_locked(platform, &format!("не удалось обновить блокировку: {e}"));
    }
    let pinned_ok = reaches("1.1.1.1:443".parse().unwrap());
    let other_ok = reaches("9.9.9.9:443".parse().unwrap());
    println!(
        "   [исключение] разрешённый адрес 1.1.1.1:443   {}",
        if pinned_ok { "прошёл" } else { "заблокирован" }
    );
    println!(
        "   [исключение] посторонний адрес 9.9.9.9:443   {}",
        if other_ok { "ПРОШЁЛ" } else { "заблокирован" }
    );

    println!("\n5. Снимаю блокировку.");
    drop(guard);
    if let Err(e) = platform.release_lockdown() {
        abort_locked(platform, &format!("не удалось снять блокировку: {e}"));
    }
    // Give the stack a moment to notice the rules are gone.
    std::thread::sleep(Duration::from_millis(300));

    println!("\n6. После снятия:");
    let after = measure("после");

    // ── Verdict ─────────────────────────────────────────────────────────────
    println!("\n=== Итог ===");
    let mut failures: Vec<String> = Vec::new();

    for (label, ok) in &during {
        if label == "петля" {
            if !ok {
                failures.push("петля 127.0.0.1 заблокирована — это ломает работу ядра".into());
            }
        } else if *ok {
            failures.push(format!("во время блокировки прошёл трафик: {label}"));
        }
    }

    if !pinned_ok {
        failures.push("исключение не сработало: разрешённый адрес остался заблокирован".into());
    }
    if other_ok {
        failures.push("исключение слишком широкое: прошёл посторонний адрес".into());
    }

    for (label, ok) in &after {
        if label != "петля" && !ok {
            failures.push(format!("после снятия блокировки не восстановился: {label}"));
        }
    }

    clear_watchdog();

    if failures.is_empty() {
        println!("Все проверки пройдены.");
        println!("  • без туннеля наружу не уходит ничего");
        println!("  • петля продолжает работать");
        println!("  • исключение пускает ровно один адрес и ровно одну программу");
        println!("  • после снятия связь возвращается");
    } else {
        for f in &failures {
            println!("  ✗ {f}");
        }
        std::process::exit(1);
    }
}

/// Offers every kind of rule the program can generate to the filtering
/// engine, without enforcing any of it.
///
/// Strict mode is the only path that adds boot-time filters, and no live test
/// had ever reached it. The engine checks each filter as it is added and a
/// single refusal aborts the whole transaction, so a condition it dislikes on
/// those layers would make every connect in strict mode fail. Nothing here is
/// committed: the transaction is abandoned, and the test confirms afterwards
/// that no filter appeared and the network never blinked.
fn dryrun(platform: &NativePlatform) {
    require_elevation(platform);
    println!("\n=== Принимает ли Windows правила строгого режима (без применения) ===\n");

    if platform.lockdown_state().map(|s| s.active).unwrap_or(false) {
        fail("блокировка уже стоит: проверка рассчитана на чистую машину");
    }

    let app = std::env::current_exe().expect("путь к своему файлу");
    let allow = |ip: &str, protocol: Protocol| BootstrapAllow {
        app_path: app.clone(),
        remote_ip: ip.parse::<IpAddr>().unwrap(),
        remote_port: 24901,
        protocol,
    };

    let base = |bootstrap: Vec<BootstrapAllow>, block_ipv6: bool| LockdownPolicy {
        tunnel_interface_luid: Some(0x0035_0080_0100_0000),
        bootstrap,
        allow_lan: true,
        allow_dhcp: true,
        block_ipv6,
        block_plain_dns: true,
        // The point of the exercise.
        boot_time: true,
    };

    let cases: Vec<(&str, LockdownPolicy)> = vec![
        (
            "строгий режим, IPv4-сервер, IPv6 закрыт",
            base(vec![allow("203.0.113.10", Protocol::Tcp)], true),
        ),
        (
            "строгий режим, IPv6 открыт (NDP, DHCPv6, LAN v6)",
            base(vec![allow("203.0.113.10", Protocol::Tcp)], false),
        ),
        (
            "IPv6-сервер, протокол UDP",
            base(vec![allow("2001:db8::7", Protocol::Udp)], false),
        ),
        (
            "несколько серверов, любой протокол",
            base(
                vec![
                    allow("203.0.113.10", Protocol::Any),
                    allow("198.51.100.4", Protocol::Tcp),
                    allow("2001:db8::9", Protocol::Any),
                ],
                false,
            ),
        ),
        (
            "без туннеля и без серверов (первый момент подключения)",
            LockdownPolicy {
                tunnel_interface_luid: None,
                bootstrap: vec![],
                ..base(vec![], true)
            },
        ),
    ];

    let mut failures: Vec<String> = Vec::new();
    for (name, policy) in &cases {
        match platform.validate_lockdown(policy) {
            Ok(()) => println!("  [принято]   {name}"),
            Err(e) => {
                println!("  [ОТКЛОНЕНО] {name}\n              {e}");
                failures.push(format!("{name}: {e}"));
            }
        }
    }

    println!();
    let state = platform.lockdown_state();
    let filters = state.as_ref().map(|s| s.filter_count).unwrap_or(u32::MAX);
    println!(
        "Фильтров в системе после проверки: {}",
        if filters == u32::MAX { "не прочитано".into() } else { filters.to_string() }
    );
    if filters != 0 {
        failures.push(format!("после проверки осталось фильтров: {filters}"));
    }
    let online = reaches("1.1.1.1:443".parse().unwrap());
    println!("TCP 1.1.1.1:443 после проверки: {}", if online { "доступен" } else { "НЕДОСТУПЕН" });
    if !online {
        failures.push("после проверки пропала связь".into());
    }

    println!("\n=== Итог ===");
    if failures.is_empty() {
        println!("Все наборы правил ({}) приняты движком фильтрации, ничего не применено.", cases.len());
    } else {
        for f in &failures {
            println!("  ✗ {f}");
        }
        std::process::exit(1);
    }
}

/// Reads the access list that is actually on the running service's pipe.
///
/// Opens the pipe for `READ_CONTROL` only and asks the kernel for its DACL by
/// handle. Asking by name does not work for pipes (error 87), which is why an
/// earlier attempt failed. This shows what was set, not how a non-admin
/// client fares: that needs a machine with UAC on.
fn pipe_acl() {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};

    const READ_CONTROL: u32 = 0x0002_0000;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    const SE_KERNEL_OBJECT: i32 = 6;

    let name: Vec<u16> = r"\\.\pipe\proxyapp".encode_utf16().chain(Some(0)).collect();
    unsafe {
        let handle = CreateFileW(name.as_ptr(), READ_CONTROL, 3, ptr::null(), OPEN_EXISTING, 0, ptr::null_mut());
        if handle == INVALID_HANDLE_VALUE {
            fail("канал proxyapp не открывается: служба запущена?");
        }
        let mut sd = ptr::null_mut();
        let code = GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        );
        CloseHandle(handle);
        if code != 0 {
            fail(&format!("дескриптор не прочитан, код {code}"));
        }
        let mut text = ptr::null_mut();
        let mut len = 0u32;
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            &mut len,
        ) == 0
        {
            fail("дескриптор не переводится в текст");
        }
        let sddl = String::from_utf16_lossy(std::slice::from_raw_parts(text, len as usize - 1));
        LocalFree(text as _);
        LocalFree(sd as _);

        println!("SDDL канала сейчас: {sddl}");
        let has = |sid: &str| sddl.contains(&format!(";;;{sid})"));
        let mut problems: Vec<&str> = Vec::new();
        for (sid, what) in [("SY", "SYSTEM"), ("BA", "администраторы"), ("IU", "интерактивный пользователь")] {
            println!("  {what:<28} {}", if has(sid) { "есть" } else { "НЕТ" });
            if !has(sid) {
                problems.push(what);
            }
        }
        for (sid, what) in [("WD", "все"), ("AN", "анонимные"), ("NU", "сетевые"), ("BG", "гости")] {
            println!("  {what:<28} {}", if has(sid) { "ЕСТЬ — это дыра" } else { "нет" });
            if has(sid) {
                problems.push(what);
            }
        }
        if !problems.is_empty() {
            std::process::exit(1);
        }
        println!("\nСписок доступа на канале соответствует задуманному.");
    }
}

/// Proves the safety net itself works, without blocking anything.
///
/// Every other test here is only as safe as the watchdog is real, and the
/// watchdog has to be seen to fire before it is trusted. The test arms it for
/// one minute, waits, and reads back what the scheduler says happened. The
/// action is `release`, which on a machine with no lockdown does nothing.
///
/// With `--unlock` the task runs `scripts\unlock.ps1`, the very thing the
/// service tests will rely on, and the test first plants a stale
/// `lockdown_wanted` flag. That is the state left behind when the filters are
/// already gone but the intent was never cleared, and the rescue must clear
/// it even though there is nothing to remove.
fn watchdog_test(platform: &NativePlatform, use_unlock_script: bool) {
    require_elevation(platform);

    match platform.lockdown_state() {
        Ok(state) if state.active => {
            fail("блокировка уже стоит: этот тест рассчитан на чистую машину")
        }
        _ => {}
    }

    println!("\n=== Сторож в планировщике ===\n");
    println!("Блокировки нет и ставиться не будет: задача выполнит `release` вхолостую.\n");

    let state_path = std::path::PathBuf::from(
        std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()),
    )
    .join("proxyapp")
    .join("state.json");
    let original_state = std::fs::read_to_string(&state_path).ok();

    let at = if use_unlock_script {
        let script = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/unlock.ps1")
            .canonicalize()
            .unwrap_or_else(|_| fail("scripts\\unlock.ps1 не найден"));
        let script = script.display().to_string();
        let script = script.strip_prefix(r"\\?\").unwrap_or(&script).to_string();

        if let Some(dir) = state_path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let stale = r#"{"lockdown_wanted": true, "connect_wanted": true, "active_profile": null}"#;
        if std::fs::write(&state_path, stale).is_err() {
            fail("не записать тестовое состояние");
        }
        println!("0. В state.json оставлен залипший флаг lockdown_wanted = true.");

        match proxy_platform::watchdog::arm(
            std::path::Path::new("powershell.exe"),
            &format!("-NoProfile -ExecutionPolicy Bypass -File \"{script}\""),
            1,
        ) {
            Ok(at) => at,
            Err(e) => {
                restore_state(&state_path, &original_state);
                fail(&format!("задачу зарегистрировать не удалось: {e}"))
            }
        }
    } else {
        let exe = std::env::current_exe().expect("путь к своему файлу");
        match proxy_platform::watchdog::arm(&exe, "release", 1) {
            Ok(at) => at,
            Err(e) => fail(&format!("задачу зарегистрировать не удалось: {e}")),
        }
    };
    println!("1. Задача зарегистрирована, сработает в {at}.");

    println!("2. Жду срабатывания (до 100 секунд)…");
    let started = Instant::now();
    let mut result: Option<i64> = None;
    while started.elapsed() < Duration::from_secs(100) {
        std::thread::sleep(Duration::from_secs(5));

        // `unlock.ps1` deletes the very task that launched it as its last
        // step, so the scheduler has nothing left to report. What it did is
        // read off the machine instead: the planted flag is gone.
        if use_unlock_script {
            let current = std::fs::read_to_string(&state_path).unwrap_or_default();
            if !current.contains("\"lockdown_wanted\": true") {
                result = Some(0);
                break;
            }
            continue;
        }

        match proxy_platform::watchdog::last_result() {
            // 267011 (0x41303): "has not run yet". Anything else means it ran.
            Some(code) if code != 267011 => {
                result = Some(code);
                break;
            }
            _ => {}
        }
    }

    proxy_platform::watchdog::disarm();
    println!("3. Задача удалена.");

    let mut flag_cleared = true;
    if use_unlock_script {
        let after = std::fs::read_to_string(&state_path).unwrap_or_default();
        flag_cleared = !after.contains("\"lockdown_wanted\": true");
        if !flag_cleared {
            restore_state(&state_path, &original_state);
        } else if let Some(original) = &original_state {
            // The script cleared the flag; put back everything else the file
            // held (a profile id, remembered addresses) rather than leave the
            // test's replacement behind.
            if !original.contains("\"lockdown_wanted\": true") {
                restore_state(&state_path, &original_state);
            }
        }
    }

    println!("\n=== Итог ===");
    if use_unlock_script && !flag_cleared {
        println!("  ✗ скрипт отработал, но залипший флаг lockdown_wanted остался");
        std::process::exit(1);
    }
    match result {
        Some(0) => println!(
            "Сторож сработал за {} с и завершился успешно (код 0){}.",
            started.elapsed().as_secs(),
            if use_unlock_script {
                "; залипший флаг lockdown_wanted сброшен"
            } else {
                ""
            }
        ),
        Some(code) => {
            println!("  ✗ сторож запустился, но завершился с кодом {code}");
            std::process::exit(1);
        }
        None => {
            println!("  ✗ за 100 секунд сторож так и не сработал");
            std::process::exit(1);
        }
    }
}

fn restore_state(path: &std::path::Path, original: &Option<String>) {
    match original {
        Some(text) => {
            let _ = std::fs::write(path, text);
        }
        None => {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Proves the property the whole design rests on: the rules belong to the
/// operating system, not to this program, so killing the program does not
/// lift them.
fn crashtest(platform: &NativePlatform) {
    require_elevation(platform);

    println!("
=== Переживает ли защита падение программы ===
");

    if !reaches("1.1.1.1:443".parse().unwrap()) {
        fail("интернет недоступен ещё до проверки");
    }
    println!("1. До начала интернет есть.");

    spawn_watchdog(2);

    println!("2. Запускаю отдельный процесс: он ставит блокировку и аварийно завершается.");
    let exe = std::env::current_exe().expect("путь к своему файлу");
    let status = std::process::Command::new(&exe)
        .arg("engage-and-abort")
        .status();
    match status {
        Ok(st) => println!("   процесс завершился: {st}"),
        Err(e) => fail(&format!("не удалось запустить процесс: {e}")),
    }

    println!("3. Процесса больше нет. Смотрю, что осталось в системе:");
    let state = match platform.lockdown_state() {
        Ok(s) => s,
        Err(e) => abort_locked(platform, &format!("состояние прочитать не удалось: {e}")),
    };
    println!(
        "   фильтров: {}, активна: {}",
        state.filter_count, state.active
    );

    let still_blocked = !reaches("1.1.1.1:443".parse().unwrap());
    println!(
        "   TCP 1.1.1.1:443 {}",
        if still_blocked {
            "заблокирован"
        } else {
            "ПРОШЁЛ"
        }
    );

    println!("4. Снимаю блокировку.");
    if let Err(e) = platform.release_lockdown() {
        abort_locked(platform, &format!("не удалось снять: {e}"));
    }
    std::thread::sleep(Duration::from_millis(300));
    let restored = reaches("1.1.1.1:443".parse().unwrap());

    println!("
=== Итог ===");
    let mut failures = Vec::new();
    if !state.active || state.filter_count == 0 {
        failures.push("после падения процесса фильтры исчезли");
    }
    if !still_blocked {
        failures.push("после падения процесса трафик пошёл напрямую");
    }
    if !restored {
        failures.push("после снятия блокировки связь не вернулась");
    }

    clear_watchdog();

    if failures.is_empty() {
        println!("Защита пережила аварийное завершение процесса и снялась только по команде.");
    } else {
        for f in failures {
            println!("  ✗ {f}");
        }
        std::process::exit(1);
    }
}

/// Lifts the lockdown if this process unwinds for any reason.
struct ReleaseOnDrop;

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = NativePlatform::new().release_lockdown();
    }
}

/// Arms the dead man's switch before a lockdown is engaged.
///
/// Delegates to the shared scheduler-backed watchdog; see
/// `proxy_platform::watchdog` for why it is a scheduled task and not a child
/// process.
fn spawn_watchdog(minutes: u32) {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            println!("   сторожа поставить не удалось: {e}");
            return;
        }
    };
    match proxy_platform::watchdog::arm(&exe, "release", minutes) {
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

fn clear_watchdog() {
    proxy_platform::watchdog::disarm();
}
