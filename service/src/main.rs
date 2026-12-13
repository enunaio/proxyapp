//! proxyapp-service — the privileged half of the program.
//!
//! It owns the firewall rules, the network engine and the credentials. The
//! interface owns none of those and can only ask, over a named pipe whose
//! access control is described in `proxy-ipc`.
//!
//! Run without arguments it expects to be started by the service manager.
//!
//!   proxyapp-service.exe --install            зарегистрировать службу
//!   proxyapp-service.exe --uninstall          удалить службу
//!   proxyapp-service.exe --console            запустить в консоли
//!   proxyapp-service.exe --status             что сейчас в системе
//!   proxyapp-service.exe --release-lockdown   аварийно снять блокировку

mod ipc_server;
mod orchestrator;
mod store;
mod updater;
#[cfg(windows)]
mod winservice;

use std::sync::Arc;

use anyhow::{Context, Result};
use proxy_engine::Engine;
use proxy_platform::{NativePlatform, PlatformNetwork};

use crate::orchestrator::{data_dir, engine_paths, Orchestrator};
use crate::store::Store;

pub const SERVICE_NAME: &str = "proxyapp";
pub const SERVICE_DISPLAY_NAME: &str = "proxyapp — защищённый туннель";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("");

    match command {
        "--console" => {
            init_logging(true)?;
            runtime()?.block_on(run_service_body(shutdown_on_ctrl_c()))
        }
        "--release-lockdown" => release_lockdown(),
        "--status" => show_status(),
        // The three below are what an update needs to decide and to verify.
        "--is-idle" => std::process::exit(if is_idle() { 0 } else { 1 }),
        "--health" => {
            let expected = args.get(1).cloned().unwrap_or_else(|| VERSION.to_string());
            let ok = runtime()?.block_on(answers_as(&expected));
            std::process::exit(if ok { 0 } else { 1 })
        }
        "--check-update" => runtime()?.block_on(check_update()),
        "--install" => {
            #[cfg(windows)]
            {
                winservice::install()?;
                println!("Служба «{SERVICE_NAME}» зарегистрирована и запущена.");
                Ok(())
            }
            #[cfg(not(windows))]
            anyhow::bail!("служба Windows недоступна на этой системе")
        }
        "--uninstall" => {
            #[cfg(windows)]
            {
                winservice::uninstall()?;
                println!("Служба «{SERVICE_NAME}» удалена.");
                println!("Блокировка, если она стояла, осталась. Снять: --release-lockdown");
                Ok(())
            }
            #[cfg(not(windows))]
            anyhow::bail!("служба Windows недоступна на этой системе")
        }
        "--help" | "-h" => {
            print_help();
            Ok(())
        }
        "" => {
            // Started by the service manager, or by a person with no idea
            // what this file is. Try the first; explain if it was the second.
            #[cfg(windows)]
            {
                if let Err(e) = winservice::start_dispatcher() {
                    eprintln!("Эта программа запускается диспетчером служб Windows.");
                    eprintln!("({e})");
                    eprintln!();
                    print_help();
                    std::process::exit(1);
                }
                Ok(())
            }
            #[cfg(not(windows))]
            {
                print_help();
                Ok(())
            }
        }
        other => {
            eprintln!("неизвестный ключ: {other}");
            print_help();
            std::process::exit(2);
        }
    }
}

fn print_help() {
    println!("proxyapp-service {VERSION}");
    println!();
    println!("  --install            зарегистрировать и запустить службу");
    println!("  --uninstall          остановить и удалить службу");
    println!("  --console            запустить в консоли, для отладки");
    println!("  --status             показать состояние блокировки и туннеля");
    println!("  --release-lockdown   аварийно снять блокировку трафика");
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        // Two workers is plenty: the service spends its life asleep between
        // one-second ticks. The point is to stay out of the way.
        .worker_threads(2)
        .enable_all()
        .build()
        .context("не создать среду выполнения")
}

/// The service body, shared by the console mode and the service manager.
///
/// `shutdown` resolves when it is time to stop.
pub async fn run_service_body(
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let platform = Arc::new(NativePlatform::new());
    if !platform.is_elevated() {
        anyhow::bail!(
            "нужны права администратора: служба управляет правилами брандмауэра"
        );
    }

    let store = Arc::new(Store::open(&data_dir())?);
    let paths = engine_paths();
    let engine = Engine::new(paths).context(
        "сетевое ядро не найдено или повреждено; выполните scripts\\fetch-vendor.ps1",
    )?;
    let engine_version = engine.version().map(str::to_string);

    tracing::info!(version = VERSION, engine = ?engine_version, "proxyapp-service");

    let (handle, task) = Orchestrator::spawn(
        Arc::clone(&store),
        Arc::clone(&platform),
        engine,
    );

    let pending = updater::Pending::default();
    let updating = tokio::spawn(updater::run(
        Arc::clone(&store),
        handle.clone(),
        Arc::clone(&pending),
    ));

    let server = Arc::new(ipc_server::Server {
        pending_update: pending,
        store,
        platform,
        orchestrator: handle.clone(),
        service_version: VERSION.to_string(),
        engine_version,
    });

    let serving = tokio::spawn({
        let server = Arc::clone(&server);
        async move {
            if let Err(e) = server.serve().await {
                tracing::error!(error = %e, "канал управления закрылся");
            }
        }
    });

    shutdown.await;
    tracing::info!("получен сигнал остановки");

    handle.shutdown().await;
    serving.abort();
    updating.abort();
    task.abort();
    Ok(())
}

async fn shutdown_on_ctrl_c() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Emergency exit: take the firewall rules off without starting anything.
///
/// Deliberately does the least possible — no store, no engine, no runtime —
/// so that it still works when whatever broke has broken everything else.
fn release_lockdown() -> Result<()> {
    let platform = NativePlatform::new();
    if !platform.is_elevated() {
        anyhow::bail!("нужны права администратора");
    }

    // The order matters, and each step exists because skipping it leaves a
    // way for the lockdown to come back.
    //
    //  1. Withdraw the intent first. A service that is still running, or one
    //     that starts later, re-engages whatever the stored state says it
    //     should; removing filters while the state still demands them only
    //     buys time.
    //  2. Stop the service. If it is alive and reconnecting, its next retry
    //     calls `engage_lockdown`, and the block returns within seconds of
    //     the person being told the internet is back.
    //  3. Take the filters off.
    //  4. Withdraw the intent again, in case the service wrote state while
    //     shutting down.
    withdraw_intent();
    let was_running = stop_running_service();

    match platform.lockdown_state() {
        Ok(state) if state.active => println!("Снимаю {} фильтров…", state.filter_count),
        Ok(_) => println!("Фильтров в системе нет."),
        Err(e) => println!("Состояние прочитать не удалось ({e}), всё равно пробую снять."),
    }
    platform
        .release_lockdown()
        .context("снять блокировку не удалось")?;

    withdraw_intent();

    // Bring the service back if it was there. Left stopped, the interface
    // would tell the person "служба не отвечает" until the next reboot, right
    // after they used the very command meant to make things work again. This
    // is safe now, and only now: the intent has been withdrawn, so on start
    // the service finds nothing that asks it to block anything.
    #[cfg(windows)]
    if was_running {
        if winservice::start_if_registered() {
            println!("Служба {SERVICE_NAME} запущена снова, блокировки она не ставит.");
        } else {
            println!("Службу {SERVICE_NAME} запустить не удалось; запустите её вручную.");
        }
    }
    #[cfg(not(windows))]
    let _ = was_running;

    println!("Готово. Интернет должен работать.");
    Ok(())
}

/// Clears everything that would make a service put the lockdown back.
///
/// Safe to call whether or not a lockdown exists: the stale flag is exactly
/// what is left behind when the filters are already gone, which is why this
/// runs even when there is nothing to remove.
fn withdraw_intent() {
    let Ok(store) = Store::open(&data_dir()) else {
        return;
    };

    let mut state = store.state();
    if state.lockdown_wanted || state.connect_wanted {
        state.lockdown_wanted = false;
        state.connect_wanted = false;
        let _ = store.save_state(&state);
    }

    let mut settings = store.settings();
    if settings.strict_kill_switch {
        settings.strict_kill_switch = false;
        let _ = store.save_settings(&settings);
        println!("Строгий режим выключен, иначе служба восстановила бы блокировку.");
    }
}

/// Stops the Windows service if one is registered and running. Returns
/// whether it was running, so the caller can start it again afterwards.
///
/// Best effort: the emergency command must not fail merely because the
/// service was never installed, or because it is a console process started by
/// hand during development. `scripts\unlock.ps1` covers that second case.
fn stop_running_service() -> bool {
    #[cfg(windows)]
    {
        if !winservice::is_running() {
            return false;
        }
        println!("Останавливаю службу {SERVICE_NAME}…");
        if !winservice::stop_and_wait(std::time::Duration::from_secs(10)) {
            println!(
                "Служба не остановилась за 10 секунд; продолжаю, но она может вернуть блокировку."
            );
        }
        true
    }
    #[cfg(not(windows))]
    false
}

/// Nothing connected, nothing blocked, nothing asking to be: safe to replace
/// the program.
fn is_idle() -> bool {
    let platform = NativePlatform::new();
    let quiet = matches!(platform.lockdown_state(), Ok(s) if !s.active)
        && matches!(
            platform.find_interface(proxy_engine::TUN_INTERFACE_NAME),
            Ok(None)
        );
    quiet && Store::open(&data_dir()).is_ok_and(|s| !s.state().lockdown_wanted)
}

/// Whether a running service answers on the pipe and is of this version.
async fn answers_as(expected: &str) -> bool {
    use proxy_ipc::protocol::{Request, Response, PROTOCOL_VERSION};
    use proxy_ipc::transport;

    let attempt = async {
        let client = transport::connect(proxy_ipc::transport::PIPE_NAME).await.ok()?;
        let (read, mut write) = tokio::io::split(client);
        let hello = serde_json::to_string(&Request::Hello {
            version: PROTOCOL_VERSION,
        })
        .ok()?;
        transport::write_message(&mut write, &hello).await.ok()?;
        let line = transport::read_message(&mut tokio::io::BufReader::new(read))
            .await
            .ok()??;
        match serde_json::from_str(&line).ok()? {
            Response::Hello {
                service_version, ..
            } => Some(service_version == expected),
            _ => None,
        }
    };
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(5), attempt).await,
        Ok(Some(true))
    )
}

/// Finds, downloads and verifies the latest release without installing it.
async fn check_update() -> Result<()> {
    println!("установлена версия {VERSION}");
    let target = data_dir().join("updates").join("check");
    match updater::fetch(&target).await? {
        Some(found) => println!("есть версия {}: скачана, подпись сходится", found.version),
        None => println!("новее нет"),
    }
    let _ = std::fs::remove_dir_all(target);
    Ok(())
}

fn show_status() -> Result<()> {
    let platform = NativePlatform::new();
    println!("proxyapp-service {VERSION}");
    println!("права администратора: {}", yes_no(platform.is_elevated()));

    match platform.lockdown_state() {
        Ok(state) => println!(
            "блокировка: {}, фильтров {}",
            yes_no(state.active),
            state.filter_count
        ),
        Err(e) => println!("блокировка: состояние не прочитано ({e})"),
    }

    match platform.find_interface(proxy_engine::TUN_INTERFACE_NAME) {
        Ok(Some(iface)) => println!("туннель: поднят, LUID {:#x}", iface.luid),
        Ok(None) => println!("туннель: не поднят"),
        Err(e) => println!("туннель: {e}"),
    }

    let dir = data_dir();
    println!("данные: {}", dir.display());
    if let Ok(store) = Store::open(&dir) {
        let state = store.state();
        let settings = store.settings();
        println!("профилей сохранено: {}", store.profiles().len());
        println!("строгий режим: {}", yes_no(settings.strict_kill_switch));
        println!("блокировка должна стоять: {}", yes_no(state.lockdown_wanted));
    }
    Ok(())
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "да"
    } else {
        "нет"
    }
}

/// Logging goes to a file under ProgramData, and to the console when asked.
///
/// The file is what makes a problem on someone else's machine diagnosable,
/// so it is written even when nobody is watching. It never contains a
/// password: the `Secret` type cannot be printed, and errors are built from
/// fixed strings.
fn init_logging(console: bool) -> Result<()> {
    use tracing_subscriber::prelude::*;

    let log_dir = data_dir().join("logs");
    std::fs::create_dir_all(&log_dir).ok();

    let file = tracing_appender::rolling::daily(&log_dir, "service.log");
    let filter = tracing_subscriber::EnvFilter::try_from_env("PROXYAPP_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    let registry = tracing_subscriber::registry().with(filter).with(
        tracing_subscriber::fmt::layer()
            .with_writer(file)
            .with_ansi(false),
    );

    if console {
        registry
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stdout))
            .init();
    } else {
        registry.init();
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn init_service_logging() -> Result<()> {
    init_logging(false)
}
