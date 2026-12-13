//! Registration with, and life under, the Windows service manager.
//!
//! Running as a service is not a convenience here. It is what lets the
//! protection exist before anyone logs in, survive the interface being
//! closed, and come back after a reboot without a person having to remember
//! to start it.

use std::ffi::OsString;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::{SERVICE_DISPLAY_NAME, SERVICE_NAME};

const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Hands control to the service manager. Fails when not started by it.
pub fn start_dispatcher() -> Result<()> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("диспетчер служб не принял программу")?;
    Ok(())
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run() {
        // Nowhere to print to; the log file is the only record.
        tracing::error!(error = %e, "служба завершилась с ошибкой");
    }
}

fn run() -> Result<()> {
    let _ = crate::init_service_logging();

    let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>();

    let event_handler = move |control| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .context("не зарегистрировать обработчик управления")?;

    let set_state = |state: ServiceState, wait_hint: Duration| ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: match state {
            ServiceState::Running => ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            _ => ServiceControlAccept::empty(),
        },
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint,
        process_id: None,
    };

    status_handle.set_service_status(set_state(
        ServiceState::StartPending,
        Duration::from_secs(30),
    ))?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("не создать среду выполнения")?;

    status_handle.set_service_status(set_state(ServiceState::Running, Duration::default()))?;

    let shutdown = async move {
        // The control handler is not async, so the signal crosses over on a
        // blocking thread rather than being polled.
        let _ = tokio::task::spawn_blocking(move || shutdown_rx.recv()).await;
    };

    let result = runtime.block_on(crate::run_service_body(shutdown));

    status_handle.set_service_status(set_state(
        ServiceState::StopPending,
        Duration::from_secs(15),
    ))?;

    // Give the orchestrator's teardown a moment before the process exits.
    runtime.shutdown_timeout(Duration::from_secs(10));

    let exit_code = match &result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(e) => {
            tracing::error!(error = %e, "служба останавливается из-за ошибки");
            // 1 is "incorrect function"; the log carries the real reason.
            ServiceExitCode::ServiceSpecific(1)
        }
    };

    status_handle.set_service_status(ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    result
}

/// Registers the service and starts it.
pub fn install() -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("нет доступа к диспетчеру служб: нужны права администратора")?;

    let binary = std::env::current_exe().context("не определить путь к себе")?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: SERVICE_TYPE,
        // Automatic: the protection has to be in place before anyone logs in.
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: binary,
        launch_arguments: vec![],
        dependencies: vec![
            // The filtering engine. Starting before it means the first
            // attempt to install rules would fail.
            windows_service::service::ServiceDependency::Service(OsString::from("BFE")),
        ],
        // LocalSystem: creating a TUN adapter and writing WFP filters both
        // require it.
        account_name: None,
        account_password: None,
    };

    let service = match manager.create_service(
        &info,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(e))
            if e.raw_os_error() == Some(1073) =>
        {
            // ERROR_SERVICE_EXISTS: an update, not a problem.
            manager
                .open_service(
                    SERVICE_NAME,
                    ServiceAccess::CHANGE_CONFIG
                        | ServiceAccess::START
                        | ServiceAccess::QUERY_STATUS
                        | ServiceAccess::STOP,
                )
                .context("служба уже есть, но открыть её не удалось")?
        }
        Err(e) => return Err(e).context("не создать службу"),
    };

    service
        .set_description(
            "Направляет весь трафик компьютера через личный прокси и блокирует \
             прямые соединения, когда туннеля нет.",
        )
        .ok();

    match service.start(&[] as &[&std::ffi::OsStr]) {
        Ok(()) => {}
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1056) => {
            // ERROR_SERVICE_ALREADY_RUNNING.
        }
        Err(e) => return Err(e).context("служба создана, но не запустилась"),
    }
    Ok(())
}

/// Stops and deletes the service.
///
/// The firewall rules are deliberately left alone: removing the service is
/// not the same decision as opening the machine up, and `--release-lockdown`
/// is the command that makes that decision explicit.
pub fn uninstall() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("нет доступа к диспетчеру служб: нужны права администратора")?;

    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        )
        .context("служба не найдена")?;

    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(300));
            if service.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
        }
    }

    service.delete().context("не удалить службу")?;
    Ok(())
}

/// Whether the service is registered and currently running.
///
/// Asks the service manager through its API. The command-line `sc query`
/// prints a localised, human-oriented report, and this project has already
/// been bitten twice by logic that depended on the language of a system
/// message.
pub fn is_running() -> bool {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return false;
    };
    let Ok(service) = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
        return false;
    };
    matches!(
        service.query_status().map(|s| s.current_state),
        Ok(ServiceState::Running) | Ok(ServiceState::StartPending)
    )
}

/// Stops the service and waits for it. Returns whether it ended up stopped.
pub fn stop_and_wait(timeout: Duration) -> bool {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return false;
    };
    let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
    ) else {
        return false;
    };

    if matches!(
        service.query_status().map(|s| s.current_state),
        Ok(ServiceState::Stopped)
    ) {
        return true;
    }
    let _ = service.stop();

    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(300));
        if matches!(
            service.query_status().map(|s| s.current_state),
            Ok(ServiceState::Stopped)
        ) {
            return true;
        }
    }
    false
}

/// Starts the service if it is registered and not already running.
pub fn start_if_registered() -> bool {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return false;
    };
    let Ok(service) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::START,
    ) else {
        return false;
    };
    if matches!(
        service.query_status().map(|s| s.current_state),
        Ok(ServiceState::Running)
    ) {
        return true;
    }
    service.start(&[] as &[&std::ffi::OsStr]).is_ok()
}
