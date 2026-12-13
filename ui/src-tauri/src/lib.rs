//! The interface process.
//!
//! It runs with ordinary user rights and holds no privilege of its own: no
//! firewall access, no credentials, no network engine. Everything it can do
//! is a message in the fixed vocabulary of `proxy-ipc`, which the service
//! validates again on arrival. If this process is compromised, the attacker
//! gains what a person sitting at the keyboard already has, and nothing more.

mod autostart;
mod client;
mod tray;

use proxy_core::{ProxyProfile, Settings};
use proxy_ipc::protocol::{Request, Response, StatusSnapshot};
use serde::Serialize;

/// What the service told us about itself at startup.
#[derive(Serialize, Clone, Default)]
pub struct ServiceInfo {
    pub available: bool,
    pub service_version: Option<String>,
    pub engine_version: Option<String>,
    pub error: Option<String>,
}

#[tauri::command]
async fn service_info() -> ServiceInfo {
    match client::handshake().await {
        Ok((service_version, engine_version)) => ServiceInfo {
            available: true,
            service_version: Some(service_version),
            engine_version,
            error: None,
        },
        Err(error) => ServiceInfo {
            available: false,
            error: Some(error),
            ..Default::default()
        },
    }
}

#[tauri::command]
async fn status() -> Result<StatusSnapshot, String> {
    match client::call_ok(Request::Status).await? {
        Response::Status(snapshot) => Ok(*snapshot),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn list_profiles() -> Result<Vec<ProxyProfile>, String> {
    match client::call_ok(Request::ListProfiles).await? {
        Response::Profiles(profiles) => Ok(profiles),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn add_profile_from_url(name: String, url: String) -> Result<Vec<ProxyProfile>, String> {
    match client::call_ok(Request::AddProfileFromUrl { name, url }).await? {
        Response::Profiles(profiles) => Ok(profiles),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn save_profile(
    profile: ProxyProfile,
    password: Option<String>,
) -> Result<Vec<ProxyProfile>, String> {
    match client::call_ok(Request::SaveProfile { profile, password }).await? {
        Response::Profiles(profiles) => Ok(profiles),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn delete_profile(id: String) -> Result<Vec<ProxyProfile>, String> {
    match client::call_ok(Request::DeleteProfile { id }).await? {
        Response::Profiles(profiles) => Ok(profiles),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn test_profile(id: String) -> Result<u64, String> {
    match client::call_ok(Request::TestProfile { id }).await? {
        Response::TestResult { latency_ms } => Ok(latency_ms),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn connect(profile_id: String) -> Result<(), String> {
    client::call_ok(Request::Connect { profile_id }).await.map(|_| ())
}

#[tauri::command]
async fn disconnect() -> Result<(), String> {
    client::call_ok(Request::Disconnect).await.map(|_| ())
}

#[tauri::command]
async fn get_settings() -> Result<Settings, String> {
    match client::call_ok(Request::GetSettings).await? {
        Response::Settings(settings) => Ok(settings),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn save_settings(settings: Settings) -> Result<Settings, String> {
    match client::call_ok(Request::SaveSettings { settings }).await? {
        Response::Settings(settings) => Ok(settings),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn diagnostics() -> Result<proxy_core::diagnostics::DiagnosticsReport, String> {
    match client::call_ok(Request::Diagnostics).await? {
        Response::Diagnostics(report) => Ok(*report),
        other => Err(unexpected(&other)),
    }
}

#[tauri::command]
async fn logs(lines: u32) -> Result<Vec<String>, String> {
    match client::call_ok(Request::Logs { lines }).await? {
        Response::Logs(lines) => Ok(lines),
        other => Err(unexpected(&other)),
    }
}

/// Whether the window starts with the session. Separate from the settings
/// the service keeps, because this one belongs to the logged-in user and is
/// stored in their own registry hive.
#[tauri::command]
fn get_autostart() -> autostart::Autostart {
    autostart::read()
}

#[tauri::command]
fn set_autostart(enabled: bool, minimized: bool) -> Result<autostart::Autostart, String> {
    autostart::write(enabled, minimized)
        .map_err(|e| format!("Не удалось изменить автозапуск: {e}"))?;
    Ok(autostart::read())
}

/// Lifting the lockdown on purpose. The interface asks the person to confirm
/// first; the service does the deed.
#[tauri::command]
async fn release_lockdown() -> Result<(), String> {
    client::call_ok(Request::ReleaseLockdown).await.map(|_| ())
}

fn unexpected(response: &Response) -> String {
    format!("Служба ответила не тем: {response:?}")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // First, as the plugin requires. A second launch must not add a second
        // tray icon: it brings the running window forward instead.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !args.iter().any(|a| a == autostart::MINIMIZED_FLAG) {
                tray::show_window(app);
            }
        }))
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            tray::setup(app.handle())?;
            // The window starts hidden so that a minimised launch never
            // flashes it.
            if !std::env::args().any(|a| a == autostart::MINIMIZED_FLAG) {
                tray::show_window(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // The cross hides the window; «Выход» in the tray closes the program.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            service_info,
            status,
            list_profiles,
            add_profile_from_url,
            save_profile,
            delete_profile,
            test_profile,
            connect,
            disconnect,
            get_settings,
            save_settings,
            diagnostics,
            logs,
            release_lockdown,
            get_autostart,
            set_autostart,
        ])
        .run(tauri::generate_context!())
        .expect("интерфейс не запустился");
}
