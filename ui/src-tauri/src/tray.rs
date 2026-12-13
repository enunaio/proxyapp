//! The notification-area icon, and everything that has to keep working while
//! the window is hidden.
//!
//! The window spends most of its life closed once there is a tray icon, and a
//! hidden WebView may have its timers throttled or suspended. So the two jobs
//! that must not stop — keeping the menu label truthful and announcing that
//! the tunnel went away — live here, not in the page.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use proxy_core::Settings;
use proxy_ipc::protocol::{Request, Response, StatusSnapshot};
use tauri::menu::{Menu, MenuItem};
use tauri::image::Image;
use tauri::tray::{MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Wry};
use tauri_plugin_notification::NotificationExt;

use crate::client;

/// Short enough that the orange of a connection that takes about a second is
/// still seen. Asking for the status costs the service next to nothing.
const POLL_EVERY: Duration = Duration::from_millis(500);
/// How long "Выход" waits for the service before closing anyway.
const EXIT_DISCONNECT_LIMIT: Duration = Duration::from_secs(8);

/// Set while a tray command is in flight, so a double click on the menu item
/// cannot start a second connect on top of the first.
static BUSY: AtomicBool = AtomicBool::new(false);

/// Kept in managed state: dropping the icon handle removes it from the tray.
struct Tray {
    icon: TrayIcon<Wry>,
    toggle: MenuItem<Wry>,
    /// What the icon shows now, so it is only replaced when it changes.
    shown: Mutex<Light>,
}

/// The colour behind the mask: the state of the protection at a glance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Light {
    /// White: the tunnel is off.
    Off,
    /// Orange: on its way up or down.
    Busy,
    /// Green: connected.
    On,
    /// Red: something is wrong, whatever it is.
    Trouble,
}

fn light(kind: &str) -> Light {
    match kind {
        "disconnected" => Light::Off,
        "connecting" | "disconnecting" => Light::Busy,
        "connected" => Light::On,
        // Reconnecting means the internet has just stopped working; an
        // unknown state or a silent service is no better.
        _ => Light::Trouble,
    }
}

fn picture(light: Light) -> Image<'static> {
    match light {
        Light::Off => tauri::include_image!("icons/tray/off.png"),
        Light::Busy => tauri::include_image!("icons/tray/busy.png"),
        Light::On => tauri::include_image!("icons/tray/on.png"),
        Light::Trouble => tauri::include_image!("icons/tray/error.png"),
    }
}

pub fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    let toggle = MenuItem::with_id(app, "toggle", "Включить", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&toggle, &quit])?;

    let builder = TrayIconBuilder::new()
        .icon(picture(Light::Off))
        .tooltip("proxyapp")
        .menu(&menu)
        // Otherwise the first click of a double click opens the menu.
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "toggle" => on_toggle(app.clone()),
            "quit" => on_quit(app.clone()),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } = event
            {
                show_window(tray.app_handle());
            }
        });
    let icon = builder.build(app)?;

    app.manage(Tray {
        icon,
        toggle,
        shown: Mutex::new(Light::Off),
    });
    tauri::async_runtime::spawn(watch(app.clone()));
    Ok(())
}

async fn current_status() -> Result<Box<StatusSnapshot>, String> {
    match client::call_ok(Request::Status).await? {
        Response::Status(snapshot) => Ok(snapshot),
        other => Err(format!("Служба ответила не тем: {other:?}")),
    }
}

async fn current_settings() -> Option<Settings> {
    match client::call_ok(Request::GetSettings).await {
        Ok(Response::Settings(settings)) => Some(settings),
        _ => None,
    }
}

/// What the menu item should say in a given state: anything that is trying to
/// be connected offers to stop, anything else offers to start.
fn toggle_label(kind: &str) -> &'static str {
    match kind {
        "connected" | "connecting" | "reconnecting" => "Выключить",
        _ => "Включить",
    }
}

fn tooltip(kind: &str) -> &'static str {
    match kind {
        "connected" => "proxyapp — подключено",
        "connecting" => "proxyapp — подключение",
        "reconnecting" => "proxyapp — восстановление, трафик заблокирован",
        "failed" => "proxyapp — не удалось подключиться",
        _ => "proxyapp — отключено",
    }
}

/// The message worth interrupting someone for, if this change is one.
fn announcement(
    previous: &str,
    current: &str,
    reason: Option<&str>,
) -> Option<(&'static str, String)> {
    if previous == current {
        return None;
    }
    match current {
        "reconnecting" => Some((
            "Туннель потерян",
            format!(
                "{}. Трафик заблокирован, идёт восстановление.",
                reason.unwrap_or("Соединение с прокси прервано")
            ),
        )),
        "connected" if previous == "reconnecting" => Some((
            "Соединение восстановлено",
            "Трафик снова идёт через туннель.".to_string(),
        )),
        "failed" => Some((
            "Подключиться не удалось",
            format!(
                "{}. Интернет остаётся заблокированным.",
                reason.unwrap_or("Прокси недоступен")
            ),
        )),
        _ => None,
    }
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    // A notification that cannot be shown is not worth failing over.
    let _ = app.notification().builder().title(title).body(body).show();
}

async fn watch(app: AppHandle) {
    let mut previous: Option<String> = None;
    loop {
        match current_status().await {
            Ok(status) => {
                let kind = status.state.kind.clone();
                apply(&app, toggle_label(&kind), tooltip(&kind), light(&kind));
                if let Some(before) = &previous {
                    if let Some((title, body)) =
                        announcement(before, &kind, status.last_error.as_deref())
                    {
                        if current_settings().await.map_or(true, |s| s.notifications) {
                            notify(&app, title, &body);
                        }
                    }
                }
                previous = Some(kind);
            }
            Err(_) => apply(
                &app,
                "Включить",
                "proxyapp — служба не отвечает",
                Light::Trouble,
            ),
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
}

fn apply(app: &AppHandle, label: &str, hint: &str, light: Light) {
    if let Some(tray) = app.try_state::<Tray>() {
        let _ = tray.toggle.set_text(label);
        let _ = tray.icon.set_tooltip(Some(hint));
        if let Ok(mut shown) = tray.shown.lock() {
            if *shown != light && tray.icon.set_icon(Some(picture(light))).is_ok() {
                *shown = light;
            }
        }
    }
}

fn on_toggle(app: AppHandle) {
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        if let Err(message) = toggle(&app).await {
            notify(&app, "proxyapp", &message);
            show_window(&app);
        }
        BUSY.store(false, Ordering::SeqCst);
    });
}

async fn toggle(app: &AppHandle) -> Result<(), String> {
    let status = current_status().await?;
    if toggle_label(&status.state.kind) == "Выключить" {
        return client::call_ok(Request::Disconnect).await.map(|_| ());
    }

    let profiles = match client::call_ok(Request::ListProfiles).await? {
        Response::Profiles(profiles) => profiles,
        other => return Err(format!("Служба ответила не тем: {other:?}")),
    };
    // The same choice the dashboard makes: the selected server, else the first.
    let selected = current_settings().await.and_then(|s| s.active_profile);
    let chosen = profiles
        .iter()
        .find(|p| Some(&p.id) == selected.as_ref())
        .or_else(|| profiles.first());

    match chosen {
        Some(profile) => client::call_ok(Request::Connect {
            profile_id: profile.id.clone(),
        })
        .await
        .map(|_| ()),
        None => {
            // Nothing to connect to yet: the window is where one is added.
            show_window(app);
            Ok(())
        }
    }
}

/// Closes the program for good: the tunnel is taken down first, so that
/// nothing of the application is left working unseen. In strict mode the
/// service keeps the block, exactly as it would after «Отключиться».
fn on_quit(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let farewell = async {
            if let Ok(status) = current_status().await {
                if status.state.kind != "disconnected" {
                    let _ = client::call(Request::Disconnect).await;
                }
            }
        };
        let _ = tokio::time::timeout(EXIT_DISCONNECT_LIMIT, farewell).await;
        app.exit(0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_offers_to_stop_anything_that_wants_to_be_connected() {
        for kind in ["connected", "connecting", "reconnecting"] {
            assert_eq!(toggle_label(kind), "Выключить", "{kind}");
        }
        for kind in ["disconnected", "failed", "disconnecting"] {
            assert_eq!(toggle_label(kind), "Включить", "{kind}");
        }
    }

    #[test]
    fn the_colour_follows_the_state() {
        assert_eq!(light("disconnected"), Light::Off);
        assert_eq!(light("connecting"), Light::Busy);
        assert_eq!(light("connected"), Light::On);
        for bad in ["reconnecting", "failed", "что-то новое"] {
            assert_eq!(light(bad), Light::Trouble, "{bad}");
        }
    }

    #[test]
    fn only_real_changes_are_announced() {
        assert!(announcement("connected", "connected", None).is_none());
        assert!(announcement("disconnected", "connecting", None).is_none());
        assert!(announcement("connecting", "connected", None).is_none());
        assert!(announcement("connected", "reconnecting", None).is_some());
        assert!(announcement("reconnecting", "connected", None).is_some());
        assert!(announcement("reconnecting", "failed", Some("нет связи"))
            .is_some_and(|(_, body)| body.contains("нет связи")));
    }
}
