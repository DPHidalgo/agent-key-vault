//! The main window, and a small one for requests that never takes the keyboard by itself.

use akv_core::paths;
use tauri::{AppHandle, LogicalPosition, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};

const REQUESTS_SIZE: (f64, f64) = (420.0, 460.0);
const FAR_AWAY: f64 = -8000.0;

/// `cargo xtask test-app` uses the real windows, but away from whoever is working on this computer.
fn is_test() -> bool {
    cfg!(debug_assertions) && paths::overridden().is_some() && std::env::var_os("AKV_TEST_SCRIPT").is_some()
}

pub fn show_main(app: &AppHandle) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        #[cfg(target_os = "macos")]
        if !is_test() {
            let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
        }
        let window = app.get_webview_window("main").or_else(|| {
            let mut builder = WebviewWindowBuilder::new(&app, "main", WebviewUrl::App("index.html".into()))
                .title("Agent Key Vault")
                .inner_size(1080.0, 720.0)
                .min_inner_size(860.0, 520.0)
                .on_navigation(is_ours)
                // So a picture of a QR code can be dropped on the page.
                .disable_drag_drop_handler()
                .focused(!is_test());
            #[cfg(target_os = "macos")]
            {
                builder = builder.title_bar_style(tauri::TitleBarStyle::Overlay).hidden_title(true).traffic_light_position(LogicalPosition::new(16.0, 20.0));
            }
            if is_test() {
                builder = builder.position(FAR_AWAY, 100.0);
            }
            let window = builder.build().ok()?;
            let app = app.clone();
            hide_on_close(&window, move || hide_from_dock(&app));
            Some(window)
        });
        if let Some(window) = window {
            let _ = window.unminimize();
            let _ = window.show();
            if !is_test() {
                let _ = window.set_focus();
            }
        }
    });
}

/// `focus` is true only when the person asked for it, for example by clicking a notification.
pub fn show_requests(app: &AppHandle, focus: bool) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        let existing = app.get_webview_window("requests");
        let window = existing.or_else(|| {
            let mut builder = WebviewWindowBuilder::new(&app, "requests", WebviewUrl::App("index.html#requests".into()))
                .title("Agent requests")
                .inner_size(REQUESTS_SIZE.0, REQUESTS_SIZE.1)
                .min_inner_size(360.0, 300.0)
                .always_on_top(true)
                .visible_on_all_workspaces(true)
                .skip_taskbar(true)
                .minimizable(false)
                .maximizable(false)
                .on_navigation(is_ours)
                .focused(focus);
            if let Some(corner) = corner(&app) {
                builder = builder.position(corner.x, corner.y);
            }
            let window = builder.build().ok()?;
            hide_on_close(&window, || {});
            Some(window)
        });
        if let Some(window) = window {
            if !window.is_visible().unwrap_or(false) {
                let _ = window.show();
            }
            if focus && !is_test() {
                let _ = window.set_focus();
            }
        }
    });
}

pub fn hide_requests(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("requests") {
        let _ = window.hide();
    }
}

/// Without windows it's only a menu bar app.
pub fn hide_from_dock(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
    let _ = app;
}

/// The bottom right corner, away from notifications and from most of what people click.
fn corner(app: &AppHandle) -> Option<LogicalPosition<f64>> {
    if is_test() {
        return Some(LogicalPosition::new(FAR_AWAY, 100.0));
    }
    let screen = app.primary_monitor().ok()??;
    let scale = screen.scale_factor();
    let area = screen.work_area();
    let (position, size) = (area.position.to_logical::<f64>(scale), area.size.to_logical::<f64>(scale));
    Some(LogicalPosition::new(position.x + size.width - REQUESTS_SIZE.0 - 16.0, position.y + size.height - REQUESTS_SIZE.1 - 48.0))
}

/// The windows never leave the app's own page.
fn is_ours(url: &tauri::Url) -> bool {
    url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost")
}

fn hide_on_close(window: &WebviewWindow, also: impl Fn() + Send + 'static) {
    let closing = window.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            let _ = closing.hide();
            also();
        }
    });
}
