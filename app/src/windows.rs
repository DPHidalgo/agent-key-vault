//! The main window, and what shows the requests without taking the keyboard: a notice on a Mac, and a small window elsewhere.

use akv_core::paths;
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent,
    utils::config::BackgroundThrottlingPolicy::Disabled,
};

const MAIN_SIZE: (f64, f64) = (1080.0, 720.0);
#[cfg(not(target_os = "macos"))]
const REQUESTS_SIZE: (f64, f64) = (420.0, 460.0);
const TITLE_BAR: f64 = 32.0;
pub const FAR_AWAY: f64 = -8000.0;
pub const REQUESTS: &str = "requests";

/// `cargo xtask test-app` uses the real windows, but away from whoever is working on this computer.
pub fn is_test() -> bool {
    cfg!(debug_assertions) && paths::overridden().is_some() && std::env::var_os("AKV_TEST_SCRIPT").is_some()
}

pub fn show_main(app: &AppHandle) {
    show_page(app, None);
}

/// Opens the main window on one of its pages, or as it was.
pub fn show_page(app: &AppHandle, page: Option<&'static str>) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        #[cfg(target_os = "macos")]
        if !is_test() {
            let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
        }
        let existing = app.get_webview_window("main");
        if existing.is_some() {
            let _ = page.map(|page| app.emit_to("main", "go", page));
        }
        let window = existing.or_else(|| {
            let url = page.map_or("index.html".into(), |page| format!("index.html?{page}"));
            let mut builder = fixed(&app, "main", &url, MAIN_SIZE)
                .title("Agent Key Vault")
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

/// `focus` is true only when the person asked for it, for example from the menu of the icon.
#[cfg(target_os = "macos")]
pub fn show_requests(app: &AppHandle, focus: bool) {
    crate::alerts::notice::open(app, focus);
}

/// `focus` is true only when the person asked for it, for example by clicking a notification.
#[cfg(not(target_os = "macos"))]
pub fn show_requests(app: &AppHandle, focus: bool) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        let existing = app.get_webview_window(REQUESTS);
        let window = existing.or_else(|| {
            let mut builder = fixed(&app, REQUESTS, "index.html#requests", REQUESTS_SIZE)
                .title("Agent requests")
                .always_on_top(true)
                .visible_on_all_workspaces(true)
                .skip_taskbar(true)
                .minimizable(false)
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
    // The notice leaves by itself, once it has said how it went.
    #[cfg(not(target_os = "macos"))]
    if let Some(window) = app.get_webview_window(REQUESTS) {
        let _ = window.hide();
    }
    let _ = app;
}

/// Without windows it's only a menu bar app.
pub fn hide_from_dock(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);
    let _ = app;
}

/// A page that nobody sees goes to sleep after a while. That's good for the battery, but the test would stop with it.
pub fn awake<'a>(builder: WebviewWindowBuilder<'a, tauri::Wry, AppHandle>) -> WebviewWindowBuilder<'a, tauri::Wry, AppHandle> {
    if is_test() { builder.background_throttling(Disabled) } else { builder }
}

/// A window whose size nobody can change. It's only smaller on a screen where it wouldn't fit.
fn fixed<'a>(app: &'a AppHandle, label: &str, page: &str, (width, height): (f64, f64)) -> WebviewWindowBuilder<'a, tauri::Wry, AppHandle> {
    let (width, height) = desk(app).map_or((width, height), |(_, desk)| (width.min(desk.width), height.min(desk.height - TITLE_BAR)));
    awake(WebviewWindowBuilder::new(app, label, WebviewUrl::App(page.into())))
        .inner_size(width, height)
        // Without it, Linux shrinks a window that can't be resized.
        .min_inner_size(width, height)
        .resizable(false)
        .maximizable(false)
        .on_navigation(is_ours)
}

/// The part of the screen that menus, docks and taskbars leave free.
fn desk(app: &AppHandle) -> Option<(LogicalPosition<f64>, LogicalSize<f64>)> {
    let screen = app.primary_monitor().ok()??;
    let (area, scale) = (screen.work_area(), screen.scale_factor());
    Some((area.position.to_logical(scale), area.size.to_logical(scale)))
}

#[cfg(not(target_os = "macos"))]
/// The bottom right corner, away from notifications and from most of what people click.
fn corner(app: &AppHandle) -> Option<LogicalPosition<f64>> {
    if is_test() {
        return Some(LogicalPosition::new(FAR_AWAY, 100.0));
    }
    let (position, size) = desk(app)?;
    Some(LogicalPosition::new(position.x + size.width - REQUESTS_SIZE.0 - 16.0, position.y + size.height - REQUESTS_SIZE.1 - 48.0))
}

/// The windows never leave the app's own page.
pub fn is_ours(url: &tauri::Url) -> bool {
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
