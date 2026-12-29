//! The menu bar or tray icon: how many requests are waiting, and the few things needed often.

use std::sync::Arc;

use akv_core::hub::Hub;
use tauri::{
    AppHandle, Manager, Wry,
    image::Image,
    menu::{CheckMenuItem, MenuBuilder, MenuItem},
    tray::TrayIconBuilder,
};

use crate::windows;

struct Items {
    requests: MenuItem<Wry>,
    pause: CheckMenuItem<Wry>,
    lock: MenuItem<Wry>,
    night: MenuItem<Wry>,
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let requests = MenuItem::with_id(app, "requests", "No requests", false, None::<&str>)?;
    let pause = CheckMenuItem::with_id(app, "pause", "Pause Agents", true, false, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock Everything", false, None::<&str>)?;
    let night = MenuItem::with_id(app, "night", "Night Mode…", false, None::<&str>)?;
    let menu = MenuBuilder::new(app)
        .item(&requests)
        .separator()
        .text("open", "Open Agent Key Vault")
        .item(&night)
        .item(&pause)
        .item(&lock)
        .separator()
        .text("quit", "Quit")
        .build()?;
    TrayIconBuilder::with_id("tray")
        .icon_templated(icon(false))
        .tooltip("Agent Key Vault")
        .menu(&menu)
        .on_menu_event(|app, event| {
            let hub = app.state::<Arc<Hub>>();
            match event.id().as_ref() {
                "requests" => windows::show_requests(app, true),
                "open" => windows::show_main(app),
                "night" if hub.view().night.is_some() => _ = hub.stop_night(),
                "night" => windows::show_page(app, Some("night")),
                "pause" => hub.set_paused(!hub.view().paused),
                "lock" => hub.lock(),
                "quit" => app.exit(0),
                _ => {}
            }
        })
        .build(app)?;
    app.manage(Items { requests, pause, lock, night });
    update(app);
    Ok(())
}

pub fn update(app: &AppHandle) {
    let app = app.clone();
    let _ = app.clone().run_on_main_thread(move || {
        let (Some(items), Some(tray)) = (app.try_state::<Items>(), app.tray_by_id("tray")) else { return };
        let view = app.state::<Arc<Hub>>().view();
        let (count, is_open) = (view.requests.len(), view.phase == "open");
        let _ = items.requests.set_text(match count {
            0 => "No requests".into(),
            1 => "1 request waiting…".into(),
            _ => format!("{count} requests waiting…"),
        });
        let _ = items.requests.set_enabled(count > 0);
        let _ = items.pause.set_checked(view.paused);
        let _ = items.lock.set_enabled(is_open);
        let _ = items.night.set_enabled(is_open);
        let _ = items.night.set_text(view.night.map_or("Night Mode…".into(), |night| format!("Stop Night Mode ({})", night.choice.hour)));
        let _ = tray.set_icon_templated(Some(icon(is_open && !view.paused)));
        let _ = tray.set_title((count > 0).then(|| count.to_string()));
        let state = if view.paused {
            "paused"
        } else if is_open {
            "unlocked"
        } else {
            "locked"
        };
        let _ = tray.set_tooltip(Some(format!("Agent Key Vault, {state}")));
    });
}

/// A keyhole: solid while agents can get in, faint while they can't.
fn icon(is_open: bool) -> Image<'static> {
    const SIZE: usize = 44;
    const SAMPLES: usize = 4;
    let color = if cfg!(target_os = "macos") { [0, 0, 0] } else { [245, 217, 140] };
    let inside = |x: f32, y: f32| {
        let is_plate = {
            let (dx, dy) = (((x - 22.0).abs() - 9.0).max(0.0), ((y - 22.0).abs() - 9.0).max(0.0));
            dx.hypot(dy) <= 9.0
        };
        let is_hole = (x - 22.0).hypot(y - 18.0) <= 5.5 || (18.0..=33.0).contains(&y) && (x - 22.0).abs() <= 2.2 + (y - 18.0) * 0.16;
        is_plate && !is_hole
    };
    let mut pixels = Vec::with_capacity(SIZE * SIZE * 4);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let at = |base: usize, step: usize| base as f32 + (step as f32 + 0.5) / SAMPLES as f32;
            let covered = (0..SAMPLES * SAMPLES).filter(|s| inside(at(x, s % SAMPLES), at(y, s / SAMPLES))).count();
            let alpha = covered as f32 / (SAMPLES * SAMPLES) as f32 * if is_open { 255.0 } else { 110.0 };
            pixels.extend([color[0], color[1], color[2], alpha as u8]);
        }
    }
    Image::new_owned(pixels, SIZE as u32, SIZE as u32)
}
