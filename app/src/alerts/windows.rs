use std::sync::atomic::{AtomicBool, Ordering};

use tauri::AppHandle;
use tauri_winrt_notification::{Sound, Toast};

use super::Notice;

static BLOCKED: AtomicBool = AtomicBool::new(false);

pub fn start(_: &AppHandle) {}

pub fn show(app: &AppHandle, notice: Notice) {
    // Windows only shows notifications for installed apps; anything else borrows PowerShell's name.
    let id = if cfg!(debug_assertions) { Toast::POWERSHELL_APP_ID.to_string() } else { app.config().identifier.clone() };
    let mut toast = Toast::new(&id).title(&notice.title).text1(&notice.text).sound(notice.sound.then_some(Sound::Default));
    if notice.can_allow {
        toast = toast.add_button("Allow Once", "allow").add_button("Refuse", "refuse");
    }
    let app = app.clone();
    let toast = toast.on_activated(move |action| {
        super::clicked(&app, &notice.id, action.as_deref().unwrap_or_default());
        Ok(())
    });
    BLOCKED.store(toast.show().is_err(), Ordering::Relaxed);
}

/// Windows clears them by itself, and a late click is harmless: the request is already answered.
pub fn remove(_: &str) {}

pub fn are_blocked() -> bool {
    BLOCKED.load(Ordering::Relaxed)
}
