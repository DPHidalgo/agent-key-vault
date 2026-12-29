//! How the app calls for the person: a notice under the menu bar icon on a Mac, and the system's notifications elsewhere.
//! Nothing appears under the pointer.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
pub mod notice;
#[cfg(windows)]
mod windows;

#[cfg(not(target_os = "macos"))]
use std::sync::Arc;

#[cfg(not(target_os = "macos"))]
use akv_core::hub::{Answer, Hub, Lasts};
use tauri::AppHandle;
#[cfg(not(target_os = "macos"))]
use tauri::Manager;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use notice as platform;
#[cfg(windows)]
use windows as platform;

pub struct Notice {
    /// The request it's about, or empty.
    pub id: String,
    pub title: String,
    pub text: String,
    pub sound: bool,
    /// Offers “Allow Once” and “Refuse” in the notification itself. The notice on a Mac always does.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub can_allow: bool,
}

pub fn start(app: &AppHandle) {
    platform::start(app);
}

pub fn show(app: &AppHandle, notice: Notice) {
    platform::show(app, notice);
}

/// Takes away a notification that no longer needs an answer.
pub fn remove(id: &str) {
    platform::remove(id);
}

/// True if the person turned this app's notifications off in the system.
pub fn are_blocked() -> bool {
    platform::are_blocked()
}

#[cfg(not(target_os = "macos"))]
/// What happens when a notification is clicked. `action` is `allow`, `refuse` or anything else to open it.
fn clicked(app: &AppHandle, id: &str, action: &str) {
    let answer = |allow| Answer { allow, lasts: Lasts::Once, whole_vault: false, message: String::new() };
    let hub = app.state::<Arc<Hub>>();
    let result = match action {
        "allow" => hub.answer(id, answer(true)),
        "refuse" => hub.answer(id, answer(false)),
        _ if hub.view().requests.is_empty() => {
            crate::windows::show_main(app);
            Ok(())
        }
        _ => {
            crate::windows::show_requests(app, true);
            Ok(())
        }
    };
    if result.is_err() {
        crate::windows::show_requests(app, true);
    }
}
