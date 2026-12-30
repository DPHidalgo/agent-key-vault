//! How the app calls for the person: a notice under the menu bar icon on a Mac, and the system's notifications elsewhere.
//! Nothing appears under the pointer.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
pub mod notice;
#[cfg(windows)]
mod windows;

use std::path::PathBuf;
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
    pub about: About,
    pub title: String,
    pub text: String,
    pub sound: bool,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
#[derive(Clone)]
pub enum About {
    Request {
        id: String,
        /// Offers “Allow Once” and “Refuse” in the notification itself. The notice on a Mac always does.
        can_allow: bool,
    },
    /// Something that only has to be read.
    News {
        /// The page of the app that explains it.
        page: &'static str,
        /// A `.env` file whose keys can move to the vault from the notification itself.
        link: Option<PathBuf>,
    },
}

#[cfg(not(target_os = "macos"))]
impl About {
    /// What it can be answered with, and how each answer is called.
    fn actions(&self) -> &'static [(&'static str, &'static str)] {
        match self {
            About::Request { can_allow: true, .. } => &[("allow", "Allow Once"), ("refuse", "Refuse")],
            About::News { link: Some(_), .. } => &[("clean", "Move to the Vault")],
            _ => &[],
        }
    }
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
/// What happens when a notification is clicked. `action` is one of its actions, or anything else to open it.
fn clicked(app: &AppHandle, about: &About, action: &str) {
    use crate::windows::{show_page, show_requests};
    let hub = app.state::<Arc<Hub>>();
    match about {
        About::Request { id, .. } => {
            let answer = |allow| Answer { allow, lasts: Lasts::Once, whole_vault: false, message: String::new(), number: None };
            let is_answered = match action {
                "allow" => hub.answer(id, answer(true)).is_ok(),
                "refuse" => hub.answer(id, answer(false)).is_ok(),
                _ => false,
            };
            if !is_answered {
                if hub.view().requests.is_empty() { crate::windows::show_main(app) } else { show_requests(app, true) }
            }
        }
        About::News { link: Some(path), .. } if action == "clean" && hub.clean_env(path, None).is_ok() => {}
        About::News { page, .. } => show_page(app, Some(page)),
    }
}
