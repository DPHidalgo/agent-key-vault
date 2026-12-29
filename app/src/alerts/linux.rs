use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use notify_rust::Notification;
use tauri::AppHandle;

use super::{About, Notice};

static BLOCKED: AtomicBool = AtomicBool::new(false);
/// The desktop's number for each request's notification.
static SHOWN: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);

pub fn start(_: &AppHandle) {}

pub fn show(app: &AppHandle, notice: Notice) {
    let app = app.clone();
    std::thread::spawn(move || {
        let mut notification = Notification::new();
        notification.appname("Agent Key Vault").icon("agent-key-vault").summary(&notice.title).body(&notice.text).action("default", "Open");
        for (action, name) in notice.about.actions() {
            notification.action(action, name);
        }
        if notice.sound {
            notification.sound_name("message-new-instant");
        }
        match notification.show() {
            Ok(handle) => {
                BLOCKED.store(false, Ordering::Relaxed);
                if let About::Request { id, .. } = &notice.about {
                    SHOWN.lock().unwrap().get_or_insert_default().insert(id.clone(), handle.id());
                }
                handle.wait_for_action(|action| {
                    if action != "__closed" {
                        super::clicked(&app, &notice.about, action);
                    }
                });
            }
            Err(_) => BLOCKED.store(true, Ordering::Relaxed),
        }
    });
}

pub fn remove(id: &str) {
    let number = SHOWN.lock().unwrap().get_or_insert_default().remove(id);
    if let Some(number) = number {
        std::thread::spawn(move || {
            // Replacing it with one that ends at once is the portable way to take it away.
            let _ = Notification::new().id(number).summary("Answered").timeout(1).show();
        });
    }
}

pub fn are_blocked() -> bool {
    BLOCKED.load(Ordering::Relaxed)
}
