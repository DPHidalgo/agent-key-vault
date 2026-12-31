//! The desktop app: windows, tray icon and notifications around [`akv_core::hub::Hub`].

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alerts;
mod commands;
mod connect;
mod identity;
#[cfg(debug_assertions)]
mod testing;
mod tray;
mod windows;

use std::{
    path::PathBuf,
    sync::{Arc, mpsc::channel},
    time::{Duration, Instant},
};

use akv_core::{
    hub::{Alert, Event, Hub, RequestKind},
    ipc,
    model::Capability,
    paths,
    peer::{Trust, Verifier},
    ssh,
};
use tauri::{AppHandle, Emitter, Manager, RunEvent};

/// The `akv` tool that came with this app.
pub fn tool() -> PathBuf {
    let app = std::env::current_exe().unwrap_or_default();
    #[cfg(target_os = "linux")]
    if std::env::var_os("APPDIR").is_some_and(|folder| app.starts_with(folder)) {
        return paths::home().join("akv");
    }
    app.with_file_name(format!("akv{}", std::env::consts::EXE_SUFFIX))
}

/// An AppImage runs from a different temporary folder each time, and agents need a path that lasts.
#[cfg(target_os = "linux")]
fn keep_tool() -> std::io::Result<()> {
    let (tool, bundled) = (tool(), std::env::current_exe()?.with_file_name("akv"));
    if tool != bundled && std::fs::read(&tool).ok() != Some(std::fs::read(&bundled)?) {
        let new = tool.with_extension("new");
        std::fs::copy(&bundled, &new)?;
        std::fs::rename(&new, &tool)?;
    }
    Ok(())
}

fn main() {
    no_core_dumps();
    let mut builder = tauri::Builder::default();
    if paths::overridden().is_none() {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, arguments, _| {
            if !arguments.iter().any(|a| a == "--hidden") {
                windows::show_main(app);
            }
        }));
    }
    let app = builder
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec!["--hidden"])))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(commands::handler())
        .setup(|app| Ok(start(app.handle())?))
        .build(tauri::generate_context!())
        .expect("the app couldn't start");
    app.run(|app, event| match event {
        // Closing the windows leaves the vault available to agents. Quit is in the tray menu.
        RunEvent::ExitRequested { api, code: None, .. } => api.prevent_exit(),
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => windows::show_main(app),
        _ => _ = app,
    });
}

const TEN_MINUTES: Duration = Duration::from_secs(10 * 60);

/// Does something again and again, but never spends more than a hundredth of the time on it.
fn every(pause: Duration, hub: &Arc<Hub>, job: fn(&Hub)) {
    let hub = hub.clone();
    std::thread::spawn(move || {
        let mut took = Duration::ZERO;
        loop {
            std::thread::sleep(pause.max(took * 100));
            let start = Instant::now();
            job(&hub);
            took = start.elapsed();
        }
    });
}

fn start(app: &AppHandle) -> akv_core::Result<()> {
    let (sender, events) = channel();
    let home = paths::home();
    let hub = Arc::new(Hub::new(&home, sender)?);
    app.manage(hub.clone());
    #[cfg(target_os = "linux")]
    keep_tool()?;
    ipc::serve(&paths::endpoint(&home), hub.clone(), Verifier::new(&tool())?)?;
    tray::create(app).map_err(|e| akv_core::Error(e.to_string()))?;
    alerts::start(app);
    // Without it, only Git and SSH stop working.
    if let Err(error) = ssh::serve(&paths::ssh_endpoint(&home), hub.clone()) {
        eprintln!("Git and SSH can't use the vault: {error}");
    }
    if let Some(key) = identity::remembered() {
        let _ = hub.unlock_with(key);
    }

    app.manage(commands::LastSearch::default());

    let handle = app.clone();
    std::thread::spawn(move || {
        for event in events {
            react(&handle, event);
        }
    });
    every(Duration::from_secs(2), &hub, Hub::refresh);
    every(TEN_MINUTES, &hub, Hub::test_due);
    every(TEN_MINUTES, &hub, Hub::guard_due);
    every(TEN_MINUTES, &hub, Hub::revoke_due);
    every(TEN_MINUTES, &hub, Hub::update_due);
    every(Duration::from_secs(60), &hub, Hub::watch);
    if std::env::args().any(|a| a == "--hidden") {
        windows::hide_from_dock(app);
    } else {
        windows::show_main(app);
    }
    #[cfg(debug_assertions)]
    testing::start(app);
    Ok(())
}

fn react(app: &AppHandle, event: Event) {
    let hub = app.state::<Arc<Hub>>();
    match event {
        Event::Changed => {
            tray::update(app);
            let _ = app.emit("changed", ());
            if hub.view().requests.is_empty() {
                windows::hide_requests(app);
            }
        }
        Event::Asked(request) => {
            let settings = hub.settings();
            let (title, text) = match &request.kind {
                RequestKind::Unlock { name, .. } => (format!("{} needs you to unlock", request.agent), format!("{name} is locked.")),
                RequestKind::Access { entry_name, action, .. } => {
                    (format!("{} wants to use {entry_name}", request.agent), action.lines().next().unwrap_or_default().to_string())
                }
                RequestKind::Number { .. } => (format!("Is it really {}?", request.agent), "Choose the number it shows you.".into()),
                RequestKind::Brake { reason } => (format!("{} was stopped", request.agent), reason.clone()),
                RequestKind::Credentials { request: wanted, .. } => (format!("{} needs {}", request.agent, wanted.entry), wanted.reason.clone()),
                RequestKind::Key { code, .. } => (format!("Which key is for {code}?"), format!("{} wants to use it.", request.agent)),
                RequestKind::Organize { steps } => {
                    (format!("{} wants to tidy up", request.agent), format!("{} to rename, move or delete. You decide about all of it at once.", steps.len()))
                }
                RequestKind::Plan { reason, needs, .. } => {
                    let entries = if let [need] = &needs[..] { need.entry_name.clone() } else { format!("{} entries", needs.len()) };
                    let text = if reason.is_empty() { "You decide about all of it at once." } else { reason };
                    (format!("{} needs {entries} for a task", request.agent), text.into())
                }
            };
            // A new host and what can't be undone deserve a proper look, and so does someone the app doesn't know.
            // Confirming needs the window.
            let is_known = matches!(request.trust, Trust::Verified | Trust::Confirmed);
            let is_plain =
                matches!(&request.kind, RequestKind::Access { new_host: None, outside: None, capabilities, .. } if !capabilities.contains(&Capability::Delete));
            let is_simple = is_known && is_plain && !settings.confirm;
            // Whoever is asleep will see it on the icon.
            if hub.is_quiet() {
                return;
            }
            if settings.alert != Alert::Quiet {
                let text = text.chars().take(200).collect();
                let about = alerts::About::Request { id: request.id.clone(), can_allow: is_simple };
                alerts::show(app, alerts::Notice { about, title, text, sound: settings.sound });
            }
            // Without notifications, a small window is the only way to be noticed.
            if settings.alert == Alert::Window || settings.alert == Alert::Notification && alerts::are_blocked() {
                windows::show_requests(app, false);
            }
        }
        Event::Settled(id) => alerts::remove(&id),
        Event::Notice(notice) => {
            let settings = hub.settings();
            if settings.alert != Alert::Quiet {
                let about = alerts::About::News { page: notice.page, link: notice.link };
                alerts::show(app, alerts::Notice { about, title: notice.title, text: notice.text, sound: settings.sound });
            }
        }
    }
}

/// A crash must not write the keys to disk.
fn no_core_dumps() {
    #[cfg(unix)]
    // SAFETY: plain system calls with valid arguments.
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "linux")]
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
    }
}
