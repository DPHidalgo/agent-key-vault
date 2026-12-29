//! What the windows can ask the app to do.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

use akv_core::{
    Error, Result,
    activity::Record,
    dotenv,
    hub::{Answer, Hub, Settings, View},
    model::{Access, Entry, Field, FieldKind, Icon},
};
use serde::Serialize;
use tauri::{AppHandle, State, ipc::Invoke};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use crate::{alerts, connect, identity, windows};

type App<'a> = State<'a, Arc<Hub>>;
type Reply<T = ()> = std::result::Result<T, String>;

const CLIPBOARD_LASTS: Duration = Duration::from_secs(30);

fn plain<T>(result: Result<T>) -> Reply<T> {
    result.map_err(|e| e.0)
}

macro_rules! commands {
    ($($name:ident($($argument:ident: $type:ty),*) $(-> $result:ty)? { $hub:ident => $body:expr })*) => {
        $(#[tauri::command(async)]
        fn $name(hub: App<'_>, $($argument: $type),*) -> Reply<commands!(@result $($result)?)> {
            let $hub = &hub;
            plain($body)
        })*
    };
    (@result) => { () };
    (@result $result:ty) => { $result };
}

commands! {
    create_app(password: String) { hub => hub.create(&password) }
    unlock(password: String) { hub => hub.unlock(&password) }
    lock() { hub => { hub.lock(); Ok(()) } }
    reset() { hub => { identity::forget(); hub.reset() } }
    change_main_password(current: String, new: String) { hub => hub.change_main_password(&current, &new) }
    create_vault(name: String, icon: Icon, password: String, folder: PathBuf, link: bool) -> String { hub => hub.create_vault(&name, icon, &password, &folder, link) }
    unlock_vault(vault: String, password: String, link: bool) { hub => hub.unlock_vault(&vault, &password, link) }
    lock_vault(vault: String) { hub => hub.lock_vault(&vault) }
    link_vault(vault: String, link: bool) { hub => hub.link_vault(&vault, link) }
    update_vault(vault: String, name: String, icon: Icon, access: Access, agents: BTreeMap<String, Access>) { hub => hub.update_vault(&vault, &name, icon, access, agents) }
    change_vault_password(vault: String, new: String) { hub => hub.change_vault_password(&vault, &new) }
    move_vault(vault: String, folder: PathBuf) { hub => hub.move_vault(&vault, &folder) }
    delete_vault(vault: String) -> PathBuf { hub => hub.delete_vault(&vault) }
    add_folder(folder: PathBuf) { hub => hub.add_folder(&folder) }
    remove_folder(folder: PathBuf) { hub => hub.remove_folder(&folder) }
    save_entry(vault: String, entry: Entry) -> String { hub => hub.save_entry(&vault, entry) }
    delete_entry(vault: String, entry: String) { hub => hub.delete_entry(&vault, &entry) }
    reveal(vault: String, entry: String) -> Entry { hub => hub.reveal(&vault, &entry) }
    set_settings(settings: Settings) { hub => hub.set_settings(settings) }
    set_paused(paused: bool) { hub => { hub.set_paused(paused); Ok(()) } }
    activity(search: String, limit: usize) -> (Vec<Record>, usize) { hub => hub.activity(&search, limit) }
    clear_activity() { hub => hub.clear_activity() }
    answer(request: String, answer: Answer) { hub => hub.answer(&request, answer) }
    fill(request: String, vault: String, entry: Entry, message: String) { hub => hub.fill(&request, &vault, entry, &message) }
}

/// Everything a window shows, without secret values.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Screen {
    #[serde(flatten)]
    view: View,
    platform: &'static str,
    remembers: bool,
    opens_at_login: bool,
    notifications_blocked: bool,
    connections: Vec<connect::Agent>,
}

#[tauri::command(async)]
fn view(app: AppHandle, hub: App<'_>) -> Screen {
    Screen {
        view: hub.view(),
        platform: std::env::consts::OS,
        remembers: identity::does_remember(),
        opens_at_login: app.autolaunch().is_enabled().unwrap_or(false),
        notifications_blocked: alerts::are_blocked(),
        connections: connect::agents(),
    }
}

/// Checks that it's the person. Fails with “password” where they have to type the main password.
#[tauri::command(async)]
fn confirm(hub: App<'_>, reason: String, password: Option<String>) -> Reply {
    if let Some(password) = password {
        return plain(hub.confirm_with_password(&password));
    }
    match identity::check(&reason) {
        Some(true) => {
            hub.confirmed();
            Ok(())
        }
        Some(false) => Err("cancelled".into()),
        None => Err("password".into()),
    }
}

#[tauri::command(async)]
fn set_remembers(hub: App<'_>, on: bool) -> Reply {
    if !on {
        identity::forget();
        return Ok(());
    }
    plain(hub.key_to_remember().and_then(|key| identity::remember(&key)))
}

#[tauri::command(async)]
fn set_opens_at_login(app: AppHandle, on: bool) -> Reply {
    let login = app.autolaunch();
    if on { login.enable() } else { login.disable() }.map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn pick_folder(app: AppHandle) -> Option<PathBuf> {
    app.dialog().file().blocking_pick_folder()?.into_path().ok()
}

#[tauri::command(async)]
fn open_link(app: AppHandle, url: String) -> Reply {
    if !url.starts_with("https://") {
        return Err("Only https:// links can be opened.".into());
    }
    app.opener().open_url(url, None::<&str>).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn show_file(app: AppHandle, path: PathBuf) -> Reply {
    app.opener().reveal_item_in_dir(path).map_err(|e| e.to_string())
}

/// Copies a value, or the current one-time code, and clears it after a while.
#[tauri::command(async)]
fn copy_field(hub: App<'_>, vault: String, entry: String, field: String) -> Reply {
    let field = plain(hub.reveal(&vault, &entry).and_then(|e| e.field(&field)?.usable()))?;
    plain(copy(field.value.clone()))?;
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_LASTS);
        if let Ok(mut clipboard) = arboard::Clipboard::new()
            && clipboard.get_text().is_ok_and(|text| text == field.value)
        {
            let _ = clipboard.clear();
        }
    });
    Ok(())
}

#[tauri::command(async)]
fn copy_text(text: String) -> Reply {
    arboard::Clipboard::new().and_then(|mut c| c.set_text(text)).map_err(|e| e.to_string())
}

/// Keeps the value out of clipboard history.
fn copy(value: String) -> Result<()> {
    let failed = |e: arboard::Error| Error(format!("Couldn't copy: {e}"));
    let mut clipboard = arboard::Clipboard::new().map_err(failed)?;
    #[cfg(target_os = "macos")]
    let set = arboard::SetExtApple::exclude_from_history(clipboard.set());
    #[cfg(target_os = "linux")]
    let set = arboard::SetExtLinux::exclude_from_history(clipboard.set());
    #[cfg(windows)]
    let set = {
        use arboard::SetExtWindows;
        clipboard.set().exclude_from_history().exclude_from_cloud().exclude_from_monitoring()
    };
    set.text(value).map_err(failed)
}

#[tauri::command(async)]
fn parse_env(text: String) -> Vec<Field> {
    dotenv::parse(&text).iter().map(|(name, value)| Field::new(name, value, FieldKind::Secret)).collect()
}

#[tauri::command(async)]
fn connect_agent(agent: String) -> Reply<String> {
    plain(connect::connect(&agent))
}

#[tauri::command(async)]
fn install_tool() -> Reply<String> {
    plain(connect::install_tool())
}

#[tauri::command]
fn show_main(app: AppHandle) {
    windows::show_main(&app);
}

pub fn handler() -> impl Fn(Invoke) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        view,
        create_app,
        unlock,
        lock,
        reset,
        change_main_password,
        create_vault,
        unlock_vault,
        lock_vault,
        link_vault,
        update_vault,
        change_vault_password,
        move_vault,
        delete_vault,
        add_folder,
        remove_folder,
        save_entry,
        delete_entry,
        reveal,
        set_settings,
        set_paused,
        activity,
        clear_activity,
        answer,
        fill,
        confirm,
        set_remembers,
        set_opens_at_login,
        pick_folder,
        open_link,
        show_file,
        copy_field,
        copy_text,
        parse_env,
        connect_agent,
        install_tool,
        show_main,
        #[cfg(debug_assertions)]
        crate::testing::test_log,
    ]
}
