//! What the windows can ask the app to do.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use akv_core::{
    Error, Result,
    activity::Record,
    dotenv, git,
    hub::{Answer, Changed, Hub, NightChoice, PhonePage, Settings, Sheet, SignInPage, Users, View, random_text},
    model::{Access, Capability, Entry, Field, FieldKind, Icon, OAuth, Tested},
    oauth,
    otp::Otp,
    paths,
    programs::{self, Candidate, Proof},
    proto::{Check, Finding, Health, Outcome, Step},
    scan::{self, Found},
    services::{SERVICES, Service},
    sign, terminal, updates,
    vault::write_private,
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::Serialize;
use tauri::{AppHandle, Manager, State, ipc::Invoke};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use crate::{alerts, connect, identity, windows};

type App<'a> = State<'a, Arc<Hub>>;
type Reply<T = ()> = std::result::Result<T, String>;

fn plain<T>(result: Result<T>) -> Reply<T> {
    result.map_err(|e| e.0)
}

macro_rules! commands {
    ($($name:ident($($argument:ident: $type:ty),*) $(-> $result:ty)? { $hub:ident => $body:expr })*) => {
        $(#[tauri::command(async)]
        fn $name(hub: App<'_>, $($argument: $type),*) -> Reply<commands!(@result $($result)?)> {
            let $hub = &hub;
            $hub.touch();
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
    organize(steps: Vec<Step>) { hub => hub.organize(&steps) }
    restore_entry(vault: String, entry: String) -> String { hub => hub.restore_entry(&vault, &entry) }
    forget_entry(vault: String, entry: String) { hub => hub.forget_entry(&vault, &entry) }
    review() -> Vec<Finding> { hub => hub.review() }
    reveal(vault: String, entry: String) -> Entry { hub => hub.reveal(&vault, &entry) }
    test_entries(entries: Vec<(String, String)>) -> Vec<Tested> { hub => hub.test_all(&entries).into_iter().collect() }
    renew_entry(vault: String, entry: String) { hub => hub.renew(&vault, &entry) }
    set_settings(settings: Settings) { hub => hub.set_settings(settings) }
    set_paused(paused: bool) { hub => { hub.set_paused(paused); Ok(()) } }
    activity(search: String, limit: usize) -> (Vec<Record>, usize) { hub => hub.activity(&search, limit) }
    clear_activity() { hub => hub.clear_activity() }
    answer(request: String, answer: Answer) { hub => hub.answer(&request, answer) }
    fill(request: String, vault: String, entry: Entry, message: String) { hub => hub.fill(&request, &vault, entry, &message) }
    choose_key(request: String, entry: String, everything: bool) { hub => hub.choose_key(&request, &entry, everything) }
    allow_plan(request: String, chosen: BTreeMap<String, Vec<Capability>>, minutes: u64, uses: u32, message: String) { hub => hub.allow_plan(&request, &chosen, minutes, uses, &message) }
    end_plan(plan: String) { hub => { hub.end_plan(&plan); Ok(()) } }
    look_for_leaks() { hub => hub.look_for_leaks(false).map(|_| ()) }
    look_in_folder(folder: PathBuf) { hub => hub.look_in_folder(&folder) }
    stop_looking() { hub => { hub.stop_looking(); Ok(()) } }
    ignore_leak(entry: String, path: PathBuf) { hub => hub.ignore_leak(&entry, &path) }
    mind_everything() { hub => hub.mind_everything() }
    cross_out(paths: Vec<PathBuf>) -> usize { hub => hub.cross_out(&paths) }
    clean_env(path: PathBuf, vault: Option<String>) -> Vec<String> { hub => hub.clean_env(&path, vault.as_deref()) }
    undo_clean(path: PathBuf) { hub => hub.undo_clean(&path) }
    leave_env(path: PathBuf) { hub => hub.leave_env(&path) }
    set_commit_hook(on: bool) { _hub => git::set_hook(&paths::user(), &paths::tool(), on) }
    install_tool() -> String { _hub => paths::lasting_tool().and_then(|tool| terminal::install(&paths::user(), &tool)) }
    repair_servers(path: PathBuf) { hub => hub.repair_servers(&path) }
    set_author(name: String, email: String) { _hub => git::set_author(&paths::user(), &name, &email) }
    unstick_git() { _hub => git::unstick(&paths::user()) }
    start_night(until: u64, choice: NightChoice) { hub => hub.start_night(until, choice) }
    stop_night() { hub => hub.stop_night() }
    resume(agent: String) { hub => hub.resume(&agent) }
    dismiss(id: String) { hub => hub.dismiss(&id) }
    always_allow(agent: String, vault: String, entry: String) { hub => hub.always_allow(&agent, &vault, &entry) }
    set_careful(vault: String, entry: String, careful: bool) { hub => hub.set_careful(&vault, &entry, careful) }
    make_sheet() -> Sheet { hub => hub.make_sheet() }
    sheet() -> Sheet { hub => hub.sheet() }
    cancel_sheet() { hub => hub.cancel_sheet() }
    rescue(code: String, password: String) { hub => hub.rescue(&code, &password) }
    rescue_vault(vault: String, code: String, password: String) { hub => hub.rescue_vault(&vault, &code, &password) }
    change_key(vault: String, entry: String, fields: Vec<Field>, anyway: bool) -> Changed { hub => hub.change_key(&vault, &entry, &fields, anyway) }
    users_of_old(entry: String) -> Users { hub => hub.users_of_old(&entry) }
    agents() -> Vec<Candidate> { hub => Ok(hub.agents()) }
    programs() -> Vec<Candidate> { hub => Ok(hub.programs()) }
    add_agent(name: String, file: String) { hub => hub.add_agent(&name, &file) }
    remove_agent(name: String) { hub => hub.remove_agent(&name) }
    disconnect(agent: String) { hub => { hub.disconnect(&agent); Ok(()) } }
    stop_share(id: String) { hub => { hub.stop_share(&id); Ok(()) } }
    sign_in_services() -> Vec<oauth::About> { _hub => Ok(oauth::services()) }
    find_sign_in(place: String) -> OAuth { _hub => oauth::discover(&place) }
    start_sign_in(vault: String, entry: String, request: Option<String>) -> SignInPage { hub => hub.start_sign_in(&vault, &entry, request.as_deref()) }
    paste_sign_in(address: String) { hub => hub.paste_sign_in(&address) }
    stop_sign_in() { hub => { hub.stop_sign_in(); Ok(()) } }
    start_phone(token: String) -> PhonePage { hub => hub.start_phone(&token) }
    stop_linking() { hub => { hub.stop_linking(); Ok(()) } }
    forget_phone() { hub => hub.forget_phone() }
}

/// Opens the page where the person says yes, in their browser.
#[tauri::command(async)]
fn open_sign_in(app: AppHandle, hub: App<'_>) -> Reply {
    let page = plain(hub.sign_in_page())?;
    // The test is the browser.
    #[cfg(debug_assertions)]
    if paths::overridden().is_some() {
        println!("OPEN {page}");
        return Ok(());
    }
    app.opener().open_url(page, None::<&str>).map_err(|e| e.to_string())
}

/// The person can take minutes, so this waits in a thread of its own.
#[tauri::command]
async fn finish_sign_in(hub: App<'_>, page: String, vault: String, entry: String, request: Option<String>, message: String) -> Reply {
    let hub = hub.inner().clone();
    let wait = move || hub.finish_sign_in(&page, &vault, &entry, request.as_deref(), &message);
    plain(tauri::async_runtime::spawn_blocking(wait).await.map_err(|e| e.to_string())?)
}

/// The same with the bot they have to write to.
#[tauri::command]
async fn finish_phone(hub: App<'_>, code: String) -> Reply<String> {
    let hub = hub.inner().clone();
    plain(tauri::async_runtime::spawn_blocking(move || hub.finish_phone(&code)).await.map_err(|e| e.to_string())?)
}

/// Doesn't count as someone using the app, because the window asks again every time the code changes.
#[tauri::command(async)]
fn current_code(hub: App<'_>, vault: String, entry: String, field: String) -> Reply<CurrentCode> {
    plain(hub.code(&vault, &entry, &field)).map(|c| CurrentCode { text: c.text, remaining: c.remaining, period: c.period })
}

#[derive(Serialize)]
struct CurrentCode {
    text: String,
    /// Seconds. Nil if it changes when it's used.
    remaining: Option<u64>,
    period: u64,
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
    version: &'static str,
    tool: PathBuf,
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
        version: updates::CURRENT,
        tool: paths::tool(),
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

/// Writes a file of an entry wherever the person says. Only they can read it.
#[tauri::command(async)]
fn save_copy(app: AppHandle, hub: App<'_>, vault: String, entry: String, field: String) -> Reply<bool> {
    hub.touch();
    let entry = plain(hub.reveal(&vault, &entry))?;
    let field = plain(entry.field(&field))?;
    let Some(path) = app.dialog().file().set_file_name(&field.file).blocking_save_file() else { return Ok(false) };
    let path = path.into_path().map_err(|e| e.to_string())?;
    hub.used_by_person(&entry.id);
    write_private(&path, &field.bytes()).map_err(|e| format!("Couldn't save it: {e}"))?;
    Ok(true)
}

#[tauri::command(async)]
fn pick_program(app: AppHandle) -> Option<Candidate> {
    let file = app.dialog().file().blocking_pick_file()?.into_path().ok()?;
    Some(Candidate::at(&file.to_string_lossy()))
}

/// Whether a program can prove who it is, and why.
#[tauri::command(async)]
fn look_at_program(file: String) -> Proof {
    programs::look_at(&file)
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
    hub.touch();
    let field = plain(hub.reveal(&vault, &entry).and_then(|e| e.field(&field)?.usable()))?;
    hub.used_by_person(&entry);
    plain(copy(field.value.clone()))?;
    let lasts = hub.settings().clipboard_seconds;
    if lasts == 0 {
        return Ok(());
    }
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(lasts.into()));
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

#[derive(Serialize)]
struct Setup {
    label: String,
    /// What gets saved. It has the secret in it.
    link: String,
}

/// Reads the setup of one-time codes from a link, a key, or a picture as a `data:` URL.
#[tauri::command(async)]
fn read_setup(source: String) -> Reply<Vec<Setup>> {
    let codes = match source.split_once(";base64,").filter(|_| source.starts_with("data:")) {
        Some((_, picture)) => BASE64.decode(picture).map_err(|_| Error("Couldn't read that picture.".into())).and_then(|bytes| Otp::from_image(&bytes)),
        None => Otp::parse_all(&source),
    };
    plain(codes).map(|codes| codes.into_iter().map(|c| Setup { link: c.link(), label: c.label }).collect())
}

#[tauri::command]
fn services() -> &'static [Service] {
    SERVICES
}

#[tauri::command]
fn random_password(length: usize) -> String {
    random_text(length.clamp(8, 1024))
}

/// A private key for Git and SSH, and the public half that others need.
#[tauri::command(async)]
fn new_ssh_key(name: String) -> (String, String) {
    let key = sign::new_ssh_key(&name).to_string();
    let public = sign::public_line(&key, None, &name).unwrap_or_default();
    (key, public)
}

/// What the last search of this computer found. The values stay here; the window only gets the outcomes.
#[derive(Default)]
pub struct LastSearch(Mutex<(Vec<Found>, Vec<Outcome>)>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Search {
    outcomes: Vec<Outcome>,
    skipped: Vec<String>,
    ran_out_of_time: bool,
}

#[tauri::command(async)]
fn find_credentials(app: AppHandle, hub: App<'_>, last: State<'_, LastSearch>, folder: Option<PathBuf>) -> Reply<Search> {
    let home = app.path().home_dir().map_err(|e| e.to_string())?;
    let folders: Vec<_> = folder.into_iter().collect();
    let mut looked = scan::look(&folders, &home, std::env::vars());
    let outcomes = hub.check_found(&mut looked.found);
    *last.0.lock().unwrap_or_else(|p| p.into_inner()) = (looked.found, outcomes.clone());
    Ok(Search { outcomes, skipped: looked.skipped, ran_out_of_time: looked.ran_out_of_time })
}

/// Saves the chosen ones, by their position in the last search.
#[tauri::command(async)]
fn save_found(hub: App<'_>, last: State<'_, LastSearch>, vault: String, chosen: Vec<usize>) -> Reply<Vec<Outcome>> {
    let mut last = last.0.lock().unwrap_or_else(|p| p.into_inner());
    let (found, outcomes) = &mut *last;
    plain(hub.save_found(&vault, found, outcomes, &chosen))?;
    Ok(outcomes.clone())
}

#[tauri::command(async)]
fn connect_agent(agent: String) -> Reply<String> {
    plain(connect::connect(&agent))
}

/// What this computer lacks. The core doesn't know when the app opens.
#[tauri::command(async)]
fn doctor(app: AppHandle, hub: App<'_>) -> Vec<Check> {
    hub.touch();
    let mut checks = hub.doctor();
    let is_alone = hub.settings().ssh && paths::overridden().is_none() && !app.autolaunch().is_enabled().unwrap_or(true);
    if is_alone {
        let detail = "Agents open it when they need it, but Git and SSH don’t have any keys until someone does.";
        checks.push(Check::new("login", Health::Better, "The app doesn’t open by itself", detail));
        checks.sort_by_key(|check| check.health);
    }
    checks
}

#[tauri::command]
fn show_main(app: AppHandle) {
    windows::show_main(&app);
}

/// Opens the main window on one of its pages.
#[tauri::command]
fn go(app: AppHandle, page: String) {
    windows::show_page(&app, ["requests", "attention", "suggestions", "guard", "agents"].into_iter().find(|p| *p == page));
}

/// Whether git checks every commit. It takes a moment, so it isn't part of [`view`].
#[tauri::command(async)]
fn commit_hook() -> git::Hook {
    git::hook(&paths::user(), &paths::tool())
}

/// The page has the rescue sheet on it. It goes straight to the system's own window for printing.
#[tauri::command]
fn print(window: tauri::WebviewWindow) -> Reply {
    window.print().map_err(|e| e.to_string())
}

/// The notice says how big it is, and whether there's something to type in.
#[cfg(target_os = "macos")]
#[tauri::command]
fn fit_notice(app: AppHandle, width: f64, height: f64, has_fields: bool) {
    alerts::notice::fit(&app, width, height, has_fields);
}

#[cfg(target_os = "macos")]
#[tauri::command]
fn close_notice(app: AppHandle) {
    alerts::notice::close(&app);
}

#[cfg(target_os = "macos")]
#[tauri::command]
fn take_news() -> Vec<alerts::notice::News> {
    alerts::notice::take_news()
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
        organize,
        restore_entry,
        forget_entry,
        review,
        reveal,
        test_entries,
        renew_entry,
        current_code,
        read_setup,
        services,
        random_password,
        new_ssh_key,
        save_copy,
        find_credentials,
        save_found,
        set_settings,
        set_paused,
        activity,
        clear_activity,
        answer,
        fill,
        choose_key,
        allow_plan,
        end_plan,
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
        doctor,
        install_tool,
        repair_servers,
        set_author,
        unstick_git,
        show_main,
        go,
        print,
        look_for_leaks,
        look_in_folder,
        stop_looking,
        ignore_leak,
        mind_everything,
        cross_out,
        clean_env,
        undo_clean,
        leave_env,
        commit_hook,
        set_commit_hook,
        start_night,
        stop_night,
        resume,
        dismiss,
        always_allow,
        set_careful,
        make_sheet,
        sheet,
        cancel_sheet,
        rescue,
        rescue_vault,
        change_key,
        users_of_old,
        agents,
        programs,
        add_agent,
        remove_agent,
        disconnect,
        stop_share,
        sign_in_services,
        find_sign_in,
        start_sign_in,
        open_sign_in,
        finish_sign_in,
        paste_sign_in,
        stop_sign_in,
        start_phone,
        finish_phone,
        stop_linking,
        forget_phone,
        pick_program,
        look_at_program,
        #[cfg(target_os = "macos")]
        fit_notice,
        #[cfg(target_os = "macos")]
        close_notice,
        #[cfg(target_os = "macos")]
        take_news,
        #[cfg(debug_assertions)]
        crate::testing::test_log,
        #[cfg(debug_assertions)]
        crate::testing::test_in_notice,
    ]
}
