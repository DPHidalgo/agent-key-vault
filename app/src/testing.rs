//! Lets `cargo xtask test-app` use the real windows without a person. Not in release builds.

use std::{path::PathBuf, time::Duration};

use tauri::{AppHandle, Manager};

/// Runs a script in the main window, only on a throwaway vault.
pub fn start(app: &AppHandle) {
    let (Some(_), Some(script)) = (akv_core::paths::overridden(), std::env::var_os("AKV_TEST_SCRIPT")) else { return };
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        let script = std::fs::read_to_string(PathBuf::from(script)).expect("the test script");
        app.get_webview_window("main").expect("the main window").eval(script).expect("the test script runs");
    });
}

/// Runs a script in the notice, which has its own page.
#[tauri::command]
pub fn test_in_notice(app: AppHandle, script: String) -> Result<(), String> {
    app.get_webview_window(crate::windows::REQUESTS).ok_or("There's no notice.")?.eval(script).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn test_log(text: String) {
    println!("{text}");
}
