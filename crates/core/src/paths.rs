//! Where things live on this computer.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::{Result, bail};

/// Moves everything somewhere else, for tests.
pub fn overridden() -> Option<PathBuf> {
    std::env::var_os("AKV_HOME").map(PathBuf::from)
}

pub fn user_home() -> PathBuf {
    std::env::home_dir().unwrap_or_default()
}

/// The person's own folder, for an app that keeps its things in `home`. Tests have one of their own, so they never look
/// through real files.
pub fn user_of(home: &Path) -> PathBuf {
    if overridden().is_none() && home == self::home() { user_home() } else { home.join("user") }
}

/// The same for the app that uses the usual place.
pub fn user() -> PathBuf {
    user_of(&home())
}

/// Settings, the activity log and backups. Vaults can be anywhere.
pub fn home() -> PathBuf {
    overridden().unwrap_or_else(|| {
        if cfg!(target_os = "macos") {
            user_home().join("Library/Application Support/Agent Key Vault")
        } else if cfg!(windows) {
            // Not in the local folder, which is where the installer puts the app itself.
            std::env::var_os("APPDATA").map_or_else(|| user_home().join("AppData/Roaming"), PathBuf::from).join("Agent Key Vault")
        } else {
            std::env::var_os("XDG_DATA_HOME").map_or_else(|| user_home().join(".local/share"), PathBuf::from).join("agent-key-vault")
        }
    })
}

/// The socket or pipe agents connect to.
pub fn endpoint(home: &Path) -> PathBuf {
    if cfg!(windows) {
        // Pipes share one namespace, so tell users and test runs apart.
        let mut name = String::new();
        for byte in home.to_string_lossy().bytes() {
            name.push(if byte.is_ascii_alphanumeric() { byte as char } else { '-' });
        }
        PathBuf::from(format!(r"\\.\pipe\agent-key-vault-{name}"))
    } else {
        home.join("agent.sock")
    }
}

/// Where a server has the way to the vaults that others share with it. The same wherever the app would keep its things,
/// because it's a script that writes there.
pub fn shared() -> PathBuf {
    user().join(".agent-key-vault")
}

/// The one Git and SSH connect to.
pub fn ssh_endpoint(home: &Path) -> PathBuf {
    if cfg!(windows) { PathBuf::from(format!("{}-ssh", endpoint(home).display())) } else { home.join("ssh.sock") }
}

/// The `akv` tool that came with this app.
pub fn tool() -> PathBuf {
    let app = std::env::current_exe().unwrap_or_default();
    #[cfg(target_os = "linux")]
    if std::env::var_os("APPDIR").is_some_and(|folder| app.starts_with(folder)) {
        return home().join("akv");
    }
    app.with_file_name(format!("akv{}", std::env::consts::EXE_SUFFIX))
}

/// The same, to write it in the settings of other programs. macOS runs an app from a temporary copy until it's moved out
/// of the disk image or Downloads.
pub fn lasting_tool() -> Result<PathBuf> {
    let tool = tool();
    if cfg!(target_os = "macos") && (tool.to_string_lossy().contains("/AppTranslocation/") || tool.starts_with("/Volumes")) {
        bail!("Move Agent Key Vault to Applications and open it from there first.")
    }
    Ok(tool)
}

#[derive(Serialize, Clone, Debug)]
pub struct Suggestion {
    pub name: String,
    pub path: PathBuf,
}

/// Folders worth offering for a vault: synced ones that exist here, then this computer only.
pub fn suggested_folders(home: &Path) -> Vec<Suggestion> {
    let user = user_of(home);
    let mut found = Vec::new();
    let mut add = |name: &str, root: PathBuf| {
        if root.is_dir() && !found.iter().any(|s: &Suggestion| s.name == name) {
            found.push(Suggestion { name: name.into(), path: root.join("Agent Key Vault") });
        }
    };
    add("iCloud Drive", user.join("Library/Mobile Documents/com~apple~CloudDocs"));
    add("iCloud Drive", user.join("iCloudDrive"));
    for name in ["Dropbox", "OneDrive", "Nextcloud", "Syncthing"] {
        add(name, user.join(name));
    }
    for entry in std::fs::read_dir(user.join("Library/CloudStorage")).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("GoogleDrive") {
            add("Google Drive", entry.path().join("My Drive"));
        } else {
            add(name.split('-').next().unwrap_or(&name), entry.path());
        }
    }
    found.push(Suggestion { name: "This computer only".into(), path: home.join("vaults") });
    found
}
