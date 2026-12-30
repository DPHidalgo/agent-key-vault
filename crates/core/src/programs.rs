//! Finds the agents on this computer, and what else could be one.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use serde::Serialize;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::{
    peer::{AGENTS, Trust, is_script, known, place_of, script_of},
    proof,
};

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub name: String,
    pub file: String,
    /// The most that can be known about whoever says it's this one.
    pub trust: Trust,
    /// The person told the app about it.
    pub is_added: bool,
    /// It has already tried to use something.
    pub has_asked: bool,
}

/// Why a program can or can't prove who it is.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    pub trust: Trust,
    /// Who signs it.
    pub signer: Option<String>,
    /// It runs what's written in a file that anyone can change.
    pub is_script: bool,
}

impl Candidate {
    pub fn at(file: &str) -> Self {
        let trust = match known(file) {
            Some((_, Some(_))) => Trust::Verified,
            Some(_) => Trust::Guess,
            None => Trust::Unknown,
        };
        Candidate { name: suggested_name(file), file: file.into(), trust, is_added: false, has_asked: false }
    }
}

/// What to call an agent, from its file. Many are just called `index.js`, and their folder says more.
fn suggested_name(file: &str) -> String {
    if let Some((name, _)) = known(file) {
        return name.into();
    }
    let dull = ["index", "main", "cli", "app", "run", "start", "server", "__main__", "bin", "dist", "build", "bundle", "lib", "src", "macos", "contents"];
    let name = |path: &Path| path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let path = Path::new(file);
    path.ancestors().map(name).find(|name| !name.is_empty() && !dull.contains(&name.to_lowercase().as_str())).unwrap_or_else(|| name(path))
}

/// The agents the app knows, where they usually are.
pub fn installed(user: &Path) -> Vec<Candidate> {
    let folders: BTreeSet<PathBuf> = std::env::var_os("PATH").iter().flat_map(std::env::split_paths).chain(usual_folders(user)).collect();
    let endings: &[&str] = if cfg!(windows) { &[".exe", ".cmd"] } else { &[""] };
    let mut found: Vec<Candidate> = Vec::new();
    for (key, name, publisher) in AGENTS {
        if found.iter().any(|f| f.name == name) {
            continue;
        }
        let tools = folders.iter().flat_map(|folder| endings.iter().map(move |ending| folder.join(format!("{key}{ending}"))));
        let apps = usual_apps(user).into_iter().map(|folder| folder.join(if cfg!(target_os = "macos") { format!("{key}.app") } else { key.into() }));
        // Its real name, with its capital letters.
        let real = |f: PathBuf| if cfg!(target_os = "macos") { f.canonicalize().unwrap_or(f) } else { f };
        let apps = apps.filter(|f| f.is_dir()).map(real);
        if let Some(file) = tools.filter(|f| f.is_file()).chain(apps).next() {
            let trust = if publisher.is_some() { Trust::Verified } else { Trust::Guess };
            found.push(Candidate { name: name.into(), trust, ..Candidate::at(&file.to_string_lossy()) });
        }
    }
    found
}

/// Where tools end up. An app isn't told what the person's shell has in its PATH.
fn usual_folders(user: &Path) -> Vec<PathBuf> {
    let own = [
        ".local/bin",
        ".npm-global/bin",
        ".bun/bin",
        ".cargo/bin",
        ".volta/bin",
        ".deno/bin",
        ".opencode/bin",
        ".amp/bin",
        "Library/pnpm",
        "AppData/Roaming/npm",
        "AppData/Local/Microsoft/WinGet/Links",
    ];
    let shared = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/home/linuxbrew/.linuxbrew/bin"];
    own.iter().map(|folder| user.join(folder)).chain(shared.iter().filter(|_| !cfg!(windows)).map(PathBuf::from)).collect()
}

fn usual_apps(user: &Path) -> Vec<PathBuf> {
    if cfg!(target_os = "macos") {
        vec!["/Applications".into(), user.join("Applications")]
    } else if cfg!(windows) {
        vec![user.join("AppData/Local/Programs"), "C:/Program Files".into()]
    } else {
        vec![]
    }
}

/// What the person has open, without what belongs to the system.
pub fn open() -> Vec<Candidate> {
    let Ok(mut system) = System::new() else { return vec![] };
    let wanted = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, wanted);
    let own = std::env::current_exe().unwrap_or_default();
    let of_system: &[&str] = if cfg!(target_os = "macos") {
        &["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/", "/Library/Developer/"]
    } else {
        &["/usr/lib/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "C:\\Windows\\"]
    };
    let mut places = BTreeSet::new();
    for process in system.processes().values() {
        let Some(file) = process.exe().filter(|file| file.parent() != own.parent()) else { continue };
        let place = place_of(&file.to_string_lossy(), &script_of(process));
        // What only runs scripts isn't anyone by itself.
        let is_runner = place == file.to_string_lossy() && is_script(file);
        if !is_runner && !of_system.iter().any(|start| place.starts_with(start)) {
            places.insert(place);
        }
    }
    let mut found: Vec<_> = places.iter().map(|place| Candidate::at(place)).collect();
    found.sort_by_cached_key(|f| f.name.to_lowercase());
    found
}

/// What a program has to show for itself.
pub fn look_at(file: &str) -> Proof {
    let publisher = known(file).and_then(|(_, publisher)| publisher);
    let path = Path::new(file);
    let is_proven = publisher.is_some_and(|publisher| proof::is_published(path, publisher));
    Proof { trust: if is_proven { Trust::Verified } else { Trust::Guess }, signer: proof::signer(path), is_script: is_script(path) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_a_name() {
        for (file, name) in [
            ("/usr/local/lib/node_modules/@qwen-code/qwen-code/dist/index.js", "qwen-code"),
            ("/Applications/Warp.app", "Warp"),
            ("/opt/homebrew/bin/hermes", "hermes"),
            ("/usr/local/lib/node_modules/@google/gemini-cli/bundle/gemini.js", "Gemini"),
            ("/index.js", "index"),
        ] {
            assert_eq!(Candidate::at(file).name, name, "{file}");
        }
    }

    #[test]
    fn finds_what_is_installed() {
        let user = tempfile::tempdir().unwrap();
        let folder = user.path().join(if cfg!(windows) { "AppData/Roaming/npm" } else { ".local/bin" });
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join(if cfg!(windows) { "aider.exe" } else { "aider" }), "").unwrap();
        let found = installed(user.path());
        assert!(found.iter().any(|f| f.name == "Aider" && f.trust == Trust::Guess), "{found:?}");
    }

    #[test]
    fn knows_a_script_when_it_sees_one() {
        let folder = tempfile::tempdir().unwrap();
        let script = folder.path().join("hermes");
        std::fs::write(&script, "#!/usr/bin/env python3\n").unwrap();
        assert_eq!(look_at(&script.to_string_lossy()), Proof { trust: Trust::Guess, signer: None, is_script: true });
        assert!(!look_at(&std::env::current_exe().unwrap().to_string_lossy()).is_script);
        // This test is a program that's open.
        let own = std::env::current_exe().unwrap();
        assert!(open().iter().all(|f| Path::new(&f.file).parent() != own.parent()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_who_signs_a_program() {
        assert_eq!(proof::signer(Path::new("/bin/ls")).as_deref(), Some("macOS Software Signing"));
        assert_eq!(proof::signer(&std::env::current_exe().unwrap()), None);
    }
}
