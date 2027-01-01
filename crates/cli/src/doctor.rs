//! What this computer lacks so that agents, Git and SSH get along with the vault. The app looks at most of it. What depends
//! on the folder or on the terminal is looked at here.

use std::path::Path;

use akv_core::{
    git::here,
    proto::{Check, Health, Op},
};

use crate::{ask, project};

/// Everything there is to say, with the worst first.
pub fn look(wait: u64) -> Vec<Check> {
    let is_code = here(&["rev-parse", "--is-inside-work-tree"]).is_some_and(|answer| answer == "true");
    let code = if is_code { address() } else { None };
    let needs = project::here();
    let mut checks = match needs.as_ref().map(|_| ask(Op::Doctor { code: code.unwrap_or_default() }, wait)) {
        Ok(Ok(reply)) => reply.checks.unwrap_or_default(),
        Ok(Err(error)) => vec![Check::new("app", Health::Broken, "The app doesn't answer", error.0)],
        // Nothing can be asked from here until it's right.
        Err(error) => vec![Check::new("project", Health::Broken, "What this project needs can't be read", &error.0)],
    };
    let is_closed = checks.iter().any(|check| ["app", "locked", "paused"].contains(&check.id.as_str()));
    if let (Ok(Some(_)), false) = (&needs, is_closed) {
        checks.extend(project::state(wait).ok().map(|(_, is_ready)| match is_ready {
            true => Check::new("project", Health::Fine, "The vault has what this project needs", ""),
            false => Check { fix: "akv project".into(), ..Check::new("project", Health::Better, "The vault lacks something this project needs", "") },
        }));
    }
    if let Some(check) = terminal(checks.iter().find(|check| check.id == "terminal")) {
        checks.retain(|check| check.id != "terminal");
        checks.push(check);
    }
    if is_code {
        let is_shared = checks.iter().any(|check| check.id == "shared");
        checks.retain(|check| check.id != "author");
        checks.push(author(is_shared));
    }
    checks.sort_by_key(|check| check.health);
    checks
}

/// Where the code of this folder comes from, after what the settings of Git change.
fn address() -> Option<String> {
    let names = here(&["remote"])?;
    let name = names.lines().find(|name| *name == "origin").or(names.lines().next())?;
    here(&["remote", "get-url", name])
}

/// Only whoever is in a terminal knows what it finds. `guess` is what the app thinks, which is better than nothing.
fn terminal(guess: Option<&Check>) -> Option<Check> {
    let real = |path: &Path| path.canonicalize().ok();
    let own = std::env::current_exe().ok().and_then(|path| real(&path))?;
    let name = format!("akv{}", std::env::consts::EXE_SUFFIX);
    let folders = std::env::var_os("PATH")?;
    let found = std::env::split_paths(&folders).map(|folder| folder.join(&name)).find(|file| file.is_file());
    match found {
        Some(file) if real(&file).as_ref() == Some(&own) => Some(Check::new("terminal", Health::Fine, "akv works in the terminal", "")),
        Some(file) => {
            let detail = format!("It's {}, and this one is {}.", file.display(), own.display());
            Some(Check::new("terminal", Health::Broken, "akv in this terminal is another one", detail))
        }
        None if guess.is_some_and(|check| check.health == Health::Fine) => {
            Some(Check::new("terminal", Health::Better, "This terminal doesn't find akv", "Others do, so opening a new one could be enough."))
        }
        None => None,
    }
}

/// Who the commits in this folder are from, which can be someone else in each one. The app doesn't set Git up in the
/// computers it shares the vault with.
fn author(is_shared: bool) -> Check {
    match ["user.name", "user.email"].map(|setting| here(&["config", "--get", setting])) {
        [Some(name), Some(email)] => Check::new("author", Health::Fine, format!("Commits here are from {name} <{email}>"), ""),
        _ => {
            let fields = if is_shared { "" } else { " The text fields GIT_NAME and GIT_EMAIL of the entry with its key say it, too." };
            let detail = format!("It makes something up from the name of this computer, or refuses to commit.{fields}");
            let check = Check::new("author", Health::Better, "Git doesn't know who the commits here are from", detail);
            Check { fix: "git config user.name NAME && git config user.email EMAIL".into(), ..check }
        }
    }
}
