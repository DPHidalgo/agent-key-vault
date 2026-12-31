//! `akv project`: what the code in this folder needs from the vault, and what isn't there.

use std::path::PathBuf;

use akv_core::{
    Error, Result, bail,
    hub::quoted,
    project::{self, FILE, Need, Needs},
    proto::{Op, Project, Reply},
};

use crate::{ask, one_of, show};

fn folder() -> Result<PathBuf> {
    Ok(std::env::current_dir()?)
}

/// What the app has to know about the project in this folder.
pub fn here() -> Result<Option<Project>> {
    // Whoever has no folder has no project either.
    folder().map_or(Ok(None), |folder| project::of(&folder))
}

fn everything(all: bool, wait: u64) -> Result<Reply> {
    ask(Op::List { search: String::new(), all }, wait)
}

/// How to ask the user for something it needs.
fn request(name: &str, need: &Need, fields: &[&String]) -> String {
    let options = |option: &str, values: &[&String]| values.iter().map(|value| format!(" {option} {}", quoted(value))).collect::<String>();
    let some = |text: &String| (!text.is_empty()).then(|| text.clone());
    let fields = if fields.is_empty() { " --field NAME".into() } else { options("--field", fields) };
    let hosts = options("--host", &need.hosts.iter().collect::<Vec<_>>());
    let reason = some(&need.reason).map(|reason| options("--reason", &[&reason])).unwrap_or_default();
    let url = some(&need.url).map(|url| options("--url", &[&url])).unwrap_or_default();
    format!("Ask the user for it:\n    akv request {}{fields}{hosts}{reason}{url}", quoted(name))
}

/// What it needs, and whether it's all there.
pub fn state(wait: u64) -> Result<(String, bool)> {
    let Some(path) = project::find(&folder()?) else {
        bail!("Nothing says what this project needs. `akv project add ENTRY...` writes it in {FILE}, and then agents here only see that.")
    };
    let needs = Needs::read(&path)?;
    let reply = everything(false, wait)?;
    let (entries, places) = (reply.entries.as_deref().unwrap_or_default(), reply.project.clone().unwrap_or_default());
    let (mut lines, mut is_ready) = (Vec::new(), true);
    for (name, need) in &needs.entries {
        let found = places.get(name).map_or(&[][..], Vec::as_slice);
        let known = |field: &str| {
            entries.iter().any(|e| found.contains(&format!("{}/{}", e.vault, e.name)) && e.fields.iter().any(|f| f.name.eq_ignore_ascii_case(field)))
        };
        let mut missing = Vec::new();
        for field in &need.fields {
            if !known(&project::wanted_field(field)?.name) {
                missing.push(field);
            }
        }
        let what = match found {
            [] => format!("isn't there. {}", request(name, need, &missing)),
            [_, _, ..] => format!("could be {}. Write which one in {FILE}.", found.join(" or ")),
            [_] if !missing.is_empty() => {
                let names: Vec<_> = missing.iter().filter_map(|field| Some(project::wanted_field(field).ok()?.name)).collect();
                format!("has no {}. {}", names.join(", "), request(name, need, &missing))
            }
            [place] => {
                lines.push(format!("  {name}: ready ({place})"));
                continue;
            }
        };
        is_ready = false;
        lines.push(format!("  {name}: {what}"));
    }
    let title = if lines.is_empty() { "says that this project needs nothing" } else { "says what this project needs" };
    let end = if is_ready { "It's all there.\n" } else { "" };
    let lines: String = lines.iter().map(|line| format!("{line}\n")).collect();
    Ok((format!("{} {title}.\n{lines}{end}{}", path.display(), if is_ready { String::new() } else { show::locked(&reply) }), is_ready))
}

/// Writes down that this project needs them.
pub fn add(names: &[String], wait: u64) -> Result<String> {
    let folder = folder()?;
    let known = project::find(&folder);
    let is_new = known.is_none();
    let path = known.unwrap_or_else(|| project::place_for(&folder));
    let mut needs = if is_new { Needs::default() } else { Needs::read(&path)? };
    let reply = everything(true, wait)?;
    let mut added = Vec::new();
    for name in names {
        let entry = one_of(&reply, name)?;
        // Other computers may have it in another vault.
        let same = reply.entries.iter().flatten().filter(|e| e.name.eq_ignore_ascii_case(&entry.name)).count();
        let name = if same == 1 { entry.name.clone() } else { format!("{}/{}", entry.vault, entry.name) };
        if needs.add(&name, &entry) {
            added.push(name);
        }
    }
    if added.is_empty() {
        return Ok(format!("{} already had that.", path.display()));
    }
    needs.write(&path).map_err(|e| Error(format!("Couldn't write {}: {e}", path.display())))?;
    let news = if is_new { " From now on agents here only see what's in it, and anything else asks the user." } else { "" };
    Ok(format!(
        "Added {} to {}. It says their names, their fields and their hosts, and no values, so it can go with the code.{news}",
        added.join(", "),
        path.display()
    ))
}

/// What to do with something new, or each use would ask. Nothing if it isn't needed.
pub fn reminder(entry: &str) -> String {
    let short = entry.rsplit('/').next().unwrap_or(entry).trim();
    let is_it = |known: &String| {
        [entry, short].iter().any(|name| known.trim().eq_ignore_ascii_case(name))
            || known.rsplit('/').next().is_some_and(|k| k.trim().eq_ignore_ascii_case(short))
    };
    match here() {
        Ok(Some(project)) if !project.entries.iter().any(is_it) => {
            format!(" If this project needs it, run `akv project add {}`. Until then, each use asks the user.", quoted(entry))
        }
        _ => String::new(),
    }
}
