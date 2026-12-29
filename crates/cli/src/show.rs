//! What agents read about entries. Never values.

use akv_core::{
    leaks::Place,
    model::{Capability, Decision, FieldKind, Verdict},
    now,
    proto::{FieldSummary, Outcome, Reply, Sighting, Summary},
    when,
};

pub fn entries(reply: &Reply, search: &str) -> String {
    let entries = reply.entries.as_deref().unwrap_or_default();
    let mut text = match (entries.is_empty(), search) {
        (true, "") => "No entries are available to you. Ask for one with `akv request`.\n".into(),
        (true, _) => format!("Nothing matches “{search}”. Run `akv list` to see everything.\n"),
        _ => String::new(),
    };
    let mut vault = "";
    for entry in entries {
        if entry.vault != vault {
            vault = &entry.vault;
            text += &format!("Vault {vault}\n");
        }
        text += &format!("  {}\n", entry.name);
        for line in summary(entry) {
            text += &format!("    {line}\n");
        }
        let more = [(!entry.instructions.is_empty(), "instructions"), (!entry.docs.is_empty(), "documentation"), (!entry.scopes.is_empty(), "scopes")];
        let more: Vec<_> = more.into_iter().filter(|(has, _)| *has).map(|(_, what)| what).collect();
        if !more.is_empty() {
            text += &format!("    {}: akv show \"{}\"\n", more.join(", "), entry.name);
        }
    }
    text + &locked(reply)
}

fn locked(reply: &Reply) -> String {
    if reply.locked.is_empty() {
        return String::new();
    }
    format!("Locked vaults: {}. Use Vault/Entry to ask the user to unlock one.\n", reply.locked.join(", "))
}

fn summary(entry: &Summary) -> Vec<String> {
    let mut lines = Vec::new();
    lines.extend(entry.description.lines().map(String::from));
    lines.push(format!("fields: {}", entry.fields.iter().map(field).collect::<Vec<_>>().join(", ")));
    if !entry.hosts.is_empty() {
        lines.push(format!("hosts: {}", entry.hosts.join(", ")));
    }
    match &entry.tested {
        Some(tested) if tested.verdict != Verdict::Unsure => lines.push(format!("checked {}: {}", when::date(tested.time), tested.detail)),
        _ => {}
    }
    if entry.expires != 0 {
        lines.push(format!("{} {}", if entry.expires <= now() { "EXPIRED" } else { "expires" }, when::date(entry.expires)));
    }
    if entry.renews {
        lines.push("gets a new token by itself".into());
    }
    let has_code = entry.fields.iter().any(|f| f.kind == FieldKind::Otp);
    for (decision, title) in [(Decision::Always, "allowed"), (Decision::Ask, "asks the user"), (Decision::Never, "not allowed")] {
        let names: Vec<_> = entry
            .access
            .iter()
            .filter(|(capability, d)| **d == decision && (**capability != Capability::Code || has_code))
            .map(|(capability, _)| match capability {
                Capability::Fetch => "http GET",
                Capability::Send => "http POST and others",
                Capability::Elsewhere => "http to other hosts",
                Capability::Run => "run",
                Capability::Code => "code",
                Capability::Change => "set and edit",
                Capability::See => "get",
            })
            .collect();
        if !names.is_empty() {
            lines.push(format!("{title}: {}", names.join(", ")));
        }
    }
    lines
}

fn field(field: &FieldSummary) -> String {
    let mut notes = Vec::new();
    match field.kind {
        FieldKind::Secret => {}
        FieldKind::Text => notes.push("text".to_string()),
        FieldKind::Otp => notes.push("one-time code".to_string()),
    }
    if field.expires != 0 {
        let minutes = field.expires.saturating_sub(now()) / 60_000;
        notes.push(if minutes == 0 { "expired".into() } else { format!("{minutes} min left") });
    }
    if notes.is_empty() { field.name.clone() } else { format!("{} ({})", field.name, notes.join(", ")) }
}

/// Everything about one entry, and how to use it.
pub fn entry(entry: &Summary) -> String {
    let mut text = format!("{}/{}\n", entry.vault, entry.name);
    for line in summary(entry) {
        text += &format!("  {line}\n");
    }
    let mut part = |title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            text += &format!("\n{title}\n{}\n", lines.iter().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n"));
        }
    };
    part("Instructions", entry.instructions.lines().map(String::from).collect());
    part("Documentation", entry.docs.clone());
    part("What the key can access", entry.scopes.clone());
    let name = if entry.name.contains(' ') { format!("\"{}\"", entry.name) } else { entry.name.clone() };
    let mut examples = Vec::new();
    if let (Some(host), Some(secret)) = (entry.hosts.first(), entry.fields.iter().find(|f| f.kind == FieldKind::Secret)) {
        let scheme = if host.starts_with("localhost") { "http" } else { "https" };
        examples.push(format!("akv http {name} GET {scheme}://{}/... -H 'Authorization: Bearer {{{{{}}}}}'", host.trim_start_matches("*."), secret.name));
    }
    examples.push(format!("akv run -e {name} -- COMMAND"));
    if entry.fields.iter().any(|f| f.kind == FieldKind::Otp) {
        examples.push(format!("akv code {name}"));
    }
    part("Examples", examples);
    text
}

pub fn outcomes(outcomes: &[Outcome]) -> String {
    let mut text = String::new();
    for outcome in outcomes {
        let mark = match outcome.verdict {
            Verdict::Works => "works   ",
            Verdict::Fails => "REFUSED ",
            Verdict::Unsure => "unknown ",
        };
        text += &format!("{mark} {}", outcome.name);
        if !outcome.fields.is_empty() {
            text += &format!(" ({})", outcome.fields.join(", "));
        }
        if outcome.detail != "Works" {
            text += &format!(": {}", outcome.detail);
        }
        text.push('\n');
        if !outcome.sources.is_empty() {
            text += &format!("         in {}\n", outcome.sources.join(", "));
        }
        if let Some(saved) = &outcome.saved {
            text += &format!("         saved as {saved}\n");
        }
    }
    let count = |verdict| outcomes.iter().filter(|o| o.verdict == verdict).count();
    text + &format!("{} work, {} refused, {} can't be checked.\n", count(Verdict::Works), count(Verdict::Fails), count(Verdict::Unsure))
}

pub fn leaks(found: &[Sighting]) -> String {
    if found.is_empty() {
        return "None of the vault's keys are in plain text there.\n".into();
    }
    let mut text = String::new();
    for leak in found {
        let place = if leak.line > 0 { format!("{}:{}", leak.path.display(), leak.line) } else { leak.path.display().to_string() };
        let what = if leak.entry.is_empty() { "a key of an entry you can't use".into() } else { format!("{} of {}", leak.field, leak.entry) };
        let times = if leak.count > 1 { format!(", {} times", leak.count) } else { String::new() };
        text += &format!("  {place}  {what}{}{times}\n", if leak.is_old { ", the old value" } else { "" });
    }
    if found.iter().any(|l| l.place == Place::Env) {
        text += "In a .env file, `akv clean FILE` swaps the keys for links.\n";
    }
    if found.iter().any(|l| matches!(l.place, Place::History | Place::Conversation)) {
        text += "The user can cross out the ones in histories and conversations from the app.\n";
    }
    text
}
