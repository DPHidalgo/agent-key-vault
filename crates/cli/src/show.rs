//! What agents read about entries. Never values.

use akv_core::{
    leaks::Place,
    model::{Capability, Decision, Exception, FieldKind, Verdict},
    now,
    proto::{FieldSummary, Flagged, Outcome, Problem, Reply, Sighting, Summary},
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
    if !entry.repos.is_empty() {
        lines.push(format!("its SSH key is for: {}", entry.repos.join(", ")));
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
    if entry.signs {
        lines.push("signs tokens: write {{jwt}} where one goes".into());
    }
    let mut may = access(entry);
    may.extend(entry.only.iter().map(|only| {
        let what = only.what.replace('\n', " ");
        let way = if only.capability.is_web() { "http" } else { way(only.capability) };
        format!("allowed without asking, but only this: {way} {what}")
    }));
    if entry.careful {
        may.push("handled with care: the user can't allow more than reading for good, because a mistake is costly".into());
    }
    if entry.per_day != 0 {
        may.push(format!("after {} uses in a day, it asks the user each time", entry.per_day));
    }
    lines.extend(may);
    lines
}

/// What the agent may do, from the most to the least.
fn access(entry: &Summary) -> Vec<String> {
    let mut lines = Vec::new();
    let has_code = entry.fields.iter().any(|f| f.kind == FieldKind::Otp);
    let has_git = !entry.ssh.is_empty() || entry.hosts.iter().any(|h| h.contains("git"));
    for (decision, title) in [(Decision::Always, "allowed"), (Decision::Ask, "asks the user"), (Decision::Never, "not allowed")] {
        let names: Vec<_> = entry
            .access
            .iter()
            .filter(|(capability, d)| **d == decision && (**capability != Capability::Code || has_code) && (!capability.is_git() || has_git))
            .map(|(capability, _)| way(*capability))
            .collect();
        if !names.is_empty() {
            lines.push(format!("{title}: {}", names.join(", ")));
        }
    }
    lines
}

/// How an agent does something.
fn way(capability: Capability) -> &'static str {
    match capability {
        Capability::Fetch => "http GET",
        Capability::Send => "http POST and others",
        Capability::Delete => "http that deletes",
        Capability::Elsewhere => "http to other hosts",
        Capability::Pull => "git pull",
        Capability::Push => "git push",
        Capability::Login => "ssh to other computers",
        Capability::Sign => "sign commits",
        Capability::Run => "run",
        Capability::Code => "code",
        Capability::Change => "set and edit",
        Capability::See => "get",
    }
}

fn field(field: &FieldSummary) -> String {
    let mut notes = Vec::new();
    match field.kind {
        FieldKind::Secret => {}
        FieldKind::Text => notes.push("text".to_string()),
        FieldKind::Otp => notes.push("one-time code".to_string()),
        FieldKind::File => notes.push(if field.file.is_empty() { "file".to_string() } else { format!("file {}", field.file) }),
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
    let rule = |e: &Exception| {
        let methods = if e.methods.is_empty() { "Any request".into() } else { e.methods.join(", ") };
        let what = match e.decision {
            Decision::Always => "allowed",
            Decision::Ask => "asks the user each time",
            Decision::Never => "not allowed",
        };
        format!("{methods} to {}: {what}", e.path)
    };
    part("Rules for some requests, the first one that matches", entry.exceptions.iter().map(rule).collect());
    if !entry.ssh.is_empty() {
        part("Public key, for Git and SSH", vec![entry.ssh.clone()]);
    }
    let name = if entry.name.contains(' ') { format!("\"{}\"", entry.name) } else { entry.name.clone() };
    let mut examples = web(entry, &name);
    examples.push(format!("akv run -e {name} -- COMMAND"));
    if entry.fields.iter().any(|f| f.kind == FieldKind::Otp) {
        examples.push(format!("akv code {name}"));
    }
    part("Examples", examples);
    text
}

/// A web request with its key, and what the app knows about it.
fn web(entry: &Summary, name: &str) -> Vec<String> {
    let address = |host: &str| format!("{}://{}/...", if host.starts_with("localhost") { "http" } else { "https" }, host.replace('*', "NAME"));
    let header = |header: &str| format!("-H '{header}'");
    let Some(auth) = &entry.auth else {
        let secret = entry.fields.iter().find(|f| f.kind == FieldKind::Secret);
        let (Some(host), Some(secret)) = (entry.hosts.first(), secret) else { return vec![] };
        let guess = header(&format!("Authorization: Bearer {{{{{}}}}}", secret.name));
        return vec![
            format!("akv http {name} GET {} {guess}", address(host)),
            "  The app doesn't know how this service takes its key. Its documentation says if it's like that.".into(),
        ];
    };
    if !auth.url.is_empty() {
        return vec![format!("akv http {name} GET '{}'", auth.url)];
    }
    let request = format!("akv http {name} GET {}", address(&auth.host));
    if auth.automatic {
        return vec![request, format!("  The app adds {}", auth.parts().join(" and "))];
    }
    let headers: Vec<_> = auth.headers.iter().map(|(name, value)| header(&format!("{name}: {value}"))).collect();
    let query = if auth.query.is_empty() { String::new() } else { format!("?{}", auth.query) };
    vec![format!("{request}{query} {}", headers.join(" ")).trim_end().into(), format!("  It has more than one key, so say which: {}", auth.keys.join(", "))]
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

/// What a problem is, and what to do about it.
fn about(problem: Problem) -> (&'static str, &'static str) {
    match problem {
        Problem::Refused => ("Refused by their service", "Ask the user for new ones with `akv request`, or delete them."),
        Problem::Expired => ("Expired, or about to", "Ask the user for new ones with `akv request`, or delete them."),
        Problem::Same => ("The same key in more than one entry", "Keep one and delete the others, once nothing uses their links."),
        Problem::Loose => {
            ("You can do this without asking", "If it's more than you need, tell the user. After `akv edit ENTRY --careful`, anything but reading asks.")
        }
        Problem::Nowhere => (
            "Nobody has said where they go, so every web request asks",
            "Add it with `akv edit ENTRY --host HOST`. If they're only for commands, they're fine.",
        ),
        Problem::Unused => ("Nobody has used them in 90 days", "Ask the user if they still need them."),
        Problem::Undescribed => ("They don't say what they're for", "If you know, write it with `akv edit ENTRY --description TEXT`."),
        Problem::Empty => ("There's nothing in them", "Ask the user to fill them in with `akv request`, or delete them."),
        Problem::Unchecked => ("Not checked in the last 30 days", "`akv test ENTRY...` says if they still work."),
    }
}

/// What could be better, and how.
pub fn findings(reply: &Reply) -> String {
    let findings = reply.findings.as_deref().unwrap_or_default();
    if findings.is_empty() {
        return format!("There's nothing to improve in the entries you can use.\n{}", locked(reply));
    }
    let name = |e: &Flagged| {
        let fields = if e.fields.is_empty() { String::new() } else { format!(" ({})", e.fields.join(", ")) };
        format!("{}/{}{fields}", e.vault, e.name)
    };
    let names = |entries: &[Flagged], between: &str| entries.iter().map(name).collect::<Vec<_>>().join(between);
    let mut text = String::new();
    for same in findings.chunk_by(|a, b| a.problem == b.problem) {
        let (title, advice) = about(same[0].problem);
        text += &format!("{title}\n");
        for finding in same {
            let each = |detail: &dyn Fn(&Flagged) -> String| finding.entries.iter().map(|e| format!("{}{}", name(e), detail(e))).collect::<Vec<_>>();
            let lines = match finding.problem {
                Problem::Refused => each(&|e| format!(": {} on {}", e.detail, when::date(e.time))),
                Problem::Expired => each(&|e| format!(": {}", when::date(e.time))),
                Problem::Unused => each(&|e| format!(": since {}", when::date(e.time))),
                Problem::Nowhere => each(&|e| if e.hosts.is_empty() { String::new() } else { format!(": maybe {}", e.hosts.join(", ")) }),
                Problem::Same => vec![names(&finding.entries, " = ")],
                Problem::Loose => {
                    let ways: Vec<_> = finding.capabilities.iter().map(|c| way(*c)).collect();
                    vec![format!("{}: {}", ways.join(", "), names(&finding.entries, ", "))]
                }
                _ => vec![names(&finding.entries, ", ")],
            };
            text.extend(lines.iter().map(|line| format!("  {line}\n")));
        }
        text += &format!("  {advice}\n\n");
    }
    text + "Nothing has changed. `akv organize` renames, moves and deletes, and the user decides once about the whole plan.\n" + &locked(reply)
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
