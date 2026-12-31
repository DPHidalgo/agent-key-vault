//! What agents read about entries. Never values.

use akv_core::{
    browser::Login,
    hub::quoted,
    leaks::Place,
    model::{Capability, Decision, Exception, FieldKind, Verdict},
    now,
    proto::{Check, FieldSummary, Flagged, Health, Outcome, Problem, Reply, Sighting, SignIn, Summary},
    ssh, when,
};

/// How much of something fits in a line that has more.
const LONGEST: usize = 100;
const DAY: u64 = 24 * 60 * 60 * 1000;

/// What there is, with a line for each one. `more` is how to know everything about one, and `all` how to see them all.
pub fn entries(reply: &Reply, search: &str, more: &str, all: &str) -> String {
    let entries = reply.entries.as_deref().unwrap_or_default();
    let text = match entries {
        [] if reply.outside > 0 && search.is_empty() => "Nothing that this project needs is in the vault.\n".into(),
        [] if reply.outside > 0 => format!("Nothing that this project needs matches “{search}”.\n"),
        [] if search.is_empty() => "No entries are available to you. Ask for one with `akv request`.\n".into(),
        [] => format!("Nothing matches “{search}”. Run `akv list` to see everything.\n"),
        // Whoever looks for one wants to use it.
        [one] if !search.is_empty() => entry(one),
        _ => {
            let vaults = entries.chunk_by(|a, b| a.vault == b.vault);
            let lines = vaults.map(|same| format!("Vault {}\n{}", same[0].vault, same.iter().map(|e| format!("  {}\n", line(e))).collect::<String>()));
            lines.collect::<String>() + &format!("Before you use one, {more}: what you may do, the user's instructions and examples.\n")
        }
    };
    let missing = reply.project.iter().flatten().filter(|(_, found)| found.is_empty()).map(|(name, _)| name.as_str()).collect::<Vec<_>>();
    let missing = if missing.is_empty() { String::new() } else { format!("It also needs {}. `akv project` says how to ask for it.\n", missing.join(", ")) };
    let more = left_out(reply, all);
    let more = if search.is_empty() { more } else { more.replace(" more that", " more with those words that") };
    text + &more + &missing + &locked(reply)
}

/// What the project doesn't need, which agents still can.
pub fn left_out(reply: &Reply, all: &str) -> String {
    match reply.outside {
        0 => String::new(),
        1 => format!("There's 1 more that this project doesn't need. {all} has it, and using it always asks the user.\n"),
        count => format!("There are {count} more that this project doesn't need. {all} has them, and using them always asks the user.\n"),
    }
}

/// Enough to choose it: `Stripe: Payments of the shop. api.stripe.com [API_KEY]`.
fn line(entry: &Summary) -> String {
    let some = |all: &[&str], most: usize| {
        let rest = if all.len() > most { format!(" +{}", all.len() - most) } else { String::new() };
        format!("{}{rest}", all[..all.len().min(most)].join(", "))
    };
    let mut text = entry.name.clone();
    let about = entry.description.lines().next().unwrap_or_default().trim_end_matches('.');
    if !about.is_empty() {
        let is_long = about.chars().count() > LONGEST;
        text += &format!(": {}{}", about.chars().take(LONGEST).collect::<String>().trim_end(), if is_long { "…" } else { "." });
    }
    // The code says more than the server where it is.
    let is_said = |host: &str| entry.repos.iter().any(|repo| repo.split('/').next() == Some(host));
    let places: Vec<_> = entry.repos.iter().chain(entry.hosts.iter().filter(|host| !is_said(host))).map(String::as_str).collect();
    if !places.is_empty() {
        text += &format!(" {}", some(&places, 2));
    }
    text += &format!(" [{}]", some(&entry.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), 4));
    if let Some(tested) = entry.tested.as_ref().filter(|t| t.verdict == Verdict::Fails) {
        text += &format!(" REFUSED on {}", when::date(tested.time));
    }
    if entry.expires != 0 && entry.expires < now() + 30 * DAY {
        text += &format!(" {} {}", if entry.expires <= now() { "EXPIRED" } else { "expires" }, when::date(entry.expires));
    }
    if entry.sign_in.as_ref().is_some_and(|sign_in| !sign_in.done) {
        text += " (the user isn't signed in)";
    }
    if entry.outside {
        text += " (this project doesn't need it)";
    }
    text
}

pub fn locked(reply: &Reply) -> String {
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
    if let Some(SignIn { place, scopes, done }) = &entry.sign_in {
        let scopes = if scopes.is_empty() { String::new() } else { format!(", for {}", scopes.join(" ")) };
        lines.push(format!("the user signs in with the browser at {place}{scopes}"));
        let ask = format!("`akv request {} --sign-in", quoted(&entry.name));
        lines.push(if *done {
            format!("for more, ask them again: {ask} --scope SCOPE`")
        } else {
            format!("they aren't signed in, so there's no token. Ask them: {ask}`")
        });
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
    if entry.outside {
        may.push(format!(
            "its akv.json doesn't say this project needs it, so each use asks the user. If it does, run `akv project add {}`",
            quoted(&entry.name)
        ));
    }
    if entry.careful {
        may.push("handled with care: the user can't allow more than reading for good, because a mistake is costly".into());
    }
    if entry.per_day != 0 {
        may.push(format!("after {} uses in a day, it asks the user each time", entry.per_day));
    }
    lines.extend(may);
    lines
}

/// What the agent may do, from the most to the least, without what makes no sense for this entry.
fn access(entry: &Summary) -> Vec<String> {
    let has_code = entry.fields.iter().any(|f| f.kind == FieldKind::Otp);
    let has_key = !entry.ssh.is_empty();
    let is_about_it = |capability: Capability| match capability {
        Capability::Code => has_code,
        Capability::Pull | Capability::Push => has_key || entry.hosts.iter().any(|h| h.contains("git")),
        Capability::Login | Capability::Sign => has_key,
        _ => !WEB.contains(&capability) || entry.auth.is_some() || !has_key,
    };
    let mut lines = Vec::new();
    for (decision, title) in [(Decision::Always, "allowed"), (Decision::Ask, "asks the user"), (Decision::Never, "not allowed")] {
        let is_it = |c: Capability| is_about_it(c) && entry.access.get(&c) == Some(&decision);
        let mut names = Vec::new();
        for (name, all) in [("web requests", WEB), ("Git and SSH", GIT)] {
            let some: Vec<_> = all.into_iter().filter(|c| is_about_it(*c)).collect();
            if some.len() > 1 && some.iter().all(|c| is_it(*c)) {
                names.push(name);
            } else {
                names.extend(some.into_iter().filter(|c| is_it(*c)).map(way));
            }
        }
        // Nobody can read values unless the person says so, and `akv get` explains it.
        let is_usual = |c: Capability| c == Capability::See && decision == Decision::Never;
        names.extend([Capability::Run, Capability::Code, Capability::Change, Capability::See].into_iter().filter(|c| is_it(*c) && !is_usual(*c)).map(way));
        if !names.is_empty() {
            lines.push(format!("{title}: {}", names.join(", ")));
        }
    }
    lines
}

const WEB: [Capability; 4] = [Capability::Fetch, Capability::Send, Capability::Delete, Capability::Elsewhere];
const GIT: [Capability; 4] = [Capability::Pull, Capability::Push, Capability::Login, Capability::Sign];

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
    let mut examples = git_and_ssh(entry);
    examples.extend(web(entry, &name));
    // What only has an SSH key has nothing for a command.
    if entry.ssh.is_empty() || entry.auth.is_some() {
        examples.push(format!("akv run -e {name} -- COMMAND"));
    }
    if entry.fields.iter().any(|f| f.kind == FieldKind::Otp) {
        examples.push(format!("akv code {name}"));
    }
    // Nobody logs in at the address of an API.
    let has_password = Login::of(entry.fields.iter().map(|f| (f.name.as_str(), f.kind))).password.is_some();
    if has_password && entry.hosts.iter().any(|host| !host.starts_with("api.")) {
        examples.push(format!("akv login {name}"));
        examples.push("  With the login page open in your browser".into());
    }
    part("Examples", examples);
    text
}

/// What to write to use its SSH key.
fn git_and_ssh(entry: &Summary) -> Vec<String> {
    if entry.ssh.is_empty() {
        return vec![];
    }
    let host = |host: &str| if host == "api.github.com" { "github.com".to_string() } else { host.replace('*', "NAME") };
    let hosts: Vec<_> = entry.hosts.iter().map(|h| host(h)).collect();
    let code = entry.repos.first().map(|repo| if repo.matches('/').count() > 1 { repo.clone() } else { format!("{repo}/CODE") });
    let code = code.or_else(|| hosts.iter().find(|h| ssh::is_git(h)).map(|host| format!("{host}/OWNER/CODE")));
    let mut examples: Vec<_> = code.iter().filter_map(|code| code.split_once('/')).map(|(host, path)| format!("git clone git@{host}:{path}.git")).collect();
    let user = entry.fields.iter().find(|f| f.kind == FieldKind::Text && ["USER", "LOGIN"].iter().any(|word| f.name.contains(word)));
    if let Some(server) = hosts.iter().find(|h| !ssh::is_git(h)) {
        let (server, port) = server.rsplit_once(':').map_or((server.as_str(), String::new()), |(server, port)| (server, format!("-p {port} ")));
        examples.push(format!("ssh {port}{}{server}", user.map(|f| format!("{}@", f.name)).unwrap_or_default()));
    }
    if examples.is_empty() {
        examples.push("git pull".into());
    }
    examples.push("  As always, without options or settings about keys: Git and SSH ask the app for it".into());
    examples
}

/// A web request with its key, and what the app knows about it.
fn web(entry: &Summary, name: &str) -> Vec<String> {
    let Some(auth) = &entry.auth else { return vec![] };
    if !auth.url.is_empty() {
        return vec![format!("akv http {name} GET '{}'", auth.url)];
    }
    let host = if auth.host.is_empty() { "HOST".into() } else { auth.host.replace('*', "NAME") };
    let request = format!("akv http {name} GET {}://{host}/...", if host.starts_with("localhost") { "http" } else { "https" });
    if auth.automatic {
        return vec![request, format!("  The app adds {}", auth.parts().join(" and "))];
    }
    let headers: String = auth.headers.iter().map(|(name, value)| format!(" -H '{name}: {value}'")).collect();
    let query = if auth.query.is_empty() { String::new() } else { format!("?{}", auth.query) };
    let about = if auth.guess {
        "The app doesn't know how this service takes its key. Its documentation says if it's like that.".into()
    } else {
        format!("It has more than one key, so say which: {}", auth.keys.join(", "))
    };
    vec![format!("{request}{query}{headers}"), format!("  {about}")]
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

/// What's wrong with this computer first, and what's fine in as few words as it takes.
pub fn checks(checks: &[Check]) -> String {
    let of = |health| checks.iter().filter(move |check| check.health == health);
    let mut text = String::new();
    for (health, title) in [(Health::Broken, "Broken"), (Health::Better, "Could be better")] {
        let lines = of(health).map(|check| {
            let more = [&check.detail, &check.fix].into_iter().filter(|text| !text.is_empty()).map(|text| format!("    {text}\n")).collect::<String>();
            format!("  {}\n{more}", check.title)
        });
        let lines: String = lines.collect();
        if !lines.is_empty() {
            text += &format!("{title}\n{lines}\n");
        }
    }
    if text.is_empty() {
        text += "Everything is in order.\n\n";
    } else if checks.iter().all(|check| check.id != "shared") {
        text += "The app has a button for most of it, in Review. `akv why` says why Git or SSH didn't get a key.\n\n";
    }
    let fine = of(Health::Fine).map(|check| if check.detail.is_empty() { check.title.clone() } else { format!("{}: {}", check.title, check.detail) });
    text + "Fine\n" + &fine.map(|line| format!("  {}\n", line.trim_end_matches('.'))).collect::<String>()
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
        text += "In a .env file, or in what an agent starts its MCP servers with, `akv clean FILE` swaps the keys for links.\n";
    }
    if found.iter().any(|l| matches!(l.place, Place::History | Place::Conversation)) {
        text += "The user can cross out the ones in histories and conversations from the app.\n";
    }
    text
}
