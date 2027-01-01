//! Finds credentials that programs left in plain text on this computer: `.env` files, shell profiles, `~/.config`,
//! `~/.ssh` and the settings of common tools. Only `akv` sees the values. Agents get names, places and nothing else.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{
    dotenv, mcp,
    model::{Field, FieldKind, Tested, field_name},
    services::{self, Service, recognize},
    sign, ssh,
};

pub(crate) const LARGEST_FILE: u64 = 256 * 1024;
const LONGEST_LOOK: Duration = Duration::from_secs(25);
const DEEPEST: usize = 7;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Found {
    pub name: String,
    /// One of the known services, or empty.
    pub service: String,
    pub fields: Vec<Field>,
    pub sources: Vec<String>,
    /// It's a private key for SSH, and these are the servers it could be for.
    pub is_ssh: bool,
    pub hosts: Vec<String>,
    /// What its service said, once it's asked.
    #[serde(skip)]
    pub tested: Option<Tested>,
}

pub struct Looked {
    pub found: Vec<Found>,
    /// Folders left out because the system would ask the person about them.
    pub skipped: Vec<String>,
    pub ran_out_of_time: bool,
}

/// Looks in `paths`, or in the usual places if there are none.
pub fn look(paths: &[PathBuf], home: &Path, environment: impl Iterator<Item = (String, String)>) -> Looked {
    let mut walk = Walk { files: vec![], deadline: Instant::now() + LONGEST_LOOK, late: false };
    let mut skipped = Vec::new();
    if paths.is_empty() {
        walk.files.extend(PROFILES.iter().map(|name| home.join(name)).filter(|p| p.is_file()).chain(mcp::of_person(home)));
        for folder in [".config", ".appstoreconnect", ".private_keys", "private_keys"] {
            walk.folder(&home.join(folder), DEEPEST - 3, true);
        }
        walk.files.extend(direct_files(&home.join(".ssh")).chain(ssh::uses(home).into_iter().map(|used| used.file)));
        skipped = walk.projects(home);
    }
    for path in paths {
        // A file named by the person is read whatever it's called.
        if path.is_file() {
            walk.files.push(path.clone());
            continue;
        }
        // Folders like ~/.config/stripe are only for settings, so any file in them may have a key.
        let whole = std::path::absolute(path).unwrap_or_else(|_| path.clone());
        let is_hidden = whole.strip_prefix(home).unwrap_or(&whole).components().any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
        walk.files.extend(direct_files(path).filter(|p| matches!(p.extension().and_then(|e| e.to_str()), None | Some("txt" | "key" | "token"))));
        walk.folder(path, DEEPEST, is_hidden);
    }

    let mut groups = Groups::default();
    let mut seen = std::collections::BTreeSet::new();
    for path in walk.files.iter().filter(|p| seen.insert((*p).clone())) {
        if fs::metadata(path).is_ok_and(|m| m.len() <= largest(path))
            && let Ok(text) = fs::read_to_string(path)
        {
            read(path, &text, home, &mut groups);
        }
    }
    if paths.is_empty() {
        for (name, value) in environment.filter(|(name, _)| !is_of_a_session(name)) {
            groups.add(Pair { name, value, ..Default::default() }, "the environment", "");
        }
    }
    Looked { found: groups.finish(), skipped, ran_out_of_time: walk.late }
}

/// Files where a link can take the place of a key: the `.env` ones in the person's projects, and the settings of agents.
pub(crate) fn linkable(home: &Path) -> Vec<PathBuf> {
    let mut walk = Walk { files: mcp::of_person(home), deadline: Instant::now() + LONGEST_LOOK, late: false };
    walk.projects(home);
    let mut seen = std::collections::BTreeSet::new();
    walk.files.retain(|path| (is_env_file(path) || mcp::is_settings(path)) && path.to_str().is_some() && seen.insert(path.clone()));
    walk.files
}

/// Some agents keep more than settings in theirs.
pub(crate) fn largest(path: &Path) -> u64 {
    if mcp::is_settings(path) { mcp::LARGEST } else { LARGEST_FILE }
}

/// The credentials in one file that has already been read.
pub(crate) fn in_text(path: &Path, text: &str, home: &Path) -> Vec<Found> {
    let mut groups = Groups::default();
    read(path, text, home, &mut groups);
    groups.finish()
}

/// What agents and editors tell the programs they start. They look like keys, but only work for that session.
fn is_of_a_session(name: &str) -> bool {
    ["CLAUDE_CODE_", "CODEX_", "CURSOR_", "VSCODE_"].iter().any(|start| name.starts_with(start)) && !name.ends_with("API_KEY")
}

const PROFILES: &[&str] = &[
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zsh_secrets",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".secrets",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".aws/credentials",
    ".codex/auth.json",
    ".gemini/.env",
    ".gradle/gradle.properties",
    ".cargo/credentials.toml",
    ".claude/settings.json",
];
/// macOS asks the person before a program may look in these.
pub(crate) const ASKED_ABOUT: &[&str] = if cfg!(target_os = "macos") { &["Desktop", "Documents", "Downloads"] } else { &[] };
pub(crate) const IGNORED: &[&str] = &[
    "node_modules",
    "target",
    "build",
    "dist",
    "vendor",
    "Pods",
    "DerivedData",
    "venv",
    "site-packages",
    "__pycache__",
    "Caches",
    "Cache",
    "CachedData",
    "Library",
    "AppData",
    "Applications",
    "Movies",
    "Music",
    "Pictures",
    "Public",
    "snap",
    "logs",
    "go",
];

struct Walk {
    files: Vec<PathBuf>,
    deadline: Instant,
    late: bool,
}

impl Walk {
    /// Every folder where the person may have projects. Returns the ones left out.
    fn projects(&mut self, home: &Path) -> Vec<String> {
        let mut skipped = Vec::new();
        self.folder(&home.join(".t3/projects"), DEEPEST, false);
        for folder in subfolders(home) {
            let name = folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if ASKED_ABOUT.contains(&name.as_str()) {
                skipped.push(short(&folder, home));
            } else if !name.starts_with('.') && !IGNORED.contains(&name.as_str()) {
                self.folder(&folder, DEEPEST, false);
            }
        }
        self.files.extend(direct_files(home).filter(|p| is_interesting(p)));
        skipped
    }

    fn folder(&mut self, folder: &Path, depth: usize, every_file: bool) {
        if Instant::now() > self.deadline {
            self.late = true;
            return;
        }
        // A browser's profile is full of tokens that only mean something to it.
        if ["Local State", "cookies.sqlite"].iter().any(|file| folder.join(file).is_file()) {
            return;
        }
        self.files.extend(direct_files(folder).filter(|p| every_file && !is_code(p) || is_interesting(p)));
        if depth == 0 {
            return;
        }
        for inner in subfolders(folder) {
            let name = inner.file_name().unwrap_or_default().to_string_lossy();
            let is_worth_it = !name.starts_with('.') || [".cursor", ".vscode", ".claude", ".codex", ".gemini"].contains(&&*name);
            if is_worth_it && !IGNORED.contains(&&*name) {
                self.folder(&inner, depth - 1, every_file);
            }
        }
    }
}

/// Links aren't followed, so nothing is read twice and nothing loops.
fn listing(folder: &Path, folders: bool) -> impl Iterator<Item = PathBuf> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    let mut paths: Vec<_> = entries.filter(|e| e.file_type().is_ok_and(|t| if folders { t.is_dir() } else { t.is_file() })).map(|e| e.path()).collect();
    paths.sort();
    paths.into_iter()
}

pub(crate) fn subfolders(folder: &Path) -> impl Iterator<Item = PathBuf> {
    listing(folder, true)
}

pub(crate) fn direct_files(folder: &Path) -> impl Iterator<Item = PathBuf> {
    listing(folder, false)
}

fn is_interesting(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    if [".example", ".sample", ".template", ".dist", ".md"].iter().any(|end| name.ends_with(end)) || name.contains("example") {
        return false;
    }
    let exact = [".envrc", ".npmrc", ".dev.vars", ".mcp.json", "mcp.json", "credentials.json", "local.properties", "auth.json"];
    let is_secrets = name.starts_with("secrets.") || name.starts_with(".secrets");
    let is_env = name == ".env" || name.starts_with(".env.") || name.ends_with(".env");
    is_env || name.ends_with(".p8") || is_secrets || exact.contains(&&*name) || mcp::is_settings(path)
}

/// Where a link can take the place of any value, because `akv run` reads them.
pub(crate) fn is_env_file(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    is_interesting(path) && (name == ".env" || name.starts_with(".env.") || name.ends_with(".env"))
}

/// Its names look like credentials, but the values are in some other place.
fn is_code(path: &Path) -> bool {
    const CODE: &[&str] = &["py", "js", "mjs", "cjs", "ts", "rb", "go", "rs", "php", "swift", "lua", "md", "html", "css", "log"];
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| CODE.contains(&e))
}

pub(crate) fn short(path: &Path, home: &Path) -> String {
    path.strip_prefix(home)
        .map_or_else(|_| path.display().to_string(), |rest| format!("~/{}", rest.display().to_string().replace(std::path::MAIN_SEPARATOR, "/")))
}

#[derive(Default)]
struct Pair {
    name: String,
    value: String,
    /// The file is a value on its own, or JSON. Others next to it may be about the same thing.
    is_part: bool,
    /// The part of the file it's in, such as `[default]`.
    section: String,
    /// Everything around it that may say what it's for.
    words: String,
}

fn read(path: &Path, text: &str, home: &Path, groups: &mut Groups) {
    let source = short(path, home);
    let file = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let folder = path.parent().and_then(|p| p.file_name()).unwrap_or_default().to_string_lossy().into_owned();
    let is_part = std::cell::Cell::new(!is_interesting(path));
    let mut add = |name: &str, value: &str, section: &str, words: &str| {
        let pair = Pair { name: name.into(), value: value.into(), is_part: is_part.get(), section: section.into(), words: words.into() };
        groups.add(pair, &source, if folder.starts_with('.') || path.parent() == Some(home) { "" } else { &folder });
    };

    let is_of_ssh = folder == ".ssh";
    if text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") || is_of_ssh && text.contains(" PRIVATE KEY-----") {
        groups.keys.extend(ssh_key(path, text, source, home));
        return;
    } else if is_of_ssh {
        return;
    }
    if text.starts_with("-----BEGIN") {
        let apple = [("AuthKey_", "appstoreconnect"), ("SubscriptionKey_", "in_app_purchase")];
        let known = apple.iter().find_map(|(start, service)| Some((file.strip_prefix(start)?.strip_suffix(".p8")?, service)));
        if let Some((id, service)) = known {
            add("PRIVATE_KEY", text, id, service);
            add("KEY_ID", id, id, service);
        } else if text.lines().next().is_some_and(|first| first.contains("PRIVATE KEY")) {
            add("PRIVATE_KEY", text, "", &source);
        }
        return;
    }
    if file == ".netrc" {
        let words: Vec<_> = text.split_whitespace().collect();
        let mut machine = "";
        for pair in words.windows(2) {
            match pair[0] {
                "machine" => machine = pair[1],
                "login" => add("LOGIN", pair[1], machine, machine),
                "password" => add("PASSWORD", pair[1], machine, machine),
                _ => {}
            }
        }
        return;
    }
    if (mcp::is_settings(path) || !file.ends_with(".toml"))
        && let Some(texts) = mcp::texts(path, text)
    {
        for (path, value) in texts {
            let name = path.last().map(String::as_str).unwrap_or_default();
            // This one is also where Claude Code writes down whatever it wants to remember.
            if file == ".claude.json" && !path.iter().any(|part| part == "mcpServers") && name != "primaryApiKey" {
                continue;
            }
            // The names above say more than the name itself: mcpServers, stripe, env, API_KEY.
            let above = path[..path.len().saturating_sub(1)].iter().rfind(|p| !["env", "headers"].contains(&p.as_str())).cloned().unwrap_or_default();
            let value = ["Bearer ", "Token ", "Basic "].iter().find_map(|start| value.strip_prefix(start)).unwrap_or(&value);
            add(if name == "Authorization" { "TOKEN" } else { name }, value, &above, &format!("{source} {}", path.join(" ")));
        }
        return;
    }
    if is_env_file(path) {
        is_part.set(false);
        dotenv::parse(text).iter().for_each(|(name, value)| add(name, value, "", &source));
        return;
    }
    let lines: Vec<_> = text.trim().lines().collect();
    if let [only] = lines[..]
        && (12..=4000).contains(&only.len())
        && only.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~+/=:".contains(&b))
        && !(only.contains('=') && !only.ends_with('='))
    {
        let (stem, extension) = file.split_once('.').unwrap_or((&file, ""));
        let name = field_name(stem).to_uppercase();
        // `key`, `meshy.key`, `resend.txt`, or anything that starts like a known key.
        let is_only_a_key =
            ["key", ""].contains(&stem) || ["key", "token"].contains(&extension) || recognize("", stem).is_some() || recognize(only, "").is_some();
        if is_secret_name(&name) && name != "KEY" || name.ends_with("_ID") {
            add(&name, only, "", &source);
        } else if is_only_a_key {
            add("API_KEY", only, "", &source);
        }
        return;
    }
    is_part.set(false);
    let mut section = String::new();
    for line in lines {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(['[', ']']).into();
        } else if let Some((_, token)) = line.split_once("_authToken=") {
            add("NPM_TOKEN", token, "", "npm_token");
        } else if let Some((name, value)) = pair(line) {
            add(&name, &value, &section, &format!("{source} {section}"));
        }
    }
}

/// A key for SSH, with the servers that this computer uses it with. The ones in a piece of hardware have nothing to save.
fn ssh_key(path: &Path, text: &str, source: String, home: &Path) -> Option<Found> {
    /// SSH shows these to every server by itself.
    const USUAL: [&str; 4] = ["id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"];
    if sign::public_line(text, None, "").is_some_and(|line| line.starts_with("sk-")) {
        return None;
    }
    let file = path.file_name()?.to_string_lossy();
    let mut fields = vec![Field::new("SSH_KEY", text.trim(), FieldKind::Secret)];
    let uses: Vec<_> = ssh::uses(home).into_iter().filter(|used| used.file == path).collect();
    let mut hosts: Vec<String> = uses.iter().map(|used| used.host.clone()).collect();
    if let Some(used) = uses.iter().find(|used| !used.user.is_empty() && !ssh::knows(&used.host)) {
        fields.push(Field::new("USER", &used.user, FieldKind::Text));
    }
    let named = ["github.com", "gitlab.com", "bitbucket.org", "codeberg.org"].into_iter().filter(|host| file.to_lowercase().contains(&host[..host.len() - 4]));
    if hosts.is_empty() {
        hosts.extend(named.map(String::from));
    }
    if hosts.is_empty() && USUAL.contains(&&*file) {
        hosts = ssh::visited(home);
    }
    hosts.sort();
    hosts.dedup();
    Some(Found { name: format!("SSH key {file}"), fields, sources: vec![source], is_ssh: true, hosts, ..Default::default() })
}

/// `NAME=value`, `export NAME="value"`, `name: value` and `name = 'value'`.
fn pair(line: &str) -> Option<(String, String)> {
    let line = line.strip_prefix("set -gx ").map_or(line.to_string(), |rest| rest.replacen(' ', "=", 1));
    let bare = line.strip_prefix("export ").unwrap_or(&line);
    let end = bare.find(['=', ':'])?;
    let name = bare[..end].trim().trim_matches(['"', '\'']);
    let is_name = !name.is_empty() && name.len() <= 80 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
    if !is_name {
        return None;
    }
    let line = format!("X={}", bare[end + 1..].trim().trim_end_matches([',', ';']));
    dotenv::parse(&line).pop().map(|(_, value)| (name.into(), value))
}

fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut before = ' ';
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() || c.is_ascii_uppercase() && before.is_ascii_lowercase() {
            words.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            words.last_mut().expect("never empty").push(c.to_ascii_uppercase());
        }
        before = c;
    }
    words.retain(|w| !w.is_empty());
    words
}

pub(crate) fn is_secret_name(name: &str) -> bool {
    const SECRET: &[&str] = &["KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PASSPHRASE", "CREDENTIAL", "CREDENTIALS", "AUTHTOKEN", "PAT"];
    const PLAIN: &[&str] = &[
        "PUBLIC",
        "PUBLISHABLE",
        "ID",
        "URL",
        "URI",
        "PATH",
        "FILE",
        "NAME",
        "MAX",
        "MIN",
        "COUNT",
        "LIMIT",
        "TTL",
        "EXPIRY",
        "EXPIRES",
        "TYPE",
        "PREFIX",
        "ENV",
        "HEADER",
    ];
    let words = words(name);
    words.iter().any(|w| SECRET.contains(&w.as_str())) && !words.iter().any(|w| PLAIN.contains(&w.as_str()))
}

pub(crate) fn is_real(value: &str) -> bool {
    let lower = value.to_lowercase();
    let is_placeholder = ["your", "example", "xxxx", "changeme", "change_me", "placeholder", "replace", "process.env", "...", "***", "todo", "dummy", "insert"];
    let is_reference = ["$", "<", "{", "akv://", "op://", "/", "~", "./", "../", "file:"].iter().any(|start| value.starts_with(start));
    let is_one_letter = value.chars().all(|c| value.starts_with(c));
    !(value.is_empty() || is_reference || is_one_letter || value.contains("${") || value.contains("$(") || is_placeholder.iter().any(|p| lower.contains(p)))
}

/// Such as `postgres://user:password@host/database`.
fn is_link_with_password(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|u| u.password().is_some_and(is_real) && !matches!(u.host_str(), Some("localhost" | "127.0.0.1")))
}

#[derive(Default)]
struct Groups {
    groups: Vec<Group>,
    /// The ones for SSH, that are always whole.
    keys: Vec<Found>,
}

struct Group {
    service: Option<&'static Service>,
    /// One file, or several in the same folder.
    sources: Vec<String>,
    is_part: bool,
    section: String,
    folder: String,
    fields: Vec<Field>,
    /// Plain values nearby, kept only if they turn out to belong to the same service.
    companions: Vec<Field>,
}

impl Groups {
    fn add(&mut self, pair: Pair, source: &str, folder: &str) {
        let value = pair.value.trim();
        if value.len() > 20_000 || !is_real(value) {
            return;
        }
        let is_login = ["LOGIN", "USERNAME", "EMAIL"].iter().any(|w| words(&pair.name).iter().any(|n| n == w));
        let by_value = recognize(value, "");
        let service = by_value.or_else(|| recognize(value, &pair.name)).or_else(|| recognize(value, &pair.words));
        let shortest = if pair.name.to_uppercase().contains("PASS") { 6 } else { 12 };
        let is_token = !value.contains(char::is_whitespace) || value.starts_with("-----BEGIN");
        let is_link = is_link_with_password(value);
        let is_link_only = !is_link && (value.contains("://") || value.contains("localhost"));
        let is_secret = is_link || is_token && !is_link_only && value.len() >= shortest && (by_value.is_some() || is_secret_name(&pair.name));
        if !(is_secret || is_token && !is_link_only && value.len() <= 200 && (service.is_some() || is_login)) {
            return;
        }
        let field = Field::new(&field_name(&pair.name), value, if is_secret { FieldKind::Secret } else { FieldKind::Text });
        // `client_id`, `client_secret` and `token.json` in one folder are one thing. Two `.env` files aren't.
        let folder_of = |source: &str| source.rsplit_once('/').map(|(folder, _)| folder.to_string());
        let goes_with = |g: &Group| {
            pair.is_part
                && g.is_part
                && service.is_some()
                && pair.section.is_empty()
                && g.section.is_empty()
                && folder_of(&g.sources[0]) == folder_of(source)
                && !g.fields.iter().chain(&g.companions).any(|f| f.name == field.name)
        };
        let is_same = |g: &&Group| g.service.map(|s| s.name) == service.map(|s| s.name);
        let position = self.groups.iter().position(|g| is_same(&g) && g.section == pair.section && g.sources.contains(&source.to_string()));
        let position = position.or_else(|| self.groups.iter().position(|g| is_same(&g) && goes_with(g)));
        let position = position.unwrap_or_else(|| {
            self.groups.push(Group {
                service,
                sources: vec![],
                is_part: pair.is_part,
                section: pair.section.clone(),
                folder: folder.into(),
                fields: vec![],
                companions: vec![],
            });
            self.groups.len() - 1
        });
        let group = &mut self.groups[position];
        if !group.sources.iter().any(|s| s == source) {
            group.sources.push(source.into());
        }
        let list = if is_secret { &mut group.fields } else { &mut group.companions };
        if !field.name.is_empty() && !list.iter().any(|f| f.name == field.name) {
            list.push(field);
        }
    }

    fn finish(self) -> Vec<Found> {
        let mut found = self.keys;
        let mut groups: Vec<_> = self.groups.into_iter().filter(|g| !g.fields.is_empty()).collect();
        groups.sort_by_key(|g| std::cmp::Reverse(g.fields.len() + g.companions.len()));
        for group in groups {
            // The same key is often in several files. The one with the most fields is kept.
            let holds = |f: &&mut Found| group.fields.iter().all(|s| f.fields.iter().any(|known| known.value == s.value));
            if let Some(known) = found.iter_mut().find(holds) {
                let new: Vec<_> = group.sources.into_iter().filter(|s| !known.sources.contains(s)).collect();
                known.sources.extend(new);
                continue;
            }
            let single = |f: &Field| {
                words(&f.name)
                    .into_iter()
                    .filter(|w| !["API", "KEY", "TOKEN", "SECRET", "ACCESS", "AUTH", "PASSWORD"].contains(&w.as_str()))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let name = match group.service {
                Some(service) => service.name.to_string(),
                None if !group.section.is_empty() && group.section.len() < 40 => group.section.clone(),
                None if !group.folder.is_empty() => group.folder.clone(),
                None if group.fields.len() == 1 && !single(&group.fields[0]).is_empty() => single(&group.fields[0]),
                None => group.sources[0].rsplit('/').next().unwrap_or_default().trim_start_matches('.').into(),
            };
            let mut fields = group.fields;
            fields.extend(group.companions.into_iter().filter(|c| !name.is_empty() && !c.name.is_empty()));
            let mut names = std::collections::BTreeSet::new();
            fields.retain(|f| names.insert(f.name.clone()));
            found.push(Found {
                name: name.replace('/', " "),
                service: group.service.map(|s| s.name.to_string()).unwrap_or_default(),
                fields,
                sources: group.sources,
                ..Default::default()
            });
        }
        found.sort_by_cached_key(|f| (f.service.is_empty(), f.name.to_lowercase()));
        found
    }
}

impl Found {
    pub fn known_service(&self) -> Option<&'static Service> {
        services::named(&self.service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_programs_leave_around() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        let write = |path: &str, text: &str| {
            let path = home.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        let stripe = ["sk_", "live_4eC39HqLyjWDarjtT1zdp7dc"].concat();
        write(
            "code/shop/.env",
            &format!(
                "STRIPE_SECRET_KEY={stripe}\nSTRIPE_PRICE_ID=price_123\nPORT=3000\nDEBUG=true\nSESSION_SECRET='a9f8e7d6c5b4a3f2'\nMAX_TOKENS=1000000000000\nNEXT_PUBLIC_URL=https://shop.dev\nDATABASE_URL=postgres://app:s3cretpw@db.shop.dev/app\nAPI_KEY=your-key-here\nLINKED=akv://Stripe/KEY\nGROQ_API_KEY=${{GROQ}}\n"
            ),
        );
        write("code/other/.env.local", &format!("export STRIPE_KEY=\"{stripe}\" # the same one"));
        write("code/shop/.env.example", "STRIPE_SECRET_KEY=sk_live_thisIsOnlyAnExample123");
        write("code/shop/node_modules/x/.env", "OPENAI_API_KEY=sk-proj-shouldNotBeFound12345678");
        write(".config/elevenlabs/key", "0123456789abcdef0123456789abcdef01234567\n");
        write(".config/some-tool/settings.toml", "[account]\ntoken = \"abcdef1234567890abcdef\"\ntheme = \"dark-and-comfortable\"");
        write(
            ".zshrc",
            "export OPENAI_API_KEY=sk-proj-abcdefghijklmnop123456\nalias ll='ls -la'\nexport PATH=/usr/bin:$PATH\nexport DEEPL_AUTH_KEY=0f1e2d3c-aaaa-bbbb-cccc-1234567890ab:fx",
        );
        write(
            ".claude.json",
            r#"{"mcpServers":{"dataforseo":{"command":"npx","env":{"DATAFORSEO_LOGIN":"me@shop.dev","DATAFORSEO_PASSWORD":"0a1b2c3d4e5f6071"}},"remote":{"headers":{"Authorization":"Bearer ntn_0123456789abcdefghij"}}},"userID":"0123456789abcdef0123456789abcdef"}"#,
        );
        write(".npmrc", "//registry.npmjs.org/:_authToken=npm_0123456789abcdefghijABCDEFGHIJ\n");
        write(".aws/credentials", "[default]\naws_access_key_id = AKIAIOSFODNN7REALKEY\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYREALKEY00\n");
        write(".netrc", "machine api.heroku.com login me@shop.dev password 12345678-90ab-cdef");
        write(".private_keys/AuthKey_2X9R4HXF34.p8", "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMG\n-----END PRIVATE KEY-----\n");
        write(".config/tools/meshy.key", "msy_0123456789abcdefghijABCDEFGHIJ\n");
        write(".config/reddit-ads/client_id", "aBcDeFgHiJkLmNoPqRsT");
        write(".config/reddit-ads/client_secret", "0123456789abcdefghijABCDEFGHIJ");
        write(".config/reddit-ads/state", "zyxwvutsrqponmlkjihg");
        write(".config/reddit-ads/token.json", &format!(r#"{{"access_token":"{}","refresh_token":"0123-abcdefghijklmnop"}}"#, "eyJhbGciOi".repeat(60)));
        write(".config/reddit-ads/ads.py", "SIGNING_KEYS = 'not-a-key-only-code'\nAGENT = 'my-script'");
        write(".config/apple-ads/private-key.pem", "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBMG\n-----END EC PRIVATE KEY-----\n");
        write(".config/apple-ads/public-key.pem", "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZI\n-----END PUBLIC KEY-----\n");
        write(".config/apple-ads/config.json", r#"{"clientId":"SEARCHADS.1234-5678","keyId":"abcd-1234"}"#);
        write(".private_keys/SubscriptionKey_7Y8Z9A1B2C.p8", "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBNH\n-----END PRIVATE KEY-----\n");
        // Keys for SSH: one the settings name, one with the name of its service, one for any server and one that isn't here.
        let of_ssh = || crate::sign::new_ssh_key("me").to_string();
        write(
            ".ssh/config",
            "Host work\n  HostName server.example.com\n  Port 2222\n  User root\n  IdentityFile ~/.ssh/work\nHost *\n  IdentityFile ~/.ssh/any\n",
        );
        for name in ["work", "github_me", "id_ed25519", "any"] {
            write(&format!(".ssh/{name}"), &of_ssh());
        }
        write(".ssh/id_ed25519.pub", "ssh-ed25519 AAAA me");
        write(".ssh/known_hosts", "codeberg.org ssh-ed25519 AAAA\n|1|AAECAwQFBgcICQoLDA0ODxAREhM=|/vGHEQmgsSrggHW81/s0OAW0mAs= ssh-ed25519 AAAA\n");
        write(".config/browser/Local State", "{}");
        write(".config/browser/Default/token.json", r#"{"refresh_token":"0123456789abcdefghij"}"#);
        // macOS asks the person before a program can read it.
        if cfg!(target_os = "macos") {
            write("Downloads/.env", "OPENAI_API_KEY=sk-proj-notHereEither1234567890");
        }

        let environment = [
            ("GITHUB_TOKEN".to_string(), "ghp_0123456789abcdefghijABCDEFGHIJ012345".to_string()),
            ("HOME".into(), "/Users/me".into()),
            ("CLAUDE_CODE_MESSAGING_TOKEN".into(), "0123456789abcdefghijk".into()),
        ];
        let looked = look(&[], home, environment.into_iter());
        let line = |f: &Found| {
            format!(
                "{} [{}] {}",
                f.name,
                f.fields.iter().map(|f| format!("{}{}", f.name, if f.kind == FieldKind::Text { "*" } else { "" })).collect::<Vec<_>>().join(" "),
                f.sources.join(" ")
            )
        };
        let lines: Vec<_> = looked.found.iter().map(line).collect();
        assert_eq!(
            lines,
            [
                "App Store Connect [PRIVATE_KEY KEY_ID*] ~/.private_keys/AuthKey_2X9R4HXF34.p8",
                "Apple Ads [PRIVATE_KEY clientId* keyId*] ~/.config/apple-ads/config.json ~/.config/apple-ads/private-key.pem",
                "Apple In-App Purchase [PRIVATE_KEY KEY_ID*] ~/.private_keys/SubscriptionKey_7Y8Z9A1B2C.p8",
                "AWS [aws_access_key_id aws_secret_access_key] ~/.aws/credentials",
                "DataForSEO [DATAFORSEO_PASSWORD DATAFORSEO_LOGIN*] ~/.claude.json",
                "ElevenLabs [API_KEY] ~/.config/elevenlabs/key",
                "GitHub [GITHUB_TOKEN] the environment",
                "Meshy [API_KEY] ~/.config/tools/meshy.key",
                "Notion [TOKEN] ~/.claude.json",
                "npm [NPM_TOKEN] ~/.npmrc",
                "OpenAI [OPENAI_API_KEY] ~/.zshrc",
                "Reddit [CLIENT_SECRET access_token refresh_token CLIENT_ID*] ~/.config/reddit-ads/client_id ~/.config/reddit-ads/client_secret ~/.config/reddit-ads/token.json",
                "Stripe [STRIPE_SECRET_KEY STRIPE_PRICE_ID*] ~/code/shop/.env ~/code/other/.env.local",
                "account [token] ~/.config/some-tool/settings.toml",
                "api.heroku.com [PASSWORD LOGIN*] ~/.netrc",
                "DEEPL [DEEPL_AUTH_KEY] ~/.zshrc",
                "shop [SESSION_SECRET DATABASE_URL] ~/code/shop/.env",
                "SSH key any [SSH_KEY] ~/.ssh/any",
                "SSH key github_me [SSH_KEY] ~/.ssh/github_me",
                "SSH key id_ed25519 [SSH_KEY] ~/.ssh/id_ed25519",
                "SSH key work [SSH_KEY USER*] ~/.ssh/work",
            ]
        );
        let hosts: Vec<_> = looked.found.iter().filter(|f| f.is_ssh).map(|f| f.hosts.join(" ")).collect();
        assert_eq!(hosts, ["", "github.com", "codeberg.org github.com", "server.example.com:2222"]);
        assert_eq!(look(&[home.join(".ssh")], home, std::iter::empty()).found.len(), 4, "also if someone names the folder");
        assert_eq!(looked.skipped, if cfg!(target_os = "macos") { vec!["~/Downloads"] } else { vec![] });

        let only = look(&[home.join("code/other")], home, std::iter::empty());
        assert_eq!(only.found.len(), 1);
        for folder in [".config/elevenlabs", ".config"] {
            let named = look(&[home.join(folder)], home, std::iter::empty());
            assert!(named.found.iter().any(|f| f.name == "ElevenLabs"), "{folder}");
        }
        write("keys/resend.txt", "re_0123456789abcdefghijABCDEFGHIJ");
        assert_eq!(look(&[home.join("keys")], home, std::iter::empty()).found[0].name, "Resend");
    }
}
