//! MCP servers in the settings of agents. Each one is a command with its keys next to it, often in plain text. A link can
//! take the place of a key there if `akv run` starts the command, because it fills in the links of its own environment.
//! Only that changes: the rest of the file stays exactly as it was. The vault itself is one of those servers.

use std::{
    collections::BTreeMap,
    ops::Range,
    path::{Path, PathBuf},
};

use serde_json::value::RawValue;
use toml::{
    Spanned,
    de::{DeTable, DeValue},
};

use crate::{hub::quoted as shell_quoted, scan, services};

/// Some agents keep a lot more than settings in these files.
pub(crate) const LARGEST: u64 = 16 * 1024 * 1024;
/// Each level is read again on its own, and nobody writes this many by hand.
const DEEPEST: usize = 32;
/// What `akv` needs before the command it starts.
const RUN: [&str; 2] = ["run", "--"];

/// Where agents keep the settings of a person, and what each one is called.
const SETTINGS: &[(&str, &str)] = &[
    (".cursor/mcp.json", "Cursor"),
    (".gemini/settings.json", "Gemini"),
    (".codeium/windsurf/mcp_config.json", "Windsurf"),
    (".copilot/mcp-config.json", "Copilot"),
    (".config/opencode/opencode.json", "OpenCode"),
    (".config/Claude/claude_desktop_config.json", "Claude"),
    (".config/Code/User/mcp.json", "VS Code"),
    ("Library/Application Support/Claude/claude_desktop_config.json", "Claude"),
    ("Library/Application Support/Code/User/mcp.json", "VS Code"),
    ("AppData/Roaming/Claude/claude_desktop_config.json", "Claude"),
    ("AppData/Roaming/Code/User/mcp.json", "VS Code"),
];

/// The files with the servers of a person. Someone with two accounts has more folders, such as `.claude-work`.
pub(crate) fn of_person(home: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = [".claude.json"].into_iter().chain(SETTINGS.iter().map(|(file, _)| *file)).map(|name| home.join(name)).collect();
    for folder in scan::subfolders(home) {
        let name = folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
        files.extend(
            [(".claude", ".claude.json"), (".codex", "config.toml")].iter().filter(|(start, _)| name.starts_with(start)).map(|(_, file)| folder.join(file)),
        );
    }
    files.retain(|path| path.is_file());
    files
}

/// An agent with a command of its own to add servers. Someone with two accounts has it twice.
#[derive(Clone, Debug)]
pub struct Client {
    /// `claude`, or `claude-work` for the one that lives in `~/.claude-work`.
    pub id: String,
    pub name: String,
    /// Connects it with the vault.
    pub command: String,
    /// Where its servers are, if it's on this computer.
    pub(crate) settings: Option<PathBuf>,
}

fn in_shell(path: &Path) -> String {
    if cfg!(windows) { format!("\"{}\"", path.display()) } else { shell_quoted(&path.to_string_lossy()) }
}

/// What any agent has to start.
pub fn command(tool: &Path) -> String {
    format!("{} mcp", in_shell(tool))
}

/// The ones that can be connected. The usual ones are always there, even if they aren't on this computer.
pub fn clients(user: &Path, tool: &Path) -> Vec<Client> {
    let mut folders: Vec<_> = scan::subfolders(user).collect();
    folders.sort();
    let mut clients = Vec::new();
    for (id, name, usual, file, variable, add) in [
        ("claude", "Claude Code", ".claude.json", ".claude.json", "CLAUDE_CONFIG_DIR", "claude mcp add --scope user"),
        ("codex", "Codex", ".codex/config.toml", "config.toml", "CODEX_HOME", "codex mcp add"),
    ] {
        let command = format!("{add} agent-key-vault -- {}", command(tool));
        let usual = user.join(usual);
        // Codex only has a file once there's something to say in it.
        let is_here = usual.is_file() || usual.parent().is_some_and(|folder| folder != user && folder.is_dir());
        clients.push(Client { id: id.into(), name: name.into(), command: command.clone(), settings: is_here.then(|| usual.clone()) });
        for folder in &folders {
            let own = folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let settings = folder.join(file);
            if !own.starts_with(&format!(".{id}")) || settings == usual || !settings.is_file() {
                continue;
            }
            let place = if cfg!(windows) { format!("set \"{variable}={}\" && ", folder.display()) } else { format!("{variable}={} ", in_shell(folder)) };
            clients.push(Client {
                id: own.trim_start_matches('.').into(),
                name: format!("{name} in ~/{own}"),
                command: place + &command,
                settings: Some(settings),
            });
        }
    }
    clients
}

/// The agent that has its settings in a file, among the ones without a command to add servers.
pub(crate) fn agent_of(path: &Path, home: &Path) -> Option<&'static str> {
    SETTINGS.iter().find(|(file, _)| home.join(file) == path).map(|(_, name)| *name)
}

/// Whether agents keep their servers in a file with that name, of a person or of a project.
pub(crate) fn is_settings(path: &Path) -> bool {
    let named = |path: Option<&Path>| path.and_then(|p| p.file_name()).unwrap_or_default().to_string_lossy().into_owned();
    let (name, folder) = (named(Some(path)), named(path.parent()));
    let known =
        [".mcp.json", "mcp.json", ".claude.json", "claude_desktop_config.json", "mcp_config.json", "mcp-config.json", "opencode.json", "opencode.jsonc"];
    known.contains(&&*name) || name == "settings.json" && folder == ".gemini" || name == "config.toml" && folder.starts_with(".codex")
}

/// Whether it can have servers at all, whatever it's called.
pub(crate) fn can_be_read(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| ["json", "jsonc", "toml"].contains(&e))
}

/// A value and where it is in the file.
struct Piece {
    span: Range<usize>,
    is: Is,
}

enum Is {
    Text(String),
    List(Vec<Piece>),
    Table(BTreeMap<String, Piece>),
    Other,
}

impl Piece {
    fn read(path: &Path, text: &str) -> Option<Piece> {
        if path.extension().is_some_and(|e| e == "toml") {
            let table = DeTable::parse(text).ok()?;
            return Some(Piece { span: table.span(), is: Is::of_table(table.get_ref()) });
        }
        // It's as long as the original, so everything is in the same place.
        let plain = without_comments(text);
        let whole: &RawValue = serde_json::from_str(&plain).ok()?;
        Some(Piece::of_json(&plain, whole, DEEPEST))
    }

    fn of_json(text: &str, raw: &RawValue, depth: usize) -> Piece {
        let raw = raw.get();
        let start = raw.as_ptr() as usize - text.as_ptr() as usize;
        let inner = |raw: &RawValue| Piece::of_json(text, raw, depth - 1);
        let is = match raw.as_bytes().first() {
            Some(b'"') => serde_json::from_str(raw).map_or(Is::Other, Is::Text),
            Some(b'[') if depth > 0 => serde_json::from_str::<Vec<&RawValue>>(raw).map_or(Is::Other, |items| Is::List(items.into_iter().map(inner).collect())),
            Some(b'{') if depth > 0 => serde_json::from_str::<BTreeMap<String, &RawValue>>(raw)
                .map_or(Is::Other, |table| Is::Table(table.into_iter().map(|(name, raw)| (name, inner(raw))).collect())),
            _ => Is::Other,
        };
        Piece { span: start..start + raw.len(), is }
    }

    fn of_toml(value: &Spanned<DeValue>) -> Piece {
        let is = match value.get_ref() {
            DeValue::String(text) => Is::Text(text.to_string()),
            DeValue::Array(items) => Is::List(items.iter().map(Piece::of_toml).collect()),
            DeValue::Table(table) => Is::of_table(table),
            _ => Is::Other,
        };
        Piece { span: value.span(), is }
    }

    fn text(&self) -> Option<&str> {
        if let Is::Text(text) = &self.is { Some(text) } else { None }
    }

    fn list(&self) -> Option<&[Piece]> {
        if let Is::List(items) = &self.is { Some(items) } else { None }
    }

    fn table(&self) -> Option<&BTreeMap<String, Piece>> {
        if let Is::Table(table) = &self.is { Some(table) } else { None }
    }
}

impl Is {
    fn of_table(table: &DeTable) -> Is {
        Is::Table(table.iter().map(|(name, value)| (name.get_ref().to_string(), Piece::of_toml(value))).collect())
    }
}

/// The same text with spaces instead of comments and of the commas that nothing follows, which some editors allow.
pub(crate) fn without_comments(text: &str) -> String {
    let mut bytes = text.as_bytes().to_vec();
    let mut blank = |range: Range<usize>| bytes[range].iter_mut().filter(|b| **b != b'\n').for_each(|b| *b = b' ');
    let text = text.as_bytes();
    let from = |at: usize, what: &[u8]| text[at..].windows(what.len()).position(|w| w == what).map_or(text.len(), |found| at + found + what.len());
    let (mut at, mut comma) = (0, None);
    if text.starts_with(b"\xef\xbb\xbf") {
        blank(0..3);
        at = 3;
    }
    while at < text.len() {
        let start = at;
        at += 1;
        match text[start] {
            b'"' => {
                while at < text.len() && text[at] != b'"' {
                    at += if text[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
                comma = None;
            }
            b'/' if text[at..].starts_with(b"/") => {
                at = from(at, b"\n");
                blank(start..at);
            }
            b'/' if text[at..].starts_with(b"*") => {
                at = from(at + 1, b"*/");
                blank(start..at);
            }
            b',' => comma = Some(start),
            b'}' | b']' => {
                if let Some(comma) = comma.take() {
                    blank(comma..comma + 1);
                }
            }
            c if c.is_ascii_whitespace() => {}
            _ => comma = None,
        }
    }
    String::from_utf8(bytes).unwrap_or_default()
}

/// Every text in the file, with the names that lead to it. Nil if there's no such file.
pub(crate) fn texts(path: &Path, text: &str) -> Option<Vec<(Vec<String>, String)>> {
    fn walk(piece: Piece, path: &mut Vec<String>, found: &mut Vec<(Vec<String>, String)>) {
        match piece.is {
            Is::Text(text) => found.push((path.clone(), text)),
            Is::List(items) => items.into_iter().for_each(|inner| walk(inner, path, found)),
            Is::Table(table) => {
                for (name, inner) in table {
                    path.push(name);
                    walk(inner, path, found);
                    path.pop();
                }
            }
            Is::Other => {}
        }
    }
    let whole = Piece::read(path, text).filter(|whole| matches!(whole.is, Is::List(_) | Is::Table(_)))?;
    let mut found = Vec::new();
    walk(whole, &mut Vec::new(), &mut found);
    Some(found)
}

type Edit = (Range<usize>, String);

/// A command that an agent starts.
struct Server<'a> {
    /// `notion`, or `notion in /code/shop` in a file with the ones of several projects.
    name: String,
    /// The command and its arguments.
    command: Vec<&'a Piece>,
    /// Where the arguments are, if there's a place for them. In some files it's where the command is, too.
    list: Option<&'a Piece>,
    is_all_in_list: bool,
    variables: Vec<(&'a str, &'a Piece)>,
    whole: &'a Piece,
}

impl<'a> Server<'a> {
    fn of(name: String, whole: &'a Piece) -> Option<Self> {
        let table = whole.table()?;
        let variables = ["env", "environment"].iter().find_map(|name| table.get(*name)?.table());
        let first = table.get("command")?;
        let is_all_in_list = first.list().is_some();
        let list = if is_all_in_list { Some(first) } else { table.get("args").filter(|args| args.list().is_some()) };
        let mut command: Vec<_> = list.and_then(Piece::list).unwrap_or_default().iter().collect();
        if !is_all_in_list {
            command.insert(0, first);
        }
        command.first()?.text()?;
        let variables = variables.into_iter().flatten().filter(|(_, value)| value.text().is_some()).map(|(name, value)| (name.as_str(), value)).collect();
        Some(Server { name, command, list, is_all_in_list, variables, whole })
    }

    fn id(&self, variable: &str) -> String {
        format!("{variable} of {}", self.name)
    }

    fn words(&self) -> Vec<&str> {
        self.command.iter().map(|word| word.text().unwrap_or_default()).collect()
    }

    /// Whether it's `akv` with that order.
    fn is_akv(&self, order: &str) -> bool {
        let words = self.words();
        Path::new(words[0]).file_stem().unwrap_or_default() == "akv" && words.get(1) == Some(&order)
    }

    /// Whether `akv` starts it already.
    fn is_run(&self) -> bool {
        self.is_akv(RUN[0])
    }

    /// Makes `akv` start it.
    fn wrap(&self, text: &str, tool: &str) -> Vec<Edit> {
        let first = self.command[0].span.clone();
        let run = RUN.iter().map(|word| quoted(word));
        if self.is_all_in_list {
            let words: Vec<_> = [quoted(tool)].into_iter().chain(run).collect();
            return self.list.map(|list| put_first(text, list, &words)).into_iter().collect();
        }
        let words: Vec<_> = run.chain([text[first.clone()].to_string()]).collect();
        let arguments = match self.list {
            Some(list) => put_first(text, list, &words),
            None => self.new_list(text, &words),
        };
        vec![(first, quoted(tool)), arguments]
    }

    /// Some have no arguments. The list goes after the command, and it's written like it.
    fn new_list(&self, text: &str, words: &[String]) -> Edit {
        let Range { start, end } = self.command[0].span;
        let key = text[..start].rfind("command").unwrap_or(start);
        let key = key - text[..key].ends_with(['"', '\'']) as usize;
        let before = if text[self.whole.span.start..].starts_with('{') {
            let gap = &text[text[..key].trim_end().len()..key];
            format!(",{}", if gap.is_empty() { " " } else { gap })
        } else {
            format!("\n{}", &text[text[..key].rfind('\n').map_or(0, |line| line + 1)..key])
        };
        (end..end, format!("{before}{}[{}]", text[key..start].replacen("command", "args", 1), words.join(", ")))
    }

    /// Leaves it as it was before `akv` started it, unless it's not only that.
    fn unwrap(&self, text: &str) -> Vec<Edit> {
        let words = self.words();
        let Some(list) = self.list.filter(|_| self.is_run() && words.len() > 3 && words[2] == RUN[1]) else { return vec![] };
        let items = list.list().unwrap_or_default();
        let end = items.get(3).map_or(list.span.end - 1, |next| next.span.start);
        let mut edits = vec![(items[0].span.start..end, String::new())];
        if !self.is_all_in_list {
            edits.push((self.command[0].span.clone(), text[self.command[3].span.clone()].into()));
        }
        edits
    }
}

/// It means the same in both kinds of file.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// Puts some words before the others in a list, one in each line if that's how they are.
fn put_first(text: &str, list: &Piece, words: &[String]) -> Edit {
    let start = list.span.start + 1;
    let Some(first) = list.list().and_then(|items| items.first()) else { return (start..start, words.join(", ")) };
    let gap = &text[start..first.span.start];
    let after = if gap.contains('\n') && gap.trim().is_empty() { format!(",{gap}") } else { ", ".into() };
    (first.span.start..first.span.start, words.iter().map(|word| format!("{word}{after}")).collect())
}

/// Every table in the file, with a name for it.
fn tables<'a>(piece: &'a Piece, path: &mut Vec<&'a str>, see: &mut dyn FnMut(String, &'a Piece)) {
    let Some(table) = piece.table() else { return };
    let name = path.last().copied().unwrap_or_default();
    let project = path.iter().find(|part| **part != name && Path::new(part).is_absolute());
    see(project.map_or(name.into(), |project| format!("{name} in {project}")), piece);
    for (name, inner) in table {
        path.push(name);
        tables(inner, path, see);
        path.pop();
    }
}

fn servers(whole: &Piece) -> Vec<Server<'_>> {
    let mut found = Vec::new();
    tables(whole, &mut Vec::new(), &mut |name, piece| found.extend(Server::of(name, piece)));
    found
}

fn is_link(value: &str) -> bool {
    value.starts_with("akv://")
}

/// Everything in the environment of the servers: `API_KEY of notion` and its value.
pub(crate) fn values(path: &Path, text: &str) -> Vec<(String, String)> {
    let Some(whole) = Piece::read(path, text) else { return vec![] };
    let found = servers(&whole);
    found.iter().flat_map(|server| server.variables.iter().map(|(name, value)| (server.id(name), value.text().unwrap_or_default().into()))).collect()
}

/// The variable in the names that [`values`] gives.
pub(crate) fn variable(name: &str) -> &str {
    name.split(" of ").next().unwrap_or_default()
}

/// Gives some of them another value. `tool` starts the ones that have links after that, and only those. Nil if the file
/// wouldn't mean the same for the agent, except for that.
pub(crate) fn replace(path: &Path, text: &str, tool: &str, mut new: impl FnMut(&str, &str) -> Option<String>) -> Option<String> {
    let whole = Piece::read(path, text)?;
    let before = servers(&whole);
    let mut edits: Vec<Edit> = Vec::new();
    for server in &before {
        let (mut has_links, mut is_changed) = (false, false);
        for (name, value) in &server.variables {
            let now = value.text().unwrap_or_default();
            let after = new(&server.id(name), now);
            has_links |= is_link(after.as_deref().unwrap_or(now));
            is_changed |= after.is_some();
            edits.extend(after.map(|after| (value.span.clone(), quoted(&after))));
        }
        match has_links {
            true if is_changed && !server.is_run() => edits.extend(server.wrap(text, tool)),
            false if is_changed => edits.extend(server.unwrap(text)),
            _ => {}
        }
    }
    let output = with_edits(text, edits)?;
    let whole = Piece::read(path, &output)?;
    let after = servers(&whole);
    let own = |server: &Server| {
        let words: Vec<_> = server.words().into_iter().map(String::from).collect();
        let is_wrapped = server.is_run() && words.len() > 3 && words[2] == RUN[1];
        if is_wrapped { words[3..].to_vec() } else { words }
    };
    let is_same = |(one, other): (&Server, &Server)| {
        one.name == other.name && own(one) == own(other) && one.variables.iter().map(|(name, _)| name).eq(other.variables.iter().map(|(name, _)| name))
    };
    (before.len() == after.len() && before.iter().zip(&after).all(is_same)).then_some(output)
}

fn with_edits(text: &str, mut edits: Vec<Edit>) -> Option<String> {
    edits.sort_by_key(|(span, _)| (span.start, span.end));
    let mut output = String::with_capacity(text.len());
    let mut copied = 0;
    for (span, new) in edits {
        output += text.get(copied..span.start)?;
        output += &new;
        copied = span.end;
    }
    Some(output + &text[copied..])
}

/// A server that needs `akv`.
#[derive(Debug, PartialEq)]
pub(crate) struct Own {
    pub name: String,
    /// How the file starts `akv`.
    pub tool: String,
    /// It's the vault itself, and not another one that gets its keys from it.
    pub is_vault: bool,
}

pub(crate) fn own(path: &Path, text: &str) -> Vec<Own> {
    let Some(whole) = Piece::read(path, text) else { return vec![] };
    let servers = servers(&whole).into_iter().filter(|server| server.is_akv("mcp") || server.is_run());
    servers.map(|server| Own { tool: server.words()[0].into(), is_vault: server.is_akv("mcp"), name: server.name }).collect()
}

/// Starts them with `tool`, the ones that need an `akv` that isn't where they say.
pub(crate) fn repair(path: &Path, text: &str, tool: &str, is_there: impl Fn(&str) -> bool) -> Option<String> {
    let whole = Piece::read(path, text)?;
    let lost = servers(&whole).into_iter().filter(|server| (server.is_akv("mcp") || server.is_run()) && !is_there(server.words()[0]));
    with_edits(text, lost.map(|server| (server.command[0].span.clone(), quoted(tool))).collect())
}

/// Keys that no link can take the place of: in the headers of a server on the web, which the agent itself sends, and in
/// the arguments of a command, which other programs can see.
pub(crate) fn stuck(path: &Path, text: &str) -> Vec<String> {
    let Some(whole) = Piece::read(path, text) else { return vec![] };
    let mut found = Vec::new();
    tables(&whole, &mut Vec::new(), &mut |name, piece| {
        let get = |key: &str| piece.table().and_then(|table| table.get(key));
        let headers = ["headers", "http_headers"].iter().find_map(|key| get(key)?.table());
        let is_key = |header: &str, value: &str| {
            let value = value.split_once(' ').map_or(value, |(_, token)| token);
            scan::is_real(value) && (header.eq_ignore_ascii_case("authorization") || scan::is_secret_name(header))
        };
        found.extend(
            headers
                .into_iter()
                .flatten()
                .filter(|(header, value)| value.text().is_some_and(|value| is_key(header, value)))
                .map(|(header, _)| format!("{header} of {name}")),
        );
        let words = get("command").and(get("args")).and_then(Piece::list).unwrap_or_default();
        if words.iter().filter_map(Piece::text).any(|word| services::recognize(word, "").is_some()) {
            found.push(format!("an argument of {name}"));
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOOL: &str = "/Applications/Agent Key Vault.app/Contents/MacOS/akv";

    /// Puts links in place of the values with a 7, and the values back.
    fn there_and_back(file: &str, before: &str) -> String {
        let path = Path::new(file);
        let is_key = |value: &str| value.contains('7');
        let linked = replace(path, before, TOOL, |name, value| is_key(value).then(|| format!("akv://V/E/{}", variable(name)))).unwrap();
        let values = values(path, before);
        let back = |name: &str, value: &str| is_link(value).then(|| values.iter().find(|(n, _)| n == name).unwrap().1.clone());
        assert_eq!(replace(path, &linked, TOOL, back).unwrap(), before);
        assert_eq!(replace(path, &linked, TOOL, |_, _| None).unwrap(), linked);
        linked
    }

    #[test]
    fn swaps_keys_for_links_and_nothing_else() {
        let before = r#"{
  // The ones of the shop.
  "numStartups": 1e3, "odd": "\u00e9 \"//\" ,]",
  "mcpServers": {
    "seo": {
      "type": "stdio",
      "command": "npx",
      "args": [
        "-y", /* the latest */
        "seo-mcp"
      ],
      "env": { "SEO_LOGIN": "me@shop.dev", "SEO_PASSWORD": "a7\n\"é\"" }
    },
    "short": {"command": "uvx", "args": ["short-mcp"], "env": {"KEY": "b7"}},
    "plain": {"command": "plain", "args": [], "env": {"DEBUG": "1"}},
    "web": {"type": "http", "url": "https://x.dev", "headers": {"Authorization": "Bearer c7"}},
  }
}
"#;
        let linked = r#"{
  // The ones of the shop.
  "numStartups": 1e3, "odd": "\u00e9 \"//\" ,]",
  "mcpServers": {
    "seo": {
      "type": "stdio",
      "command": "/Applications/Agent Key Vault.app/Contents/MacOS/akv",
      "args": [
        "run",
        "--",
        "npx",
        "-y", /* the latest */
        "seo-mcp"
      ],
      "env": { "SEO_LOGIN": "me@shop.dev", "SEO_PASSWORD": "akv://V/E/SEO_PASSWORD" }
    },
    "short": {"command": "/Applications/Agent Key Vault.app/Contents/MacOS/akv", "args": ["run", "--", "uvx", "short-mcp"], "env": {"KEY": "akv://V/E/KEY"}},
    "plain": {"command": "plain", "args": [], "env": {"DEBUG": "1"}},
    "web": {"type": "http", "url": "https://x.dev", "headers": {"Authorization": "Bearer c7"}},
  }
}
"#;
        assert_eq!(there_and_back(".mcp.json", before), linked);
    }

    #[test]
    fn knows_the_settings_of_each_agent() {
        // One for each project, without arguments, and all in one list.
        let folder = if cfg!(windows) { "C:/code" } else { "/code" };
        let claude = r#"{"projects": {"FOLDER/a": {"mcpServers": {"x": {"env": {"KEY": "7a"}, "command": "x"}}}, "FOLDER/b": {"mcpServers": {"x": {"command": "x", "env": {"KEY": "7b"}}}}}}"#;
        let claude = &claude.replace("FOLDER", folder);
        let names: Vec<_> = values(Path::new(".claude.json"), claude).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["a", "b"].map(|project| format!("KEY of x in {folder}/{project}")));
        let run = |arguments: &str| format!(r#""command": "{TOOL}", "args": ["run", "--", {arguments}]"#);
        let linked = replace(Path::new(".claude.json"), claude, TOOL, |_, _| Some("akv://V/E/KEY".into())).unwrap();
        assert_eq!(linked, claude.replace(r#""command": "x""#, &run(r#""x""#)).replace("7a", "akv://V/E/KEY").replace("7b", "akv://V/E/KEY"));
        let lines = "{\n\t\"mcp\": {\n\t\t\"x\": {\n\t\t\t\"command\": \"x\",\n\t\t\t\"env\": {\"KEY\": \"7\"}\n\t\t}\n\t}\n}";
        let linked = replace(Path::new("x.json"), lines, "akv", |_, _| Some("akv://V/E/KEY".into())).unwrap();
        assert!(linked.contains("\t\t\t\"command\": \"akv\",\n\t\t\t\"args\": [\"run\", \"--\", \"x\"],\n\t\t\t\"env\""), "{linked}");
        let code = r#"{"mcp": {"x": {"type": "local", "command": ["npx", "x"], "environment": {"KEY": "7"}}}}"#;
        assert_eq!(
            there_and_back("opencode.json", code),
            code.replace(r#"["npx""#, &format!(r#"["{TOOL}", "run", "--", "npx""#)).replace(r#""7""#, r#""akv://V/E/KEY""#)
        );

        let codex = "model = \"x\" # mine\n\n[mcp_servers.seo]\ncommand = 'npx' # the usual one\nargs = [\n  \"-y\",\n  \"seo-mcp\",\n]\n\n[mcp_servers.seo.env]\nLOGIN = \"me\"\nPASSWORD = \"a7\"\n\n[mcp_servers.one]\ncommand = \"one\"\nargs = []\nenv = { KEY = \"b7\" }\n";
        let linked = "model = \"x\" # mine\n\n[mcp_servers.seo]\ncommand = \"/Applications/Agent Key Vault.app/Contents/MacOS/akv\" # the usual one\nargs = [\n  \"run\",\n  \"--\",\n  'npx',\n  \"-y\",\n  \"seo-mcp\",\n]\n\n[mcp_servers.seo.env]\nLOGIN = \"me\"\nPASSWORD = \"akv://V/E/PASSWORD\"\n\n[mcp_servers.one]\ncommand = \"/Applications/Agent Key Vault.app/Contents/MacOS/akv\"\nargs = [\"run\", \"--\", \"one\"]\nenv = { KEY = \"akv://V/E/KEY\" }\n";
        assert_eq!(there_and_back("config.toml", codex), linked);
        for (before, after) in [
            (
                "[a.x]\n  command = \"x\" # note\n  env.KEY = \"7\"",
                "[a.x]\n  command = \"akv\"\n  args = [\"run\", \"--\", \"x\"] # note\n  env.KEY = \"akv://V\"",
            ),
            ("a.x.command = \"x\"\na.x.env.KEY = \"7\"", "a.x.command = \"akv\"\na.x.args = [\"run\", \"--\", \"x\"]\na.x.env.KEY = \"akv://V\""),
            ("a.x = { command = \"x\", env = { KEY = \"7\" } }", "a.x = { command = \"akv\", args = [\"run\", \"--\", \"x\"], env = { KEY = \"akv://V\" } }"),
        ] {
            assert_eq!(replace(Path::new("config.toml"), before, "akv", |_, _| Some("akv://V".into())).unwrap(), after);
        }
    }

    #[test]
    fn knows_which_ones_need_akv() {
        let json = r#"{"mcpServers": {
            "vault": {"type": "stdio", "command": "/old/akv", "args": ["mcp"], "env": {}},
            "seo": {"command": "/old/akv", "args": ["run", "--", "npx", "seo"], "env": {"KEY": "akv://V/E/KEY"}},
            "shop": {"command": "akv", "args": ["run", "--", "shop"]},
            "other": {"command": "/old/other", "args": ["mcp"]},
            "odd": {"command": "akv leaks --staged"}
        }}"#;
        let one = |name: &str, tool: &str, is_vault| Own { name: name.into(), tool: tool.into(), is_vault };
        let path = Path::new(".claude.json");
        assert_eq!(own(path, json), [one("seo", "/old/akv", false), one("shop", "akv", false), one("vault", "/old/akv", true)]);
        let new = repair(path, json, "/new one/akv", |tool| tool == "akv").unwrap();
        assert_eq!(new, json.replace("/old/akv", "/new one/akv"));
        assert_eq!(repair(path, json, "/new one/akv", |_| true).unwrap(), json);

        let toml = "[mcp_servers.vault]\ncommand = '/old/akv' # mine\nargs = [\"mcp\"]\n";
        assert_eq!(own(Path::new("config.toml"), toml), [one("vault", "/old/akv", true)]);
        assert_eq!(repair(Path::new("config.toml"), toml, "/new/akv", |_| false).unwrap(), toml.replace("'/old/akv'", "\"/new/akv\""));
        assert_eq!(repair(Path::new("config.toml"), "[", "/new/akv", |_| false), None);
    }

    #[test]
    fn finds_every_account_of_an_agent() {
        let folder = tempfile::tempdir().unwrap();
        let user = folder.path();
        let list = || {
            let clients = clients(user, Path::new("/my apps/akv"));
            clients.into_iter().map(|c| (c.id, c.name, c.command, c.settings.is_some())).collect::<Vec<_>>()
        };
        let one = |id: &str, name: &str, command: &str, is_here| (id.to_string(), name.to_string(), command.to_string(), is_here);
        let tool = if cfg!(windows) { "\"/my apps/akv\"" } else { "'/my apps/akv'" };
        let claude = format!("claude mcp add --scope user agent-key-vault -- {tool} mcp");
        let codex = format!("codex mcp add agent-key-vault -- {tool} mcp");
        assert_eq!(list(), [one("claude", "Claude Code", &claude, false), one("codex", "Codex", &codex, false)]);

        for path in [".codex/log", ".claude-work", ".claude-empty", ".codexes"] {
            std::fs::create_dir_all(user.join(path)).unwrap();
        }
        for path in [".claude.json", ".claude-work/.claude.json"] {
            std::fs::write(user.join(path), "{}").unwrap();
        }
        let list = list();
        assert_eq!(
            list.iter().map(|(id, name, _, is_here)| (&**id, &**name, *is_here)).collect::<Vec<_>>(),
            [("claude", "Claude Code", true), ("claude-work", "Claude Code in ~/.claude-work", true), ("codex", "Codex", true)]
        );
        let place = user.join(".claude-work");
        let start =
            if cfg!(windows) { format!("set \"CLAUDE_CONFIG_DIR={}\" && ", place.display()) } else { format!("CLAUDE_CONFIG_DIR={} ", place.display()) };
        assert_eq!(list[1].2, start + &claude);
    }

    #[test]
    fn leaves_alone_what_it_does_not_understand() {
        let path = Path::new("x.json");
        for text in [
            "",
            "{",
            "[]",
            "7",
            r#"{"a": "#,
            r#"{"command": 7, "env": {"A": "7"}}"#,
            r#"{"command": [], "env": {"A": "7"}}"#,
            r#"{"command": "x", "env": "7"}"#,
            "/*",
            "\"\\",
        ] {
            assert_eq!(values(path, text), [], "{text}");
        }
        assert_eq!(values(path, &"[".repeat(100_000)), []);
        assert_eq!(values(path, &format!("{}{}", r#"{"a":"#.repeat(100), "}".repeat(100))), []);
        // One that someone has put behind `akv` in their own way stays there.
        let own = r#"{"command": "akv", "args": ["run", "-e", "X", "--", "x"], "env": {"KEY": "akv://V/E/KEY", "B": "7"}}"#;
        assert_eq!(replace(path, own, TOOL, |_, value| (value == "7").then(|| "akv://V".into())).unwrap(), own.replace(r#""7""#, r#""akv://V""#));
        assert_eq!(replace(path, own, TOOL, |_, _| Some("7".into())).unwrap(), own.replace("akv://V/E/KEY", "7"));
        assert_eq!(without_comments("\u{feff}[1, // é\n 2, /* ] */ ]"), format!("   [1, {}\n 2  {}]", " ".repeat(5), " ".repeat(8)));
    }

    #[test]
    fn says_what_has_to_stay() {
        let stripe = ["sk_", "live_4eC39HqLyjWDarjtT1zdp7dc"].concat();
        let text = format!(
            r#"{{"mcpServers": {{
                "web": {{"url": "https://x.dev", "headers": {{"Authorization": "Bearer c71b2d3e4f", "X-Team": "shop"}}}},
                "from env": {{"url": "https://x.dev", "headers": {{"Authorization": "Bearer ${{TOKEN}}"}}}},
                "argument": {{"command": "npx", "args": ["x", "--key", "{stripe}"]}},
                "fine": {{"command": "npx", "args": ["x"], "env": {{"KEY": "{stripe}"}}}}
            }}}}"#
        );
        assert_eq!(stuck(Path::new(".mcp.json"), &text), ["an argument of argument", "Authorization of web"]);
    }
}
