//! What this computer lacks so that agents, Git and SSH get along with the vault. It only says so, and the app has a button
//! for most of it. Agents hear about the entries they can see, and no others.

use super::{
    agents::Caller,
    guard::{read_file, write_file},
    ssh::{accounts_of, is_for, label, servers_of},
    *,
};
use crate::{
    git, mcp,
    proto::{Check, Health, Reply},
    repos, scan, ssh,
    terminal::{self, Reach},
    when,
};

/// SSH reads its settings again for each one.
const MOST_SERVERS: usize = 8;

type Keys = Vec<(PossibleKey, Entry, Vec<u8>)>;

fn joined(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [all @ .., last] => format!("{} and {last}", all.join(", ")),
    }
}

impl State {
    /// What keeps every agent out, or away from some entries.
    fn check_access(&self) -> Vec<Check> {
        let mut checks = Vec::new();
        let is_open = self.keyring.is_some();
        if self.paused {
            checks.push(Check::new("paused", Health::Broken, "Access for agents is paused", "Nobody can use anything until it's back on."));
        }
        if self.locked_keyring.is_none() && !is_open {
            checks.push(Check::new("locked", Health::Broken, "Agent Key Vault isn't set up yet", "Open the app and make a vault."));
        } else if !is_open {
            checks.push(Check::new("locked", Health::Broken, "Agent Key Vault is locked", "Agents, Git and SSH have to wait until it's unlocked."));
        }
        for vault in &self.vaults {
            let (name, id) = (vault.name(), vault.file.id.clone());
            let check = match &vault.problem {
                Some(problem) if !problem.starts_with("Downloading") => {
                    Check::new("vault", Health::Broken, format!("Something is wrong with the vault {name}"), problem)
                }
                None if vault.open.is_none() && is_open => {
                    Check::new("vault", Health::Better, format!("The vault {name} is locked"), "Agents have to wait until it's unlocked.")
                }
                _ => continue,
            };
            checks.push(Check { target: id, ..check });
        }
        checks
    }
}

impl Hub {
    /// For the person, who can know everything.
    pub fn doctor(&self) -> Vec<Check> {
        self.check_computer(None, "")
    }

    /// `code` is the address of what the agent is working on, as Git has it.
    pub(super) fn doctor_for(&self, caller: &Caller, code: &str) -> Reply {
        let checks = if caller.who.trust == Trust::Remote { self.check_share() } else { self.check_computer(Some(caller.agent), code) };
        Reply { checks: Some(checks), ..Default::default() }
    }

    /// For agents in another computer, who only have to know if they can ask. The rest is about this one.
    fn check_share(&self) -> Vec<Check> {
        let mut checks = self.lock_state().check_access();
        checks.retain(|check| check.target.is_empty());
        checks.push(Check::new("shared", Health::Fine, "The vault is in another computer, which shares it with this one", ""));
        checks
    }

    fn check_computer(&self, agent: Option<&str>, code: &str) -> Vec<Check> {
        let mut state = self.lock_state();
        let mut checks = state.check_access();
        // The person hears only once that their settings can't be changed, so this tries again.
        let written = if state.keyring.is_some() {
            (state.ssh, state.git) = (None, None);
            self.connect_ssh(&mut state).and_then(|()| self.connect_git(&mut state))
        } else {
            Ok(())
        };
        let (uses_ssh, uses_git) = (state.config.ssh, state.config.ssh && state.settings().git);
        let keys = state.ssh_keys(agent, None);
        drop(state);

        match paths::lasting_tool() {
            Ok(tool) => {
                let reach = terminal::reach(&self.user, &tool);
                checks.extend(self.check_agents(&tool, &reach));
                checks.push(check_terminal(&reach));
            }
            Err(error) => checks.push(Check::new("place", Health::Broken, "The app can't stay where it is", error.0)),
        }
        if !keys.is_empty() {
            checks.extend(self.check_ssh(&keys, uses_ssh, written));
            checks.extend(Some(code).filter(|code| uses_ssh && !code.is_empty()).and_then(|code| self.check_code(agent, code)));
        }
        let has_people = keys.iter().flat_map(|(_, entry, _)| accounts_of(entry)).any(|account| !account.name.is_empty() || !account.email.is_empty());
        checks.extend(self.check_git(uses_git && has_people));
        checks.sort_by_key(|check| check.health);
        checks
    }

    // MARK: Agents

    /// The files with MCP servers of the person, and the ones of projects where the app has put links.
    fn files_with_servers(&self) -> Vec<PathBuf> {
        let files = mcp::of_person(&self.user);
        let state = self.lock_state();
        let linked = state.notes().into_iter().flat_map(|notes| &notes.guard.linked).map(|linked| &linked.path);
        let others: Vec<_> = linked.filter(|path| !scan::is_env_file(path) && path.is_file() && !files.contains(path)).cloned().collect();
        [files, others].concat()
    }

    fn check_agents(&self, tool: &Path, reach: &Reach) -> Vec<Check> {
        let clients = mcp::clients(&self.user, tool);
        let mut checks = Vec::new();
        for path in self.files_with_servers() {
            let own = read_file(&path).map(|text| mcp::own(&path, &text)).unwrap_or_default();
            let client = clients.iter().find(|client| client.settings.as_ref() == Some(&path));
            let short = scan::short(&path, &self.user);
            let name = client.map(|client| client.name.as_str()).or_else(|| mcp::agent_of(&path, &self.user)).unwrap_or(&short);
            let lost: Vec<_> = own.iter().filter(|own| !is_right(&own.tool, tool, reach)).collect();
            if let Some(first) = lost.first() {
                let why = match Path::new(&first.tool) {
                    path if !path.is_absolute() => "terminals don't find",
                    path if path.exists() => "isn't the one of this app",
                    _ => "isn't there any more",
                };
                let names: Vec<_> = lost.iter().map(|own| own.name.clone()).collect();
                let detail = format!("{short} starts {} with {}, which {why}.", joined(&names), first.tool);
                let check = Check::new("servers", Health::Broken, format!("{name} can't start akv"), detail);
                checks.push(Check { target: path.to_string_lossy().into(), ..check });
            } else if own.iter().any(|own| own.is_vault) {
                checks.push(Check::new("agent", Health::Fine, format!("{name} is connected"), ""));
            }
        }
        for client in clients.into_iter().filter(|client| client.settings.is_some()) {
            let is_said = |check: &Check| [format!("{} is connected", client.name), format!("{} can't start akv", client.name)].contains(&check.title);
            if !checks.iter().any(is_said) {
                let check = Check::new("agent", Health::Better, format!("{} isn't connected", client.name), "It doesn't have the tools of the vault yet.");
                checks.push(Check { fix: client.command, target: client.id, ..check });
            }
        }
        checks
    }

    /// Makes the servers in the settings of an agent start with the `akv` of this app.
    pub fn repair_servers(&self, path: &Path) -> Result<()> {
        if !self.files_with_servers().iter().any(|file| file == path) {
            bail!("That file doesn't have the servers of an agent.");
        }
        let tool = paths::lasting_tool()?;
        let reach = terminal::reach(&self.user, &tool);
        let before = read_file(path)?;
        let after = mcp::repair(path, &before, &self.tool_for(path)?, |own| is_right(own, &tool, &reach));
        write_file(path, &before, &after.ok_or_else(|| Error("The app doesn't understand that file any more.".into()))?)
    }

    // MARK: Git and SSH

    fn check_ssh(&self, keys: &Keys, is_on: bool, written: Result<()>) -> Vec<Check> {
        let mut servers = BTreeMap::<&str, BTreeSet<&[u8]>>::new();
        for (server, public) in keys.iter().flat_map(|(_, entry, public)| servers_of(entry).map(move |server| (server, public))) {
            servers.entry(server).or_default().insert(public);
        }
        if !is_on {
            let count = if keys.len() == 1 { "There's an SSH key".into() } else { format!("There are {} SSH keys", keys.len()) };
            return vec![Check::new("ssh", Health::Better, "Git and SSH don't use the keys in the vault", format!("{count} in it."))];
        }
        let mut checks = Vec::new();
        let names: Vec<_> = servers.keys().map(|name| name.to_string()).collect();
        match written {
            Err(error) => checks.push(Check::new("settings", Health::Broken, "The app can't change the settings of Git or SSH", error.0)),
            Ok(()) if names.is_empty() => {}
            Ok(()) => checks.push(Check::new("ssh", Health::Fine, "Git and SSH use the keys in the vault", format!("For {}.", joined(&names)))),
        }
        let config = self.user.join(".ssh/config").to_string_lossy().into_owned();
        if ssh::runs_something(&self.user) {
            let detail = "~/.ssh/config has a line that runs a program (Match exec), so the app can't read the rest. It asks about each login as if it could go anywhere, and offers every key.";
            checks.push(Check { target: config.clone(), ..Check::new("ssh_unknown", Health::Better, "The app can't tell what SSH is for", detail) });
        }
        let short = |file: &str| scan::short(Path::new(file), &self.user);
        for (server, known) in servers.iter().filter(|(server, _)| !server.contains('*')).take(MOST_SERVERS) {
            let Some(habit) = ssh::habit(server, &self.user) else { continue };
            let files = joined(&habit.files.iter().map(|file| short(file)).collect::<Vec<_>>());
            let has_named = known.iter().any(|key| habit.named.iter().any(|named| named == key));
            let check = if habit.is_only && !has_named {
                let detail = format!("The SSH settings only let it use {}, with IdentitiesOnly.", if files.is_empty() { "the usual files" } else { &files });
                Check::new("ssh_only", Health::Broken, format!("The vault's keys can't open {server}"), detail)
            } else if has_named && known.len() > 1 {
                let detail = format!("The SSH settings name {files}, so the app can't choose between its {} keys for each repository.", known.len());
                Check::new("ssh_only", Health::Better, format!("Everything at {server} uses the same key"), detail)
            } else {
                continue;
            };
            let fix = format!("Take IdentityFile and IdentitiesOnly out of what ~/.ssh/config says about {server}.");
            checks.push(Check { fix, target: config.clone(), ..check });
        }
        let is_there = |file: &Path| file.exists() || PathBuf::from(format!("{}.pub", file.display())).exists();
        let gone: BTreeSet<_> =
            ssh::uses(&self.user).into_iter().filter(|used| !is_there(&used.file)).map(|used| scan::short(&used.file, &self.user)).collect();
        if !gone.is_empty() {
            let detail = format!("It has {}. If it's in the vault now, those lines aren't needed.", joined(&gone.into_iter().collect::<Vec<_>>()));
            let check = Check::new("ssh_gone", Health::Better, "~/.ssh/config names keys that aren't there", detail);
            checks.push(Check { fix: "Take those IdentityFile lines out of ~/.ssh/config.".into(), target: config.clone(), ..check });
        }
        let logins: BTreeSet<_> = keys.iter().filter_map(|(_, entry, _)| Login::of(entry)).map(|login| login.server()).collect();
        for server in logins.into_iter().filter(|server| !ssh::knows(server) && !ssh::has_visited(&self.user, server)) {
            let (host, port) = server.rsplit_once(':').map_or((server.as_str(), String::new()), |(host, port)| (host, format!("-p {port} ")));
            let detail = "SSH asks if you trust it the first time, and agents can't answer.";
            let check = Check::new("stranger", Health::Better, format!("This computer has never been to {server}"), detail);
            checks.push(Check { fix: format!("ssh {port}{host}"), target: server.clone(), ..check });
        }
        checks
    }

    /// Which key is for some code.
    fn check_code(&self, agent: Option<&str>, code: &str) -> Option<Check> {
        let is_on_disk = code.starts_with(['/', '.', '~']) || code.starts_with("file:") || code.contains('\\');
        let (server, path) = repos::parts(code).filter(|_| !is_on_disk)?;
        let is_web = code.starts_with("http://") || code.starts_with("https://");
        // The person can call a server something else in their settings.
        let habit = if is_web || server.contains(':') { None } else { ssh::habit(server, &self.user) }.unwrap_or_default();
        let address = repos::clean(&format!("{}/{path}", if habit.host.is_empty() { server } else { &habit.host })).ok()?;
        let (host, path) = address.split_once('/')?;
        let state = self.lock_state();
        let mut keys = state.ssh_keys(agent, Some(host));
        keys.retain(|(_, entry, _)| is_for(entry, host));
        let owner = repos::owner(&address);
        if keys.is_empty() {
            let detail = format!("None of its SSH keys is for {host}, so Git doesn't ask the app there.");
            let check = Check::new("code", Health::Better, format!("The vault has no key for {address}"), detail);
            return Some(Check { fix: format!("If one of them is, say so: akv edit ENTRY --host {host}"), ..check });
        }
        if is_web {
            let detail = "It goes through https://, where SSH keys are no use. If Git can't get in, change its address.";
            let check = Check::new("code", Health::Better, format!("Git doesn't use the vault for {address}"), detail);
            return Some(Check { fix: format!("git remote set-url origin git@{host}:{path}.git"), ..check });
        }
        let is_named = keys.iter().any(|(.., public)| habit.named.contains(public));
        if is_named {
            keys.retain(|(.., public)| habit.named.contains(public));
        }
        let (chosen, is_sure) = repos::choose(&keys.iter().map(|(_, entry, _)| entry).collect::<Vec<_>>(), &address);
        let chosen: Vec<_> = if is_named { keys.iter().collect() } else { chosen.into_iter().map(|index| &keys[index]).collect() };
        let names: Vec<_> = chosen.iter().map(|(key, ..)| label(key)).collect();
        let refused = chosen.iter().filter_map(|(_, entry, _)| entry.tested.as_ref()).filter(|tested| tested.verdict == Verdict::Fails).max_by_key(|t| t.time);
        Some(match refused {
            Some(tested) if chosen.len() == 1 => {
                let detail = format!("{}: {}, on {}.", names[0], tested.detail, when::date(tested.time));
                Check::new("code", Health::Broken, format!("{host} refused the key for {address}"), detail)
            }
            _ if is_sure || is_named => Check::new("code", Health::Fine, format!("The key for {address} is {}", names.join(" or ")), ""),
            _ => {
                let detail = format!("It could be {}. The app asks the first time.", names.join(" or "));
                let check = Check::new("code", Health::Better, format!("Nobody has said which key is for {address}"), detail);
                Check { fix: format!("akv edit ENTRY --repo {owner}"), ..check }
            }
        })
    }

    /// `has_people` is whether some account says who its commits are from.
    fn check_git(&self, has_people: bool) -> Vec<Check> {
        let Some(version) = git::installed(&self.user) else { return vec![] };
        let mut checks = Vec::new();
        for lock in git::stuck(&self.user) {
            let detail = format!("{} has been there for a while, because something stopped Git halfway.", scan::short(&lock, &self.user));
            checks.push(Check::new("git_lock", Health::Broken, "Nobody can change the settings of Git", detail));
        }
        checks.push(match git::author(&self.user, &self.home) {
            [Some(name), Some(email)] => Check::new("author", Health::Fine, format!("Commits are from {name} <{email}>"), ""),
            _ => {
                let check = Check::new(
                    "author",
                    Health::Better,
                    "Git doesn't know who your commits are from",
                    "It makes something up from the name of this computer, or refuses to commit.",
                );
                Check { fix: "git config --global user.name NAME && git config --global user.email EMAIL".into(), ..check }
            }
        });
        if has_people && version < git::NEEDED_FOR_ACCOUNTS {
            let (wanted, has) = (git::NEEDED_FOR_ACCOUNTS, version);
            let detail = format!("Commits have the same name everywhere. It needs Git {}.{}, and this one is {}.{}.", wanted.0, wanted.1, has.0, has.1);
            checks.push(Check::new("git_old", Health::Better, "Git is too old to tell your accounts apart", detail));
        }
        match git::hook(&self.user, &paths::tool()) {
            git::Hook::On => checks.push(Check::new("commits", Health::Fine, "Every commit is checked for keys", "")),
            git::Hook::Off => {
                let detail = "The app can look at each one before it's made, and stop it if there's a key of the vault in it.";
                let check = Check::new("commits", Health::Better, "Nobody checks your commits for keys", detail);
                checks.push(Check { fix: "akv hook on".into(), ..check });
            }
            git::Hook::Old | git::Hook::Missing => {}
        }
        checks
    }
}

/// Whether what a file starts is the `akv` of this app. Without its folder, it's up to the terminal.
fn is_right(written: &str, tool: &Path, reach: &Reach) -> bool {
    let real = |path: &Path| fs::canonicalize(path).ok();
    let path = Path::new(written);
    if path.is_absolute() { real(path).is_some() && real(path) == real(tool) } else { *reach == Reach::Yes }
}

fn check_terminal(reach: &Reach) -> Check {
    let new = |health, title: &str, detail: &str| Check::new("terminal", health, title, detail);
    match reach {
        Reach::Yes => new(Health::Fine, "akv works in the terminal", ""),
        Reach::No => new(Health::Better, "akv isn't in the terminal", "Scripts, and agents that only have a shell, have to write its whole path."),
        Reach::Unseen => new(Health::Better, "The terminal doesn't find akv", "It's in ~/.local/bin, and your shell doesn't look there."),
        Reach::Elsewhere(path) if path.exists() => {
            new(Health::Broken, "akv in the terminal isn't the one of this app", &format!("It's {}, and the app only lets its own in.", path.display()))
        }
        Reach::Elsewhere(path) => new(Health::Broken, "akv in the terminal leads nowhere", &format!("{} isn't there any more.", path.display())),
    }
}
