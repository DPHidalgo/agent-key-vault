//! The leak guard: finds copies of the values in plain text, and keys in `.env` files and in the settings of agents, and
//! gets rid of them.

use zeroize::Zeroizing;

use super::*;
use crate::{
    dotenv,
    leaks::{Finder, Leak, Place, Progress, Search, Secret},
    mcp, paths,
    proto::Piece,
    scan,
    vault::rewrite,
};

/// More than this is a problem of its own, and the list has to fit in the keyring.
const MOST_KEPT: usize = 3000;
/// Someone may still be writing a file that has just changed.
const SETTLES: u64 = 5 * 1000;

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct Kept {
    /// When the whole computer was last looked through, or 0.
    looked: u64,
    /// What it looked for then. A new value has to be looked for everywhere.
    values: String,
    leaks: Vec<Leak>,
    pub skipped: Vec<String>,
    /// Copies the person doesn't mind: an entry and a file.
    ignored: BTreeSet<(String, PathBuf)>,
    pub linked: Vec<Linked>,
    /// Keys in files that the person has heard about, and those they want to leave there.
    told: BTreeMap<PathBuf, BTreeSet<String>>,
    left: BTreeMap<PathBuf, BTreeSet<String>>,
    has_watched: bool,
}

#[cfg(test)]
impl Kept {
    /// As if the last look had been yesterday.
    pub fn a_day_passes(&mut self) {
        self.looked -= DAY + 1;
    }
}

/// A file whose keys are now links.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Linked {
    pub path: PathBuf,
    pub short: String,
    pub time: u64,
    pub names: BTreeSet<String>,
    /// The entry and the field each one got its link from. Whoever changes the links afterwards doesn't get to choose what
    /// goes in the file when it's undone.
    #[serde(default)]
    from: BTreeMap<String, (String, String)>,
}

/// A file with keys in plain text that can become links.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Loose {
    pub path: PathBuf,
    pub short: String,
    pub names: BTreeSet<String>,
}

/// A copy of a value, as the windows show it.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Exposed {
    #[serde(flatten)]
    pub leak: Leak,
    /// What the entry and the file are called.
    pub name: String,
    pub short: String,
    pub can_cross_out: bool,
}

#[derive(Serialize, Default)]
pub struct GuardView {
    /// How far the search that's going on has got.
    pub looking: Option<Far>,
    pub looked: u64,
    pub leaks: Vec<Exposed>,
    pub loose: Vec<Loose>,
    pub linked: Vec<Linked>,
    pub ignored: usize,
    pub skipped: Vec<String>,
}

#[derive(Serialize)]
pub struct Far {
    pub files: usize,
    pub bytes: u64,
}

/// What a file looked like and the keys it had, so it isn't read again until it changes.
pub(super) struct Seen {
    stamp: (Option<std::time::SystemTime>, u64),
    names: BTreeSet<String>,
}

/// A value the vault has, and the field that has it.
struct Known {
    value: Zeroizing<String>,
    vault: String,
    entry: String,
    entry_name: String,
    field: String,
    link: String,
    is_visible: bool,
}

/// What would become of a file.
pub(super) struct Plan {
    path: PathBuf,
    text: Zeroizing<String>,
    /// What the file calls the ones that would become links.
    pub names: BTreeSet<String>,
    /// Keys in it that no link can take the place of.
    pub stuck: Vec<String>,
    /// Keys no entry has yet.
    new: Vec<scan::Found>,
    /// The variables whose value an entry already has.
    known: Vec<(String, Known)>,
}

pub(super) struct Cleaned {
    pub names: BTreeSet<String>,
    /// `Vault/Entry` for each entry with something of it.
    pub entries: BTreeSet<String>,
}

impl Plan {
    /// Something to call it when asking the person: the vault and entry it goes to.
    pub fn title(&self) -> Option<(Option<String>, String)> {
        let known = self.known.iter().find(|(_, k)| k.is_visible).map(|(_, k)| (Some(k.vault.clone()), k.entry_name.clone()));
        self.new.first().map(|item| (None, item.name.trim().replace('/', " "))).or(known)
    }

    /// Variables whose key is in an entry the agent may not use.
    pub fn hidden(&self) -> Vec<&str> {
        self.known.iter().filter(|(_, k)| !k.is_visible).map(|(name, _)| name.as_str()).collect()
    }
}

/// The best place for more keys of the same service: an entry that the file already has a link to.
fn home_for<'a>(contents: &'a Contents, item: &scan::Found, friends: &BTreeSet<String>) -> Option<&'a Entry> {
    let service = item.known_service().map(|s| s.name);
    contents.entries.iter().find(|e| {
        let is_same = services::of_entry(e).map(|s| s.name) == service && (service.is_some() || e.name.starts_with(item.name.trim()));
        is_same && friends.contains(&e.id) && !item.fields.iter().any(|f| e.fields.iter().any(|has| has.name == f.name))
    })
}

fn secrets_of(item: &scan::Found) -> impl Iterator<Item = &Field> {
    item.fields.iter().filter(|f| f.kind == FieldKind::Secret)
}

fn is_link(value: &str) -> bool {
    value.starts_with("akv://")
}

/// Keys with several lines may end in a line break or not.
fn is_same(one: &str, other: &str) -> bool {
    one.trim() == other.trim()
}

/// Everything in a file that can be a link, with a name for each one.
pub(super) fn values(path: &Path, text: &str) -> Vec<(String, String)> {
    if scan::is_env_file(path) { dotenv::parse(text) } else { mcp::values(path, text) }
}

/// `tool` is how the file starts `akv`, if it's one that says how to start things.
fn replace(path: &Path, text: &str, tool: &str, new: impl FnMut(&str, &str) -> Option<String>) -> Option<String> {
    if scan::is_env_file(path) { Some(dotenv::replace(text, new)) } else { mcp::replace(path, text, tool, new) }
}

pub(super) fn read_file(path: &Path) -> Result<Zeroizing<String>> {
    if !scan::is_env_file(path) && !mcp::can_be_read(path) {
        bail!("Only .env files and the settings of MCP servers can have links.");
    }
    let info = fs::metadata(path).map_err(|_| Error("That file isn't there.".into()))?;
    if info.len() > scan::largest(path) {
        bail!("That file is too big to be one with settings.");
    }
    Ok(fs::read_to_string(path).map_err(|e| Error(format!("Couldn't read it: {e}")))?.into())
}

/// Changes the file in one step, unless someone else has changed it since it was read.
pub(super) fn write_file(path: &Path, before: &str, after: &str) -> Result<()> {
    if *read_file(path)? != before {
        bail!("The file has just changed. Try again.");
    }
    rewrite(path, after.as_bytes()).map_err(|e| Error(format!("Couldn't change the file: {e}")))
}

impl State {
    /// Everything worth looking for. Tokens that change by themselves aren't: by the time one is found, it's useless.
    pub(super) fn secrets(&self) -> Vec<Secret> {
        let mut secrets = Vec::new();
        for (vault, entry) in self.entries() {
            let renew = completed(entry).renew;
            let is_lasting = |f: &&Field| renew.as_ref().is_none_or(|r| !r.save.contains_key(&f.name));
            let secret = |f: &Field, is_old| Secret::of(&vault.file.id, &entry.id, f, is_old);
            secrets.extend(entry.fields.iter().filter(is_lasting).filter_map(|f| secret(f, false)));
            secrets.extend(self.old_fields(entry).iter().filter(is_lasting).filter_map(|f| secret(f, true)));
        }
        secrets.sort_by_key(|s| s.is_old);
        secrets
    }

    /// Where each value is. An empty `agent` is the person, who can see everything.
    fn known(&self, agent: &str) -> Vec<Known> {
        let mut known = Vec::new();
        for (vault, entry) in self.entries() {
            let contents = &vault.open.as_ref().expect("it has entries").contents;
            let is_visible = agent.is_empty() || self.is_visible(contents, entry, agent);
            // An agent could write the file itself to find out a password.
            let may_say = |f: &&Field| agent.is_empty() || !leaks::can_be_guessed(&f.value);
            let is_long = |f: &&Field| f.kind == FieldKind::Secret && f.value.len() >= 6;
            // Whatever still has an old value gets a link to the new one.
            for field in entry.fields.iter().chain(&self.old_fields(entry)).filter(is_long).filter(may_say) {
                if entry.fields.iter().any(|f| f.name == field.name) {
                    known.push(Known {
                        value: field.value.clone().into(),
                        vault: contents.name.clone(),
                        entry: entry.id.clone(),
                        entry_name: entry.name.clone(),
                        field: field.name.clone(),
                        link: dotenv::link(&contents.name, &entry.name, &field.name),
                        is_visible,
                    });
                }
            }
        }
        known
    }

    /// What a link points at. It may use earlier names.
    pub(super) fn follow(&self, name: &str, link: &str) -> Option<(&Entry, &Field)> {
        let reference = dotenv::reference(name, link)?;
        let (vault_name, entry_name) = reference.entry.rsplit_once('/').map_or((None, reference.entry.as_str()), |(v, e)| (Some(v), e));
        let is = |now: &str, former: &[String], wanted: &str, by_former: bool| {
            if by_former { former.iter().any(|f| f.eq_ignore_ascii_case(wanted)) } else { now.eq_ignore_ascii_case(wanted) }
        };
        let find = |old_vault: bool, old_entry: bool| {
            self.entries().find_map(|(vault, entry)| {
                let contents = &vault.open.as_ref()?.contents;
                // It may have left that vault, too.
                let is_vault = vault_name.is_none_or(|wanted| is(&contents.name, &contents.former, wanted, old_vault) || old_vault && entry.was_in(wanted));
                let is_entry = is(&entry.name, &entry.former, entry_name, old_entry);
                let field = entry.fields.iter().find(|f| f.name == reference.field)?;
                (is_vault && is_entry).then_some((entry, field))
            })
        };
        find(false, false).or_else(|| find(false, true)).or_else(|| find(true, false)).or_else(|| find(true, true))
    }

    pub(super) fn plan(&self, path: &Path, home: &Path, agent: &str) -> Result<Plan> {
        let text = read_file(path)?;
        let (mut known, mut all) = (Vec::new(), self.known(agent));
        let pairs = values(path, &text);
        for (name, value) in pairs.iter().filter(|(_, value)| !is_link(value)) {
            // The same value can be in several fields. The one with the same name is the best one.
            let named = |k: &Known| is_same(&k.value, value) && k.field == mcp::variable(name);
            let best = all.iter().position(named).or_else(|| all.iter().position(|k| is_same(&k.value, value)));
            if let Some(position) = best {
                let Known { value, vault, entry, entry_name, field, link, is_visible } = &all[position];
                let (value, vault, entry) = (value.clone(), vault.clone(), entry.clone());
                known.push((
                    name.clone(),
                    Known { value, vault, entry, entry_name: entry_name.clone(), field: field.clone(), link: link.clone(), is_visible: *is_visible },
                ));
            }
        }
        all.clear();
        let mut new = scan::in_text(path, &text, home);
        for item in &mut new {
            item.fields.retain_mut(|field| {
                if field.kind == FieldKind::Text {
                    return true;
                }
                // Only what a link can take the place of, and exactly as it is in the file.
                let Some((_, value)) = pairs.iter().find(|(_, value)| is_same(value, &field.value)) else { return false };
                field.value = value.clone();
                !known.iter().any(|(_, k)| is_same(&k.value, value))
            });
        }
        new.retain(|item| secrets_of(item).next().is_some());
        let is_new = |value: &str| !is_link(value) && new.iter().flat_map(secrets_of).any(|f| is_same(&f.value, value));
        let new_ones = pairs.iter().filter(|(_, value)| is_new(value)).map(|(name, _)| name.clone());
        let names = new_ones.chain(known.iter().filter(|(_, k)| k.is_visible).map(|(name, _)| name.clone())).collect();
        let stuck = if scan::is_env_file(path) { vec![] } else { mcp::stuck(path, &text) };
        Ok(Plan { path: path.into(), text, names, stuck, new, known })
    }

    pub(super) fn exposed(&self, leak: &Leak, home: &Path) -> Option<Exposed> {
        let (_, entry) = self.entry(&leak.entry)?;
        let can_cross_out = matches!(leak.place, Place::History | Place::Conversation) && leaks::can_be_crossed_out(&leak.path);
        Some(Exposed { name: entry.name.clone(), short: scan::short(&leak.path, home), can_cross_out, leak: leak.clone() })
    }

    pub(super) fn guard_view(&self, home: &Path) -> GuardView {
        let Some(notes) = self.notes() else { return GuardView::default() };
        let kept = &notes.guard;
        let is_ignored = |leak: &&Leak| kept.ignored.contains(&(leak.entry.clone(), leak.path.clone()));
        GuardView {
            looking: self.looking.as_ref().map(|p| Far { files: p.files.load(Ordering::Relaxed), bytes: p.bytes.load(Ordering::Relaxed) }),
            looked: kept.looked,
            leaks: kept.leaks.iter().filter(|l| !is_ignored(l)).filter_map(|l| self.exposed(l, home)).collect(),
            loose: self.loose(home),
            linked: kept.linked.clone(),
            ignored: kept.leaks.iter().filter(is_ignored).count(),
            skipped: kept.skipped.clone(),
        }
    }

    /// The files with keys that could move to the vault.
    pub(super) fn loose(&self, home: &Path) -> Vec<Loose> {
        let Some(notes) = self.notes() else { return vec![] };
        let none = BTreeSet::new();
        let mut loose: Vec<_> = self
            .seen_files
            .iter()
            .map(|(path, seen)| {
                let left = notes.guard.left.get(path).unwrap_or(&none);
                Loose { path: path.clone(), short: scan::short(path, home), names: seen.names.difference(left).cloned().collect() }
            })
            .filter(|l| !l.names.is_empty())
            .collect();
        loose.sort_by(|a, b| a.path.cmp(&b.path));
        loose
    }

    /// The person wants them where they are. `path` is one file, or all of them if there's none.
    pub(super) fn leave_loose(&mut self, path: Option<&Path>) {
        let seen: Vec<_> =
            self.seen_files.iter().filter(|(p, _)| path.is_none_or(|only| only == *p)).map(|(p, seen)| (p.clone(), seen.names.clone())).collect();
        if let Some(notes) = self.notes_mut() {
            for (path, names) in seen {
                notes.guard.left.entry(path).or_default().extend(names);
            }
        }
    }

    pub(super) fn add_leaks(&mut self, found: Vec<Leak>) {
        self.keep_leaks(found, &|_| false);
    }

    /// Writes down what a search found, instead of what was known about the places it looked in.
    fn keep_leaks(&mut self, found: Vec<Leak>, has_looked_in: &dyn Fn(&Leak) -> bool) {
        let Some(notes) = self.notes_mut() else { return };
        let leaks = &mut notes.guard.leaks;
        leaks.retain(|l| !has_looked_in(l) && !found.iter().any(|f| (&f.path, &f.entry, &f.field, f.is_old) == (&l.path, &l.entry, &l.field, l.is_old)));
        leaks.extend(found);
        leaks.sort_by(|a, b| (&a.place, &a.path, &a.field).cmp(&(&b.place, &b.path, &b.field)));
        leaks.truncate(MOST_KEPT);
    }
}

impl Hub {
    /// Looks through the whole computer. `gently` is for when nobody asked: it takes its time, skips what hasn't changed
    /// since the last time, and tells the person if there's something new. True if nobody stopped it.
    pub fn look_for_leaks(&self, gently: bool) -> Result<bool> {
        let started = now();
        let progress = Arc::new(Progress::default());
        let (secrets, values, since, known) = {
            let mut state = self.lock_state();
            state.keyring()?;
            if state.looking.is_some() {
                bail!("It's already looking.");
            }
            let secrets = state.secrets();
            let values = digest(&secrets.iter().map(|s| (&s.entry, &s.field, s.value.as_str())).collect::<Vec<_>>());
            let kept = &state.notes().expect("it's open").guard;
            let since = if gently && kept.values == values { kept.looked.saturating_sub(10 * MINUTE) } else { 0 };
            let known: BTreeSet<_> = kept.leaks.iter().map(|l| l.path.clone()).collect();
            state.looking = Some(progress.clone());
            (secrets, values, since, known.into_iter().collect::<Vec<_>>())
        };
        self.announce();
        let ours = self.ours();
        let everywhere = Search { paths: &[], home: &self.user, since, conversations: true, gently, ours: &ours };
        let mut looked = leaks::Looked { leaks: vec![], skipped: vec![], unread: vec![] };
        if let Some(finder) = Finder::new(secrets) {
            looked = everywhere.run(&finder, &progress);
            // What was found before may be gone, even if it's in a file that hasn't changed since then. Or it may be in a
            // folder that's only looked in when the person names it.
            if !known.is_empty() && !progress.stop.load(Ordering::Relaxed) {
                let again = Search { paths: &known, since: 0, ..everywhere }.run(&finder, &progress);
                looked.leaks.retain(|l| !known.contains(&l.path));
                looked.leaks.extend(again.leaks);
                looked.unread = again.unread;
            }
        }

        let mut state = self.lock_state();
        // Locking the vault stops it and forgets it.
        if !state.looking.as_ref().is_some_and(|p| Arc::ptr_eq(p, &progress)) {
            return Ok(false);
        }
        state.looking = None;
        let is_whole = !progress.stop.load(Ordering::Relaxed);
        let guard = &state.notes().ok_or_else(|| Error("Agent Key Vault is locked.".into()))?.guard;
        let watches = state.settings().watch;
        let is_new = |l: &&Leak| {
            let is_known = guard.leaks.iter().any(|k| k.entry == l.entry && k.path == l.path) || guard.ignored.contains(&(l.entry.clone(), l.path.clone()));
            // The person hears about those as soon as they appear.
            !is_known && !(watches && l.place == Place::Env)
        };
        let new: Vec<_> = looked.leaks.iter().filter(is_new).cloned().collect();
        state.keep_leaks(looked.leaks, &|l| is_whole && !looked.unread.contains(&l.path));
        if let Some(notes) = state.notes_mut().filter(|_| is_whole) {
            (notes.guard.looked, notes.guard.values, notes.guard.skipped) = (started, values, looked.skipped);
        }
        if gently && let Some(notice) = self.news_of(&state, &new) {
            self.tell(&mut state, notice);
        }
        let _ = self.save_keyring(&mut state);
        drop(state);
        self.announce();
        Ok(is_whole)
    }

    /// Files of the app itself, which are encrypted and change all the time.
    pub(super) fn ours(&self) -> [PathBuf; 3] {
        ["backups", "keyring.json", "activity.log"].map(|name| self.home.join(name))
    }

    fn news_of(&self, state: &State, new: &[Leak]) -> Option<Notice> {
        let names: BTreeSet<_> = new.iter().filter_map(|l| Some(state.entry(&l.entry)?.1.name.clone())).collect();
        let files: BTreeSet<_> = new.iter().map(|l| scan::short(&l.path, &self.user)).collect();
        let title = match names.len() {
            0 => return None,
            1 => format!("{} is in plain text", names.first()?),
            many => format!("{many} keys are in plain text"),
        };
        let text = if files.len() == 1 { format!("In {}.", files.first()?) } else { format!("In {} files. The leak guard shows which.", files.len()) };
        Some(Notice::new(title, text, "guard"))
    }

    pub fn stop_looking(&self) {
        if let Some(progress) = &self.lock_state().looking {
            progress.stop.store(true, Ordering::Relaxed);
        }
    }

    /// The daily look, if it's time. Call this now and then.
    pub fn guard_due(&self) {
        let is_due = {
            let state = self.lock_state();
            let is_old = state.notes().is_some_and(|n| n.guard.looked + DAY < now());
            is_old && state.settings().guard && state.looking.is_none() && state.entries().next().is_some()
        };
        if is_due {
            let _ = self.look_for_leaks(true);
        }
    }

    /// Looks in one folder, even if it's one that's usually skipped.
    pub fn look_in_folder(&self, folder: &Path) -> Result<()> {
        self.lock_state().keyring()?;
        self.look_in(&[folder.into()], &|| true).map(|_| ())
    }

    /// Looks for copies in some folders, until `goes_on` says no. True if it saw everything.
    pub(super) fn look_in(&self, paths: &[PathBuf], goes_on: &dyn Fn() -> bool) -> Result<bool> {
        let secrets = self.lock_state().secrets();
        let Some(finder) = Finder::new(secrets) else { return Ok(true) };
        let progress = Progress::default();
        let ours = self.ours();
        let search = Search { paths, home: &self.user, since: 0, conversations: true, gently: false, ours: &ours };
        let looked = std::thread::scope(|scope| {
            let search = scope.spawn(|| search.run(&finder, &progress));
            while !search.is_finished() {
                std::thread::sleep(Duration::from_millis(20));
                if !goes_on() {
                    progress.stop.store(true, Ordering::Relaxed);
                }
            }
            search.join().map_err(|_| Error("The search failed.".into()))
        })?;
        let is_whole = !progress.stop.load(Ordering::Relaxed);
        let has_read = |l: &Leak| is_whole && paths.iter().any(|p| l.path.starts_with(p)) && !looked.unread.contains(&l.path);
        self.lock_state().keep_leaks(looked.leaks, &has_read);
        self.announce();
        Ok(is_whole)
    }

    /// What is known of these folders.
    pub(super) fn leaks_in(&self, state: &State, paths: &[PathBuf]) -> Vec<Leak> {
        let leaks = state.notes().map(|n| &n.guard.leaks[..]).unwrap_or_default();
        leaks.iter().filter(|l| paths.is_empty() || paths.iter().any(|p| l.path.starts_with(p))).cloned().collect()
    }

    /// The person doesn't mind this copy.
    pub fn ignore_leak(&self, entry: &str, path: &Path) -> Result<()> {
        self.change_guard(|guard| _ = guard.ignored.insert((entry.into(), path.into())))
    }

    /// Shows the ignored ones again.
    pub fn mind_everything(&self) -> Result<()> {
        self.change_guard(|guard| {
            guard.ignored.clear();
            guard.left.clear();
        })
    }

    /// The keys of one file stay where they are.
    pub fn leave_env(&self, path: &Path) -> Result<()> {
        self.lock_state().leave_loose(Some(path));
        self.change_guard(|_| {})
    }

    fn change_guard(&self, change: impl FnOnce(&mut Kept)) -> Result<()> {
        let mut state = self.lock_state();
        state.keyring()?;
        change(&mut state.notes_mut().expect("it's open").guard);
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// Writes asterisks over the copies in these files, which can only be what a terminal or an agent remembers.
    /// Returns how many there were.
    pub fn cross_out(&self, paths: &[PathBuf]) -> Result<usize> {
        let (secrets, paths) = {
            let mut state = self.lock_state();
            state.keyring()?;
            let leaks = self.leaks_in(&state, &[]);
            let can_be = |p: &&PathBuf| leaks.iter().any(|l| l.path == **p && state.exposed(l, &self.user).is_some_and(|e| e.can_cross_out));
            (state.secrets(), paths.iter().filter(can_be).cloned().collect::<Vec<_>>())
        };
        let Some(finder) = Finder::new(secrets) else { return Ok(0) };
        let (mut count, mut problem) = (0, None);
        for path in &paths {
            match leaks::cross_out(path, &finder) {
                Ok(some) => {
                    count += some;
                    self.lock_state().keep_leaks(vec![], &|l| l.path == *path);
                }
                Err(error) => problem = Some(format!("Couldn't change {}: {error}", scan::short(path, &self.user))),
            }
        }
        self.lock_state().record(APP, "", "", &format!("Crossed out {count} copies in {} files", paths.len()), "Changed");
        self.change_guard(|_| {})?;
        problem.map_or(Ok(count), |text| Err(Error(text)))
    }

    /// How a file starts `akv`. Other people can have a copy of a project, so there it's only its name, if terminals know
    /// it here.
    pub(super) fn tool_for(&self, path: &Path) -> Result<String> {
        let tool = paths::lasting_tool()?;
        let first = path.strip_prefix(&self.user).ok().and_then(|p| p.iter().next()).unwrap_or_default().to_string_lossy();
        let is_of_person = first.starts_with('.') || ["Library", "AppData"].contains(&&*first);
        let is_known = self.user.join(".local/bin/akv").exists();
        Ok(if !tool.is_file() || is_known && !is_of_person { "akv".into() } else { tool.to_string_lossy().into_owned() })
    }

    /// Moves the keys of a file to the vault and leaves links in their place. `vault` is for the ones that are new.
    pub fn clean_env(&self, path: &Path, vault: Option<&str>) -> Result<Vec<String>> {
        let (plan, vault) = {
            let mut state = self.lock_state();
            state.keyring()?;
            let plan = state.plan(path, &self.user, "")?;
            (plan, vault.map_or_else(|| state.usual_vault(), |id| Ok(id.into()))?)
        };
        let cleaned = self.clean(plan, &vault, "")?;
        self.lock_state().record(APP, "", "", &format!("Moved {} from {} to the vault", list(&cleaned.names), scan::short(path, &self.user)), "Saved");
        Ok(cleaned.entries.into_iter().collect())
    }

    /// An empty `agent` is the person.
    pub(super) fn clean(&self, plan: Plan, vault: &str, agent: &str) -> Result<Cleaned> {
        let Plan { path, text, names: planned, new, known, .. } = plan;
        let tool = self.tool_for(&path)?;
        let pairs = values(&path, &text);
        // Which link each value gets, by variable and by value.
        let mut links: Vec<(String, Zeroizing<String>, String)> = Vec::new();
        let mut entries = BTreeSet::new();
        for (name, k) in known.into_iter().filter(|(_, k)| k.is_visible) {
            entries.insert(format!("{}/{}", k.vault, k.entry_name));
            links.push((name, k.value, k.link));
        }
        if new.is_empty() && links.is_empty() {
            bail!("There are no keys in plain text in that file.");
        }
        let mut state = self.lock_state();
        if !new.is_empty() {
            let friends = state.friends(&pairs, agent);
            state.vault(vault)?.change(&self.backups(), |contents| {
                for item in &new {
                    let entry = match home_for(contents, item, &friends) {
                        Some(entry) => {
                            let mut entry = entry.clone();
                            entry.fields.extend(item.fields.iter().cloned());
                            entry
                        }
                        None => found::entry_for(contents, item),
                    };
                    let name = entry.name.clone();
                    contents.put(entry)?;
                    entries.insert(format!("{}/{name}", contents.name));
                    for field in secrets_of(item) {
                        let link = dotenv::link(&contents.name, &name, &field.name);
                        links.extend(pairs.iter().filter(|(_, v)| is_same(v, &field.value)).map(|(n, v)| (n.clone(), v.clone().into(), link.clone())));
                    }
                }
                Ok(())
            })?;
        }

        let link_of = |name: &str, value: &str| {
            let is_value = |(_, v, _): &&(String, Zeroizing<String>, String)| is_same(v, value);
            let best = links.iter().filter(is_value).find(|(n, ..)| n == name).or_else(|| links.iter().find(is_value));
            best.map(|(.., link)| link.clone())
        };
        let unusual = || Error("The keys are in the vault, but the file has something unusual in it, so it wasn't changed.".into());
        let after = replace(&path, &text, &tool, link_of).ok_or_else(unusual)?;
        // Before the only copy goes away, make sure that every link leads to it.
        let again = values(&path, &after);
        let leads_back = |((name, value), (name_now, value_now)): (&(String, String), &(String, String))| {
            let is_right = |field: &Field, entry: &Entry| is_same(&field.value, value) || state.had(entry, &field.name, value);
            name == name_now && (value == value_now || state.follow(name_now, value_now).is_some_and(|(e, f)| is_right(f, e)))
        };
        let changed: Vec<_> = pairs.iter().zip(&again).filter(|((_, before), (_, after))| before != after).map(|(_, now)| now).collect();
        let names: BTreeSet<_> = changed.iter().map(|(name, _)| name.clone()).collect();
        if again.len() != pairs.len() || !pairs.iter().zip(&again).all(leads_back) || !planned.is_subset(&names) {
            return Err(unusual());
        }
        let from: Vec<_> = changed.iter().filter_map(|(n, v)| state.follow(n, v).map(|(e, f)| (n.clone(), (e.id.clone(), f.name.clone())))).collect();
        write_file(&path, &text, &after).map_err(|e| Error(format!("The keys are in the vault, but the file is the same. {}", e.0)))?;

        state.seen_files.remove(&path);
        state.keep_leaks(vec![], &|l| l.path == path && l.place == Place::Env);
        if let Some(notes) = state.notes_mut() {
            let linked = &mut notes.guard.linked;
            let short = scan::short(&path, &self.user);
            let mut now = Linked { short, time: now(), path: path.clone(), names: names.clone(), from: from.into_iter().collect() };
            if let Some(before) = linked.iter().position(|l| l.path == path).map(|i| linked.remove(i)) {
                now.names.extend(before.names);
                before.from.into_iter().for_each(|(name, place)| _ = now.from.entry(name).or_insert(place));
            }
            linked.insert(0, now);
            notes.guard.left.remove(&path);
        }
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(Cleaned { names, entries })
    }

    /// Puts the values back in a file, as they are now, and doesn't mention it again.
    pub fn undo_clean(&self, path: &Path) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        state.keyring()?;
        let guard = &state.notes().expect("it's open").guard;
        let Some(linked) = guard.linked.iter().find(|l| l.path == path).cloned() else { bail!("That file has no links from here.") };
        if !path.exists() {
            state.notes_mut().expect("it's open").guard.linked.retain(|l| l.path != path);
            self.save_keyring(&mut state)?;
            bail!("That file isn't there any more.");
        }
        let text = read_file(path)?;
        let (mut missing, mut moved) = (Vec::new(), Vec::new());
        let mut entries = Vec::new();
        let after = replace(path, &text, "akv", |name, value| {
            if !is_link(value) || !linked.names.contains(name) {
                return None;
            }
            match state.follow(name, value) {
                Some((entry, field)) if linked.from.get(name) == Some(&(entry.id.clone(), field.name.clone())) => {
                    entries.push(entry.id.clone());
                    Some(field.value.clone())
                }
                Some(_) => {
                    moved.push(name.to_string());
                    None
                }
                None => {
                    missing.push(name.to_string());
                    None
                }
            }
        });
        let after = Zeroizing::new(after.ok_or_else(|| Error("The file has something unusual in it, so it's the same.".into()))?);
        if !missing.is_empty() {
            bail!("There's nothing in the open vaults for {}, so the file is the same.", missing.join(", "));
        }
        if !moved.is_empty() {
            bail!("Something changed the link of {}, and now it leads somewhere else. The file is the same.", moved.join(", "));
        }
        write_file(path, &text, &after)?;
        state.record(APP, "", "", &format!("Put the values back in {}", linked.short), "Changed");
        let notes = state.notes_mut().expect("it's open");
        notes.guard.linked.retain(|l| l.path != path);
        notes.guard.left.entry(path.into()).or_default().extend(linked.names);
        notes.guard.ignored.extend(entries.into_iter().map(|entry| (entry, path.to_path_buf())));
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// Reads the files that have changed, of the ones that can have links, and says when a key appears in one.
    pub fn watch(&self) {
        {
            let state = self.lock_state();
            if state.keyring.is_none() || !state.settings().watch {
                return;
            }
        }
        let files = scan::linkable(&self.user);
        let mut state = self.lock_state();
        if state.keyring.is_none() {
            return;
        }
        let mut before = std::mem::take(&mut state.seen_files);
        let was = state.loose_of(&before);
        for path in files {
            let Some(info) = fs::metadata(&path).ok().filter(|info| !leaks::is_only_in_the_cloud(info)) else { continue };
            let stamp = (info.modified().ok(), info.len());
            let is_settled = stamp.0.and_then(|t| t.elapsed().ok()).is_none_or(|age| age.as_millis() as u64 >= SETTLES);
            let seen = match before.remove(&path) {
                Some(seen) if seen.stamp == stamp || !is_settled => seen,
                _ if !is_settled => continue,
                _ => Seen { stamp, names: state.plan(&path, &self.user, "").map(|plan| plan.names).unwrap_or_default() },
            };
            state.seen_files.insert(path, seen);
        }
        let is_different = was != state.loose_of(&state.seen_files);
        let loose = state.loose(&self.user);
        let guard = &state.notes().expect("it's open").guard;
        let is_first = !guard.has_watched;
        let untold =
            |file: &Loose| -> Vec<_> { file.names.iter().filter(|n| !guard.told.get(&file.path).is_some_and(|told| told.contains(*n))).cloned().collect() };
        let new: Vec<_> =
            loose.into_iter().map(|file| (untold(&file), file)).filter(|(names, _)| !names.is_empty()).map(|(names, file)| (file, names)).collect();
        let notice = match &new[..] {
            [] => None,
            [(file, names)] => {
                let title = if let [one] = &names[..] { format!("{one} is in plain text") } else { format!("{} keys are in plain text", names.len()) };
                let mut notice = Notice::new(title, format!("In {}. They can move to the vault, with links in their place.", file.short), "guard");
                notice.link = Some(file.path.clone());
                if names.len() == 1 {
                    notice.text = format!("In {}. It can move to the vault, with a link in its place.", file.short);
                }
                Some(notice)
            }
            many => {
                let text = "They can move to the vault, with links in their place.";
                Some(Notice::new(format!("{} files have keys in plain text", many.len()), text, "guard"))
            }
        };
        let has_news = notice.is_some();
        if is_first || has_news {
            let guard = &mut state.notes_mut().expect("it's open").guard;
            guard.has_watched = true;
            for (file, names) in new {
                guard.told.entry(file.path).or_default().extend(names);
            }
            if let Some(notice) = notice {
                self.tell(&mut state, notice);
            }
            let _ = self.save_keyring(&mut state);
        }
        drop(state);
        if is_different || has_news {
            self.announce();
        }
    }
}

/// Copies in a text that isn't in a file yet, such as the lines of a commit.
pub(super) fn leaks_in_text(finder: &Finder, Piece { path, line, text }: &Piece) -> Vec<Leak> {
    let place = if scan::is_env_file(Path::new(path)) || mcp::is_settings(Path::new(path)) { Place::Env } else { Place::File };
    let hits = finder.in_text(text.as_bytes());
    let mut found = finder.summed(&hits, Path::new(path), place, "");
    for leak in &mut found {
        let first = hits.iter().find(|hit| leak.is_of(&finder.secrets[hit.secret])).map_or(0, |hit| hit.start as usize);
        leak.line = line + text.as_bytes()[..first].iter().filter(|b| **b == b'\n').count() as u64;
    }
    found
}

impl State {
    /// Without the ones that would tell an agent what a password is.
    pub(super) fn without_guesses(&self, mut leaks: Vec<Leak>) -> Vec<Leak> {
        let secrets = self.secrets();
        leaks.retain(|leak| secrets.iter().any(|s| leak.is_of(s) && !leaks::can_be_guessed(&s.value)));
        leaks
    }

    /// Whether the entry used to have this value, and it may still work.
    fn had(&self, entry: &Entry, field: &str, value: &str) -> bool {
        self.old_fields(entry).iter().any(|f| f.name == field && is_same(&f.value, value))
    }

    /// The entries that the links of a file point at. An agent can write any link in it, so not the ones it can't change.
    fn friends(&self, pairs: &[(String, String)], agent: &str) -> BTreeSet<String> {
        let mut ids: BTreeSet<_> = pairs.iter().filter_map(|(name, value)| Some(self.follow(name, value)?.0.id.clone())).collect();
        ids.retain(|id| {
            let Some((vault, entry)) = self.entry(id) else { return false };
            let contents = &vault.open.as_ref().expect("it has entries").contents;
            agent.is_empty()
                || self.is_visible(contents, entry, agent) && self.decide(contents, entry, agent, Trust::Verified, Capability::Change) != Decision::Never
        });
        ids
    }

    /// The entry that the first new key goes to, which may not exist yet. It's the one that needs permission.
    pub(super) fn goes_to(&self, plan: &Plan, vault: &str, agent: &str) -> Option<String> {
        let contents = &self.vaults.iter().find(|v| v.name().eq_ignore_ascii_case(vault))?.open.as_ref()?.contents;
        let item = plan.new.first()?;
        let home = home_for(contents, item, &self.friends(&values(&plan.path, &plan.text), agent)).map(|e| e.name.clone());
        Some(home.unwrap_or_else(|| found::free_name(contents, item)))
    }

    fn loose_of(&self, files: &HashMap<PathBuf, Seen>) -> BTreeMap<PathBuf, BTreeSet<String>> {
        files.iter().filter(|(_, seen)| !seen.names.is_empty()).map(|(path, seen)| (path.clone(), seen.names.clone())).collect()
    }

    /// Where new keys go if nobody says: the open vault with the most entries.
    fn usual_vault(&self) -> Result<String> {
        let open = self.vaults.iter().filter_map(|v| Some((v.open.as_ref()?.contents.entries.len(), v)));
        open.max_by_key(|(count, _)| *count).map(|(_, v)| v.file.id.clone()).ok_or_else(|| Error("Open a vault first.".into()))
    }

    pub(super) fn usual_vault_name(&self) -> Option<String> {
        let id = self.usual_vault().ok()?;
        self.vaults.iter().find(|v| v.file.id == id).map(|v| v.name().into())
    }
}

pub(super) fn list(names: &BTreeSet<String>) -> String {
    names.iter().cloned().collect::<Vec<_>>().join(", ")
}
