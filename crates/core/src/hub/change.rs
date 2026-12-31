//! Changing a key without breaking anything: the new one is checked before it replaces the old one, the projects that
//! still have the old one are found, and the person is reminded to revoke it.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use zeroize::Zeroizing;

use super::*;
use crate::{
    dotenv,
    leaks::{Finder, Progress, Search, Secret},
    scan,
    sign::Key as PrivateKey,
    ssh::page_of as ssh_page,
};

/// Replaced values that the service may still accept. The vault forgets an entry's earlier versions after a while, so
/// they're also here, encrypted with the vault's own key.
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub(super) struct Old {
    pub since: u64,
    versions: Vec<String>,
    checked: u64,
}

#[cfg(test)]
impl Old {
    pub fn a_day_passes(&mut self) {
        self.checked -= DAY + 1;
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Changed {
    pub tested: Tested,
    /// Nothing changes if the service refuses the new one.
    pub saved: bool,
    /// The old one still has to be revoked, on these pages.
    pub revoke: bool,
    pub pages: Vec<String>,
}

/// Who still uses the old key, and who doesn't need anything because it has a link.
#[derive(Serialize, Debug)]
pub struct Users {
    pub places: Vec<Exposed>,
    pub linked: Vec<String>,
}

/// Whether a line is only there for the SSH key of its entry: the key itself, or its password if it needs one.
fn is_for_ssh(entry: &Entry, field: &Field) -> bool {
    let Some((key, password)) = entry.ssh_key() else { return false };
    key.name == field.name || password == Some(&field.value) && PrivateKey::parse(&key.text(), None).is_err()
}

pub(super) fn ssh_fields(entry: &Entry) -> Vec<String> {
    let mut fields: Vec<_> = entry.fields.iter().filter(|f| is_for_ssh(entry, f)).collect();
    fields.sort_by_key(|f| !f.is_private_key());
    fields.into_iter().map(|f| f.name.clone()).collect()
}

/// Where the person makes a new key and revokes the old one. Nothing if there's only an SSH key, which is on another page.
pub(super) fn page_of(entry: &Entry) -> String {
    if entry.ssh_key().is_some() && entry.fields.iter().all(|f| f.kind == FieldKind::Text || is_for_ssh(entry, f)) {
        return String::new();
    }
    let known = services::of_entry(entry);
    let page = known.map(|service| service.keys_page().to_string());
    page.or_else(|| entry.docs.first().cloned()).unwrap_or_default()
}

/// Where the public half of its SSH key is registered, if it's known.
pub(super) fn ssh_page_of(entry: &Entry) -> String {
    let account = entry.tested.as_ref().map(|tested| tested.account.as_str()).unwrap_or_default();
    let hosts = entry.hosts.iter().filter(|_| entry.ssh_key().is_some());
    hosts.map(|host| if host == "api.github.com" { "github.com" } else { host }).find_map(|host| ssh_page(host, account)).unwrap_or_default()
}

/// Where some values an entry had are revoked.
fn pages_for(entry: &Entry, old: &[Field]) -> Vec<String> {
    let before = Entry { fields: old.to_vec(), ..entry.clone() };
    let (of_ssh, others): (Vec<_>, Vec<_>) = old.iter().filter(|f| f.kind != FieldKind::Text).partition(|f| is_for_ssh(&before, f));
    let pages = [(!others.is_empty()).then(|| page_of(entry)), (!of_ssh.is_empty()).then(|| ssh_page_of(entry))];
    pages.into_iter().flatten().filter(|page| !page.is_empty()).collect()
}

/// Also if the entry has its own way to check the rest.
fn log_in(entry: &Entry, user: &Path) -> Option<Tested> {
    Login::of(entry).map(|login| login.check(entry, user))
}

/// Whether everything that changed from one version of an entry to the next one is refused now. What's in both says nothing.
fn is_refused(old: &Entry, new: &Entry, user: &Path) -> bool {
    let gone: Vec<_> = old.fields.iter().filter(|f| f.kind != FieldKind::Text && !f.value.is_empty() && !new.fields.contains(f)).collect();
    let web = gone.iter().any(|f| !is_for_ssh(old, f)).then(|| ask_web(old));
    let login = gone.iter().any(|f| is_for_ssh(old, f)).then(|| log_in(old, user));
    let mut answers = [web, login].into_iter().flatten().peekable();
    answers.peek().is_some() && answers.all(|tested| tested.is_some_and(|tested| tested.verdict == Verdict::Fails))
}

fn seal(key: &Key, entry: &str, fields: &[Field]) -> String {
    let plain = Zeroizing::new(serde_json::to_vec(fields).expect("plain data"));
    BASE64.encode(key.seal(&plain, &format!("old:{entry}")))
}

fn unseal(key: &Key, entry: &str, sealed: &str) -> Option<Vec<Field>> {
    serde_json::from_slice(&key.open(&BASE64.decode(sealed).ok()?, &format!("old:{entry}"))?).ok()
}

impl State {
    /// What an entry had each time its key was replaced, if that key should still be revoked. With the text it's kept as.
    pub(super) fn old_versions(&self, entry: &str) -> Vec<(String, Vec<Field>)> {
        let Some(old) = self.notes().and_then(|n| n.revoke.get(entry)) else { return vec![] };
        // Another computer may have moved the entry since, and then it's the key of the vault it was in.
        let open = |sealed: &String| self.vaults.iter().filter_map(|v| v.open.as_ref()).find_map(|open| unseal(&open.key, entry, sealed));
        old.versions.iter().filter_map(|sealed| Some((sealed.clone(), open(sealed)?))).collect()
    }

    /// Keeps them with the key of the vault the entry is in now, because the other one may go away.
    pub(super) fn keep_old(&mut self, entry: &str, versions: &[Vec<Field>]) {
        let key = self.entry(entry).and_then(|(vault, _)| vault.open.as_ref()).map(|open| &open.key);
        let Some(sealed) = key.map(|key| versions.iter().map(|fields| seal(key, entry, fields)).collect::<Vec<_>>()) else { return };
        if let Some(old) = self.notes_mut().and_then(|n| n.revoke.get_mut(entry)).filter(|_| !sealed.is_empty()) {
            old.versions = sealed;
        }
    }

    /// Where the old key of an entry has to be revoked.
    pub(super) fn pages_to_revoke(&self, entry: &Entry) -> Vec<String> {
        pages_for(entry, &self.old_fields(entry))
    }

    /// The values an entry had before, if they should still be revoked and aren't in use any more.
    pub(super) fn old_fields(&self, entry: &Entry) -> Vec<Field> {
        let is_gone = |f: &&Field| f.kind != FieldKind::Text && !f.value.is_empty() && !entry.fields.iter().any(|now| now.value == f.value);
        self.old_versions(&entry.id).iter().flat_map(|(_, fields)| fields).filter(is_gone).cloned().collect()
    }
}

impl Hub {
    /// Replaces some values, if the service accepts the new ones or the person says `anyway`.
    pub fn change_key(&self, vault: &str, id: &str, fields: &[Field], anyway: bool) -> Result<Changed> {
        {
            let state = self.lock_state();
            state.needs_confirmation()?;
        }
        let entry = self.entry(vault, id)?;
        let mut new = entry.clone();
        for field in fields.iter().filter(|f| !f.value.trim().is_empty()) {
            let mut next = Field::new(&field.name, field.value.trim(), entry.field(&field.name)?.kind);
            next.file = field.file.clone();
            new.set_field(&next);
        }
        if new.fields == entry.fields {
            bail!("Those are the values it already has.");
        }
        new.clean()?;
        let old: Vec<_> = entry.fields.iter().filter(|f| f.kind != FieldKind::Text && !f.value.is_empty() && !new.fields.contains(f)).cloned().collect();
        let pages = pages_for(&entry, &old);
        let is_new_login = old.iter().any(|f| is_for_ssh(&entry, f));
        let login = if is_new_login { log_in(&new, &self.user) } else { ask_login(&new, &self.user) };
        let tested = worst(ask_web(&new), login).unwrap_or_else(Tested::unknown);
        if tested.verdict == Verdict::Fails && !anyway {
            return Ok(Changed { tested, saved: false, revoke: false, pages });
        }
        // If the old one doesn't work any more, there's nothing to revoke.
        let revoke = !old.is_empty() && !is_refused(&entry, &new, &self.user);

        let mut state = self.lock_state();
        state.vault(vault)?.change(&self.backups(), |contents| {
            let now = contents.entries.iter().find(|e| e.id == id).ok_or_else(|| Error("The entry was deleted, so nothing was saved.".into()))?;
            if now.fields != entry.fields {
                bail!("Someone else has just changed “{}”. Try again.", entry.name);
            }
            contents.put(Entry { fields: new.fields.clone(), ..now.clone() })?;
            if let Some(saved) = contents.entries.iter_mut().find(|e| e.id == id).filter(|_| tested.verdict != Verdict::Unsure) {
                saved.tested = Some(tested.clone());
            }
            Ok(())
        })?;
        // One that's in use again, or that's already on the list, doesn't have to be revoked twice.
        let is_known = |fields: &Vec<Field>| *fields == entry.fields || *fields == new.fields;
        let known: Vec<_> = state.old_versions(id).into_iter().filter(|(_, fields)| is_known(fields)).map(|(sealed, _)| sealed).collect();
        let sealed = state.vault(vault)?.open.as_ref().map(|open| seal(&open.key, id, &entry.fields));
        if let (Some(notes), Some(sealed)) = (state.notes_mut().filter(|_| revoke), sealed) {
            let old = notes.revoke.entry(id.into()).or_default();
            (old.since, old.checked) = (now(), now());
            old.versions.retain(|sealed| !known.contains(sealed));
            old.versions.push(sealed);
        }
        state.record(APP, vault, &entry.name, "Changed the key", "Saved");
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(Changed { tested, saved: true, revoke, pages })
    }

    /// Looks for the old key in projects and in what the terminal remembers. It takes a few seconds.
    pub fn users_of_old(&self, id: &str) -> Result<Users> {
        let secrets: Vec<_> = {
            let mut state = self.lock_state();
            state.keyring()?;
            let Some((vault, entry)) = state.entry(id) else { bail!("That entry isn't here any more.") };
            state.old_fields(entry).iter().filter_map(|f| Secret::of(&vault.file.id, id, f, true)).collect()
        };
        let ours = self.ours();
        let search = Search { paths: &[], home: &self.user, since: 0, conversations: false, gently: false, ours: &ours };
        let found = Finder::new(secrets).map(|finder| search.run(&finder, &Progress::default()).leaks).unwrap_or_default();
        let texts: Vec<_> = scan::env_files(&self.user).into_iter().filter_map(|p| Some((fs::read_to_string(&p).ok()?, p))).collect();

        let mut state = self.lock_state();
        let points_here = |(name, value): &(String, String)| state.follow(name, value).is_some_and(|(entry, _)| entry.id == id);
        let linked = texts.iter().filter(|(text, _)| dotenv::parse(text).iter().any(points_here)).map(|(_, p)| scan::short(p, &self.user)).collect();
        let places = found.iter().filter_map(|leak| state.exposed(leak, &self.user)).collect();
        state.add_leaks(found);
        drop(state);
        self.announce();
        Ok(Users { places, linked })
    }

    /// Once a day, asks if the old keys still work. When the service refuses one, there's nothing left to do. Call this
    /// now and then.
    pub fn revoke_due(&self) {
        let due: Vec<_> = {
            let mut state = self.lock_state();
            let is_due = |old: &Old| old.checked + DAY < now();
            let ids: Vec<_> = state.notes().map(|n| n.revoke.iter().filter(|(_, old)| is_due(old)).map(|(id, _)| id.clone()).collect()).unwrap_or_default();
            for id in &ids {
                if let Some(old) = state.notes_mut().and_then(|n| n.revoke.get_mut(id)) {
                    old.checked = now();
                }
            }
            ids.iter().filter_map(|id| Some((state.entry(id)?.0.file.id.clone(), state.entry(id)?.1.clone()))).collect()
        };
        for (vault, entry) in due {
            let versions = self.lock_state().old_versions(&entry.id);
            for (sealed, fields) in versions {
                if is_refused(&Entry { fields, ..entry.clone() }, &entry, &self.user) {
                    self.forget_old(&vault, &entry, &sealed);
                }
            }
        }
    }

    fn forget_old(&self, vault: &str, entry: &Entry, sealed: &str) {
        let mut state = self.lock_state();
        let Some(notes) = state.notes_mut() else { return };
        if let Some(old) = notes.revoke.get_mut(&entry.id) {
            old.versions.retain(|one| one != sealed);
            if old.versions.is_empty() {
                notes.revoke.remove(&entry.id);
                state.record(APP, vault, &entry.name, "Checked that the old key is revoked", "Revoked");
            }
        }
        let _ = self.save_keyring(&mut state);
        drop(state);
        self.announce();
    }
}
