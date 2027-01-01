//! One vault and the files it lives in.
//!
//! A vault is a single encrypted file, so any folder that syncs can carry it between devices. When a
//! copy changes on disk, or a sync service leaves a second “conflicted copy”, the changes are merged.
//! The same vault may also sit in several folders; then every copy is kept up to date.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::SystemTime,
};

use crate::{
    Result, bail,
    crypto::{Key, LockedFile, TOO_NEW},
    model::Contents,
};

pub const FORMAT: &str = "agent-key-vault";
const EXTENSION: &str = "akv";
const BACKUPS_KEPT: usize = 10;

/// When the password and each rescue sheet were last changed.
type Changes = (u64, Vec<(String, u64)>);
type Stamp = (Option<SystemTime>, u64);

pub struct Open {
    pub key: Key,
    pub contents: Contents,
}

pub struct Vault {
    pub file: LockedFile,
    pub paths: Vec<PathBuf>,
    pub open: Option<Open>,
    pub problem: Option<String>,
    /// What each file looked like when it was last read or written.
    stamps: HashMap<PathBuf, Stamp>,
    /// One of the files is from a newer version of the app.
    is_too_new: bool,
    /// It has just been unlocked.
    is_fresh: bool,
}

impl Vault {
    pub fn create(contents: Contents, password: &str, folder: &Path) -> Result<Self> {
        let (file, key) = LockedFile::create(FORMAT, password)?;
        fs::create_dir_all(folder)?;
        let path = free_path(folder, &contents.name);
        let mut vault =
            Vault { file, paths: vec![path], open: Some(Open { key, contents }), problem: None, stamps: HashMap::new(), is_too_new: false, is_fresh: false };
        vault.write(&vault.paths.clone())?;
        Ok(vault)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let stamp = stamp(path);
        let file = LockedFile::parse(&fs::read(path)?, FORMAT)?;
        let stamps = HashMap::from([(path.into(), stamp.unwrap_or_default())]);
        Ok(Vault { file, paths: vec![path.into()], open: None, problem: None, stamps, is_too_new: false, is_fresh: false })
    }

    pub fn unlock(&mut self, key: Key) -> Result<()> {
        let contents = self.file.read(&key)?;
        self.open = Some(Open { key, contents });
        self.stamps.clear(); // Read every copy again, now that they can be merged.
        self.is_fresh = true;
        Ok(())
    }

    pub fn name(&self) -> &str {
        self.open.as_ref().map_or(&self.file.name, |o| &o.contents.name)
    }

    /// Takes in what changed on disk and writes back whatever the files are missing. True if anything changed.
    pub fn sync(&mut self, backups: &Path) -> bool {
        let before = (self.open.as_ref().map(|o| o.contents.clone()), self.file.clone(), self.problem.clone());
        self.problem = None;
        self.is_too_new = false;
        // What this computer saved last, if it has just been unlocked.
        let mut last = None;
        if std::mem::take(&mut self.is_fresh)
            && let Some(open) = &mut self.open
        {
            let backup = last_backup(backups, &self.file, &open.key);
            let is_older = self.file.is_from_older_app();
            if let Some(saved) = &backup.contents {
                if backup.is_put_back {
                    // What they wanted back stays, whatever other computers remember.
                    for entry in open.contents.entries.iter_mut().filter(|e| saved.deleted.contains_key(&e.id)) {
                        entry.changed = crate::now();
                    }
                } else {
                    // Older apps don't look at what they can't read before they write over it.
                    let has_lost = is_older || self.file.mended > backup.mended;
                    if has_lost {
                        open.contents.give_back(saved, is_older);
                    }
                    if has_lost || self.file.is_behind() {
                        open.contents.merge(saved.clone());
                    }
                }
            }
            last = Some(backup);
        }
        let mut foreign = Vec::new();
        let mut on_disk: HashMap<PathBuf, (Contents, Changes)> = HashMap::new();
        for path in self.paths.clone() {
            let now = match stamp(&path) {
                Some(stamp) => stamp,
                None => {
                    self.stamps.remove(&path);
                    self.problem = Some(if is_downloading(&path) {
                        "Downloading…".into()
                    } else {
                        "The file isn't there. It may be on a disk or a cloud drive that's off.".into()
                    });
                    continue;
                }
            };
            if self.stamps.get(&path) == Some(&now) {
                continue;
            }
            let file = match fs::read(&path).map_err(Into::into).and_then(|bytes| LockedFile::parse(&bytes, FORMAT)) {
                Ok(file) if file.id == self.file.id => file,
                Ok(_) => {
                    foreign.push(path);
                    continue;
                }
                Err(error) => {
                    // It may be half-synced. Leave it alone and look again later.
                    self.stamps.remove(&path);
                    self.is_too_new |= error.0 == TOO_NEW;
                    self.problem = Some(error.to_string());
                    continue;
                }
            };
            match &mut self.open {
                Some(open) => match file.read::<Contents>(&open.key) {
                    Ok(contents) => {
                        self.file.adopt_password(&file);
                        let mut whole = contents.clone();
                        let is_older = file.is_from_older_app();
                        let mended = if is_older { crate::now() } else { file.mended };
                        // The computer that mended it may not have known what was missing.
                        if is_older || mended > self.file.mended {
                            whole.give_back(&open.contents, is_older);
                            self.file.mended = mended.max(self.file.mended);
                        }
                        open.contents.merge(whole);
                        on_disk.insert(path.clone(), (contents, changes(&file)));
                    }
                    Err(error) => {
                        self.problem = Some(error.to_string());
                        continue;
                    }
                },
                None => {
                    let older = self.file.clone();
                    self.file = file;
                    self.file.adopt_password(&older);
                }
            }
            self.stamps.insert(path, now);
        }
        self.paths.retain(|p| !foreign.contains(p));

        if let Some(open) = &self.open {
            let mut stale = Vec::new();
            for path in &self.paths {
                if !self.stamps.contains_key(path) {
                    continue; // Unreadable or missing just now: don't overwrite it.
                }
                let is_current = match on_disk.get(path) {
                    Some((contents, opened_by)) => *contents == open.contents && *opened_by == changes(&self.file),
                    None => before.0.as_ref() == Some(&open.contents) && changes(&before.1) == changes(&self.file),
                };
                if !is_current {
                    stale.push(path.clone());
                }
            }
            if !stale.is_empty()
                && let Err(error) = self.write(&stale)
            {
                self.problem = Some(format!("Couldn't save: {error}"));
            }
            if self.problem.is_none() {
                self.collect_conflicts(backups);
            }
        }
        // What came from other computers too, or it couldn't come back from here.
        if let Some(open) = &self.open {
            let saved = last.as_ref().map_or((before.1.mended, before.0.as_ref()), |last| (last.mended, last.contents.as_ref()));
            if saved != (self.file.mended, Some(&open.contents)) {
                self.back_up(open, backups);
            }
        }
        before != (self.open.as_ref().map(|o| o.contents.clone()), self.file.clone(), self.problem.clone())
    }

    /// Everything in a second copy in the same folder has been merged, so it can go to the backups.
    fn collect_conflicts(&mut self, backups: &Path) {
        self.paths.sort_by_key(|p| (p.as_os_str().len(), p.clone()));
        let mut folders = Vec::new();
        self.paths.retain(|path| {
            let folder = path.parent().map(Path::to_path_buf);
            if !folders.contains(&folder) {
                folders.push(folder);
                return true;
            }
            let target = backups.join(format!("merged-{}-{}.{EXTENSION}", self.file.id, crate::now()));
            let moved = fs::create_dir_all(backups).and_then(|_| fs::copy(path, target)).and_then(|_| fs::remove_file(path));
            moved.is_err()
        });
    }

    /// Starts from what other devices saved. What this version can't read can't be written either, or it would be lost.
    fn catch_up(&mut self, backups: &Path) -> Result<()> {
        self.sync(backups);
        if self.is_too_new {
            bail!("{TOO_NEW}");
        }
        Ok(())
    }

    /// Applies a change and saves it everywhere. Nothing changes in memory unless at least one file was written.
    pub fn change<T>(&mut self, backups: &Path, edit: impl FnOnce(&mut Contents) -> Result<T>) -> Result<T> {
        self.catch_up(backups)?;
        let Some(open) = &self.open else { bail!("“{}” is locked.", self.file.name) };
        let before = open.contents.clone();
        let mut contents = before.clone();
        let result = edit(&mut contents)?;
        if contents == before {
            return Ok(result);
        }
        self.open.as_mut().expect("checked above").contents = contents;
        if let Err(error) = self.write(&self.paths.clone()) {
            self.open.as_mut().expect("checked above").contents = before;
            bail!("Couldn't save: {error}");
        }
        self.back_up(self.open.as_ref().expect("checked above"), backups);
        Ok(result)
    }

    pub fn set_password(&mut self, password: &str, backups: &Path) -> Result<()> {
        self.catch_up(backups)?;
        let Some(open) = &self.open else { bail!("Unlock the vault first.") };
        let old = self.file.clone();
        self.file.set_password(password, &open.key)?;
        self.write(&self.paths.clone()).inspect_err(|_| self.file = old)
    }

    /// Lets the code of a rescue sheet open it, or stops it.
    pub fn set_rescue(&mut self, sheet: &str, code: Option<&str>, backups: &Path) -> Result<()> {
        self.catch_up(backups)?;
        let Some(open) = &self.open else { bail!("Unlock the vault first.") };
        let old = self.file.clone();
        self.file.set_rescue(sheet, code, &open.key)?;
        self.write(&self.paths.clone()).inspect_err(|_| self.file = old)
    }

    /// Starts keeping the vault in `folder` and stops keeping it anywhere else.
    pub fn move_to(&mut self, folder: &Path, backups: &Path) -> Result<()> {
        self.catch_up(backups)?;
        if self.open.is_none() {
            bail!("Unlock the vault first.");
        }
        fs::create_dir_all(folder)?;
        if self.paths.iter().any(|p| p.parent() == Some(folder)) {
            bail!("It's already in that folder.");
        }
        let path = free_path(folder, self.name());
        self.write(std::slice::from_ref(&path))?;
        for old in std::mem::replace(&mut self.paths, vec![path]) {
            let _ = fs::remove_file(old);
        }
        Ok(())
    }

    /// Takes the files away but keeps one last copy in the backups.
    pub fn delete(&self, backups: &Path) -> Result<PathBuf> {
        let Some(first) = self.paths.first() else { bail!("The file isn't there.") };
        fs::create_dir_all(backups)?;
        let target = free_path(backups, &format!("{} (deleted)", self.name()));
        fs::copy(first, &target)?;
        for path in &self.paths {
            fs::remove_file(path)?;
        }
        Ok(target)
    }

    fn write(&mut self, paths: &[PathBuf]) -> Result<()> {
        let Some(open) = &self.open else { bail!("Unlock the vault first.") };
        self.file.name = open.contents.name.clone();
        self.file.icon = open.contents.icon.clone();
        self.file.write(&open.key, &open.contents, open.contents.version());
        let bytes = self.file.to_bytes();
        let mut failure = None;
        let mut written = 0;
        for path in paths {
            match write_private(path, &bytes) {
                Ok(()) => {
                    written += 1;
                    self.stamps.insert(path.clone(), stamp(path).unwrap_or_default());
                }
                Err(error) => {
                    self.stamps.remove(path); // Try again at the next sync.
                    failure = Some(error);
                }
            }
        }
        match failure {
            Some(error) if written == 0 => bail!("{error}"),
            Some(error) => self.problem = Some(format!("One copy couldn't be saved: {error}")),
            None => {}
        }
        Ok(())
    }

    /// One copy for each of the last days the vault changed, in case a sync service loses the file.
    fn back_up(&self, open: &Open, backups: &Path) {
        let folder = backups.join(&self.file.id);
        let mut file = self.file.clone();
        file.write(&open.key, &open.contents, open.contents.version());
        let today = time::OffsetDateTime::now_utc().date();
        let path = folder.join(format!("{today}.{EXTENSION}"));
        // The person or a sync service may have brought an old file back. Then the other one stays too.
        let saved = read_backup(&path).and_then(|saved| saved.read::<Contents>(&open.key).ok());
        if saved.is_some_and(|saved| !open.contents.follows(&saved)) {
            let _ = fs::rename(&path, folder.join(format!("{today}-{}.{EXTENSION}", crate::now())));
        }
        let _ = fs::create_dir_all(&folder).map(|_| write_private(&path, &file.to_bytes()));
        let mut kept: Vec<_> = fs::read_dir(&folder).into_iter().flatten().flatten().map(|e| e.path()).collect();
        kept.sort();
        // The ones that stayed next to another don't take the place of a day.
        let is_day = |path: &PathBuf| path.file_stem().is_some_and(|name| name.len() <= today.to_string().len());
        let (days, others): (Vec<_>, Vec<_>) = kept.into_iter().partition(is_day);
        for old in [days, others].iter().flat_map(|kept| kept.iter().rev().skip(BACKUPS_KEPT)) {
            let _ = fs::remove_file(old);
        }
    }
}

/// What this computer saved last.
struct Backup {
    contents: Option<Contents>,
    mended: u64,
    /// The file is one of the backups, so the person put it back.
    is_put_back: bool,
}

fn last_backup(backups: &Path, file: &LockedFile, key: &Key) -> Backup {
    let mut days: Vec<_> = fs::read_dir(backups.join(&file.id)).into_iter().flatten().flatten().map(|e| e.path()).collect();
    days.sort();
    let copies: Vec<_> = days.iter().rev().filter_map(|path| read_backup(path)).collect();
    let last = copies.iter().find(|copy| copy.id == file.id && !copy.is_from_older_app());
    Backup {
        contents: last.and_then(|last| last.read(key).ok()),
        mended: last.map_or(0, |last| last.mended),
        is_put_back: copies.iter().any(|copy| copy.is_copy_of(file)),
    }
}

fn read_backup(path: &Path) -> Option<LockedFile> {
    LockedFile::parse(&fs::read(path).ok()?, FORMAT).ok()
}

fn changes(file: &LockedFile) -> Changes {
    (file.password_changed, file.rescues())
}

/// Every vault file in these folders.
pub fn find_files(folders: &[PathBuf]) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = folders
        .iter()
        .flat_map(|folder| fs::read_dir(folder).into_iter().flatten().flatten())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|e| e.eq_ignore_ascii_case(EXTENSION)))
        .filter(|path| !path.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')))
        .collect();
    found.sort_by_key(|p| (p.as_os_str().len(), p.clone()));
    found.dedup();
    found
}

fn free_path(folder: &Path, name: &str) -> PathBuf {
    let name: String = name.chars().map(|c| if c.is_control() || r#"/\:*?"<>|"#.contains(c) { '-' } else { c }).collect();
    let name = name.trim_matches(['.', ' ']);
    let name = if name.is_empty() { "Vault" } else { name };
    (1..)
        .map(|n| folder.join(if n == 1 { format!("{name}.{EXTENSION}") } else { format!("{name} {n}.{EXTENSION}") }))
        .find(|path| !path.exists())
        .expect("some name is free")
}

/// Nil if the file is missing, or is only in the cloud so far.
fn stamp(path: &Path) -> Option<Stamp> {
    let info = fs::metadata(path).ok()?;
    if is_downloading(path) {
        return None;
    }
    Some((info.modified().ok(), info.len()))
}

/// Reading a file that iCloud has evicted waits for the download, so fetch it in the background instead.
#[cfg(target_os = "macos")]
fn is_downloading(path: &Path) -> bool {
    use std::{collections::HashSet, os::macos::fs::MetadataExt, sync::Mutex};
    const SF_DATALESS: u32 = 0x4000_0000;
    static FETCHING: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
    if !fs::metadata(path).is_ok_and(|info| info.st_flags() & SF_DATALESS != 0) {
        return false;
    }
    let path = path.to_path_buf();
    if FETCHING.lock().unwrap().get_or_insert_default().insert(path.clone()) {
        std::thread::spawn(move || {
            let _ = fs::read(&path);
            FETCHING.lock().unwrap().get_or_insert_default().remove(&path);
        });
    }
    true
}

#[cfg(not(target_os = "macos"))]
fn is_downloading(_: &Path) -> bool {
    false
}

/// Replaces a file in one step, so a crash or a sync service never sees half of it.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    replace(path, bytes, None)
}

/// The same for a file that isn't ours: whoever could read it still can, and a link still points at it.
pub fn rewrite(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let path = fs::canonicalize(path)?;
    let permissions = fs::metadata(&path)?.permissions();
    if permissions.readonly() {
        return Err(std::io::Error::other("the file can only be read"));
    }
    replace(&path, bytes, Some(permissions))
}

fn replace(path: &Path, bytes: &[u8], permissions: Option<fs::Permissions>) -> std::io::Result<()> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = path.with_file_name(format!(".{name}.{}.tmp", &crate::new_id()[..8]));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = options.open(&temporary).and_then(|mut file| {
        file.write_all(bytes)?;
        if let Some(permissions) = permissions {
            file.set_permissions(permissions)?;
        }
        file.sync_all()?;
        fs::rename(&temporary, path)
    });
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Capability, Decision, Entry, FieldKind};

    const PASSWORD: &str = "a long password";

    fn add(vault: &mut Vault, backups: &Path, name: &str) {
        let mut entry = Entry::new(name);
        entry.set("KEY", name, FieldKind::Secret, 0);
        vault.change(backups, |c| c.put(entry)).unwrap();
    }

    fn names(vault: &Vault) -> Vec<&str> {
        vault.open.as_ref().unwrap().contents.entries.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn two_devices_share_a_folder() {
        let folder = tempfile::tempdir().unwrap();
        let backups = folder.path().join("backups");
        let mut one = Vault::create(Contents::new("Work: main"), PASSWORD, folder.path()).unwrap();
        let path = one.paths[0].clone();
        assert_eq!(path.file_name().unwrap(), "Work- main.akv");
        let mut two = Vault::load(&path).unwrap();
        assert_eq!(two.name(), "Work: main");
        two.unlock(two.file.unlock(PASSWORD).unwrap()).unwrap();

        add(&mut one, &backups, "From one");
        add(&mut two, &backups, "From two");
        assert!(one.sync(&backups));
        assert_eq!(names(&one), ["From one", "From two"]);
        assert_eq!(names(&two), names(&one));
        assert!(!one.sync(&backups) && !two.sync(&backups), "they settle");

        one.set_password("another long one", &backups).unwrap();
        two.sync(&backups);
        add(&mut two, &backups, "Later");
        let fresh = Vault::load(&path).unwrap();
        assert!(fresh.file.unlock("another long one").is_ok() && fresh.file.unlock(PASSWORD).is_err());

        // A copy from before the rescue sheet, such as one written by an older version, gets it back.
        let old = fs::read(&path).unwrap();
        let code = crate::crypto::new_code();
        one.set_rescue("mac", Some(&code), &backups).unwrap();
        fs::write(&path, old).unwrap();
        one.sync(&backups);
        assert!(Vault::load(&path).unwrap().file.unlock_with_code(&code).is_ok());
    }

    #[test]
    fn conflicted_copies_are_merged_and_other_folders_kept_in_step() {
        let folder = tempfile::tempdir().unwrap();
        let (a, b, backups) = (folder.path().join("a"), folder.path().join("b"), folder.path().join("backups"));
        fs::create_dir_all(&b).unwrap();
        let mut one = Vault::create(Contents::new("V"), PASSWORD, &a).unwrap();
        let conflict = a.join("V (conflicted copy).akv");
        fs::copy(&one.paths[0], &conflict).unwrap();
        let mut two = Vault::load(&conflict).unwrap();
        two.unlock(two.file.unlock(PASSWORD).unwrap()).unwrap();
        add(&mut one, &backups, "One");
        add(&mut two, &backups, "Two");
        fs::copy(&one.paths[0], b.join("V.akv")).unwrap();

        one.paths = find_files(&[a.clone(), b.clone()]);
        one.sync(&backups);
        assert_eq!(names(&one), ["One", "Two"]);
        assert!(!conflict.exists());
        assert_eq!(find_files(&[a.clone(), b.clone()]).len(), 2);
        let mut copy = Vault::load(&b.join("V.akv")).unwrap();
        copy.unlock(copy.file.unlock(PASSWORD).unwrap()).unwrap();
        assert_eq!(names(&copy), ["One", "Two"]);
        assert_eq!(fs::read_dir(&backups).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("merged-")).count(), 1);
    }

    #[test]
    fn an_older_app_doesnt_make_anything_go_away() {
        let folder = tempfile::tempdir().unwrap();
        let (backups, none) = (folder.path().join("backups"), folder.path().join("none"));
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &backups, "One");
        // The older app has it open since before these.
        let mut older = Vault::load(&path).unwrap();
        older.unlock(older.file.unlock(PASSWORD).unwrap()).unwrap();
        let mut one = vault.open.as_ref().unwrap().contents.entries[0].clone();
        one.per_day = 3;
        one.access.insert(Capability::Delete, Decision::Never);
        vault.change(&backups, |c| c.put(one)).unwrap();
        add(&mut vault, &backups, "Two");
        let save_as_older = |older: &mut Vault| {
            older.write(std::slice::from_ref(&path)).unwrap();
            let mut file: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(file["version"], 1);
            file.as_object_mut().unwrap().remove("knows");
            fs::write(&path, file.to_string()).unwrap();
        };
        let is_whole = |vault: &Vault| {
            let entries = &vault.open.as_ref().unwrap().contents.entries;
            (names(vault), entries[0].per_day, entries[0].access.get(&Capability::Delete)) == (vec!["One", "Two"], 3, Some(&Decision::Never))
        };

        // Nobody was looking.
        save_as_older(&mut older);
        let open = |backups: &Path| {
            let mut vault = Vault::load(&path).unwrap();
            vault.unlock(vault.file.unlock(PASSWORD).unwrap()).unwrap();
            vault.sync(backups);
            vault
        };
        assert!(!is_whole(&open(&none)), "only the copy has them");
        save_as_older(&mut older);
        let mut vault = open(&backups);
        assert!(is_whole(&vault) && is_whole(&open(&none)), "and they're in the file again");

        // It also changes the entry.
        let entry = &mut older.open.as_mut().unwrap().contents.entries[0];
        (entry.description, entry.changed) = ("By hand".into(), crate::now() + 1000);
        save_as_older(&mut older);
        vault.sync(&backups);
        assert!(is_whole(&vault) && is_whole(&open(&none)));
        assert_eq!(vault.open.as_ref().unwrap().contents.entries[0].description, "By hand");
        assert!(!vault.sync(&backups), "it settles");

        // Another computer is the first to see what the older app did, and it doesn't know what's missing.
        save_as_older(&mut older);
        fs::remove_dir_all(&none).unwrap();
        add(&mut open(&none), &none, "Three");
        fs::remove_dir_all(&none).unwrap();
        let contents = |vault: &Vault| vault.open.as_ref().unwrap().contents.clone();
        assert_eq!(contents(&open(&none)).entries[0].per_day, 0);
        let vault = open(&backups);
        assert_eq!((names(&vault), contents(&vault).entries[0].per_day), (vec!["One", "Three", "Two"], 3));
    }

    #[test]
    fn what_was_decided_later_stays() {
        let mut known = Contents::new("V");
        let rule = |path: &str, decision| crate::model::Exception { methods: vec![], path: path.into(), decision };
        let mut entry = Entry::new("One");
        entry.exceptions = vec![rule("/old", Decision::Always), rule("/older", Decision::Never)];
        entry.access = [(Capability::Delete, Decision::Always), (Capability::Push, Decision::Never)].into();
        (entry.per_day, entry.ssh, entry.changed) = (9, true, 10);
        known.entries = vec![entry.clone()];
        let after = |edit: &dyn Fn(&mut Entry)| {
            let mut now = known.clone();
            let entry = &mut now.entries[0];
            (entry.per_day, entry.ssh, entry.changed) = (0, false, 20);
            entry.exceptions.clear();
            entry.access.clear();
            edit(entry);
            now.give_back(&known, now.entries[0].changed < 30);
            now.entries.remove(0)
        };
        // The older app saved it.
        let whole = after(&|_| {});
        let never = (vec![rule("/older", Decision::Never)], [(Capability::Push, Decision::Never)].into());
        assert_eq!((whole.changed, whole.per_day, whole.ssh), (21, 9, true));
        // Whatever lets agents do more doesn't come back on its own.
        assert_eq!((whole.exceptions, whole.access), never);
        // The person did, once the app was up to date.
        let own = after(&|e| (e.exceptions, e.per_day, e.changed) = (vec![rule("/new", Decision::Never)], 5, 40));
        assert_eq!((own.exceptions, own.per_day, own.ssh), (vec![rule("/older", Decision::Never), rule("/new", Decision::Never)], 5, false));
        let own = after(&|e| e.exceptions = vec![rule("/older", Decision::Always)]);
        assert_eq!(own.exceptions, [rule("/older", Decision::Always)]);
        let empty = after(&|e| e.changed = 40);
        assert_eq!((empty.exceptions, empty.access), never);
        // The older app also took an agent away, or stopped it.
        known.entries[0].agents = [("Codex".into(), [(Capability::Delete, Decision::Always)].into())].into();
        let mut now = known.clone();
        now.entries[0].agents.clear();
        (now.entries[0].access, now.entries[0].changed) = ([(Capability::Send, Decision::Never)].into(), 20);
        now.give_back(&known, true);
        assert!(now.entries[0].agents.is_empty());
        assert_eq!(now.entries[0].access, [(Capability::Send, Decision::Never), (Capability::Push, Decision::Never)].into());
    }

    #[test]
    fn computers_can_be_updated_on_different_days() {
        let folder = tempfile::tempdir().unwrap();
        let (one, two) = (folder.path().join("one"), folder.path().join("two"));
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &one, "One");
        drop(vault);
        let open = |backups: &Path| {
            let mut vault = Vault::load(&path).unwrap();
            vault.unlock(vault.file.unlock(PASSWORD).unwrap()).unwrap();
            vault.sync(backups);
            vault
        };
        // The second one saves something, still with the older app.
        let mut file: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        file.as_object_mut().unwrap().remove("knows");
        fs::write(&path, file.to_string()).unwrap();
        // Then it's updated, and the person sets a limit there.
        let mut second = open(&two);
        let mut entry = second.open.as_ref().unwrap().contents.entries[0].clone();
        (entry.per_day, entry.ssh) = (5, true);
        second.change(&two, |c| c.put(entry)).unwrap();
        for backups in [&one, &two] {
            let entry = &open(backups).open.unwrap().contents.entries[0];
            assert_eq!((entry.per_day, entry.ssh), (5, true));
        }
    }

    #[test]
    fn what_other_computers_decided_isnt_forgotten() {
        let folder = tempfile::tempdir().unwrap();
        let (one, three) = (folder.path().join("one"), folder.path().join("three"));
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &one, "One");
        let old = fs::read_to_string(&path).unwrap();
        let open = |backups: &Path| {
            let mut vault = Vault::load(&path).unwrap();
            vault.unlock(vault.file.unlock(PASSWORD).unwrap()).unwrap();
            vault.sync(backups);
            vault
        };
        let entry = |vault: &Vault| vault.open.as_ref().unwrap().contents.entries[0].clone();
        let set = |vault: &mut Vault, backups: &Path, edit: &dyn Fn(&mut Entry)| {
            let mut entry = entry(vault);
            edit(&mut entry);
            vault.change(backups, |c| c.put(entry)).unwrap();
        };
        set(&mut vault, &one, &|e| e.access = [(Capability::Delete, Decision::Always)].into());
        drop(vault);
        set(&mut open(&three), &three, &|e| e.access = [(Capability::Delete, Decision::Never)].into());
        assert_eq!(entry(&open(&one)).access[&Capability::Delete], Decision::Never);
        // The older app still has what there was at the start, and writes it again.
        let mut file: serde_json::Value = serde_json::from_str(&old).unwrap();
        file.as_object_mut().unwrap().remove("knows");
        fs::write(&path, file.to_string()).unwrap();
        assert_eq!(entry(&open(&one)).access[&Capability::Delete], Decision::Never);

        // A limit that came back can be taken away.
        set(&mut open(&one), &one, &|e| e.per_day = 5);
        fs::write(&path, file.to_string()).unwrap();
        assert_eq!(entry(&open(&three)).per_day, 0);
        assert_eq!(entry(&open(&one)).per_day, 5);
        set(&mut open(&three), &three, &|e| e.per_day = 0);
        for backups in [&one, &three, &one] {
            assert_eq!(entry(&open(backups)).per_day, 0);
        }
    }

    #[test]
    fn a_computer_that_stays_unlocked_keeps_its_limits() {
        let folder = tempfile::tempdir().unwrap();
        let (one, three) = (folder.path().join("one"), folder.path().join("three"));
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &one, "One");
        let open = || {
            let mut vault = Vault::load(&path).unwrap();
            vault.unlock(vault.file.unlock(PASSWORD).unwrap()).unwrap();
            vault
        };
        let mut older = open();
        let mut entry = vault.open.as_ref().unwrap().contents.entries[0].clone();
        (entry.per_day, entry.ssh) = (5, true);
        entry.access = [(Capability::Delete, Decision::Never)].into();
        vault.change(&one, |c| c.put(entry)).unwrap();
        // The older app changes the same entry, and a third computer mends the file without knowing what was there.
        let entry = &mut older.open.as_mut().unwrap().contents.entries[0];
        (entry.description, entry.changed) = ("By hand".into(), crate::now() + 1000);
        older.write(std::slice::from_ref(&path)).unwrap();
        let mut file: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        file.as_object_mut().unwrap().remove("knows");
        fs::write(&path, file.to_string()).unwrap();
        add(&mut open(), &three, "Three");

        vault.sync(&one);
        let mut again = open();
        again.sync(&one);
        for vault in [&vault, &again] {
            let entry = &vault.open.as_ref().unwrap().contents.entries[0];
            assert_eq!((&entry.description[..], entry.per_day, entry.access.get(&Capability::Delete)), ("By hand", 5, Some(&Decision::Never)));
            assert!(!entry.ssh, "the person could have turned it off there");
        }
        assert_eq!(names(&vault), ["One", "Three"]);
    }

    #[test]
    fn what_needs_care_isnt_forgotten() {
        let folder = tempfile::tempdir().unwrap();
        let (one, three) = (folder.path().join("one"), folder.path().join("three"));
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &one, "One");
        let id = vault.open.as_ref().unwrap().contents.entries[0].id.clone();
        let read = || serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap();
        let open = |backups: &Path| {
            let mut vault = Vault::load(&path).unwrap();
            vault.unlock(vault.file.unlock(PASSWORD).unwrap()).unwrap();
            vault.sync(backups);
            vault
        };
        let entry = |vault: &Vault| vault.open.as_ref().unwrap().contents.entries[0].clone();
        // The app before this one has it open since before.
        let mut older = open(&three);
        let mut later = 0;
        let mut save_as_older = |name: &str| {
            let entry = &mut older.open.as_mut().unwrap().contents.entries[0];
            later += 1000;
            (entry.description, entry.changed) = (name.into(), crate::now() + later);
            older.write(std::slice::from_ref(&path)).unwrap();
            let mut file = read();
            file["knows"] = 2.into();
            fs::write(&path, file.to_string()).unwrap();
        };
        let set = |vault: &mut Vault, is_careful| {
            let edit = |entry: &mut Entry| (entry.careful, entry.per_day) = (Some(is_careful), 5);
            vault.change(&one, |c| c.edit(&id, edit)).unwrap();
        };
        assert_eq!(read()["version"], 1);
        set(&mut vault, true);
        assert_eq!(read()["version"], 3, "that app can't open it, so it doesn't lose anything");

        // Unless a sync service puts what it saved in the place of this one.
        save_as_older("While it's open");
        vault.sync(&one);
        assert_eq!((entry(&vault).description.as_str(), entry(&vault).careful), ("While it's open", Some(true)));
        assert_eq!(entry(&vault).per_day, 0, "it knew about limits, so someone took this one away");
        drop(vault);
        save_as_older("While it's locked");
        let mut vault = open(&one);
        assert_eq!((entry(&vault).description.as_str(), entry(&vault).careful), ("While it's locked", Some(true)));
        assert_eq!(entry(&open(&three)).careful, Some(true), "and it's in the file again");

        // The person changes their mind.
        set(&mut vault, false);
        save_as_older("Later");
        vault.sync(&one);
        assert_eq!((entry(&vault).description.as_str(), entry(&vault).careful), ("Later", Some(false)));
    }

    #[test]
    fn a_newer_copy_stays_when_another_one_changes() {
        let folder = tempfile::tempdir().unwrap();
        let (a, b, backups) = (folder.path().join("a"), folder.path().join("b"), folder.path().join("backups"));
        let mut one = Vault::create(Contents::new("V"), PASSWORD, &a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let copy = b.join("V.akv");
        fs::copy(&one.paths[0], &copy).unwrap();
        one.paths.push(copy.clone());
        add(&mut one, &backups, "One");
        let mut two = Vault::load(&one.paths[0]).unwrap();
        two.unlock(two.file.unlock(PASSWORD).unwrap()).unwrap();

        // A newer app saves one of them, and an app like this one the other.
        let mut file: serde_json::Value = serde_json::from_slice(&fs::read(&copy).unwrap()).unwrap();
        file["version"] = 99.into();
        fs::write(&copy, file.to_string()).unwrap();
        add(&mut two, &backups, "Two");
        one.sync(&backups);
        assert_eq!(names(&one), ["One", "Two"]);
        assert!(fs::read_to_string(&copy).unwrap().contains("99"), "what it can't read, it doesn't write over");
    }

    #[test]
    fn backups_are_from_different_days() {
        let folder = tempfile::tempdir().unwrap();
        let backups = folder.path().join("backups");
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        add(&mut vault, &backups, "One");
        let days = backups.join(&vault.file.id);
        let today = fs::read_dir(&days).unwrap().flatten().next().unwrap().path();
        for day in 1..=BACKUPS_KEPT + 2 {
            fs::copy(&today, days.join(format!("2020-01-{day:02}.akv"))).unwrap();
            fs::copy(&today, days.join(format!("2020-01-{day:02}-1577836800000.akv"))).unwrap();
        }
        // A token that's renewed every hour, and everything else someone can do in a day.
        let id = vault.open.as_ref().unwrap().contents.entries[0].id.clone();
        for hour in 0..24 {
            let edit = |c: &mut Contents| {
                let mut entry = c.entries.iter().find(|e| e.id == id).unwrap().clone();
                entry.set("TOKEN", &format!("token {hour}"), FieldKind::Secret, 0);
                if hour % 2 == 0 { c.refresh(&id, &entry.fields).map(|_| ()) } else { c.put(entry) }
            };
            vault.change(&backups, edit).unwrap();
        }
        add(&mut vault, &backups, "Two");
        let two = vault.open.as_ref().unwrap().contents.entries[1].id.clone();
        let remove = |c: &mut Contents| {
            c.delete(&two);
            c.rename("Other");
            c.touch_info();
            Ok(())
        };
        vault.change(&backups, remove).unwrap();
        let mut names: Vec<_> = fs::read_dir(&days).unwrap().flatten().map(|f| f.file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names.iter().filter(|name| name.len() == "2020-01-01.akv".len()).count(), BACKUPS_KEPT);
        assert_eq!(names.iter().filter(|name| !name.starts_with("2020")).count(), 1, "{names:?}");
        assert_eq!(names.len(), BACKUPS_KEPT * 2);
    }

    #[test]
    fn an_old_file_doesnt_take_todays_backup_away() {
        let folder = tempfile::tempdir().unwrap();
        let backups = folder.path().join("backups");
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &backups, "One");
        let old = fs::read(&path).unwrap();
        add(&mut vault, &backups, "Today");
        assert_eq!(fs::read_dir(backups.join(&vault.file.id)).unwrap().count(), 1);
        // A sync service brings the other one back while it's locked.
        fs::write(&path, old).unwrap();
        let mut vault = Vault::load(&path).unwrap();
        vault.unlock(vault.file.unlock(PASSWORD).unwrap()).unwrap();
        vault.sync(&backups);
        assert_eq!(names(&vault), ["One"]);
        add(&mut vault, &backups, "Later");
        let key = &vault.open.as_ref().unwrap().key;
        let copies = fs::read_dir(backups.join(&vault.file.id)).unwrap().flatten().filter_map(|f| read_backup(&f.path()));
        let mut kept: Vec<Vec<String>> = copies.map(|c| c.read::<Contents>(key).unwrap().entries.into_iter().map(|e| e.name).collect()).collect();
        kept.sort();
        assert_eq!(kept, [vec!["Later", "One"], vec!["One", "Today"]]);
    }

    #[test]
    fn a_copy_the_person_puts_back_stays_as_it_is() {
        let folder = tempfile::tempdir().unwrap();
        let backups = folder.path().join("backups");
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &backups, "One");
        for is_older in [true, false] {
            let mut file: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            if is_older {
                file.as_object_mut().unwrap().remove("knows");
            }
            let copy = file.to_string();
            fs::write(backups.join(&vault.file.id).join("2020-01-01.akv"), &copy).unwrap();
            let id = vault.open.as_ref().unwrap().contents.entries[0].id.clone();
            let open = |backups: &Path| {
                let mut vault = Vault::load(&path).unwrap();
                vault.unlock(vault.file.unlock(PASSWORD).unwrap()).unwrap();
                vault.sync(backups);
                vault
            };
            vault
                .change(&backups, |c| {
                    c.delete(&id);
                    Ok(())
                })
                .unwrap();
            assert!(names(&vault).is_empty());
            // Another computer knows it was deleted.
            let other = folder.path().join("other");
            assert!(names(&open(&other)).is_empty());
            fs::write(&path, &copy).unwrap();
            for backups in [&backups, &other, &backups] {
                vault = open(backups);
                assert_eq!(names(&vault), ["One"], "{is_older}");
            }
        }
    }

    #[test]
    fn a_newer_file_is_never_overwritten() {
        let folder = tempfile::tempdir().unwrap();
        let (a, b, backups) = (folder.path().join("a"), folder.path().join("b"), folder.path().join("backups"));
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, &a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let (newer, broken) = (vault.paths[0].clone(), b.join("V.akv"));
        let mut file: serde_json::Value = serde_json::from_slice(&fs::read(&newer).unwrap()).unwrap();
        file["version"] = 99.into();
        fs::write(&newer, file.to_string()).unwrap();
        fs::write(&broken, "half").unwrap();
        // The last problem isn't the one that matters.
        vault.paths = vec![newer.clone(), broken];
        assert_eq!(vault.change(&backups, |_| Ok(())).unwrap_err().0, TOO_NEW);
        assert!(fs::read_to_string(&newer).unwrap().contains("99"));
    }

    #[test]
    fn never_overwrites_a_file_it_cannot_read() {
        let folder = tempfile::tempdir().unwrap();
        let backups = folder.path().join("backups");
        let mut vault = Vault::create(Contents::new("V"), PASSWORD, folder.path()).unwrap();
        let path = vault.paths[0].clone();
        add(&mut vault, &backups, "One");
        let good = fs::read(&path).unwrap();
        fs::write(&path, &good[..good.len() / 2]).unwrap();
        vault.sync(&backups);
        assert!(vault.problem.is_some());
        assert_eq!(fs::read(&path).unwrap().len(), good.len() / 2);
        fs::write(&path, &good).unwrap();
        vault.sync(&backups);
        assert!(vault.problem.is_none());

        let elsewhere = folder.path().join("elsewhere");
        vault.move_to(&elsewhere, &backups).unwrap();
        assert!(!path.exists() && elsewhere.join("V.akv").exists());
        let kept = vault.delete(&backups).unwrap();
        assert!(!elsewhere.join("V.akv").exists());
        assert!(Vault::load(&kept).unwrap().file.unlock(PASSWORD).is_ok());
    }
}
