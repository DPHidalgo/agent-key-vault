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
    crypto::{Key, LockedFile},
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
}

impl Vault {
    pub fn create(contents: Contents, password: &str, folder: &Path) -> Result<Self> {
        let (file, key) = LockedFile::create(FORMAT, password)?;
        fs::create_dir_all(folder)?;
        let path = free_path(folder, &contents.name);
        let mut vault = Vault { file, paths: vec![path], open: Some(Open { key, contents }), problem: None, stamps: HashMap::new() };
        vault.write(&vault.paths.clone())?;
        Ok(vault)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let stamp = stamp(path);
        let file = LockedFile::parse(&fs::read(path)?, FORMAT)?;
        Ok(Vault { file, paths: vec![path.into()], open: None, problem: None, stamps: HashMap::from([(path.into(), stamp.unwrap_or_default())]) })
    }

    pub fn unlock(&mut self, key: Key) -> Result<()> {
        let contents = self.file.read(&key)?;
        self.open = Some(Open { key, contents });
        self.stamps.clear(); // Read every copy again, now that they can be merged.
        Ok(())
    }

    pub fn name(&self) -> &str {
        self.open.as_ref().map_or(&self.file.name, |o| &o.contents.name)
    }

    /// Takes in what changed on disk and writes back whatever the files are missing. True if anything changed.
    pub fn sync(&mut self, backups: &Path) -> bool {
        let before = (self.open.as_ref().map(|o| o.contents.clone()), self.file.clone(), self.problem.clone());
        self.problem = None;
        let mut foreign = Vec::new();
        let mut on_disk: HashMap<PathBuf, (Contents, Changes)> = HashMap::new();
        for path in self.paths.clone() {
            let now = match stamp(&path) {
                Some(stamp) => stamp,
                None => {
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
                    self.problem = Some(error.to_string());
                    continue;
                }
            };
            match &mut self.open {
                Some(open) => match file.read::<Contents>(&open.key) {
                    Ok(contents) => {
                        self.file.adopt_password(&file);
                        open.contents.merge(contents.clone());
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

    /// Applies a change and saves it everywhere. Nothing changes in memory unless at least one file was written.
    pub fn change<T>(&mut self, backups: &Path, edit: impl FnOnce(&mut Contents) -> Result<T>) -> Result<T> {
        self.sync(backups); // Start from what other devices saved.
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
        self.back_up(backups);
        Ok(result)
    }

    pub fn set_password(&mut self, password: &str, backups: &Path) -> Result<()> {
        self.sync(backups);
        let Some(open) = &self.open else { bail!("Unlock the vault first.") };
        let old = self.file.clone();
        self.file.set_password(password, &open.key)?;
        self.write(&self.paths.clone()).inspect_err(|_| self.file = old)
    }

    /// Lets the code of a rescue sheet open it, or stops it.
    pub fn set_rescue(&mut self, sheet: &str, code: Option<&str>, backups: &Path) -> Result<()> {
        self.sync(backups);
        let Some(open) = &self.open else { bail!("Unlock the vault first.") };
        let old = self.file.clone();
        self.file.set_rescue(sheet, code, &open.key)?;
        self.write(&self.paths.clone()).inspect_err(|_| self.file = old)
    }

    /// Starts keeping the vault in `folder` and stops keeping it anywhere else.
    pub fn move_to(&mut self, folder: &Path, backups: &Path) -> Result<()> {
        self.sync(backups);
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
        self.file.write(&open.key, &open.contents);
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
    fn back_up(&self, backups: &Path) {
        let folder = backups.join(&self.file.id);
        let today = time::OffsetDateTime::now_utc().date();
        let _ = fs::create_dir_all(&folder).map(|_| write_private(&folder.join(format!("{today}.{EXTENSION}")), &self.file.to_bytes()));
        let mut kept: Vec<_> = fs::read_dir(&folder).into_iter().flatten().flatten().map(|e| e.path()).collect();
        kept.sort();
        for old in kept.iter().rev().skip(BACKUPS_KEPT) {
            let _ = fs::remove_file(old);
        }
    }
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
    use crate::model::{Entry, FieldKind};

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
