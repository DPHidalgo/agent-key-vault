//! A file locked with a password.
//!
//! A random 256-bit key encrypts the contents with XChaCha20-Poly1305. That key is itself encrypted
//! with a key derived from the password with Argon2id. Changing the password only replaces the
//! second part, so other devices that already know the first key keep working.
//!
//! The first key can also be encrypted a second time with the code of a rescue sheet, which the person prints.

use std::collections::BTreeMap;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::{Error, Result, bail, model::Icon, random};

pub const SHORTEST_PASSWORD: usize = 12;
const NONCE: usize = 24;

#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    pub fn random() -> Self {
        Key(Zeroizing::new(random()))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error("The key has the wrong length.".into()))?;
        Ok(Key(Zeroizing::new(bytes)))
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(BASE64.encode(*self.0))
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let bytes = Zeroizing::new(BASE64.decode(text).map_err(|_| Error("The key is damaged.".into()))?);
        Self::from_bytes(&bytes)
    }

    /// `context` says what the data is, so one piece can't be passed off as another.
    pub fn seal(&self, plain: &[u8], context: &str) -> Vec<u8> {
        let nonce: [u8; NONCE] = random();
        let cipher = XChaCha20Poly1305::new((&*self.0).into());
        let sealed =
            cipher.encrypt(&XNonce::from(nonce), Payload { msg: plain, aad: context.as_bytes() }).expect("the data is far below the cipher's size limit");
        [&nonce[..], &sealed].concat()
    }

    pub fn open(&self, sealed: &[u8], context: &str) -> Option<Zeroizing<Vec<u8>>> {
        let (nonce, sealed) = sealed.split_at_checked(NONCE)?;
        let nonce: [u8; NONCE] = nonce.try_into().ok()?;
        let cipher = XChaCha20Poly1305::new((&*self.0).into());
        cipher.decrypt(&XNonce::from(nonce), Payload { msg: sealed, aad: context.as_bytes() }).ok().map(Zeroizing::new)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Kdf {
    algorithm: String,
    memory_kib: u32,
    iterations: u32,
    salt: String,
}

impl Kdf {
    fn new() -> Self {
        // About 0.2 seconds on a recent laptop. The unit tests open too many vaults for that.
        let (memory_kib, iterations) = if cfg!(test) { (19 * 1024, 1) } else { (128 * 1024, 3) };
        Kdf { algorithm: "argon2id".into(), memory_kib, iterations, salt: BASE64.encode(random::<16>()) }
    }

    fn derive(&self, password: &str) -> Result<Key> {
        // Nothing here is trusted until the password checks out, so bound the work a file can ask for.
        if self.algorithm != "argon2id" || !(19 * 1024..=1024 * 1024).contains(&self.memory_kib) || !(1..=20).contains(&self.iterations) {
            bail!("This file is damaged or was made by a newer version.");
        }
        let salt = BASE64.decode(&self.salt).map_err(|_| Error("This file is damaged.".into()))?;
        // Accented letters can be typed in two Unicode forms; use one.
        let password = Zeroizing::new(password.nfc().collect::<String>());
        let params = Params::new(self.memory_kib, self.iterations, 1, Some(32)).map_err(|e| Error(e.to_string()))?;
        let mut key = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), &salt, &mut *key).map_err(|e| Error(e.to_string()))?;
        Ok(Key(key))
    }
}

/// The key again, for the code in a rescue sheet. Older versions of the app don't write it, and the next one that does
/// puts it back.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(default)]
struct Rescue {
    kdf: Option<Kdf>,
    /// Empty once the sheet no longer works, so another copy of the file doesn't bring it back.
    key: String,
    changed: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LockedFile {
    format: String,
    version: u32,
    pub id: String,
    /// Shown while the file is locked, so the person knows which password to type. Not secret.
    pub name: String,
    pub icon: Icon,
    kdf: Kdf,
    pub password_changed: u64,
    key: String,
    /// One for each computer that made a sheet, by the ID of its keyring.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rescue: BTreeMap<String, Rescue>,
    data: String,
    /// The newest version the app that wrote it understands. The ones before 0.4.0 don't say.
    #[serde(default)]
    knows: u32,
    /// When it was last put right after an older app wrote it. Other computers may still have something it lost.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub mended: u64,
}

fn is_zero(number: &u64) -> bool {
    *number == 0
}

/// Files with things that came in 0.4.0 have a 2, and the ones with an entry that's handled with care, a 3. An app that
/// doesn't know about them says so and doesn't save them without those things.
const NEWEST: u32 = 3;
pub const TOO_NEW: &str = "This was made by a newer version of Agent Key Vault. Update the app to use it.";

/// Without letters that look like digits, and none of the ones that make words.
const CODE_LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_LENGTH: usize = 25;

/// The code of a rescue sheet: 125 random bits, as `7K3QM-…` in five groups.
pub fn new_code() -> Zeroizing<String> {
    let letters: String = random::<CODE_LENGTH>().iter().map(|b| CODE_LETTERS[(b % 32) as usize] as char).collect();
    let groups: Vec<_> = letters.as_bytes().chunks(5).map(|g| std::str::from_utf8(g).expect("plain letters")).collect();
    Zeroizing::new(groups.join("-"))
}

/// The letters of a code. Forgives what people do when they copy it.
pub fn letters_of(text: &str) -> Zeroizing<String> {
    let letters = text.chars().filter(|c| c.is_alphanumeric()).map(|c| match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    });
    Zeroizing::new(letters.collect())
}

fn clean_code(text: &str) -> Result<Zeroizing<String>> {
    let code = letters_of(text);
    if code.len() != CODE_LENGTH || !code.bytes().all(|b| CODE_LETTERS.contains(&b)) {
        bail!("The code has {CODE_LENGTH} letters and numbers, in five groups. Check that none is missing.");
    }
    Ok(code)
}

impl LockedFile {
    pub fn create(format: &str, password: &str) -> Result<(Self, Key)> {
        let key = Key::random();
        let mut file = LockedFile {
            format: format.into(),
            version: 1,
            id: crate::new_id(),
            name: String::new(),
            icon: Icon::default(),
            kdf: Kdf::new(),
            password_changed: 0,
            key: String::new(),
            rescue: BTreeMap::new(),
            data: String::new(),
            knows: NEWEST,
            mended: 0,
        };
        file.set_password(password, &key)?;
        Ok((file, key))
    }

    pub fn parse(bytes: &[u8], format: &str) -> Result<Self> {
        let file: LockedFile = serde_json::from_slice(bytes).map_err(|_| Error("This isn't a vault, or it's damaged.".into()))?;
        if file.format != format {
            bail!("This isn't the expected kind of file.");
        }
        if !(1..=NEWEST).contains(&file.version) {
            bail!("{TOO_NEW}");
        }
        Ok(file)
    }

    /// Whether an app that doesn't know everything this one does wrote it last.
    pub fn is_behind(&self) -> bool {
        self.knows < NEWEST
    }

    /// Whether it was one from before 0.4.0. Nothing says if what's missing got lost or was taken away.
    pub fn is_from_older_app(&self) -> bool {
        self.knows < 2
    }

    /// Whether it was saved at the same moment, on the same computer.
    pub fn is_copy_of(&self, other: &LockedFile) -> bool {
        self.data == other.data
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).expect("plain data")
    }

    pub fn unlock(&self, password: &str) -> Result<Key> {
        let sealed = BASE64.decode(&self.key).map_err(|_| Error("This file is damaged.".into()))?;
        match self.kdf.derive(password)?.open(&sealed, &self.key_context()) {
            Some(key) => Key::from_bytes(&key),
            None => bail!("That password doesn't open it."),
        }
    }

    pub fn set_password(&mut self, password: &str, key: &Key) -> Result<()> {
        if password.chars().count() < SHORTEST_PASSWORD {
            bail!("Use at least {SHORTEST_PASSWORD} characters.");
        }
        self.kdf = Kdf::new();
        self.password_changed = crate::now().max(self.password_changed + 1);
        self.key = BASE64.encode(self.kdf.derive(password)?.seal(key.bytes(), &self.key_context()));
        Ok(())
    }

    /// Lets the code of a rescue sheet open it. It takes the place of any earlier one from the same computer, which `sheet`
    /// names. Nil only takes that one away.
    pub fn set_rescue(&mut self, sheet: &str, code: Option<&str>, key: &Key) -> Result<()> {
        let changed = crate::now().max(self.rescue_changed(sheet) + 1);
        let rescue = match code {
            Some(code) => {
                let kdf = Kdf::new();
                let sealed = kdf.derive(&clean_code(code)?)?.seal(key.bytes(), &self.rescue_context(sheet, &kdf, changed));
                Rescue { kdf: Some(kdf), key: BASE64.encode(sealed), changed }
            }
            None => Rescue { changed, ..Default::default() },
        };
        self.rescue.insert(sheet.into(), rescue);
        Ok(())
    }

    /// When that computer's sheet was made or taken away. 0 if there never was one.
    pub fn rescue_changed(&self, sheet: &str) -> u64 {
        self.rescue.get(sheet).map_or(0, |r| r.changed)
    }

    /// Whether the code of that computer's sheet opens it.
    pub fn is_rescued_by(&self, sheet: &str) -> bool {
        self.rescue.get(sheet).is_some_and(|r| r.kdf.is_some())
    }

    /// Whether there's a sheet whose code opens it.
    pub fn can_be_rescued(&self) -> bool {
        self.rescue.values().any(|r| r.kdf.is_some())
    }

    pub fn rescues(&self) -> Vec<(String, u64)> {
        self.rescue.iter().map(|(sheet, r)| (sheet.clone(), r.changed)).collect()
    }

    pub fn unlock_with_code(&self, code: &str) -> Result<Key> {
        let code = clean_code(code)?;
        let mut sheets = self.rescue.iter().filter_map(|(sheet, r)| Some((sheet, r, r.kdf.as_ref()?))).peekable();
        if sheets.peek().is_none() {
            bail!("There's no rescue sheet for this one.");
        }
        for (sheet, rescue, kdf) in sheets {
            let sealed = BASE64.decode(&rescue.key).map_err(|_| Error("This file is damaged.".into()))?;
            if let Some(key) = kdf.derive(&code)?.open(&sealed, &self.rescue_context(sheet, kdf, rescue.changed)) {
                return Key::from_bytes(&key);
            }
        }
        bail!("That code doesn't open it. Check each letter, and that it's the newest sheet.")
    }

    /// Takes the password and the rescue sheets from another copy of the same file if they were changed there more recently.
    pub fn adopt_password(&mut self, other: &LockedFile) {
        for (sheet, theirs) in &other.rescue {
            if theirs.changed > self.rescue_changed(sheet) {
                self.rescue.insert(sheet.clone(), theirs.clone());
            }
        }
        if other.password_changed > self.password_changed {
            self.kdf = other.kdf.clone();
            self.password_changed = other.password_changed;
            self.key = other.key.clone();
        }
    }

    pub fn read<T: DeserializeOwned>(&self, key: &Key) -> Result<T> {
        let sealed = BASE64.decode(&self.data).map_err(|_| Error("This file is damaged.".into()))?;
        let Some(plain) = key.open(&sealed, &self.data_context()) else { bail!("This file is damaged or was changed by something else.") };
        serde_json::from_slice(&plain).map_err(|e| Error(format!("This file has contents this version can't read: {e}")))
    }

    /// `version` is the oldest one that understands the contents.
    pub fn write<T: Serialize>(&mut self, key: &Key, contents: &T, version: u32) {
        (self.version, self.knows) = (version, NEWEST);
        let plain = Zeroizing::new(serde_json::to_vec(contents).expect("plain data"));
        self.data = BASE64.encode(key.seal(&plain, &self.data_context()));
    }

    fn key_context(&self) -> String {
        let Kdf { algorithm, memory_kib, iterations, salt } = &self.kdf;
        // The key is the same whatever the version of the contents.
        format!("{}:1:{}:key:{algorithm}:{memory_kib}:{iterations}:{salt}:{}", self.format, self.id, self.password_changed)
    }

    fn rescue_context(&self, sheet: &str, kdf: &Kdf, changed: u64) -> String {
        let Kdf { algorithm, memory_kib, iterations, salt } = kdf;
        format!("{}:1:{}:rescue:{sheet}:{algorithm}:{memory_kib}:{iterations}:{salt}:{changed}", self.format, self.id)
    }

    fn data_context(&self) -> String {
        format!("{}:{}:{}:data", self.format, self.version, self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "correct horse battery";

    #[test]
    fn opens_only_with_the_password() {
        let (mut file, key) = LockedFile::create("test", PASSWORD).unwrap();
        file.write(&key, &vec!["línea", "dos"], 1);
        let bytes = file.to_bytes();
        assert!(!String::from_utf8_lossy(&bytes).contains("dos"));

        let mut file = LockedFile::parse(&bytes, "test").unwrap();
        assert_eq!(file.read::<Vec<String>>(&file.unlock(PASSWORD).unwrap()).unwrap(), ["línea", "dos"]);
        assert!(file.unlock("something else entirely").is_err());
        assert!(LockedFile::parse(&bytes, "other").is_err());
        assert!(file.set_password("short", &key).is_err());

        let old = file.clone();
        file.set_password("contraseña nueva", &key).unwrap();
        assert!(file.unlock(PASSWORD).is_err());
        assert!(file.unlock("contrasen\u{303}a nueva").is_ok(), "the same letters in another Unicode form");
        assert!(file.read::<Vec<String>>(&key).is_ok(), "devices that know the key keep working");

        let mut stale = old.clone();
        stale.adopt_password(&file);
        assert!(stale.unlock("contraseña nueva").is_ok());
        file.adopt_password(&old);
        assert!(file.unlock("contraseña nueva").is_ok(), "an older password never comes back");
    }

    #[test]
    fn a_rescue_sheet_opens_it_too() {
        let (mut file, key) = LockedFile::create("test", PASSWORD).unwrap();
        file.write(&key, &1, 2);
        let old = file.clone();
        let error = |file: &LockedFile, code: &str| file.unlock_with_code(code).err().unwrap().0;
        assert!(!String::from_utf8(file.to_bytes()).unwrap().contains("rescue"), "nothing new in files without a sheet");
        let code = new_code();
        assert_eq!((code.len(), code.matches('-').count()), (29, 4));
        assert!(error(&file, &code).contains("no rescue sheet"));
        file.set_rescue("mac", Some(&code), &key).unwrap();
        let file = LockedFile::parse(&file.to_bytes(), "test").unwrap();
        let typed = code.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
        assert_eq!(file.read::<u8>(&file.unlock_with_code(&typed).unwrap()).unwrap(), 1);
        assert!(error(&file, &new_code()).contains("doesn't open it"));
        assert!(error(&file, "ABCDE").contains("25"));

        let mut renamed = file.clone();
        renamed.set_password("another password", &key).unwrap();
        assert!(renamed.unlock_with_code(&code).is_ok(), "it still works with a new password");
        // Two computers with a sheet each don't undo the other's.
        let (mut other, theirs) = (old.clone(), new_code());
        other.set_rescue("pc", Some(&theirs), &key).unwrap();
        other.adopt_password(&file);
        assert!(other.unlock_with_code(&code).is_ok() && other.unlock_with_code(&theirs).is_ok() && other.unlock(PASSWORD).is_ok());
        other.set_rescue("mac", None, &key).unwrap();
        other.adopt_password(&file);
        assert!(other.unlock_with_code(&code).is_err(), "an old copy doesn't bring a sheet back");
        assert!(other.unlock_with_code(&theirs).is_ok());
    }

    #[test]
    fn notices_changes() {
        let (mut file, key) = LockedFile::create("test", PASSWORD).unwrap();
        file.write(&key, &1, 2);
        let mut changed = file.clone();
        changed.id = "other".into();
        assert!(changed.unlock(PASSWORD).is_err() && changed.read::<u8>(&key).is_err());
        let mut changed = file.clone();
        changed.kdf.iterations += 1;
        assert!(changed.unlock(PASSWORD).is_err());
        changed.kdf.memory_kib = u32::MAX;
        assert!(changed.unlock(PASSWORD).is_err());
        let mut changed = file.clone();
        changed.data.replace_range(40..41, if &file.data[40..41] == "A" { "B" } else { "A" });
        assert!(changed.read::<u8>(&key).is_err());
    }
}
