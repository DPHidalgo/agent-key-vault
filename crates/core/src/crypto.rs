//! A file locked with a password.
//!
//! A random 256-bit key encrypts the contents with XChaCha20-Poly1305. That key is itself encrypted
//! with a key derived from the password with Argon2id. Changing the password only replaces the
//! second part, so other devices that already know the first key keep working.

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
    data: String,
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
            data: String::new(),
        };
        file.set_password(password, &key)?;
        Ok((file, key))
    }

    pub fn parse(bytes: &[u8], format: &str) -> Result<Self> {
        let file: LockedFile = serde_json::from_slice(bytes).map_err(|_| Error("This isn't a vault, or it's damaged.".into()))?;
        if file.format != format {
            bail!("This isn't the expected kind of file.");
        }
        if file.version != 1 {
            bail!("This was made by a newer version of Agent Key Vault.");
        }
        Ok(file)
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

    /// Takes the password from another copy of the same file if it was changed there more recently.
    pub fn adopt_password(&mut self, other: &LockedFile) {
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

    pub fn write<T: Serialize>(&mut self, key: &Key, contents: &T) {
        let plain = Zeroizing::new(serde_json::to_vec(contents).expect("plain data"));
        self.data = BASE64.encode(key.seal(&plain, &self.data_context()));
    }

    fn key_context(&self) -> String {
        let Kdf { algorithm, memory_kib, iterations, salt } = &self.kdf;
        format!("{}:{}:{}:key:{algorithm}:{memory_kib}:{iterations}:{salt}:{}", self.format, self.version, self.id, self.password_changed)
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
        file.write(&key, &vec!["línea", "dos"]);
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
    fn notices_changes() {
        let (mut file, key) = LockedFile::create("test", PASSWORD).unwrap();
        file.write(&key, &1);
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
