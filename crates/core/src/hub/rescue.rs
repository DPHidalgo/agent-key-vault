//! The rescue sheet: a page to print with a code that opens everything if the person forgets the main password.

use super::*;
use crate::crypto::new_code;

/// Inside the keyring, so new vaults get the same code and the sheet can be printed again.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct Kept {
    code: String,
    /// 0 if there's no sheet.
    pub made: u64,
}

#[derive(Serialize)]
pub struct Sheet {
    pub code: String,
    pub made: u64,
    /// The vaults it opens, and where they are.
    pub vaults: Vec<(String, Vec<PathBuf>)>,
}

impl Hub {
    /// Makes a new one. The one before stops working.
    pub fn make_sheet(&self) -> Result<Sheet> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        let code = new_code();
        let keyring = state.keyring()?;
        let id = keyring.file.id.clone();
        keyring.file.set_rescue(&id, Some(&code), &keyring.key)?;
        keyring.contents.rescue = Kept { code: code.to_string(), made: now() };
        self.save_keyring(&mut state)?;
        self.cover(&mut state);
        drop(state);
        self.announce();
        self.sheet()
    }

    /// The one there is, to print it again.
    pub fn sheet(&self) -> Result<Sheet> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        let Kept { code, made } = &state.keyring()?.contents.rescue;
        let (code, made) = (code.clone(), *made);
        if made == 0 {
            bail!("There's no rescue sheet yet.");
        }
        let id = state.keyring()?.file.id.clone();
        let vaults = state.vaults.iter().filter(|v| v.file.rescue_changed(&id) >= made).map(|v| (v.name().into(), v.paths.clone())).collect();
        Ok(Sheet { code, made, vaults })
    }

    /// Makes it useless. For a vault that's locked or can't be saved now, as soon as it's open again.
    pub fn cancel_sheet(&self) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        let keyring = state.keyring()?;
        let id = keyring.file.id.clone();
        keyring.file.set_rescue(&id, None, &keyring.key)?;
        keyring.contents.rescue = Kept::default();
        self.save_keyring(&mut state)?;
        self.cover(&mut state);
        let left: Vec<_> = state.vaults.iter().filter(|v| v.file.is_rescued_by(&id)).map(|v| format!("“{}”", v.name())).collect();
        drop(state);
        self.announce();
        if !left.is_empty() {
            bail!("The sheet doesn't open the app any more, but it still opens {} until you unlock it here.", left.join(", "));
        }
        Ok(())
    }

    /// Lets the code open the vaults that don't know it yet. Without a sheet, the last one stops opening them.
    pub(super) fn cover(&self, state: &mut State) {
        let Some(keyring) = &state.keyring else { return };
        let (id, code, made) = (keyring.file.id.clone(), keyring.contents.rescue.code.clone(), keyring.contents.rescue.made);
        let is_right = |file: &LockedFile| if made == 0 { !file.is_rescued_by(&id) } else { file.rescue_changed(&id) >= made };
        for vault in state.vaults.iter_mut().filter(|v| v.open.is_some() && !is_right(&v.file)) {
            let _ = vault.set_rescue(&id, (made > 0).then_some(code.as_str()), &self.backups());
        }
    }

    /// Opens the app with the code and chooses a new main password.
    pub fn rescue(&self, code: &str, password: &str) -> Result<()> {
        let file = self.lock_state().locked_keyring.clone().ok_or_else(|| Error("Choose a main password first.".into()))?;
        let key = file.unlock_with_code(code)?;
        // Before anything is opened, so a password that's too short changes nothing.
        file.clone().set_password(password, &key)?;
        self.unlock_with(key.clone())?;
        let mut state = self.lock_state();
        state.keyring()?.file.set_password(password, &key)?;
        self.save_keyring(&mut state)
    }

    /// The same for one vault, such as one synced from a computer that's gone. The main password opens it from now on.
    pub fn rescue_vault(&self, id: &str, code: &str, password: &str) -> Result<()> {
        let file = {
            let mut state = self.lock_state();
            state.keyring()?;
            state.vault(id)?.file.clone()
        };
        let key = file.unlock_with_code(code)?;
        let mut state = self.lock_state();
        let vault = state.vault(id)?;
        vault.unlock(key.clone())?;
        if let Err(error) = vault.set_password(password, &self.backups()) {
            vault.open = None;
            return Err(error);
        }
        state.keyring()?.contents.vaults.insert(id.into(), key.to_text().to_string());
        self.save_keyring(&mut state)?;
        self.rescan(&mut state);
        self.cover(&mut state);
        let settled = Self::settle_unlocks(&mut state);
        drop(state);
        self.after_unlock(settled);
        Ok(())
    }
}
