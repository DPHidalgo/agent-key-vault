//! Checks that it's the person at the computer, and remembers the key if they asked for that.

use std::sync::atomic::{AtomicBool, Ordering};

use akv_core::{Error, Result, crypto::Key, paths};

const SERVICE: &str = "Agent Key Vault";
static REMEMBERS: AtomicBool = AtomicBool::new(false);

fn entry() -> Result<keyring::Entry> {
    let home = paths::home().to_string_lossy().into_owned();
    keyring::Entry::new(SERVICE, &home).map_err(|e| Error(format!("The system's keychain isn't available: {e}")))
}

/// Keeps the main key in the login keychain. macOS lets only this app read it without asking the person.
pub fn remember(key: &Key) -> Result<()> {
    entry()?.set_secret(key.bytes()).map_err(|e| Error(format!("Couldn't save to the system's keychain: {e}")))?;
    REMEMBERS.store(true, Ordering::Relaxed);
    Ok(())
}

pub fn forget() {
    if let Ok(entry) = entry() {
        let _ = entry.delete_credential();
    }
    REMEMBERS.store(false, Ordering::Relaxed);
}

pub fn does_remember() -> bool {
    REMEMBERS.load(Ordering::Relaxed)
}

pub fn remembered() -> Option<Key> {
    let key = Key::from_bytes(&entry().ok()?.get_secret().ok()?).ok()?;
    REMEMBERS.store(true, Ordering::Relaxed);
    Some(key)
}

/// Touch ID or the Mac's password. Nil where the app has to ask for the main password instead.
#[cfg(target_os = "macos")]
pub fn check(reason: &str) -> Option<bool> {
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};

    let (sender, answer) = std::sync::mpsc::channel();
    let reply = RcBlock::new(move |is_them: Bool, _: *mut NSError| {
        let _ = sender.send(is_them.as_bool());
    });
    // SAFETY: the block only uses a channel, so it can run on any thread. `context` outlives the wait.
    let context = unsafe { LAContext::new() };
    if unsafe { context.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication) }.is_err() {
        return None;
    }
    unsafe { context.evaluatePolicy_localizedReason_reply(LAPolicy::DeviceOwnerAuthentication, &NSString::from_str(reason), &reply) };
    Some(answer.recv().unwrap_or(false))
}

#[cfg(not(target_os = "macos"))]
pub fn check(_: &str) -> Option<bool> {
    None
}
