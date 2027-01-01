//! Everything Agent Key Vault decides happens here: encryption, permissions, web requests and
//! the local connection agents use. The app only draws it and asks the person.

pub mod activity;
pub mod browser;
pub mod cert;
pub mod crypto;
pub mod dotenv;
pub mod git;
pub mod http;
pub mod hub;
pub mod ipc;
pub mod leaks;
pub mod mcp;
pub mod model;
pub mod oauth;
pub mod otp;
pub mod paths;
pub mod peer;
pub mod policy;
pub mod programs;
pub mod project;
mod proof;
pub mod proto;
pub mod proxy;
pub mod redact;
pub mod repos;
pub mod scan;
pub mod services;
pub mod sign;
pub mod ssh;
pub mod telegram;
pub mod template;
pub mod terminal;
pub mod updates;
pub mod vault;
pub mod when;

/// An error with a message that is safe and useful to show to a person or an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error(error.to_string())
    }
}

#[macro_export]
macro_rules! bail {
    ($($text:tt)*) => { return Err($crate::Error(format!($($text)*))) };
}

/// Milliseconds since 1970.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system has no random numbers");
    bytes
}

/// A random name for things that need telling apart, such as entries and requests.
pub fn new_id() -> String {
    random::<16>().iter().map(|b| format!("{b:02x}")).collect()
}
