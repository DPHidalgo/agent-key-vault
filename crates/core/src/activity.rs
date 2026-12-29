//! What agents asked for and what happened, encrypted on this computer only.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};

use crate::{Result, crypto::Key, now, vault::write_private};

const CONTEXT: &str = "agent-key-vault:activity";
const DAY: u64 = 24 * 60 * 60 * 1000;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Record {
    pub time: u64,
    pub agent: String,
    pub vault: String,
    pub entry: String,
    pub action: String,
    pub outcome: String,
}

/// How much to keep. `None` means no limit.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(default)]
pub struct Limits {
    pub records: Option<u32>,
    pub days: Option<u32>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { records: Some(10_000), days: Some(90) }
    }
}

pub struct Log {
    path: PathBuf,
    key: Key,
    records: Vec<Record>,
}

impl Log {
    pub fn open(path: &Path, key: Key) -> Self {
        let text = fs::read_to_string(path).unwrap_or_default();
        let read = |line: &str| {
            let plain = key.open(&BASE64.decode(line).ok()?, CONTEXT)?;
            serde_json::from_slice(&plain).ok()
        };
        let records = text.lines().filter_map(read).collect();
        Log { path: path.into(), key, records }
    }

    pub fn add(&mut self, mut record: Record, limits: Limits) {
        record.time = now();
        let line = self.line(&record);
        self.records.push(record);
        let mut options = fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let _ = options.open(&self.path).and_then(|mut file| file.write_all(line.as_bytes()));
        // Rewriting is slow with a long log, so let it run a little over before trimming.
        if limits.records.is_some_and(|max| self.records.len() > max as usize + max as usize / 10) {
            let _ = self.trim(limits);
        }
    }

    pub fn trim(&mut self, limits: Limits) -> Result<()> {
        let before = self.records.len();
        if let Some(days) = limits.days {
            let oldest = now().saturating_sub(days as u64 * DAY);
            self.records.retain(|r| r.time >= oldest);
        }
        if let Some(max) = limits.records {
            self.records.drain(..self.records.len().saturating_sub(max as usize));
        }
        if self.records.len() != before { self.rewrite() } else { Ok(()) }
    }

    pub fn clear(&mut self) -> Result<()> {
        self.records.clear();
        self.rewrite()
    }

    /// The newest records that contain `search`, and how many there are in total.
    pub fn find(&self, search: &str, limit: usize) -> (Vec<Record>, usize) {
        let search = search.to_lowercase();
        let matches = |r: &&Record| [&r.agent, &r.vault, &r.entry, &r.action, &r.outcome].iter().any(|t| t.to_lowercase().contains(&search));
        let found: Vec<_> = self.records.iter().rev().filter(matches).collect();
        (found.iter().take(limit).map(|r| (*r).clone()).collect(), found.len())
    }

    pub fn since(&self, time: u64) -> Vec<Record> {
        self.records[self.records.partition_point(|r| r.time < time)..].to_vec()
    }

    pub fn agents(&self) -> Vec<String> {
        let mut agents: Vec<_> = self.records.iter().map(|r| r.agent.clone()).collect();
        agents.sort();
        agents.dedup();
        agents
    }

    fn rewrite(&self) -> Result<()> {
        let text: String = self.records.iter().map(|r| self.line(r)).collect();
        Ok(write_private(&self.path, text.as_bytes())?)
    }

    fn line(&self, record: &Record) -> String {
        BASE64.encode(self.key.seal(&serde_json::to_vec(record).expect("plain data"), CONTEXT)) + "\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_what_the_limits_say() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("log");
        let key = Key::random();
        let mut log = Log::open(&path, key.clone());
        let limits = Limits { records: Some(20), days: None };
        for n in 0..50 {
            log.add(Record { action: format!("GET /{n}"), ..Default::default() }, limits);
        }
        assert!(log.records.len() <= 22);
        let mut log = Log::open(&path, key.clone());
        assert!(log.records.len() <= 22, "the file is trimmed too");
        log.trim(limits).unwrap();
        assert_eq!(log.find("", 100).0.len(), 20);
        assert_eq!(log.find("", 100).0[0].action, "GET /49");
        assert_eq!(log.find("get /4", 2).1, 10);

        log.records[0].time -= 3 * DAY;
        log.trim(Limits { records: None, days: Some(2) }).unwrap();
        assert_eq!(Log::open(&path, key).records.len(), 19);
        // Three letters can turn up by chance in encrypted text, but not these. The second is "GET /" in base64.
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("GET /") && !text.contains("R0VUIC"));
        assert!(Log::open(&path, Key::random()).records.is_empty());
    }
}
