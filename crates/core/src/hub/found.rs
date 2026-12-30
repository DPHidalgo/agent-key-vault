//! Credentials found on this computer: whether they still work, and saving them.

use super::*;
use crate::{proto::Outcome, scan::Found};

impl Hub {
    /// Asks each one's own service whether it still works. Nobody else gets the values.
    pub fn check_found(&self, found: &[Found]) -> Vec<Outcome> {
        self.check_found_for("", found)
    }

    pub(super) fn check_found_for(&self, agent: &str, found: &[Found]) -> Vec<Outcome> {
        const TOGETHER: usize = 16;
        let mut verdicts = Vec::new();
        for some in found.chunks(TOGETHER) {
            std::thread::scope(|scope| {
                let threads: Vec<_> = some.iter().map(|item| scope.spawn(move || check(item))).collect();
                verdicts.extend(threads.into_iter().map(|t| t.join().ok().flatten()));
            });
        }
        let state = self.lock_state();
        let outcome = |(item, verdict): (&Found, Option<(Verdict, String)>)| {
            let (verdict, detail) = verdict.unwrap_or((Verdict::Unsure, "There's no way to check it yet".into()));
            let fields = item.fields.iter().map(|f| f.name.clone()).collect();
            Outcome { name: item.name.clone(), verdict, detail, fields, sources: item.sources.clone(), saved: state.already_has(item, agent) }
        };
        found.iter().zip(verdicts).map(outcome).collect()
    }

    /// Saves the ones at these positions as new entries, and says where in `outcomes`.
    pub fn save_found(&self, vault: &str, found: &[Found], outcomes: &mut [Outcome], chosen: &[usize]) -> Result<()> {
        self.lock_state().vault(vault)?.change(&self.backups(), |contents| {
            for (item, outcome) in chosen.iter().filter_map(|i| Some((found.get(*i)?, *i))) {
                let outcome = &mut outcomes[outcome];
                let mut entry = entry_for(contents, item);
                if outcome.verdict != Verdict::Unsure {
                    entry.tested = Some(Tested { time: now(), verdict: outcome.verdict, detail: outcome.detail.clone() });
                }
                let name = format!("{}/{}", contents.name, entry.name);
                contents.put(entry)?;
                outcome.saved = Some(name);
            }
            Ok(())
        })?;
        self.announce();
        Ok(())
    }
}

impl State {
    /// Where it is, if an entry has all its secrets. An agent doesn't hear the name of one it can't use, nor that it has
    /// guessed a password.
    fn already_has(&self, item: &Found, agent: &str) -> Option<String> {
        let secrets: Vec<_> = item.fields.iter().filter(|f| f.kind == FieldKind::Secret).collect();
        let has = |e: &&Entry| !secrets.is_empty() && secrets.iter().all(|s| e.fields.iter().any(|f| f.value == s.value));
        self.vaults.iter().filter_map(|v| v.open.as_ref()).find_map(|open| {
            let entry = open.contents.entries.iter().find(has)?;
            if agent.is_empty() || self.is_visible(&open.contents, entry, agent) {
                return Some(format!("{}/{}", open.contents.name, entry.name));
            }
            secrets.iter().all(|s| !leaks::can_be_guessed(&s.value)).then(|| "an entry you can't use".into())
        })
    }
}

/// A new entry with what was found and what's known of its service.
pub(super) fn entry_for(contents: &Contents, item: &Found) -> Entry {
    let mut entry = Entry::new(&free_name(contents, item));
    entry.fields = item.fields.clone();
    entry.description = format!("Found in {}.", item.sources.join(", "));
    if let Some(service) = item.known_service() {
        entry.hosts = service.hosts.iter().map(|h| h.to_string()).collect();
        entry.docs = vec![service.docs.into()];
        entry.icon = service.icon();
    }
    entry
}

/// `Stripe`, `Stripe (shop)` or `Stripe 2`.
pub(super) fn free_name(contents: &Contents, item: &Found) -> String {
    let base = item.name.trim().replace('/', " ");
    let place = item.sources.first().map(|s| s.rsplit('/').nth(1).unwrap_or(s).to_string()).unwrap_or_default();
    let is_free = |name: &String| !contents.entries.iter().any(|e| e.name.eq_ignore_ascii_case(name));
    let mut names = [base.clone(), format!("{base} ({place})")].into_iter().chain((2..).map(|n| format!("{base} {n}")));
    names.find(is_free).expect("numbers don't run out")
}

fn check(item: &Found) -> Option<(Verdict, String)> {
    let service = item.known_service()?;
    let request = service.test_for(&item.fields)?;
    let hosts = service.hosts.iter().map(|h| h.to_string()).collect();
    let entry = Entry { fields: item.fields.clone(), hosts, ..Entry::new(&item.name) };
    let result = http::prepare(&request.http(), &entry, false).and_then(|ready| http::send(&ready));
    Some(result.map_or_else(|e| (Verdict::Unsure, e.0), |answer| service.judge(&answer)))
}
