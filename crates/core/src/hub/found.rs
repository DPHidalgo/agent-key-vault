//! Credentials found on this computer: whether they still work, and saving them.

use super::*;
use crate::{proto::Outcome, scan::Found, sign};

impl Hub {
    /// Asks each one's own service whether it still works, and notes what it says. Nobody else gets the values.
    pub fn check_found(&self, found: &mut [Found]) -> Vec<Outcome> {
        self.check_found_for("", found)
    }

    pub(super) fn check_found_for(&self, agent: &str, found: &mut [Found]) -> Vec<Outcome> {
        const TOGETHER: usize = 16;
        for some in found.chunks_mut(TOGETHER) {
            std::thread::scope(|scope| {
                for item in some {
                    scope.spawn(move || if item.is_ssh { log_in(item, &self.user) } else { item.tested = check(item) });
                }
            });
        }
        let state = self.lock_state();
        let outcome = |item: &Found| {
            let unknown = || (Verdict::Unsure, "There's no way to check it yet".into());
            let (verdict, detail) = item.tested.as_ref().map_or_else(unknown, |tested| (tested.verdict, tested.detail.clone()));
            let fields = item.fields.iter().map(|f| f.name.clone()).collect();
            Outcome { name: item.name.clone(), verdict, detail, fields, sources: item.sources.clone(), saved: state.already_has(item, agent) }
        };
        found.iter().map(outcome).collect()
    }

    /// Saves the ones at these positions as new entries, and says where in `outcomes`.
    pub fn save_found(&self, vault: &str, found: &[Found], outcomes: &mut [Outcome], chosen: &[usize]) -> Result<()> {
        self.lock_state().vault(vault)?.change(&self.backups(), |contents| {
            for (item, outcome) in chosen.iter().filter_map(|i| Some((found.get(*i)?, *i))) {
                let outcome = &mut outcomes[outcome];
                let mut entry = entry_for(contents, item);
                entry.tested = item.tested.clone().filter(|tested| tested.verdict != Verdict::Unsure);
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
        // The same key can be written in more than one way.
        let public = secrets.first().filter(|_| item.is_ssh).and_then(|key| sign::public_of(&key.text(), None));
        let has_key = |e: &Entry| public.is_some() && e.ssh_key().and_then(|(key, password)| sign::public_of(&key.text(), password)) == public;
        let has = |e: &&Entry| !secrets.is_empty() && secrets.iter().all(|s| e.fields.iter().any(|f| f.value == s.value)) || has_key(e);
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
    if item.is_ssh {
        (entry.ssh, entry.hosts) = (true, item.hosts.clone());
        if let Some(account) = item.tested.as_ref().map(|tested| &tested.account).filter(|account| !account.is_empty()) {
            entry.description = format!("SSH key of {account} at {}. {}", item.hosts.join(", "), entry.description);
        }
        entry.icon = item.hosts.iter().find_map(|host| services::at(host)).map(|service| service.icon()).unwrap_or_default();
        return entry;
    }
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

/// Only at the servers everyone uses, because others could wonder who's there. Keeps the ones that let it in.
fn log_in(item: &mut Found, user: &Path) {
    let unsure = |detail: String| Some(Tested::new(Verdict::Unsure, detail));
    if let Err(error) = item.fields.first().map_or(Ok(()), |key| sign::Key::parse(&key.text(), None).map(|_| ())) {
        item.tested = unsure(error.0);
        return;
    }
    if !item.hosts.iter().any(|host| crate::ssh::knows(host)) {
        item.tested = unsure(match &item.hosts[..] {
            [] => "Nothing says which server it's for".into(),
            hosts => format!("It's for {}. Save it to check it", hosts.join(", ")),
        });
        return;
    }
    let ask = |host: &String| {
        let entry = Entry { fields: item.fields.clone(), hosts: vec![host.clone()], ssh: true, ..Entry::new(&item.name) };
        let tested = Login::of(&entry).filter(|_| crate::ssh::knows(host)).map(|login| login.check(&entry, user));
        (host.clone(), tested)
    };
    let answers: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = item.hosts.iter().map(|host| scope.spawn(|| ask(host))).collect();
        threads.into_iter().filter_map(|thread| thread.join().ok()).collect()
    });
    let is = |tested: &Option<Tested>, verdict| tested.as_ref().is_some_and(|tested| tested.verdict == verdict);
    let best = [Verdict::Works, Verdict::Unsure, Verdict::Fails].into_iter().find_map(|verdict| answers.iter().find(|(_, tested)| is(tested, verdict)));
    item.tested = best.and_then(|(_, tested)| tested.clone());
    if is(&item.tested, Verdict::Works) {
        item.hosts = answers.iter().filter(|(_, tested)| !is(tested, Verdict::Fails)).map(|(host, _)| host.clone()).collect();
    }
}

fn check(item: &Found) -> Option<Tested> {
    let service = item.known_service()?;
    let request = service.test_for(&item.fields)?;
    let hosts = service.hosts.iter().map(|h| h.to_string()).collect();
    let entry = Entry { fields: item.fields.clone(), hosts, ..Entry::new(&item.name) };
    let result = http::prepare(&request.http(), &entry, false).and_then(|ready| http::send(&ready));
    let (verdict, detail) = result.map_or_else(|e| (Verdict::Unsure, e.0), |answer| service.judge(&answer));
    Some(Tested::new(verdict, detail))
}
