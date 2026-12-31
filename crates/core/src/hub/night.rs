//! Night mode: until a time, agents use the chosen entries without asking. Then everything is as it was, and there's a
//! summary of what happened.

use super::*;

const LONGEST: u64 = 24 * 60 * MINUTE;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct NightChoice {
    /// When it ends, as people read it, such as `08:00`.
    pub hour: String,
    /// How many uses it allows in total.
    pub most: u32,
    /// The entries it covers. Nil covers all of them.
    pub entries: Option<Vec<String>>,
    /// Everything that isn't covered waits in silence.
    pub quiet: bool,
}

impl Default for NightChoice {
    fn default() -> Self {
        NightChoice { hour: "08:00".into(), most: 200, entries: None, quiet: true }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Night {
    pub started: u64,
    pub until: u64,
    pub choice: NightChoice,
    pub used: u32,
    /// When it ran out of uses, or 0.
    #[serde(default)]
    pub full: u64,
    /// What the person would have heard.
    #[serde(default)]
    pub news: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct NightReport {
    pub started: u64,
    pub ended: u64,
    pub uses: Vec<NightUse>,
    /// The ones it allowed by itself, out of the most it could.
    pub used: u32,
    pub most: u32,
    pub full: u64,
    pub unanswered: u32,
    pub news: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct NightUse {
    pub agent: String,
    pub entry: String,
    pub count: u32,
    pub failed: u32,
}

impl State {
    pub(super) fn night(&self) -> Option<&Night> {
        self.notes()?.night.as_ref().filter(|n| n.until > now())
    }

    pub(super) fn is_quiet(&self) -> bool {
        self.night().is_some_and(|n| n.choice.quiet)
    }

    /// New places, deleting and reading values always wait for the person, and so do whatever they handle with care and
    /// anything set to Never.
    pub(super) fn night_covers(&self, entry: &Entry, capability: Capability) -> bool {
        let is_covered = |n: &Night| n.used < n.choice.most && n.choice.entries.as_ref().is_none_or(|ids| ids.contains(&entry.id));
        let waits = entry.id.is_empty() || entry.is_careful() || matches!(capability, Capability::See | Capability::Elsewhere | Capability::Delete);
        !waits && self.night().is_some_and(is_covered)
    }

    /// False if there are none left.
    pub(super) fn count_night_use(&mut self) -> bool {
        let time = now();
        let Some(night) = self.notes_mut().and_then(|n| n.night.as_mut()).filter(|n| n.until > time && n.used < n.choice.most) else { return false };
        night.used += 1;
        if night.used == night.choice.most {
            night.full = time;
        }
        true
    }

    fn report(&mut self, night: Night, ended: u64) -> NightReport {
        let records = self.keyring.as_ref().map(|k| k.log.since(night.started)).unwrap_or_default();
        let mut uses: Vec<NightUse> = Vec::new();
        let mut unanswered = 0;
        for record in records.iter().filter(|r| r.agent != APP && r.time <= ended) {
            if record.outcome == "No answer" {
                unanswered += 1;
            }
            if !(record.outcome.starts_with("Allowed") || record.outcome == "Saved") || record.entry.is_empty() {
                continue;
            }
            let failed = record.outcome.contains("failed") || [" 4", " 5"].iter().any(|code| record.outcome.contains(&format!("answered{code}")));
            match uses.iter_mut().find(|u| u.agent == record.agent && u.entry == record.entry) {
                Some(known) => (known.count, known.failed) = (known.count + 1, known.failed + u32::from(failed)),
                None => uses.push(NightUse { agent: record.agent.clone(), entry: record.entry.clone(), count: 1, failed: failed.into() }),
            }
        }
        uses.sort_by_key(|u| std::cmp::Reverse(u.count));
        NightReport { started: night.started, ended, uses, used: night.used, most: night.choice.most, full: night.full, unanswered, news: night.news }
    }
}

impl Hub {
    /// `until` is when `choice.hour` comes.
    pub fn start_night(&self, until: u64, choice: NightChoice) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        if until <= now() || until > now() + LONGEST {
            bail!("Choose a time in the next 24 hours.");
        }
        if choice.most == 0 || choice.entries.as_ref().is_some_and(|e| e.is_empty()) {
            bail!("Choose at least one entry and one use.");
        }
        let keyring = state.keyring()?;
        keyring.contents.settings.night = choice.clone();
        keyring.contents.notes.last_night = None;
        keyring.contents.notes.night = Some(Night { started: now(), until, choice, used: 0, full: 0, news: vec![] });
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    pub fn stop_night(&self) -> Result<()> {
        let mut state = self.lock_state();
        state.keyring()?;
        self.end_night(&mut state);
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    pub fn is_quiet(&self) -> bool {
        self.lock_state().is_quiet()
    }

    /// True if it has just ended.
    pub(super) fn end_night_in_time(&self, state: &mut State) -> bool {
        let is_over = state.notes().and_then(|n| n.night.as_ref()).is_some_and(|n| n.until <= now());
        is_over && self.end_night(state)
    }

    pub(super) fn end_night(&self, state: &mut State) -> bool {
        let Some(night) = state.notes_mut().and_then(|n| n.night.take()) else { return false };
        let ended = now().min(night.until);
        let report = state.report(night, ended);
        let text = report.summary();
        if let Some(notes) = state.notes_mut() {
            notes.last_night = Some(report);
        }
        self.emit(Event::Notice(Notice::new("Night mode is over", text, "suggestions")));
        true
    }
}

impl NightReport {
    fn summary(&self) -> String {
        let total: u32 = self.uses.iter().map(|u| u.count).sum();
        let entries: BTreeSet<_> = self.uses.iter().map(|u| &u.entry).collect();
        let many = |count: usize, one: &str, many: &str| if count == 1 { format!("1 {one}") } else { format!("{count} {many}") };
        let mut text = match total {
            0 => "Agents didn't use anything.".to_string(),
            _ => format!("Agents used {}, {}.", many(entries.len(), "entry", "entries"), many(total as usize, "time in total", "times in total")),
        };
        if self.unanswered > 0 {
            text += &format!(" {} had no answer.", many(self.unanswered as usize, "request", "requests"));
        }
        text
    }
}
