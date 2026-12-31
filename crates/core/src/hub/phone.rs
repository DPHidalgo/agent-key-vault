//! Answering from the phone. If nobody answers at the computer, the app writes to the person through a Telegram bot of their
//! own, and the button they press there counts as if they had pressed it here. It's only for what can be judged from there:
//! everything else says that it waits at the computer. Values never go out, even if an agent writes one in what it asks for.

use std::{sync::atomic::AtomicBool, time::Instant};

use qrcode::{Color, QrCode};

use super::*;
use crate::{
    crypto,
    redact::redact_text,
    telegram::{Bot, Button, Heard, LONGEST, Update, Who, cut, escaped, without_links},
};

/// How often it looks at whether something waits. That doesn't go out of this computer.
const REST: Duration = Duration::from_secs(1);
/// The same in the middle of a conversation.
const SHORT_REST: Duration = Duration::from_millis(100);
/// How long Telegram waits for news before it says there are none, in seconds.
const LISTENS: u64 = 5;
/// After something goes wrong it tries again, but less and less often.
const FIRST_PAUSE: u64 = 5 * 1000;
const LONGEST_PAUSE: u64 = 5 * MINUTE;
/// An agent that asks for many things doesn't fill the phone. The rest go when these are answered.
const MOST_SHOWN: usize = 5;
/// A press just after a message arrives could be for the one that was in its place.
const SETTLES_AFTER: u64 = 1000;
/// How much of what it's about goes in the first message, and the messages that the rest can take.
const FIRST_PART: usize = 2500;
const MOST_PARTS: usize = 5;
/// The longest line around it.
const LONGEST_LINE: usize = 250;
/// How long the person has to write to their bot.
const PATIENCE: Duration = Duration::from_secs(10 * 60);
const MOST_FAILURES: u32 = 5;
const FROM_THERE: &str = " from the phone";
const AT_COMPUTER: &str = "You have to be at the computer for this one.";
const DISCONNECTED: &str = "✕ This phone isn’t connected any more";
const NOT_TAKEN: &str = "Telegram didn’t take one of the messages. What it was about waits at the computer.";

/// The person's bot, and who they are there. Nobody else can answer.
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Paired {
    token: String,
    /// The bot's name, without the @.
    bot: String,
    /// What the person calls themselves there.
    name: String,
    who: Who,
}

/// What's going on with the phone.
#[derive(Default)]
pub(super) struct Talk {
    /// The first thing it hasn't heard about yet.
    next: i64,
    shown: Vec<Shown>,
    /// When the last message arrived there.
    pub(super) moved: u64,
    trouble: Option<String>,
    failures: u32,
    pub(super) rests_until: u64,
    /// Whose messages can't be answered any more, and why.
    leaving: Option<(Paired, &'static str)>,
}

/// A request that's on the phone.
#[derive(Clone)]
struct Shown {
    request: String,
    title: String,
    message: i64,
    /// Goes in the buttons, so a press can only be for this.
    nonce: String,
    /// They've seen all of it, so they can say yes.
    is_whole: bool,
    /// How it ended, if they answered there.
    outcome: Option<&'static str>,
}

impl Shown {
    /// What stays of it.
    fn ended(&self, how: &str) -> String {
        format!("{how}: {}", without_links(&cut(&self.title, LONGEST_LINE).0))
    }
}

/// How a request looks there.
struct Card {
    text: String,
    buttons: Vec<Vec<Button>>,
    /// They can say yes to it as it is.
    is_whole: bool,
    /// What they have to read first, if it didn't fit.
    rest: Vec<String>,
}

/// A bot that waits for its person to write to it.
pub(super) struct Linking {
    bot: Bot,
    token: String,
    name: String,
    code: String,
    is_over: AtomicBool,
}

/// How the person finds their bot from the phone.
#[derive(Serialize)]
pub struct PhonePage {
    pub bot: String,
    /// What they send it, so it knows that it's them.
    pub code: String,
    /// The same as a link in a QR code: how many squares it has on each side, and the lines of an SVG that draw it.
    pub side: usize,
    pub squares: String,
}

/// Where requests go when nobody is at the computer.
#[derive(Serialize)]
pub struct Phone {
    pub bot: String,
    pub name: String,
    /// Why it isn't working.
    pub trouble: Option<String>,
}

/// Whether a yes from there is enough. A new place, deleting something and an agent that can't prove who it is need a
/// proper look, and so does anything if only Touch ID or the password can approve.
fn is_for_phone(request: &Request, settings: &Settings) -> bool {
    let is_simple = match &request.kind {
        RequestKind::Plan { needs, .. } => needs.iter().all(|need| need.careful.is_empty() && !need.outside),
        _ => request.is_plain(),
    };
    is_simple && matches!(request.trust, Trust::Verified | Trust::Confirmed | Trust::Remote) && !settings.confirm
}

/// What a request is, the line under it, everything there is to it in the words of the agent, and what to know about it.
fn parts(request: &Request) -> (String, String, String, Vec<String>) {
    let (title, text) = request.headline();
    let titles = |capabilities: &[Capability]| capabilities.iter().map(|c| c.title()).collect::<Vec<_>>().join(", ");
    match &request.kind {
        RequestKind::Access { vault_name, capabilities, action, directory, is_careful, used, site, .. } => {
            let mut notes: Vec<_> = directory.iter().map(|directory| format!("In {directory}")).collect();
            let gives = |capability| capabilities.contains(&capability);
            if request.trust == Trust::Remote && (gives(Capability::Run) || gives(Capability::See)) {
                notes.push("The values go to that computer, and the app can’t tell what happens to them there.".into());
            } else if site.is_some() {
                notes.push("The agent controls that browser, so a bad one could read what the app types there.".into());
            } else if gives(Capability::See) {
                notes.push("The agent reads the value, so it ends up in its conversation.".into());
            }
            notes.extend(used.map(|used| format!("It’s been used {used} times in 24 hours. That’s all you allow, so each one asks.")));
            notes.extend(is_careful.then(|| "You handle this one with care.".to_string()));
            (title, format!("{vault_name} · {}", titles(capabilities)), action.clone(), notes)
        }
        RequestKind::Plan { reason, needs, minutes, uses, .. } => {
            let needs = needs.iter().map(|need| format!("{} in {}: {}", need.entry_name, need.vault_name, titles(&need.capabilities)));
            let all = [format!("{reason}\n")].into_iter().chain(needs).collect::<Vec<_>>().join("\n");
            let lasts = format!("For {} and up to {uses} uses. Deleting, new places and what has its own rule still ask.", plan::long(*minutes));
            (title, String::new(), all, vec![lasts])
        }
        RequestKind::Credentials { .. } => (title, String::new(), text, vec![]),
        _ => (title, text, String::new(), vec![]),
    }
}

impl Card {
    /// `hide` takes values out of a text.
    fn new(request: &Request, settings: &Settings, nonce: &str, hide: impl Fn(&str) -> String) -> Self {
        let (title, about, all, mut notes) = parts(request);
        // Whatever is longer than this isn't what it looks like.
        let has_long_line = [&title, &about].into_iter().chain(&notes).any(|line| !cut(&hide(line), LONGEST_LINE).1);
        let all = hide(&all);
        let (first, is_whole) = cut(&all, FIRST_PART);
        let mut rest = Vec::new();
        let mut left = &all[first.len()..];
        while !left.is_empty() {
            let (part, _) = cut(left, LONGEST);
            left = &left[part.len()..];
            rest.push(part);
        }
        let press = |text, what: &str| (text, format!("{nonce}:{what}"));
        let refuse = press(if matches!(request.kind, RequestKind::Brake { .. }) { "Keep it stopped" } else { "Refuse" }, "no");
        let can_allow = is_for_phone(request, settings) && rest.len() <= MOST_PARTS && !has_long_line;
        let buttons = match can_allow {
            false => vec![vec![refuse]],
            true if !is_whole => vec![vec![press("Show all of it", "all"), refuse]],
            true => vec![allowing(request, &press), vec![refuse]],
        };
        let minutes = request.expires.saturating_sub(now()).div_ceil(MINUTE);
        if !can_allow {
            notes.push(if settings.confirm { format!("{AT_COMPUTER} That’s what your settings say.") } else { AT_COMPUTER.into() });
        }
        notes.push(if minutes == 1 { "It waits for one more minute.".into() } else { format!("It waits for {minutes} more minutes.") });
        let line = |text: &str| without_links(&cut(&hide(text), LONGEST_LINE).0);
        let mut lines = vec![format!("<b>{}</b>", line(&title))];
        lines.extend((!about.is_empty()).then(|| line(&about)));
        lines.extend((!first.is_empty()).then(|| format!("<pre>{}{}</pre>", escaped(&first), if is_whole { "" } else { "…" })));
        lines.extend(notes.iter().map(|note| line(note)));
        Card { text: lines.join("\n"), buttons, is_whole: can_allow && is_whole, rest: if can_allow { rest } else { vec![] } }
    }
}

/// The ways to say yes.
fn allowing(request: &Request, press: &dyn Fn(&'static str, &str) -> Button) -> Vec<Button> {
    match &request.kind {
        RequestKind::Plan { .. } => vec![press("Allow all of it", "once")],
        // What doesn't exist yet can't be allowed for longer.
        RequestKind::Access { is_once: false, entry: Some(_), .. } => vec![press("Allow once", "once"), press("Allow for an hour", "hour")],
        _ => vec![press("Allow once", "once")],
    }
}

impl State {
    fn paired(&self) -> Option<&Paired> {
        self.keyring.as_ref()?.contents.phone.as_ref()
    }

    pub(super) fn phone(&self) -> Option<Phone> {
        self.paired().map(|paired| Phone { bot: paired.bot.clone(), name: paired.name.clone(), trouble: self.phone.trouble.clone() })
    }

    /// Nobody can answer from there any more, and the messages that are there should say so.
    pub(super) fn leave_phone(&mut self, why: &'static str) {
        let Some(paired) = self.paired().cloned() else { return };
        let Talk { next, shown, leaving, .. } = std::mem::take(&mut self.phone);
        let leaving = leaving.or_else(|| (!shown.is_empty()).then_some((paired, why)));
        self.phone = Talk { next, shown, leaving, ..Default::default() };
    }

    /// Takes out what shouldn't leave this computer. An agent may have written a value where it doesn't belong.
    fn hide(&self, text: &str) -> String {
        let is_value = |f: &&Field| f.kind != FieldKind::Text && f.value.trim().len() >= leaks::SHORTEST;
        let earlier = self.entries().flat_map(|(_, e)| &e.previous).flat_map(|version| &version.fields);
        let fields: Vec<_> = self.entries().flat_map(|(_, e)| &e.fields).chain(earlier).filter(is_value).cloned().collect();
        redact_text(text, &fields, &[])
    }

    /// The messages whose requests are over, with what they should say.
    fn over(&self) -> Vec<(i64, String)> {
        let how = |shown: &Shown| {
            let state = self.requests.iter().find(|r| r.id == shown.request).map(|r| &r.state);
            Some(match state {
                Some(RequestState::Waiting) => return None,
                _ if shown.outcome.is_some() => shown.outcome?,
                Some(RequestState::Approved) => "✓ Answered at the computer",
                Some(RequestState::Refused) => "✕ Refused at the computer",
                Some(RequestState::Expired) | None => "✕ Nobody answered in time",
            })
        };
        self.phone.shown.iter().filter_map(|shown| Some((shown.message, shown.ended(how(shown)?)))).collect()
    }

    /// The first request that has waited long enough and isn't there yet.
    fn next_for_phone(&self) -> Option<(Card, Shown)> {
        let settings = self.settings();
        // Whoever is asleep doesn't want to hear the phone.
        if self.paused || self.is_quiet() || self.phone.shown.len() >= MOST_SHOWN {
            return None;
        }
        let has_waited = |r: &&Request| r.state == RequestState::Waiting && r.created + settings.phone_seconds as u64 * 1000 <= now();
        let request = self.requests.iter().filter(has_waited).find(|r| !self.phone.shown.iter().any(|shown| shown.request == r.id))?;
        let nonce = random_text(16);
        let card = Card::new(request, &settings, &nonce, |text| self.hide(text));
        let title = self.hide(&request.headline().0);
        let shown = Shown { request: request.id.clone(), title, message: 0, nonce, is_whole: card.is_whole, outcome: None };
        Some((card, shown))
    }
}

impl Hub {
    fn linking(&self) -> MutexGuard<'_, Option<Arc<Linking>>> {
        self.linking.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn is_linking(&self) -> bool {
        self.linking().is_some()
    }

    // MARK: Connecting

    /// Checks the token of the person's bot, and says how to find it from the phone.
    pub fn start_phone(&self, token: &str) -> Result<PhonePage> {
        self.stop_linking();
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        state.keyring()?;
        drop(state);
        let bot = Bot::new(token)?;
        let name = bot.name()?;
        let code = crypto::new_code()[..11].to_string();
        let qr = QrCode::new(format!("https://t.me/{name}?start={code}")).map_err(|e| Error(e.to_string()))?;
        let side = qr.width();
        let dark = qr.to_colors().into_iter().enumerate().filter(|(_, color)| *color == Color::Dark);
        let squares = dark.map(|(at, _)| format!("M{} {}h1v1h-1z", at % side, at / side)).collect();
        *self.linking() = Some(Arc::new(Linking { bot, token: token.trim().into(), name: name.clone(), code: code.clone(), is_over: AtomicBool::new(false) }));
        Ok(PhonePage { bot: name, code, side, squares })
    }

    /// Waits until the person sends the code to their bot, and returns what they call themselves there.
    pub fn finish_phone(&self, code: &str) -> Result<String> {
        let linking = self.linking().clone().filter(|linking| linking.code == code).ok_or_else(|| Error(oauth::CANCELLED.into()))?;
        let result = self.link(&linking);
        let mut current = self.linking();
        if current.as_ref().is_some_and(|one| Arc::ptr_eq(one, &linking)) {
            *current = None;
        }
        result
    }

    fn link(&self, linking: &Linking) -> Result<String> {
        let Linking { bot, token, name: bot_name, code, is_over } = linking;
        let until = Instant::now() + PATIENCE;
        let (mut next, mut failures, mut wrong) = (0, 0, 0);
        loop {
            if is_over.load(Ordering::Relaxed) {
                return Err(Error(oauth::CANCELLED.into()));
            }
            if Instant::now() > until {
                bail!("Nobody wrote to the bot, so nothing changed. Try again.");
            }
            let updates = match bot.listen(next, LISTENS) {
                Ok(updates) => updates,
                // The app itself may still be listening from before.
                Err(_) if failures < MOST_FAILURES => {
                    failures += 1;
                    std::thread::sleep(REST);
                    continue;
                }
                Err(error) => return Err(error),
            };
            failures = 0;
            for Update { id, heard } in updates {
                next = id + 1;
                let Heard::Said { who, name, text } = heard else { continue };
                // Whoever opens the chat without the link says this without knowing it.
                let said = text.strip_prefix("/start").unwrap_or(&text);
                if *crypto::letters_of(said) != *crypto::letters_of(code) {
                    wrong += 1;
                    let is_code = if said.trim().is_empty() { "Hi! Send me the code that’s" } else { "That isn’t the code. It’s" };
                    // It could be anyone, and as many times as they want.
                    if wrong <= MOST_FAILURES {
                        let _ = bot.say(who.chat, &format!("{is_code} in the window of Agent Key Vault, in your computer."), &[]);
                    }
                    continue;
                }
                let mut state = self.lock_state();
                state.leave_phone(DISCONNECTED);
                state.phone.next = next;
                state.keyring()?.contents.phone = Some(Paired { token: token.clone(), bot: bot_name.clone(), name: name.clone(), who });
                self.save_keyring(&mut state)?;
                state.record(APP, "", "", &format!("Let {name} answer from the phone, with @{bot_name}"), "Saved");
                drop(state);
                self.announce();
                let _ = bot.say(who.chat, "Connected. When an agent needs you and nobody answers at the computer, I’ll write to you here.", &[]);
                return Ok(name);
            }
        }
    }

    /// If the person was connecting a phone, they aren't any more.
    pub fn stop_linking(&self) {
        if let Some(linking) = self.linking().take() {
            linking.is_over.store(true, Ordering::Relaxed);
        }
    }

    pub fn forget_phone(&self) -> Result<()> {
        let mut state = self.lock_state();
        state.leave_phone(DISCONNECTED);
        if state.keyring()?.contents.phone.take().is_some() {
            self.save_keyring(&mut state)?;
            state.record(APP, "", "", "Nobody can answer from the phone any more", "Saved");
        }
        drop(state);
        self.announce();
        Ok(())
    }

    // MARK: Asking there

    /// One round of the conversation, and how long to rest before the next. Nothing goes out unless something waits.
    pub fn phone_turn(&self) -> Duration {
        let result = self.talk();
        let mut state = self.lock_state();
        let talk = &mut state.phone;
        let trouble = match result {
            Ok(false) => return REST,
            Ok(true) => {
                talk.failures = 0;
                None
            }
            Err(error) => {
                talk.rests_until = now() + (FIRST_PAUSE << talk.failures.min(10)).min(LONGEST_PAUSE);
                talk.failures += 1;
                Some(error.0)
            }
        };
        if talk.trouble != trouble {
            talk.trouble = trouble;
            drop(state);
            self.announce();
        }
        SHORT_REST
    }

    /// False if there was nothing to talk about.
    fn talk(&self) -> Result<bool> {
        if self.is_linking() {
            return Ok(false);
        }
        let mut state = self.lock_state();
        if let Some((paired, why)) = state.phone.leaving.take() {
            let shown = std::mem::take(&mut state.phone.shown);
            drop(state);
            let bot = Bot::new(&paired.token)?;
            // If it can't be reached now, they just can't be answered.
            let _ = shown.iter().try_for_each(|one| bot.change(paired.who.chat, one.message, &one.ended(why), &[]));
            return Ok(false);
        }
        let Some(paired) = state.paired().cloned().filter(|_| state.phone.rests_until <= now()) else { return Ok(false) };
        let over = state.over();
        drop(state);
        let bot = Bot::new(&paired.token)?;
        let mut has_talked = !over.is_empty();
        for (message, text) in over {
            bot.change(paired.who.chat, message, &text, &[])?;
            self.lock_state().phone.shown.retain(|shown| shown.message != message);
        }
        loop {
            let Some((card, mut shown)) = self.lock_state().next_for_phone() else { break };
            let message = bot.say(paired.who.chat, &card.text, &card.buttons)?;
            shown.message = message.unwrap_or_default();
            let mut state = self.lock_state();
            state.phone.moved = now();
            // The ones behind it don't have to wait for this one.
            state.phone.shown.push(shown);
            if message.is_none() {
                bail!("{NOT_TAKEN}");
            }
        }
        let state = self.lock_state();
        let (next, is_waiting) = (state.phone.next, !state.phone.shown.is_empty());
        drop(state);
        if is_waiting {
            has_talked = true;
            for update in bot.listen(next, LISTENS)? {
                self.hear(&bot, &paired, update)?;
            }
        }
        Ok(has_talked)
    }

    fn hear(&self, bot: &Bot, paired: &Paired, update: Update) -> Result<()> {
        let mut state = self.lock_state();
        state.phone.next = update.id + 1;
        let Heard::Pressed { press, who, message, what } = update.heard else { return Ok(()) };
        // Anyone can write to a bot.
        if who != paired.who {
            return Ok(());
        }
        let (nonce, what) = what.split_once(':').unwrap_or_default();
        let shown = state.phone.shown.iter().find(|shown| shown.message == message && shown.nonce == nonce).cloned();
        let has_settled = state.phone.moved + SETTLES_AFTER <= now();
        drop(state);
        let Some(shown) = shown else {
            bot.nod(&press, "That one is over.")?;
            return bot.close(who.chat, message);
        };
        if !has_settled {
            return bot.nod(&press, "Something had just arrived, so that didn’t count. Press it again.");
        }
        if what == "all" {
            bot.nod(&press, "")?;
            return self.show_all(bot, who.chat, &shown);
        }
        let outcome = self.answer_there(&shown, what);
        if let Ok(outcome) = outcome {
            let mut state = self.lock_state();
            state.phone.shown.iter_mut().filter(|one| one.message == message).for_each(|one| one.outcome = Some(outcome));
        }
        bot.nod(&press, outcome.as_ref().map_or_else(|error| error.0.as_str(), |outcome| outcome))
    }

    /// What the person pressed. Nothing of what let them do it has to be the same as when the message went out.
    fn answer_there(&self, shown: &Shown, what: &str) -> Result<&'static str> {
        let mut state = self.lock_state();
        let request = Self::waiting(&mut state, &shown.request)?;
        let can_allow = shown.is_whole && is_for_phone(&request, &state.settings());
        drop(state);
        let answer = |allow, lasts| Answer { allow, lasts, whole_vault: false, message: String::new(), number: None };
        let (lasts, outcome) = match what {
            "no" => {
                self.answer_from(&request.id, answer(false, Lasts::Once), FROM_THERE)?;
                return Ok("✕ Refused");
            }
            _ if !can_allow => bail!("{AT_COMPUTER}"),
            "once" => (Lasts::Once, "✓ Allowed once"),
            "hour" => (Lasts::Hour, "✓ Allowed for an hour"),
            _ => bail!("That isn’t an answer."),
        };
        let long = if lasts == Lasts::Hour { ", for an hour" } else { "" };
        let said = format!("Yes{FROM_THERE}{long}");
        if let RequestKind::Plan { reason, needs, minutes, uses, .. } = &request.kind {
            let all = needs.iter().map(|need| (need.entry.clone(), need.capabilities.clone())).collect();
            self.allow_plan(&request.id, &all, *minutes, *uses, "")?;
            self.lock_state().record(&request.agent, "", "", &plan::text(reason, needs), &said);
            return Ok("✓ Allowed");
        }
        self.answer_from(&request.id, answer(true, lasts), FROM_THERE)?;
        if let RequestKind::Access { vault, entry_name, action, .. } = &request.kind {
            self.lock_state().record(&request.agent, vault, entry_name, action, &said);
        }
        Ok(outcome)
    }

    /// Sends what didn't fit, and asks after it.
    fn show_all(&self, bot: &Bot, chat: i64, shown: &Shown) -> Result<()> {
        let mut state = self.lock_state();
        let Ok(request) = Self::waiting(&mut state, &shown.request) else { return Ok(()) };
        let Card { text, rest, .. } = Card::new(&request, &state.settings(), &shown.nonce, |text| state.hide(text));
        drop(state);
        if rest.is_empty() {
            return Ok(());
        }
        bot.change(chat, shown.message, &text, &[])?;
        let sent = |message: Option<i64>| message.ok_or_else(|| Error(NOT_TAKEN.into()));
        for part in rest {
            let part = if part.trim().is_empty() { "(Only empty lines.)".into() } else { format!("<pre>{}</pre>", escaped(&part)) };
            sent(bot.say(chat, &part, &[])?)?;
        }
        let press = |text, what: &str| (text, format!("{}:{what}", shown.nonce));
        let message = sent(bot.say(chat, "That’s all of it.", &[allowing(&request, &press), vec![press("Refuse", "no")]])?)?;
        let mut state = self.lock_state();
        state.phone.moved = now();
        for one in state.phone.shown.iter_mut().filter(|one| one.message == shown.message) {
            (one.message, one.is_whole) = (message, true);
        }
        Ok(())
    }
}
