//! An agent opens the login page of a website in its browser, and the app fills it in.

use super::{
    agents::{Caller, Look, Need, Stop, stop},
    *,
};
use crate::{
    browser::{Browsers, Done, Login, Part, Spot},
    proto::Reply,
};

/// `the user name, the password and the one-time code`.
fn listed(parts: &[Part]) -> String {
    let names: Vec<_> = parts.iter().map(|part| part.name()).collect();
    match &names[..] {
        [] => String::new(),
        [one] => one.to_string(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

/// Fails if an entry can't be used to log in anywhere.
fn check(entry: &Entry, spots: &[Spot]) -> Result<Login> {
    let name = quoted(&entry.name);
    if entry.hosts.is_empty() {
        bail!("“{}” doesn't say which sites it's for. `akv edit {name} --host HOST` asks the user to add one.", entry.name);
    }
    for spot in spots {
        let field = entry.field(&spot.field)?;
        if field.kind == FieldKind::File || field.value.is_empty() {
            bail!("{} of “{}” is {}.", field.name, entry.name, if field.value.is_empty() { "empty" } else { "a file" });
        }
    }
    let login = Login::of_entry(entry);
    if login.is_empty() && spots.is_empty() {
        bail!("“{}” has no user name, password or one-time code. If it has something else that a page asks for: --fill FIELD=CSS_SELECTOR.", entry.name);
    }
    Ok(login)
}

/// What an agent needs to know about how it went.
fn told(done: &Done, login: &Login, entry: &Entry, host: &str, stay: bool) -> String {
    let given = listed(&done.given);
    if stay {
        let warning = "Press the button yourself. Until the page moves on, whoever reads its fields can see the values, so don't take a snapshot of it before.";
        return format!("Filled in {given} at {host}. {warning}");
    }
    let mut text = format!("Filled in {given} at {host}, and pressed the button. ");
    let (again, new): (Vec<_>, Vec<_>) = done.asks.iter().partition(|part| done.given.contains(part));
    let lacks: Vec<_> = new.into_iter().filter(|part| !login.has(*part)).collect();
    text += &if !lacks.is_empty() {
        format!("Now the page asks for {}, and “{}” doesn't have it.", listed(&lacks), entry.name)
    } else if !again.is_empty() {
        format!("The page asks for {} again, so it may not have liked it. Don't try many times: some sites lock the account.", listed(&again))
    } else if done.was_left {
        "The page didn't move on, so the app took the values out of it. Look at what it says.".into()
    } else {
        "Look at the page to see if you're in.".into()
    };
    text
}

impl Hub {
    /// `browser` is its port or its address, or nothing to look for it. With `spots`, only those fields go in, where the
    /// agent says. With `stay`, the agent presses the button.
    pub(super) fn log_in(&self, caller: &Caller, name: &str, browser: &str, spots: &[Spot], stay: bool) -> Result<Reply, Stop> {
        let (_, entry) = self.find_for(caller, name)?;
        let login = check(&entry, spots)?;
        // The person doesn't have to decide about a page that isn't there.
        let digits = |login: &Login| login.code.as_ref().map_or(0, |code| entry.field(code).and_then(Field::usable).map_or(0, |code| code.value.len()));
        let mut browsers = Browsers::open(browser)?;
        let host = browsers.find(&entry.hosts, digits(&login), !spots.is_empty()).map_err(|error| {
            let hint = if error.0.contains("It's at ") {
                format!(" If that's where this login goes, `akv edit {} --host HOST` asks the user to add it.", quoted(&entry.name))
            } else if error.0.contains("isn't at") {
                " Open its login page there first.".into()
            } else if error.0.contains("isn't asking") {
                " If it is, say where each thing goes: --fill FIELD=CSS_SELECTOR.".into()
            } else {
                String::new()
            };
            Error(error.0 + &hint)
        })?;
        drop(browsers);

        let places: String = spots.iter().map(|spot| format!("\n{} in {}", spot.field, spot.selector)).collect();
        let action = if spots.is_empty() { format!("Log in to {host} in its browser") } else { format!("Fill in a page of {host} in its browser{places}") };
        let digest = digest(&(caller.agent, "login", name, &host, spots, stay));
        let look = |entry: &Entry| {
            check(entry, spots)?;
            if !http::is_allowed(&entry.hosts, &host) {
                bail!("{host} isn't one of the sites of “{}” any more.", entry.name);
            }
            Ok(Look { site: Some(host.clone()), ..Default::default() })
        };
        let need = Need {
            entry: name,
            capabilities: vec![Capability::Run],
            action: &action,
            directory: None,
            may_create: false,
            digest: &digest,
            same: Some(&action),
            check: &look,
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;

        let entry = &permit.entry;
        let login = Login::of_entry(entry);
        let result = Browsers::open(browser).and_then(|mut browsers| {
            if spots.is_empty() {
                return browsers.log_in(&host, &entry.hosts, entry, stay, &|| caller.line.is_connected());
            }
            browsers.place(&host, entry, spots).map(|()| Done { given: vec![Part::Spot], ..Default::default() })
        });
        // A code that goes in is used, whatever comes next.
        let is_used = |field: &str| match &result {
            Ok(done) if spots.is_empty() => done.given.contains(&Part::Code) && login.code.as_deref() == Some(field),
            _ => spots.iter().any(|spot| spot.field == field),
        };
        self.spend_codes(&permit.vault, entry, is_used)?;
        let outcome = match &result {
            Ok(done) if done.given.is_empty() => "Allowed, but the page had gone".into(),
            Ok(done) => format!("Allowed, filled in {}", if spots.is_empty() { listed(&done.given) } else { "the page".into() }),
            Err(_) => "Allowed, but it failed".into(),
        };
        let entry = entry.clone();
        self.used(caller, &[permit], &action, &outcome);
        let done = result?;
        if done.given.is_empty() {
            return stop(format!("The page at {host} isn't asking for anything any more. Open its login page and try again."));
        }
        Ok(Reply { message: Some(told(&done, &login, &entry, &host, stay || !spots.is_empty())), ..Default::default() })
    }
}
