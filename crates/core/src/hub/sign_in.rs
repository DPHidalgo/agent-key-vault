//! Signing in to a service with the browser, for an entry of the vault.

use super::*;
use crate::{
    model::OAuth,
    oauth::{self, About, Attempt, CLIENT_ID, CLIENT_SECRET},
    proto::{HttpAnswer, WantedField},
};

/// What the browser opens, and where it goes after that.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInPage {
    pub url: String,
    pub redirect: String,
    /// If it doesn't, the person has to bring the address where it ended.
    pub comes_back: bool,
}

impl Hub {
    fn signing(&self) -> MutexGuard<'_, Option<Arc<Attempt>>> {
        self.signing.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(super) fn is_signing_in(&self) -> bool {
        self.signing().is_some()
    }

    /// Prepares the page for the browser. If the person had another one open, that one isn't good any more.
    pub fn start_sign_in(&self, vault: &str, id: &str, request: Option<&str>) -> Result<SignInPage> {
        self.stop_sign_in();
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        // The agent that waits for this has to wait a bit more.
        for request in state.requests.iter_mut().filter(|r| Some(r.id.as_str()) == request) {
            request.expires = request.expires.max(now() + 2 * ONCE_LASTS);
        }
        drop(state);
        let mut entry = self.entry(vault, id)?;
        if let Some(oauth) = entry.oauth.as_ref().filter(|oauth| !oauth.register.is_empty() && !oauth::has_client(&entry)) {
            self.keep(vault, id, &oauth::register(oauth)?)?;
            entry = self.entry(vault, id)?;
        }
        let attempt = Arc::new(Attempt::new(&entry)?);
        let page = SignInPage { url: attempt.page.clone(), redirect: attempt.redirect.clone(), comes_back: attempt.comes_back() };
        *self.signing() = Some(attempt);
        Ok(page)
    }

    /// The page of the service, to open it in the browser.
    pub fn sign_in_page(&self) -> Result<String> {
        self.signing().as_ref().map(|attempt| attempt.page.clone()).ok_or_else(|| Error("Nobody is signing in.".into()))
    }

    /// Waits until the person says yes in the page that's open, and keeps the tokens. If an agent asked for it, it hears
    /// about it.
    pub fn finish_sign_in(&self, page: &str, vault: &str, id: &str, request: Option<&str>, message: &str) -> Result<()> {
        let attempt = self.signing().clone().filter(|attempt| attempt.page == page).ok_or_else(|| Error(oauth::CANCELLED.into()))?;
        let result = attempt.wait(|code| self.keep_tokens(&attempt, vault, id, code));
        let mut signing = self.signing();
        if signing.as_ref().is_some_and(|one| Arc::ptr_eq(one, &attempt)) {
            *signing = None;
        }
        drop(signing);
        result?;
        let mut state = self.lock_state();
        // It may have stopped waiting, and the tokens are good anyway.
        if let Some(request) = request.and_then(|request| Self::waiting(&mut state, request).ok()) {
            let vault = state.home_of(vault, id);
            return self.filled(state, &request, &vault, id, message);
        }
        Ok(())
    }

    /// Takes the address where the browser ended, if it couldn't come back.
    pub fn paste_sign_in(&self, address: &str) -> Result<()> {
        self.signing().as_ref().ok_or_else(|| Error("Nobody is signing in.".into()))?.paste(address)
    }

    pub fn stop_sign_in(&self) {
        if let Some(attempt) = self.signing().take() {
            attempt.stop();
        }
    }

    fn keep_tokens(&self, attempt: &Attempt, vault: &str, id: &str, code: &str) -> Result<()> {
        let _one_at_a_time = self.renewing.lock().unwrap_or_else(|p| p.into_inner());
        let entry = self.entry(vault, id)?;
        let place = entry.oauth.as_ref().map(|oauth| oauth.about().page).unwrap_or_default();
        let result = attempt.change(&entry, code, |request| ask_for_tokens(request, &entry)).and_then(|(answer, renew)| {
            let token = http::pick(&answer.body, "access_token").map_err(|_| Error("the service gave no token".into()))?;
            let mut fields = vec![Field::new(&oauth::line(&entry, oauth::ACCESS_TOKEN), &token, FieldKind::Secret).until(until(&answer, &renew.lasts))];
            let next = http::pick(&answer.body, "refresh_token").ok();
            fields.extend(next.map(|next| Field::new(&oauth::line(&entry, oauth::REFRESH_TOKEN), &next, FieldKind::Secret)));
            Ok((fields, renew))
        });
        let mut state = self.lock_state();
        let vault = state.home_of(vault, id);
        let outcome = if result.is_ok() { "Saved" } else { "Failed" };
        state.record(APP, &vault, &entry.name, &format!("Signed in with the browser at {place}"), outcome);
        let (fields, renew) = result.map_err(|e| Error(format!("Couldn't sign in: {}.", e.0.trim_end_matches('.'))))?;
        state.vault(&vault)?.change(&self.backups(), |contents| {
            let saved = contents.refresh(id, &fields)?;
            // What was wrong with the ones it had is no longer true.
            saved.tested = None;
            if fields.len() > 1 && saved.renew.as_ref().is_none_or(|old| oauth::is_ours(old, &entry)) {
                saved.renew = Some(renew);
            }
            Ok(())
        })?;
        drop(state);
        self.announce();
        Ok(())
    }
}

/// Asks for tokens, and says why if there are none.
pub(super) fn ask_for_tokens(request: &WebRequest, entry: &Entry) -> Result<HttpAnswer> {
    let ready = http::prepare(&request.http(), entry, true)?;
    let answer = http::send(&ready)?;
    match oauth::refusal(&answer) {
        Some(reason) => Err(Error(http::hide_text(&reason, &ready))),
        None => Ok(answer),
    }
}

/// When a token stops working. Most services say how many seconds it lasts, and some say when it ends.
pub(super) fn until(answer: &HttpAnswer, lasts: &str) -> u64 {
    let lasts = if lasts.is_empty() { None } else { http::pick(&answer.body, lasts).ok() };
    lasts.map_or(0, |text| match text.parse::<f64>() {
        Ok(seconds) => now() + (seconds.clamp(0.0, 1e10) * 1000.0) as u64,
        Err(_) => crate::when::moment(&text).unwrap_or(0),
    })
}

/// Completes what an agent wants the person to sign in to with what the app knows. Where an entry signs in is for the
/// person to decide, so all an agent can do about it is ask for more scopes.
pub(super) fn prepare_request(wanted: &mut CredentialRequest, entry: Option<&Entry>) -> Result<Option<About>> {
    let Some(mut asked) = wanted.oauth.take() else { return Ok(None) };
    let is_said = [&asked.service, &asked.authorize, &asked.token].iter().any(|text| !text.is_empty());
    asked.redirect.clear();
    if is_said {
        asked.clean()?;
    }
    let oauth = match entry.and_then(|e| Some((e, e.oauth.clone()?))) {
        Some((entry, known)) if is_said && !known.is_at(&asked) => {
            bail!("“{}” signs in at {}, and only the user can change that. Use another entry.", entry.name, known.about().page)
        }
        Some((_, mut known)) => {
            known.scopes.extend(asked.scopes);
            known.clean()?;
            known
        }
        None if is_said => asked,
        // An entry named Spotify is for Spotify.
        None => match oauth::named(&wanted.entry) {
            Some(provider) => OAuth { service: provider.name.into(), ..asked },
            None => bail!("Say where the user signs in, such as `--sign-in google` or `--sign-in https://mcp.example.com`."),
        },
    };
    let about = oauth.about();
    if oauth.register.is_empty() && entry.is_none_or(|e| !oauth::has_client(e)) && !wanted.fields.iter().any(|f| f.name.ends_with(CLIENT_ID)) {
        let from = |what: &str| WantedField { hint: format!("{what} {} gives you", about.name), ..Default::default() };
        let id = WantedField { name: CLIENT_ID.into(), kind: FieldKind::Text, ..from("The one") };
        let secret = WantedField { name: CLIENT_SECRET.into(), ..from("If") };
        wanted.fields.splice(..0, [id, secret]);
    }
    if wanted.hosts.is_empty() && entry.is_none_or(|e| e.hosts.is_empty()) {
        wanted.hosts = about.hosts.iter().map(|host| host.to_string()).collect();
    }
    if wanted.url.is_empty() {
        wanted.url = about.apps.into();
    }
    wanted.oauth = Some(oauth);
    Ok(Some(about))
}
