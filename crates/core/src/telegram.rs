//! What the app needs from Telegram: a bot of the person's own that writes to them and hears which button they press. The app
//! always calls and nobody can call it, so it works from any network and nothing in this computer is open to the outside.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{Error, Result, bail, http, proto::HttpRequest};

const API: &str = "https://api.telegram.org";
/// The letters that fit in a message, counted the way Telegram does.
pub const LONGEST: usize = 4096;

/// What it says, and what it does when it's pressed.
pub type Button = (&'static str, String);

pub struct Bot {
    api: String,
    token: String,
}

/// Someone who writes to a bot.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Who {
    pub user: i64,
    pub chat: i64,
}

/// Something that happened in a chat of the bot.
#[derive(Debug, PartialEq)]
pub enum Heard {
    /// A message, only if it's from a person on their own.
    Said {
        who: Who,
        name: String,
        text: String,
    },
    /// A button of a message.
    Pressed {
        press: String,
        who: Who,
        message: i64,
        what: String,
    },
    Other,
}

#[derive(Debug)]
pub struct Update {
    pub id: i64,
    pub heard: Heard,
}

/// Why Telegram didn't do something. Without an answer, the status is 0.
struct Refused {
    status: u16,
    error: Error,
}

impl From<Refused> for Error {
    fn from(refused: Refused) -> Self {
        refused.error
    }
}

// Only what's looked at.
#[derive(Deserialize)]
struct Raw {
    update_id: i64,
    message: Option<Message>,
    callback_query: Option<Press>,
}

#[derive(Deserialize)]
struct Message {
    message_id: i64,
    from: Option<User>,
    chat: Chat,
    text: Option<String>,
}

#[derive(Deserialize)]
struct Press {
    id: String,
    from: User,
    message: Option<Message>,
    data: Option<String>,
}

#[derive(Deserialize)]
struct User {
    id: i64,
    is_bot: bool,
    #[serde(default)]
    first_name: String,
}

#[derive(Deserialize)]
struct Chat {
    id: i64,
    #[serde(default, rename = "type")]
    kind: String,
}

impl From<Raw> for Update {
    fn from(raw: Raw) -> Self {
        let said = |message: Message| {
            let from = message.from.filter(|from| !from.is_bot && message.chat.kind == "private")?;
            Some(Heard::Said { who: Who { user: from.id, chat: message.chat.id }, name: from.first_name, text: message.text? })
        };
        let pressed = |press: Press| {
            let message = press.message?;
            Some(Heard::Pressed { press: press.id, who: Who { user: press.from.id, chat: message.chat.id }, message: message.message_id, what: press.data? })
        };
        let heard = raw.callback_query.and_then(pressed).or_else(|| raw.message.and_then(said));
        Update { id: raw.update_id, heard: heard.unwrap_or(Heard::Other) }
    }
}

impl Bot {
    pub fn new(token: &str) -> Result<Self> {
        let token = token.trim();
        // The tests have a Telegram of their own.
        #[cfg(debug_assertions)]
        if let Some((api, token)) = token.split_once('|') {
            return Ok(Bot { api: api.into(), token: token.into() });
        }
        let is_name = |text: &str| text.len() >= 30 && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !token.split_once(':').is_some_and(|(id, secret)| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()) && is_name(secret)) {
            bail!("That isn’t the token of a bot. It looks like 123456789:AAF-x7…, and BotFather gives it to you.");
        }
        Ok(Bot { api: API.into(), token: token.into() })
    }

    fn ask<T: DeserializeOwned>(&self, method: &str, what: Value) -> std::result::Result<T, Refused> {
        let headers = BTreeMap::from([("Content-Type".to_string(), "application/json".to_string())]);
        let url = format!("{}/bot{}/{method}", self.api, self.token);
        let request = HttpRequest { method: "POST".into(), url, headers, body: what.to_string().into_bytes(), ..Default::default() };
        // The token is part of the address, and that could be part of an error.
        let refused = |status, text: &str| Refused { status, error: Error(text.replace(&self.token, "[token hidden]")) };
        let answer = http::as_it_is(request).and_then(|ready| http::send(&ready)).map_err(|error| refused(0, &error.0))?;
        #[derive(Deserialize)]
        struct Said<T> {
            result: Option<T>,
            #[serde(default)]
            description: String,
        }
        let said: Option<Said<T>> = serde_json::from_slice(&answer.body).ok();
        let status = answer.status;
        Err(match (status, said) {
            (200, Some(Said { result: Some(result), .. })) => return Ok(result),
            (401 | 404, _) => refused(status, "Telegram doesn’t know that token. Copy it again from BotFather."),
            (403, _) => refused(status, "The bot can’t write to you. Open its chat on your phone and press Start."),
            (409, _) => refused(status, "Something else is listening to the same bot, maybe another computer. Each one needs a bot of its own."),
            (_, Some(Said { description, .. })) if !description.is_empty() => refused(status, &format!("Telegram said: {description}")),
            _ => refused(status, &format!("Telegram gave an answer the app doesn’t understand ({status}).")),
        })
    }

    /// The same for what doesn't matter if it's too late: the message is gone, says that already, or nobody waits any more.
    fn ask_in_time(&self, method: &str, what: Value) -> Result<()> {
        match self.ask::<Value>(method, what) {
            Err(Refused { error, status }) if status != 400 => Err(error),
            _ => Ok(()),
        }
    }

    /// The name that people find it by, without the @.
    pub fn name(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Me {
            username: String,
        }
        Ok(self.ask::<Me>("getMe", json!({}))?.username)
    }

    /// `text` is HTML. Returns the number of the message, unless Telegram doesn't take it.
    pub fn say(&self, chat: i64, text: &str, buttons: &[Vec<Button>]) -> Result<Option<i64>> {
        // What it says is only for that chat.
        match self.ask::<Message>("sendMessage", with_text(json!({ "chat_id": chat, "protect_content": true }), text, buttons)) {
            Err(Refused { status: 400, .. }) => Ok(None),
            sent => Ok(Some(sent?.message_id)),
        }
    }

    /// Says something else in a message that's already there.
    pub fn change(&self, chat: i64, message: i64, text: &str, buttons: &[Vec<Button>]) -> Result<()> {
        self.ask_in_time("editMessageText", with_text(json!({ "chat_id": chat, "message_id": message }), text, buttons))
    }

    /// Takes the buttons of a message away.
    pub fn close(&self, chat: i64, message: i64) -> Result<()> {
        self.ask_in_time("editMessageReplyMarkup", json!({ "chat_id": chat, "message_id": message }))
    }

    /// Lets the phone know that a button did something, with a few words if there are any.
    pub fn nod(&self, press: &str, text: &str) -> Result<()> {
        self.ask_in_time("answerCallbackQuery", json!({ "callback_query_id": press, "text": cut(text, 200).0 }))
    }

    /// What has happened since the update number `from`. If nothing has, waits up to `seconds` for something.
    pub fn listen(&self, from: i64, seconds: u64) -> Result<Vec<Update>> {
        let what = json!({ "offset": from, "timeout": seconds, "allowed_updates": ["message", "callback_query"] });
        Ok(self.ask::<Vec<Raw>>("getUpdates", what)?.into_iter().map(Update::from).collect())
    }
}

fn with_text(mut what: Value, text: &str, buttons: &[Vec<Button>]) -> Value {
    let button = |(text, what): &Button| json!({ "text": text, "callback_data": what });
    let rows: Vec<Vec<_>> = buttons.iter().map(|row| row.iter().map(button).collect()).collect();
    what["text"] = text.into();
    what["parse_mode"] = "HTML".into();
    what["link_preview_options"] = json!({ "is_disabled": true });
    what["reply_markup"] = json!({ "inline_keyboard": rows });
    what
}

/// Text that says what it says, whatever it has in it.
pub fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The same without anything to click. Telegram makes a link of whatever looks like one, and an agent could write the name
/// of a site in a message that seems to come from the app. Something without a width in the middle is enough.
pub fn without_links(text: &str) -> String {
    let mut plain = String::new();
    let mut letters = text.chars().peekable();
    while let Some(letter) = letters.next() {
        plain.push(letter);
        if matches!(letter, '.' | ':' | '@') && letters.peek().is_some_and(|next| !next.is_whitespace()) {
            plain.push('\u{2060}');
        }
    }
    escaped(&plain)
}

/// The first letters of a text, and whether that's all of it.
pub fn cut(text: &str, most: usize) -> (String, bool) {
    let mut left = most;
    let fits = |c: &char| {
        let fits = c.len_utf16() <= left;
        left = left.saturating_sub(c.len_utf16());
        fits
    };
    let start: String = text.chars().take_while(fits).collect();
    let is_all = start.len() == text.len();
    (start, is_all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_has_a_shape() {
        let good = format!("123456789:{}", "aB3_-".repeat(7));
        assert!(Bot::new(&format!(" {good}\n")).is_ok());
        for bad in ["", "hello", "123456789:", "123456789:short", &format!("bot{good}"), &format!("{good}/getMe?"), &good.replace(':', "")] {
            assert!(Bot::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_hears_people_on_their_own() {
        let heard = |text: &str| Update::from(serde_json::from_str::<Raw>(text).unwrap()).heard;
        let ana = r#""from":{"id":7,"is_bot":false,"first_name":"Ana"}"#;
        let said =
            |from: &str, kind: &str| format!(r#"{{"update_id":1,"message":{{"message_id":3,{from},"chat":{{"id":9,"type":"{kind}"}},"date":1,"text":"hi"}}}}"#);
        assert_eq!(heard(&said(ana, "private")), Heard::Said { who: Who { user: 7, chat: 9 }, name: "Ana".into(), text: "hi".into() });
        for odd in [said(ana, "group"), said(&ana.replace("false", "true"), "private"), r#"{"update_id":1,"poll":{}}"#.into()] {
            assert_eq!(heard(&odd), Heard::Other, "{odd}");
        }
        // An old message comes without its text.
        let press = format!(
            r#"{{"update_id":2,"callback_query":{{"id":"44",{ana},"message":{{"chat":{{"id":9}},"message_id":3,"date":0}},"chat_instance":"1","data":"x:no"}}}}"#
        );
        assert_eq!(heard(&press), Heard::Pressed { press: "44".into(), who: Who { user: 7, chat: 9 }, message: 3, what: "x:no".into() });
    }

    #[test]
    fn cuts_as_telegram_counts() {
        for (text, most, expected, is_all) in
            [("hello", 5, "hello", true), ("hello", 4, "hell", false), ("a😀b", 3, "a😀", false), ("a😀b", 2, "a", false), ("", 0, "", true)]
        {
            assert_eq!(cut(text, most), (expected.to_string(), is_all), "{text} {most}");
        }
    }

    #[test]
    fn shows_text_as_it_is() {
        assert_eq!(escaped("a < b && c > <b>d</b>"), "a &lt; b &amp;&amp; c &gt; &lt;b&gt;d&lt;/b&gt;");
        let plain = without_links("Go to https://evil.example.com, or @evil. <Now>.");
        assert!(["://", ".example", ".com", "@evil"].iter().all(|link| !plain.contains(link)), "{plain}");
        assert_eq!(plain.replace('\u{2060}', ""), "Go to https://evil.example.com, or @evil. &lt;Now&gt;.");
    }

    #[test]
    #[ignore = "needs the internet"]
    fn telegram_refuses_a_made_up_token() {
        let error = Bot::new(&format!("123456789:{}", "a".repeat(35))).unwrap().name().unwrap_err();
        assert!(error.0.contains("doesn’t know that token"), "{error}");
    }
}
