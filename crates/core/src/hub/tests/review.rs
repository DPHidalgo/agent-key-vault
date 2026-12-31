//! What a review finds, and what agents hear of it.

use super::*;
use crate::{
    proto::{Finding, Problem},
    sign,
};
use Capability::*;
use Decision::*;

const LONG: &str = "k7Qm2Zx9Lr4Tn8Vb3Wd6Yh1Pc5";

/// `same: A(KEY) B(TOKEN)`, or `loose: Codex can send, run: A`.
fn text(finding: &Finding) -> String {
    let word = |value: serde_json::Value| value.as_str().unwrap().to_string();
    let entry = |e: &crate::proto::Flagged| if e.fields.is_empty() { e.name.clone() } else { format!("{}({})", e.name, e.fields.join(" ")) };
    let who = match (&finding.capabilities[..], finding.agent.as_str()) {
        ([], _) => String::new(),
        (some, agent) => {
            let some: Vec<_> = some.iter().map(|c| word(serde_json::to_value(c).unwrap())).collect();
            format!("{} can {}: ", if agent.is_empty() { "anyone" } else { agent }, some.join(", "))
        }
    };
    format!("{}: {who}{}", word(serde_json::to_value(finding.problem).unwrap()), finding.entries.iter().map(entry).collect::<Vec<_>>().join(" "))
}

impl App {
    fn review(&self) -> Vec<String> {
        self.hub.review().unwrap().iter().map(text).collect()
    }

    fn review_as_agent(&self) -> Vec<Finding> {
        self.call(Op::Review { all: false }, 0).findings.unwrap()
    }

    fn found(&self, problem: &str) -> Vec<String> {
        self.review().iter().filter_map(|line| line.strip_prefix(&format!("{problem}: "))).map(String::from).collect()
    }
}

/// One with nothing to say about it.
fn fine(entry: &mut Entry) {
    (entry.description, entry.hosts) = ("What it's for".into(), vec!["api.example.com".into()]);
}

#[test]
fn says_what_could_be_better() {
    let app = app();
    app.add("Fine", fine);
    assert_eq!(app.review(), Vec::<String>::new());

    let tested = |verdict, days: u64| Some(Tested { time: now() - days * DAY, ..Tested::new(verdict, "Whatever") });
    let test = || Some(WebRequest { url: "https://api.example.com/me".into(), ..Default::default() });
    app.add("Refused", |e| {
        fine(e);
        (e.tested, e.test) = (tested(Verdict::Fails, 90), test());
    });
    app.add("Old check", |e| {
        fine(e);
        (e.tested, e.test) = (tested(Verdict::Works, 31), test());
    });
    app.add("New check", |e| {
        fine(e);
        (e.tested, e.test) = (tested(Verdict::Works, 29), test());
    });
    app.add("Over", |e| {
        fine(e);
        e.expires = now() - DAY;
    });
    app.add("Soon", |e| {
        fine(e);
        e.expires = now() + DAY;
    });
    app.add("Later", |e| {
        fine(e);
        e.expires = now() + 60 * DAY;
    });
    app.add("Old token", |e| {
        fine(e);
        e.set("TOKEN", "a-token", FieldKind::Secret, now() - DAY);
        e.set("NEW_TOKEN", "a-token", FieldKind::Secret, now() + MINUTE);
    });
    app.add("Nowhere", |e| e.description = "Something".into());
    app.add("Only text", |e| (e.description, e.fields) = ("Something".into(), vec![Field::new("REGION", "eu-west-1", FieldKind::Text)]));
    app.add("Quiet", |e| e.hosts = vec!["api.example.com".into()]);
    app.add("Empty", |e| {
        fine(e);
        e.fields = vec![Field::new("KEY", "", FieldKind::Secret)];
    });
    let mut found = app.review();
    found.sort();
    assert_eq!(
        found,
        ["empty: Empty", "expired: Old token(TOKEN) Over Soon", "nowhere: Nowhere", "refused: Refused", "unchecked: Old check", "undescribed: Quiet",]
    );

    app.hub.refresh();
    app.hub.lock_state().notes_mut().unwrap().since.values_mut().for_each(|t| *t -= 91 * DAY);
    app.hub.used_by_person(&app.entry("Fine").id);
    let unused = app.found("unused");
    assert!(unused[0].contains("Quiet") && !unused[0].contains("Fine") && !unused[0].contains("Empty"), "{unused:?}");
}

#[test]
fn knows_the_same_key_again() {
    let app = app();
    let add = |name: &str, fields: &[(&str, &str)]| {
        app.add(name, |e| {
            fine(e);
            e.fields = fields.iter().map(|(name, value)| Field::new(name, value, FieldKind::Secret)).collect();
        })
    };
    add("A", &[("KEY", LONG), ("PASSWORD", "horse-battery-1"), ("OTHER", LONG)]);
    add("B", &[("TOKEN", &format!(" {LONG}\n")), ("PASS", "horse-battery-1")]);
    add("C", &[("LOGIN", "me@example.com"), ("PIN", "1234"), ("PLACE", "production")]);
    add("D", &[("LOGIN", "me@example.com"), ("PIN", "1234"), ("PLACE", "production")]);
    assert_eq!(app.found("same"), ["A(KEY OTHER PASSWORD) B(PASS TOKEN)"]);

    // A third one with only one of them is another group.
    app.add("E", |e| {
        fine(e);
        e.fields = vec![Field::file("KEY_FILE", "key.txt", LONG.as_bytes())];
    });
    let key = sign::new_ssh_key("me");
    add("F", &[("SSH_KEY", &key)]);
    add("G", &[("SSH_KEY", &key.trim().replace('\n', "\\n"))]);
    add("H", &[("SSH_KEY", &sign::new_ssh_key("me"))]);
    let mut same = app.found("same");
    same.sort();
    assert_eq!(same, ["A(KEY OTHER) B(TOKEN) E(KEY_FILE)", "A(PASSWORD) B(PASS)", "F(SSH_KEY) G(SSH_KEY)"]);
}

#[test]
fn says_who_can_do_harm() {
    let app = app();
    app.add("A", |e| {
        fine(e);
        e.access = [(Send, Always), (Run, Always), (Push, Always), (Fetch, Always)].into();
    });
    app.add("B", |e| {
        fine(e);
        e.access = [(Send, Always), (Run, Always)].into();
        e.agents.insert("Codex".into(), [(Run, Always), (Delete, Always)].into());
    });
    app.add("C", |e| {
        fine(e);
        e.agents.insert("Codex".into(), [(See, Always)].into());
        e.agents.insert("Claude Code".into(), [(Fetch, Always)].into());
    });
    app.add("Careful", |e| {
        fine(e);
        (e.access, e.careful) = ([(Send, Always), (Run, Always)].into(), Some(true));
    });
    app.add("Only text", |e| {
        fine(e);
        (e.access, e.fields) = ([(See, Always)].into(), vec![Field::new("REGION", "eu-west-1", FieldKind::Text)]);
    });
    app.add("SSH", |e| {
        fine(e);
        (e.access, e.fields) = ([(Push, Always)].into(), vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)]);
    });
    assert_eq!(app.found("loose"), ["anyone can send, run: A B", "anyone can push: SSH", "Codex can delete: B", "Codex can see: C"]);

    // An agent only hears about itself.
    let loose = |app: &App| app.review_as_agent().iter().filter(|f| f.problem == Problem::Loose).map(text).collect::<Vec<_>>();
    assert_eq!(
        loose(&app),
        ["loose: anyone can send, delete, run: B", "loose: anyone can send, run: A", "loose: anyone can push: SSH", "loose: anyone can see: C"]
    );
}

#[test]
fn agents_hear_only_about_what_they_see() {
    let app = app();
    let none = Capability::ALL.map(|c| (c, Never));
    for (name, value, is_hidden) in [
        ("A", LONG, false),
        ("B", LONG, false),
        ("Hidden", LONG, true),
        ("Alone", "Zp4Kd8Rw1Jt6Mf3Xs9Gc2Hv7Bn", false),
        ("Its copy", "Zp4Kd8Rw1Jt6Mf3Xs9Gc2Hv7Bn", true),
        // It could have saved a guess to see if it's right.
        ("Password", "horse-battery-1", false),
        ("Guess", "horse-battery-1", false),
    ] {
        app.add(name, |e| {
            e.fields = vec![Field::new("KEY", value, FieldKind::Secret)];
            e.access = if is_hidden { none.into() } else { Access::default() };
        });
    }
    let mut same = app.found("same");
    same.sort();
    assert_eq!(same, ["A(KEY) B(KEY) Hidden(KEY)", "Alone(KEY) Its copy(KEY)", "Guess(KEY) Password(KEY)"]);

    let findings = app.review_as_agent();
    let heard: Vec<_> = findings.iter().map(text).collect();
    assert!(heard.contains(&"same: A(KEY) B(KEY)".to_string()), "{heard:?}");
    let all = serde_json::to_string(&findings).unwrap();
    assert!(!["Hidden", "Its copy", LONG, "horse", "Zp4K", "\"id\""].iter().any(|word| all.contains(word)), "{all}");
    assert!(!heard.iter().any(|line| line.contains("Guess(")), "{heard:?}");

    // The person's own window needs to know which ones they are.
    assert!(app.hub.review().unwrap().iter().flat_map(|f| &f.entries).all(|e| !e.id.is_empty()));
}

#[test]
fn guesses_where_keys_go() {
    let app = app();
    for (name, value) in [("Mine", "sk-ant-api03-0123456789abcdef"), ("Resend for the shop", LONG), ("Whatever", LONG)] {
        app.add(name, |e| e.fields = vec![Field::new("VALUE", value, FieldKind::Secret)]);
    }
    app.add("SSH GitHub", |e| e.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)]);
    app.add("Sign updates", |e| e.fields = vec![Field::new("KEY", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", FieldKind::Secret)]);
    let findings = app.hub.review().unwrap();
    let nowhere = findings.iter().find(|f| f.problem == Problem::Nowhere).unwrap();
    let places: Vec<_> = nowhere.entries.iter().map(|e| (e.name.as_str(), e.hosts.join(" "))).collect();
    let wanted = [("Mine", "api.anthropic.com"), ("Resend for the shop", "api.resend.com"), ("SSH GitHub", "github.com"), ("Whatever", "")];
    assert_eq!(places, wanted.map(|(name, hosts)| (name, hosts.to_string())));
}
