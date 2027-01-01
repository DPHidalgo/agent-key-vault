//! Other names, other vaults, and what isn't needed any more.

use super::*;
use crate::proto::{
    Action::{self, *},
    Step,
};

/// What to do, with which entry, and its new name or vault.
type Wanted<'a> = (Action, &'a str, &'a str);

fn plan(steps: &[Wanted]) -> Vec<Step> {
    steps.iter().map(|(action, entry, to)| Step { action: *action, entry: entry.to_string(), to: to.to_string() }).collect()
}

fn organize(steps: &[Wanted]) -> Op {
    Op::Organize { steps: plan(steps) }
}

impl App {
    fn another(&self, name: &str) -> String {
        self.hub.create_vault(name, Icon::default(), MAIN, &self.folder.path().join(name), true).unwrap()
    }

    /// Everything there is, as `Vault/Entry`.
    fn places(&self) -> Vec<String> {
        self.hub.view().vaults.iter().flat_map(|v| v.entries.iter().map(|e| format!("{}/{}", v.name, e.entry.name))).collect()
    }

    fn trash(&self) -> Vec<String> {
        self.hub.view().vaults.iter().flat_map(|v| v.trash.iter().map(|d| format!("{}/{}", v.name, d.name))).collect()
    }

    fn rules(&self, vault: &str, name: &str, rules: Rules) {
        self.hub.update_vault(vault, name, Icon::default(), rules.access, rules.agents).unwrap();
    }

    /// What Codex may do with an entry.
    fn permissions(&self, name: &str) -> BTreeMap<Capability, Decision> {
        let entries = self.call(Op::List { search: name.into(), all: false }, 0).entries.unwrap();
        entries.into_iter().find(|e| e.name == name).unwrap().access
    }
}

#[test]
fn a_plan_is_decided_at_once() {
    let app = app();
    app.another("Work");
    let [.., c, _] = ["A", "B", "C", "D"].map(|name| app.add(name, allow(Capability::Run, Decision::Always)));
    let op = organize(&[(Rename, "A", " Alpha "), (Move, "main/B", "work"), (Rename, "B", "Beta"), (Delete, "C", "")]);
    let (call, request) = app.call_and_ask(op.clone());
    let RequestKind::Organize { steps } = &request.kind else { panic!("{request:?}") };
    let shown: Vec<_> = steps.iter().map(|s| [&s.vault_name, &s.entry_name, &s.to_name].map(String::as_str)).collect();
    assert_eq!(shown, [["Main", "A", "Alpha"], ["Main", "B", "Work"], ["Main", "B", "Beta"], ["Main", "C", ""]]);
    assert_eq!(app.places(), ["Main/A", "Main/B", "Main/C", "Main/D"]);
    app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
    let message = call.join().unwrap().message.unwrap();
    assert!(message.contains("renamed 2, moved 1 and deleted 1") && message.contains("30 days"), "{message}");
    assert_eq!((app.places(), app.trash()), (["Main/Alpha", "Main/D", "Work/Beta"].map(String::from).to_vec(), vec!["Main/C".to_string()]));
    let records = app.hub.activity("", 100).unwrap().0;
    let records: Vec<_> = records.iter().map(|r| [&r.vault, &r.entry, &r.action, &r.outcome].map(String::as_str)).collect();
    assert_eq!(records.len(), 4);
    assert!(records.contains(&["Work", "B", "Move “B” from “Main” to “Work”", "Saved"]), "{records:?}");

    // Every name it had goes on working, also in links.
    for name in ["Beta", "B", "Main/B", "main/beta", "Work/B"] {
        assert_eq!(value(&app.run(name, 0)), Some("secret-B"), "{name}");
        let link = format!("akv://{name}/KEY");
        assert_eq!(app.hub.lock_state().follow("KEY", &link).map(|(_, f)| f.value.clone()).as_deref(), Some("secret-B"), "{link}");
    }
    assert_eq!(value(&app.run("Main/A", 0)), Some("secret-A"));
    assert!(app.run("Work/A", 0).error.is_some());
    // The yes was only for once, and half of it has nothing left to do.
    assert!(app.call(op, 0).error.unwrap().contains("no entry named “C”"));
    let again = [(Rename, "A", "Alpha"), (Move, "B", "Work")];
    assert!(app.call(organize(&again), 0).error.unwrap().contains("like that already"));

    // What was deleted can come back, until someone says it can't.
    assert_eq!(app.hub.restore_entry(&app.vault, &c).unwrap(), "C");
    assert_eq!(value(&app.run("C", 0)), Some("secret-C"));
    app.hub.organize(&plan(&[(Delete, &c, "")])).unwrap();
    app.hub.forget_entry(&app.vault, &c).unwrap();
    assert!(app.trash().is_empty() && app.hub.restore_entry(&app.vault, &c).is_err());
    assert!(!serde_json::to_string(&app.hub.view()).unwrap().contains("secret-"));
}

#[test]
fn moving_and_deleting_always_ask() {
    let app = app();
    let work = app.another("Work");
    let always: Access = Capability::ALL.map(|c| (c, Decision::Always)).into();
    let everything = Rules { access: always, agents: BTreeMap::new() };
    app.hub.set_settings(Settings { rules: everything, ..app.hub.settings() }).unwrap();
    for name in ["A", "B", "Fixed"] {
        app.add(name, |e| e.agents = if name == "Fixed" { [("Codex".into(), [(Capability::Change, Decision::Never)].into())].into() } else { BTreeMap::new() });
    }
    // A name is easy to change back.
    assert!(app.call(organize(&[(Rename, "A", "One")]), 0).message.unwrap().contains("renamed 1."));
    app.hub.start_night(now() + HOUR, NightChoice { quiet: false, ..Default::default() }).unwrap();
    let (away, gone) = (organize(&[(Move, "One", "Work")]), organize(&[(Rename, "One", "Two"), (Delete, "B", "")]));
    let ids = [&away, &gone].map(|op| app.call(op.clone(), 0).pending.expect("it asks"));
    assert_eq!(app.places(), ["Main/B", "Main/Fixed", "Main/One"]);

    app.hub.answer(&ids[0], answer(false, Lasts::Once, false)).unwrap();
    assert!(app.call(away, 0).error.unwrap().contains("said no"));
    assert_eq!(app.outcomes(), ["Refused", "Saved"]);
    // The yes can come later, and then it's only for that plan.
    app.hub.answer(&ids[1], answer(true, Lasts::Always, true)).unwrap();
    assert!(app.call(organize(&[(Delete, "B", "")]), 0).pending.is_some());
    assert!(app.call(gone, 0).message.is_some());
    assert_eq!(app.places(), ["Main/Fixed", "Main/Two"]);

    // What the person doesn't let it change stays where it is, and so does what would go where it can't add anything.
    for action in [Rename, Move, Delete] {
        assert!(app.call(organize(&[(action, "Fixed", "Work")]), 0).error.unwrap().contains("can't be changed"), "{action:?}");
    }
    app.rules(&work, "Work", Rules { access: [(Capability::Change, Decision::Never)].into(), ..Default::default() });
    assert!(app.call(organize(&[(Move, "Two", "Work")]), 0).error.unwrap().contains("can't add anything to “Work”"));
}

#[test]
fn a_plan_that_cant_work_says_why() {
    let app = app();
    let work = app.another("Work");
    app.add("A", |_| {});
    app.add("B", |_| {});
    let mut same = Entry::new("a");
    same.set("KEY", "secret-other", FieldKind::Secret, 0);
    app.hub.save_entry(&work, same).unwrap();
    let steps: [(&[Wanted], &str); 12] = [
        (&[], "Say what"),
        (&[(Rename, "B", " ")], "a name"),
        (&[(Rename, "B", "x/y")], "slash"),
        (&[(Rename, "Main/A", "b")], "Two entries would be named “b” in “Main”"),
        (&[(Move, "Main/A", "Work")], "Two entries would be named “a” in “Work”"),
        (&[(Move, "B", "Nope")], "no vault named “Nope”"),
        (&[(Move, "B", "Main")], "like that already"),
        (&[(Rename, "B", "X"), (Rename, "B", "Y")], "“B” is in the plan more than once"),
        (&[(Rename, "B", "X"), (Delete, "B", "")], "more than once"),
        (&[(Delete, "Nope", "")], "no entry named"),
        (&[(Delete, "A", "")], "Say which: Main/A, Work/a"),
        (&[(Move, "Nope/B", "Work")], "no vault named “Nope”"),
    ];
    for (steps, problem) in steps {
        let error = app.call(organize(steps), 0).error.unwrap_or_default();
        assert!(error.contains(problem), "{steps:?}: {error}");
    }
    assert_eq!(app.places(), ["Main/A", "Main/B", "Work/a"]);

    // Two can swap their names, and even their vaults.
    let (call, request) =
        app.call_and_ask(organize(&[(Rename, "Main/A", "B"), (Rename, "B", "A"), (Move, "Main/A", "Work"), (Move, "Work/a", "Main"), (Rename, "Work/a", "C")]));
    app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
    assert!(call.join().unwrap().message.is_some());
    assert_eq!(app.places(), ["Main/A", "Main/C", "Work/B"]);
    let value = |vault: &str, name: &str| {
        let view = app.hub.view();
        let found = view.vaults.iter().find(|v| v.id == vault).unwrap().entries.iter().find(|e| e.entry.name == name).unwrap();
        app.hub.reveal(vault, &found.entry.id).unwrap().fields[0].value.clone()
    };
    assert_eq!([value(&app.vault, "A"), value(&app.vault, "C"), value(&work, "B")], ["secret-B", "secret-other", "secret-A"]);
}

#[test]
fn nobody_can_do_more_after_a_move() {
    use Capability::*;
    use Decision::*;
    let app = app();
    let work = app.another("Work");
    app.rules(&app.vault, "Main", Rules { access: [(Run, Always), (Send, Never)].into(), agents: [("Codex".into(), [(Fetch, Always)].into())].into() });
    app.rules(&work, "Work", Rules { access: [(Send, Always), (Change, Never)].into(), agents: [("Codex".into(), [(See, Always)].into())].into() });
    let a = app.add("A", |e| e.previous = vec![]);
    let before = app.permissions("A");
    app.hub.organize(&plan(&[(Move, &a, &work)])).unwrap();
    assert_eq!((app.places(), app.permissions("A")), (vec!["Work/A".to_string()], before));

    // What waits for an answer, or was allowed for a while, goes with it.
    let b = app.add("B", allow(Run, Ask));
    let (call, request) = app.call_and_ask(run_op(&["Main/B"]));
    app.hub.organize(&plan(&[(Move, &b, &work), (Rename, &b, "Bee")])).unwrap();
    let RequestKind::Access { vault, vault_name, .. } = &app.hub.view().requests[0].kind else { panic!() };
    assert_eq!((vault, vault_name.as_str()), (&work, "Work"));
    app.hub.answer(&request.id, answer(true, Lasts::Hour, false)).unwrap();
    assert_eq!(value(&call.join().unwrap()), Some("secret-B"));
    app.hub.organize(&plan(&[(Move, &b, &app.vault)])).unwrap();
    assert_eq!(value(&app.run("Bee", 0)), Some("secret-B"), "the hour isn't over");

    // Allowing everything in a vault says nothing about what comes from another one.
    let c = app.add("C", allow(Run, Ask));
    let mut there = Entry::new("There");
    there.access = [(Run, Ask)].into();
    app.hub.save_entry(&work, there).unwrap();
    let id = app.run("There", 0).pending.unwrap();
    app.hub.answer(&id, answer(true, Lasts::Hour, true)).unwrap();
    assert!(app.run("There", 0).values.is_some());
    app.hub.organize(&plan(&[(Move, &c, &work)])).unwrap();
    assert!(app.run("C", 0).pending.is_some());
}

#[test]
fn the_old_key_is_still_known_after_a_move() {
    let app = app();
    let work = app.another("Work");
    let old = |id: &str| {
        let state = app.hub.lock_state();
        state.old_fields(state.entry(id).unwrap().1).iter().map(|f| f.value.clone()).collect::<Vec<_>>()
    };
    let ids = ["A", "B"].map(|name| app.add(name, |_| {}));
    for id in &ids {
        assert!(app.hub.change_key(&app.vault, id, &[Field::new("KEY", "another-key-0123456789", FieldKind::Secret)], false).unwrap().revoke);
    }
    app.hub.organize(&plan(&[(Move, &ids[0], &work)])).unwrap();
    // Another computer moves this one, so here nobody hears about it.
    {
        let mut state = app.hub.lock_state();
        let entry = state.vault(&app.vault).unwrap().change(&app.hub.backups(), |c| Ok(c.take(&ids[1]).unwrap())).unwrap();
        state
            .vault(&work)
            .unwrap()
            .change(&app.hub.backups(), |c| {
                c.receive(entry);
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(ids.each_ref().map(|id| old(id)), [["secret-A"], ["secret-B"]]);
    app.hub.delete_vault(&app.vault).unwrap();
    assert_eq!(old(&ids[0]), ["secret-A"]);
}

#[test]
fn a_change_made_elsewhere_goes_where_the_entry_is() {
    use Capability::*;
    use Decision::*;
    let app = app();
    let work = app.another("Work");
    app.rules(&app.vault, "Main", Rules { access: [(Run, Always)].into(), ..Default::default() });
    let ids = ["Changed", "Same"].map(|name| app.add(name, |_| {}));
    // Another computer still has Main as it was.
    let there = app.folder.path().join("elsewhere");
    let path = app.hub.view().vaults[0].paths[0].clone();
    fs::create_dir_all(&there).unwrap();
    fs::copy(&path, there.join("Main.akv")).unwrap();
    app.hub.organize(&plan(&[(Move, &ids[0], &work), (Rename, &ids[0], "New name"), (Move, &ids[1], &work)])).unwrap();
    thread::sleep(Duration::from_millis(5));
    let mut other = Vault::load(&there.join("Main.akv")).unwrap();
    let key = app.hub.lock_state().vault(&app.vault).unwrap().open.as_ref().unwrap().key.to_text();
    other.unlock(Key::from_text(&key).unwrap()).unwrap();
    other
        .change(&there, |contents| {
            contents.edit(&ids[0], |e| {
                e.set("KEY", "secret-new", FieldKind::Secret, 0);
                e.access.insert(Send, Never);
            })
        })
        .unwrap();
    // Its copy arrives.
    let extension = path.extension().unwrap();
    fs::copy(there.join("Main.akv"), path.with_file_name("Main 2").with_extension(extension)).unwrap();
    app.hub.refresh();
    assert_eq!(app.places(), ["Work/New name", "Work/Same"]);
    let entry = app.hub.reveal(&work, &ids[0]).unwrap();
    assert_eq!((entry.fields[0].value.as_str(), entry.previous[0].fields[0].value.as_str()), ("secret-new", "secret-Changed"));
    let now = app.permissions("New name");
    assert_eq!([Run, Send, Fetch].map(|c| now[&c]), [Always, Never, Ask]);
    app.hub.refresh();
    assert_eq!(app.places(), ["Work/New name", "Work/Same"]);
}

/// Only its owner can write in a folder, and nobody is stopped from that on Windows.
#[cfg(unix)]
#[test]
fn nothing_is_lost_if_it_cant_be_saved() {
    use std::os::unix::fs::PermissionsExt;
    let app = app();
    let work = app.another("Work");
    let a = app.add("A", |_| {});
    let move_it = plan(&[(Move, &a, &work)]);
    for folder in ["Work", "vaults"] {
        let folder = app.folder.path().join(folder);
        let set = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
        set(0o500);
        // Whoever can do anything isn't stopped by this either.
        let is_stopped = fs::write(folder.join("x"), "").is_err();
        let error = app.hub.organize(&move_it).err();
        set(0o700);
        if is_stopped {
            assert!(error.unwrap().0.contains("Couldn't save"));
            app.hub.refresh();
            assert_eq!(app.places(), ["Main/A"]);
        }
    }
    fs::rename(app.folder.path().join("Work"), app.folder.path().join("Away")).unwrap();
    assert!(app.hub.organize(&move_it).unwrap_err().0.contains("The file of “Work” isn't there"));
    fs::rename(app.folder.path().join("Away"), app.folder.path().join("Work")).unwrap();
    app.hub.organize(&move_it).unwrap();
    assert_eq!(app.places(), ["Work/A"]);
}
