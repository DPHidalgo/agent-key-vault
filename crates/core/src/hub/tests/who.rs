//! Agents that can't prove who they are.

use sysinfo::{Pid, ProcessesToUpdate, System};

use super::*;
use crate::{peer::Added, proof::Program};

/// A program that's really running.
fn program(pid: u32) -> Program {
    let mut system = System::new().unwrap();
    system.refresh_processes(ProcessesToUpdate::All, false);
    Program::of(system.process(Pid::from_u32(pid)).unwrap()).unwrap()
}

/// Gemini, in one of its sessions.
fn gemini(program: Program) -> Peer {
    Peer::fake("/usr/local/bin/gemini", Some(program), false)
}

fn sleeping() -> std::process::Child {
    let mut command = if cfg!(windows) { std::process::Command::new("ping") } else { std::process::Command::new("sleep") };
    command.args(if cfg!(windows) { vec!["-n", "60", "127.0.0.1"] } else { vec!["60"] }).stdout(std::process::Stdio::null()).spawn().unwrap()
}

impl App {
    fn ask_as(&self, peer: &Peer, entry: &str) -> Reply {
        self.hub.handle(Call { op: run_op(&[entry]), wait: 0 }, peer, &|| true)
    }

    fn choose(&self, reply: &Reply, number: Option<u8>) -> Result<()> {
        self.hub.answer(reply.pending.as_ref().unwrap(), Answer { number, ..answer(true, Lasts::Once, false) })
    }
}

#[test]
fn a_number_shows_which_program_it_is() {
    let app = app();
    app.add("A", |e| e.agents = [("Gemini".into(), [(Capability::Run, Decision::Always)].into())].into());
    let mut other = sleeping();
    let (real, fake) = (gemini(program(std::process::id())), gemini(program(other.id())));

    let reply = app.ask_as(&real, "A");
    let number = reply.number.unwrap();
    assert!(reply.message.as_ref().unwrap().contains(&format!("is {number}.")), "{reply:?}");
    let request = app.asked();
    assert_eq!((request.agent.as_str(), request.trust, request.file.as_str()), ("Gemini", Trust::Guess, "/usr/local/bin/gemini"));
    let RequestKind::Number { numbers, .. } = &request.kind else { panic!("{request:?}") };
    assert!(numbers.contains(&number));
    // The page is drawn by the app, but it has no reason to know which one it is.
    assert!(!serde_json::to_string(&request).unwrap().contains("right"));
    // It's the same one until somebody answers.
    assert_eq!(app.ask_as(&real, "A").number, Some(number));

    app.choose(&reply, Some(number)).unwrap();
    assert!(app.ask_as(&real, "A").values.is_some());
    assert_eq!(app.hub.view().connected[0].agent, "Gemini");
    // Another program with the same name is on its own.
    let reply = app.ask_as(&fake, "A");
    assert!(reply.values.is_none() && reply.number.is_some(), "{reply:?}");

    app.hub.disconnect("Gemini");
    assert!(app.ask_as(&real, "A").number.is_some());
    assert_eq!(app.outcomes()[..2], ["Allowed", "Allowed"]);
    other.kill().unwrap();
    other.wait().unwrap();
}

#[test]
fn a_wrong_number_is_a_no() {
    let app = app();
    app.add("A", |_| {});
    let gemini = gemini(program(std::process::id()));
    for wrong in [Some(9), None] {
        let reply = app.ask_as(&gemini, "A");
        let error = app.choose(&reply, wrong).unwrap_err();
        assert!(error.0.contains("isn’t the number"), "{error}");
        let again = app.ask_as(&gemini, "A").error.unwrap();
        assert!(again.contains("another number"), "{again}");
        app.hub.lock_state().refusals.clear();
    }
    let reply = app.ask_as(&gemini, "A");
    app.hub.answer(reply.pending.as_ref().unwrap(), answer(false, Lasts::Once, false)).unwrap();
    assert!(app.ask_as(&gemini, "A").error.unwrap().contains("said no"));
    assert_eq!(app.outcomes(), ["Refused", "Refused", "Refused"]);
}

#[test]
fn what_was_allowed_to_one_session_is_not_for_another() {
    let app = app();
    let id = app.add("A", |_| {});
    let mut other = sleeping();
    let (real, fake) = (gemini(program(std::process::id())), gemini(program(other.id())));
    let reply = app.ask_as(&real, "A");
    app.choose(&reply, reply.number).unwrap();
    let reply = app.ask_as(&real, "A");
    assert!(reply.number.is_none(), "{reply:?}");
    app.hub.answer(reply.pending.as_ref().unwrap(), answer(true, Lasts::Hour, false)).unwrap();
    assert!(app.ask_as(&real, "A").values.is_some());
    assert!(app.ask_as(&fake, "A").number.is_some());

    // Someone could still get into a program like that, so the values themselves always need the person.
    let mut entry = app.entry("A");
    entry.agents = [("Gemini".into(), [(Capability::See, Decision::Always)].into())].into();
    app.hub.save_entry(&app.vault, entry).unwrap();
    let get = Op::Get { entry: "A".into(), field: "KEY".into() };
    let reply = app.hub.handle(Call { op: get, wait: 0 }, &real, &|| true);
    let request = app.hub.view().requests.into_iter().find(|r| Some(&r.id) == reply.pending.as_ref()).unwrap();
    assert!(matches!(request.kind, RequestKind::Access { entry: Some(entry), .. } if entry == id));
    other.kill().unwrap();
    other.wait().unwrap();
}

#[test]
fn a_session_ends_with_its_program_and_with_the_vault() {
    let app = app();
    app.add("A", |_| {});
    let mut child = sleeping();
    let gemini = gemini(program(child.id()));
    let connect = || {
        let reply = app.ask_as(&gemini, "A");
        app.choose(&reply, reply.number).unwrap();
        app.hub.refresh();
        assert_eq!(app.hub.view().connected.len(), 1);
    };
    connect();
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    assert!(app.hub.view().connected.is_empty());
    connect();
    child.kill().unwrap();
    child.wait().unwrap();
    app.hub.refresh();
    assert!(app.hub.view().connected.is_empty());
}

#[test]
fn it_can_ask_everyone_for_a_number() {
    let app = app();
    app.add("A", |e| e.agents = [("Codex".into(), [(Capability::Run, Decision::Always), (Capability::See, Decision::Always)].into())].into());
    let codex = Peer::fake("/opt/codex", Some(program(std::process::id())), true);
    assert!(app.ask_as(&codex, "A").values.is_some());
    app.hub.set_settings(Settings { check_all: true, ..app.hub.settings() }).unwrap();
    let reply = app.ask_as(&codex, "A");
    app.choose(&reply, reply.number).unwrap();
    assert!(app.ask_as(&codex, "A").values.is_some());
    // Its signature still counts.
    let get = Op::Get { entry: "A".into(), field: "KEY".into() };
    assert!(app.hub.handle(Call { op: get, wait: 0 }, &codex, &|| true).values.is_some());
}

#[test]
fn nobody_needs_a_number_for_what_everyone_may_do() {
    let app = app();
    app.add("A", |e| e.access = [(Capability::Run, Decision::Always)].into());
    app.add("B", |_| {});
    assert!(app.ask_as(&gemini(program(std::process::id())), "A").values.is_some());
    // What isn't an agent asks as always. There's no chat to show a number in.
    let script = Peer::fake("/usr/bin/node", Some(program(std::process::id())), false);
    let reply = app.ask_as(&script, "B");
    assert!(reply.pending.is_some() && reply.number.is_none(), "{reply:?}");
    // If it can't be told which program it is, a number would say nothing, and only a yes to this exact request counts.
    let unsure = Peer::fake("/usr/local/bin/gemini", None, false);
    let reply = app.ask_as(&unsure, "B");
    assert!(reply.pending.is_some() && reply.number.is_none(), "{reply:?}");
    app.hub.answer(reply.pending.as_ref().unwrap(), answer(true, Lasts::Hour, false)).unwrap();
    assert!(app.ask_as(&unsure, "B").values.is_some());
    assert!(app.ask_as(&unsure, "B").pending.is_some());
}

#[test]
fn the_person_can_say_that_a_program_is_an_agent() {
    let app = app();
    app.add("A", |_| {});
    let file = app.folder.path().join("hermes");
    std::fs::write(&file, "").unwrap();
    let file = file.to_string_lossy().into_owned();
    let hermes = Peer::fake(&file, Some(program(std::process::id())), false);
    app.ask_as(&hermes, "A");
    assert_eq!(app.asked().trust, Trust::Unknown);
    let found = app.hub.programs();
    assert!(found[0].has_asked && found[0].file == file && found[0].name == "hermes", "{:?}", found[0]);

    assert!(app.hub.add_agent("Claude Code", &file).is_err());
    assert!(app.hub.add_agent("Hermes", "/nowhere/at/all").is_err());
    app.hub.add_agent("Hermes", &file).unwrap();
    assert!(app.hub.view().requests.is_empty());
    assert_eq!(app.hub.settings().programs, [Added { name: "Hermes".into(), file: file.clone() }]);
    assert!(app.hub.view().agents.iter().any(|k| k.name == "Hermes" && k.trust == Trust::Guess));
    assert!(app.hub.agents().iter().any(|a| a.name == "Hermes" && a.is_added));
    assert!(!app.hub.programs().iter().any(|f| f.file == file));
    assert!(app.ask_as(&hermes, "A").number.is_some());
    // The names are locked away with everything else, and it still knows it once it's open.
    app.hub.lock();
    let (hub, peer) = (app.hub.clone(), hermes.clone());
    let call = thread::spawn(move || hub.handle(Call { op: run_op(&["A"]), wait: 20 }, &peer, &|| true));
    while !app.hub.view().requests.iter().any(|r| matches!(r.kind, RequestKind::Unlock { .. })) {
        thread::sleep(Duration::from_millis(10));
    }
    app.hub.unlock(MAIN).unwrap();
    assert!(call.join().unwrap().number.is_some());

    app.hub.remove_agent("Hermes").unwrap();
    assert!(app.ask_as(&hermes, "A").number.is_none());
}
