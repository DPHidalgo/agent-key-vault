//! Projects that say what they need.

use super::*;
use crate::proto::{Project, Task, TaskItem};
use Capability::Run;

impl App {
    /// What an agent hears in a project that needs these.
    fn call_in(&self, needs: &[&str], op: Op) -> Reply {
        let project = Some(Project { folder: "/code/shop".into(), entries: needs.iter().map(|name| name.to_string()).collect() });
        self.hub.handle(Call { project, ..Call::new(op, 0) }, &signed("Codex"), &|| true)
    }
}

fn list(all: bool) -> Op {
    Op::List { search: String::new(), all }
}

#[test]
fn a_project_only_sees_what_it_needs() {
    let app = app();
    let [shop, ..] = ["Shop", "Bank", "Mail"].map(|name| app.add(name, allow(Run, Decision::Always)));
    let call = |op| app.call_in(&["shop", "Main/Mail", "Nope"], op);
    let names = |reply: &Reply| reply.entries.iter().flatten().map(|e| e.name.clone()).collect::<Vec<_>>();
    let reply = call(list(false));
    assert_eq!((names(&reply), reply.outside), (vec!["Mail".to_string(), "Shop".into()], 1));
    let places = |all: &[&str]| all.iter().map(|place| place.to_string()).collect::<Vec<_>>();
    assert_eq!(reply.project.unwrap(), [("Main/Mail".into(), places(&["Main/Mail"])), ("Nope".into(), vec![]), ("shop".into(), places(&["Main/Shop"]))].into());
    let everything = call(list(true)).entries.unwrap();
    let seen: Vec<_> = everything.iter().map(|e| (e.name.as_str(), e.outside, e.access[&Run])).collect();
    assert_eq!(seen, [("Bank", true, Decision::Ask), ("Mail", false, Decision::Always), ("Shop", false, Decision::Always)]);
    for all in [false, true] {
        let tested = call(Op::Test { entries: vec![], all });
        let reviewed = call(Op::Review { all });
        let flagged: BTreeSet<_> = reviewed.findings.unwrap().into_iter().flat_map(|f| f.entries).map(|e| e.name).collect();
        let (count, left_out) = if all { (3, 0) } else { (2, 1) };
        assert_eq!((tested.outcomes.unwrap().len(), flagged.len(), tested.outside, reviewed.outside), (count, count, left_out, left_out));
    }

    // A name from before is still its name, and a project that needs nothing sees nothing.
    let mut entry = app.entry("Shop");
    entry.name = "Store".into();
    app.hub.save_entry(&app.vault, entry).unwrap();
    assert!(call(run_op(&["Store"])).values.is_some() && app.hub.lock_state().entry(&shop).is_some());
    assert_eq!(names(&app.call_in(&[], list(false))), Vec::<String>::new());
}

#[test]
fn what_a_project_does_not_need_asks() {
    let app = app();
    app.add("Shop", |_| {});
    let bank = app.add("Bank", allow(Run, Decision::Always));
    let call = |op| app.call_in(&["Shop"], op);
    let id = call(run_op(&["Bank"])).pending.unwrap();
    let request = app.asked();
    assert!(matches!(&request.kind, RequestKind::Access { outside: Some(folder), same: Some(_), .. } if folder == "/code/shop"), "{request:?}");
    for (lasts, whole_vault) in [(Lasts::Always, false), (Lasts::Hour, true)] {
        assert!(app.hub.answer(&id, answer(true, lasts, whole_vault)).unwrap_err().0.contains("goes on asking"));
    }
    // The same command can go on without asking. Any other asks, unless it's for a while.
    app.hub.answer(&id, answer(true, Lasts::Same, false)).unwrap();
    assert!(call(run_op(&["Bank"])).values.is_some());
    let other = || Op::Run { entries: vec!["Bank".into()], references: vec![], command: vec!["other".into()], directory: "/tmp".into() };
    let id = call(other()).pending.unwrap();

    // Nobody thinks of it when they allow everything in the vault.
    let shop = call(run_op(&["Shop"])).pending.unwrap();
    app.hub.answer(&shop, answer(true, Lasts::Hour, true)).unwrap();
    assert!(call(run_op(&["Shop"])).values.is_some() && call(other()).pending.is_some());
    // At night it waits, too.
    app.hub.start_night(now() + HOUR, NightChoice { most: 10, ..Default::default() }).unwrap();
    assert!(call(other()).pending.is_some());
    app.hub.answer(&id, answer(true, Lasts::Hour, false)).unwrap();
    assert!(call(other()).values.is_some());
    // It can't be allowed always, so nobody counts how many times it was, to suggest it.
    assert_eq!(app.hub.lock_state().allowed("Codex", &bank), 0);

    // In a plan it isn't something the agent could already do.
    let items = vec![TaskItem { entry: "Bank".into(), capabilities: vec![Run] }];
    app.events.try_iter().for_each(drop);
    assert!(call(Op::Plan(Task { reason: "Report".into(), items: items.clone(), ..Default::default() })).pending.is_some());
    assert!(matches!(&app.asked().kind, RequestKind::Plan { needs, .. } if needs[0].outside));
    // Anywhere else it's as always.
    assert!(app.run("Bank", 0).values.is_some());
    assert!(app.call(Op::Plan(Task { reason: "Report".into(), items, ..Default::default() }), 0).message.unwrap().contains("already"));
}
