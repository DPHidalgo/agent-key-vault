//! Asking for everything at the start.

use super::*;
use crate::{
    model::Exception,
    proto::{Action, Step, Task, TaskItem},
};
use Capability::{Change, Code, Delete, Fetch, Push, Run, See, Send};

fn plan(items: &[(&str, &[Capability])]) -> Op {
    let items = items.iter().map(|(entry, capabilities)| TaskItem { entry: entry.to_string(), capabilities: capabilities.to_vec() }).collect();
    Op::Plan(Task { reason: "Weekly report".into(), items, ..Default::default() })
}

impl App {
    /// Says yes to what's asked, without what's in `out`.
    fn allow_plan(&self, request: &Request, out: &[Capability], uses: u32) {
        let RequestKind::Plan { needs, .. } = &request.kind else { panic!("{request:?}") };
        let chosen = needs.iter().map(|need| (need.entry.clone(), need.capabilities.iter().filter(|c| !out.contains(c)).copied().collect())).collect();
        self.hub.allow_plan(&request.id, &chosen, 60, uses, "").unwrap();
    }

    fn asks(&self, op: Op) -> bool {
        let reply = self.call(op, 0);
        assert!(reply.error.is_none(), "{:?}", reply.error);
        reply.pending.is_some()
    }
}

#[test]
fn a_plan_needs_one_yes_and_ends_by_itself() {
    let app = app();
    app.add("A", |_| {});
    app.add("B", |e| e.set("CODE", "GEZDGNBVGY3TQOJQ", FieldKind::Otp, 0));
    app.add("Bank", |e| (e.careful, e.fields[0].name) = (Some(true), "BANK_KEY".into()));
    app.add("Free", allow(Run, Decision::Always));
    let op = plan(&[("A", &[Run]), ("Main/b", &[Code, Run]), ("Bank", &[Run, Fetch]), ("A", &[Push, Run]), ("Free", &[Run])]);
    let (call, request) = app.call_and_ask(op.clone());
    let RequestKind::Plan { needs, reason, minutes, uses, .. } = &request.kind else { panic!() };
    let seen: Vec<_> = needs.iter().map(|n| (n.entry_name.as_str(), &n.capabilities[..], &n.careful[..])).collect();
    assert_eq!(seen, [("A", &[Push, Run][..], &[][..]), ("B", &[Run, Code], &[]), ("Bank", &[Fetch, Run], &[Run])]);
    assert_eq!((reason.as_str(), *minutes, *uses), ("Weekly report", 60, 100));

    app.allow_plan(&request, &[Push], 3);
    let message = call.join().unwrap().message.unwrap();
    let parts = ["for 1 hour and up to 3 uses: A (run), B (run, code), Bank (read, run).", "didn't need to ask for Free (run).", "took out A (push)"];
    assert!(parts.iter().all(|part| message.contains(part)), "{message}");
    // Whoever asks again hears the same.
    assert_eq!(app.call(op.clone(), 0).message.unwrap(), message);
    assert_eq!(app.call(Op::Wait { id: request.id.clone() }, 0).message.unwrap(), message);

    // One thing with several entries is one use, and what was already allowed isn't any.
    assert!(!app.asks(run_op(&["A", "Bank"])) && !app.asks(run_op(&["Free"])));
    assert!(!app.asks(Op::Get { entry: "B".into(), field: String::new() }));
    let plans = app.hub.view().plans;
    assert_eq!((plans.len(), plans[0].used, plans[0].most), (1, 2, 3));
    // It's only for this agent, and only for this.
    assert!(app.hub.handle(Call::new(run_op(&["A"]), 0), &signed("Claude Code"), &|| true).pending.is_some());
    assert!(!app.asks(run_op(&["Bank"])));
    assert!(app.asks(run_op(&["B"])) && app.hub.view().plans.is_empty());
    // It's over, so the same plan needs another yes.
    let id = app.call(op.clone(), 0).pending.unwrap();
    app.hub.answer(&id, answer(false, Lasts::Once, false)).unwrap();
    assert!(app.call(op, 0).error.unwrap().contains("said no"));
    let texts: Vec<_> = app.hub.activity("Planned", 10).unwrap().0.into_iter().map(|r| (r.action, r.outcome)).collect();
    let texts: Vec<_> = texts.iter().map(|(action, outcome)| (action.as_str(), outcome.as_str())).collect();
    let all = "Planned “Weekly report”: A (push, run), B (run, code), Bank (read, run)";
    assert_eq!(texts, [(all, "Refused"), ("Planned “Weekly report”: A (run), B (run, code), Bank (read, run)", "Allowed")]);
}

#[test]
fn a_plan_only_covers_what_it_says() {
    let app = app();
    let port = echo_server();
    let (closed, day) = (Exception { methods: vec![], path: "/closed".into(), decision: Decision::Ask }, 1);
    app.add("Api", |e| (e.hosts, e.exceptions) = (vec![format!("localhost:{port}")], vec![closed]));
    app.add("Few", |e| e.per_day = day);
    app.add("Off", allow(Send, Decision::Never));
    for (items, says) in [
        (&[][..], "Say what"),
        (&[("Api", &[][..])], "Say what"),
        (&[("Api", &[Fetch, Delete])], "always ask on their own"),
        (&[("Api", &[See])], "always ask on their own"),
        (&[("Api", &[Fetch]), ("Off", &[Send])], "“Off” can't be used"),
        (&[("Nope", &[Run])], "no entry named"),
    ] {
        let error = app.call(plan(items), 0).error.unwrap_or_default();
        assert!(error.contains(says) && app.hub.view().requests.is_empty(), "{items:?}: {error}");
    }
    // It has no number to show, so a yes would be for whoever has that name.
    let unsure = Peer::fake("/usr/local/bin/gemini", None, false);
    let error = app.hub.handle(Call::new(plan(&[("Api", &[Fetch])]), 0), &unsure, &|| true).error.unwrap();
    assert!(error.contains("Go on without a plan") && app.hub.view().requests.is_empty(), "{error}");
    let (call, request) = app.call_and_ask(plan(&[("Api", &[Fetch, Send, Change]), ("Few", &[Run])]));
    app.allow_plan(&request, &[], 100);
    call.join().unwrap();
    let url = |path: &str| format!("http://localhost:{port}{path}");
    assert!(!app.asks(http_op("GET", url("/a"), &[])) && !app.asks(http_op("POST", url("/a"), &[])));
    // These ask whatever the plan says.
    assert!(app.asks(http_op("DELETE", url("/a"), &[])) && app.asks(http_op("GET", url("/closed"), &[])));
    assert!(app.asks(http_op("GET", "https://example.com/".into(), &[])) && app.asks(run_op(&["Api"])));
    assert!(!app.asks(run_op(&["Few"])) && app.asks(run_op(&["Few"])));

    // A wider yes doesn't spend its uses.
    let used = || app.hub.view().plans[0].used;
    let before = used();
    let id = app.call(run_op(&["Api"]), 0).pending.unwrap();
    app.hub.answer(&id, answer(true, Lasts::Hour, false)).unwrap();
    assert!(!app.asks(run_op(&["Api"])) && !app.asks(run_op(&["Api"])));
    assert_eq!(used(), before);

    // The person can end it whenever they want, and so does locking the app.
    app.hub.end_plan(&app.hub.view().plans[0].id);
    assert!(app.hub.view().plans.is_empty() && app.asks(http_op("GET", url("/b"), &[])) && !app.asks(run_op(&["Api"])));
    app.events.try_iter().for_each(drop);
    let (call, request) = app.call_and_ask(plan(&[("Api", &[Fetch])]));
    assert!(app.hub.allow_plan(&request.id, &BTreeMap::new(), 60, 10, "").unwrap_err().0.contains("Leave something"));
    app.allow_plan(&request, &[], 10);
    call.join().unwrap();
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    assert!(app.hub.view().plans.is_empty() && app.asks(http_op("GET", url("/c"), &[])));
}

#[test]
fn a_plan_goes_on_with_what_moves() {
    let app = app();
    let id = app.add("A", |_| {});
    let other = app.hub.create_vault("Other", Icon::default(), MAIN, &app.folder.path().join("other"), true).unwrap();
    let move_to = |vault: &str| app.hub.organize(&[Step { action: Action::Move, entry: id.clone(), to: vault.into() }]).unwrap();
    let (call, _) = app.call_and_ask(plan(&[("A", &[Run])]));
    // While the person thinks about it, and once it's on.
    move_to(&other);
    let request = app.hub.view().requests.remove(0);
    app.allow_plan(&request, &[], 5);
    assert!(call.join().unwrap().error.is_none() && !app.asks(run_op(&["A"])));
    move_to(&app.vault);
    assert!(!app.asks(run_op(&["A"])));
    let plans = app.hub.view().plans;
    assert_eq!((plans[0].used, plans[0].needs[0].vault_name.as_str()), (2, "Main"));
}
