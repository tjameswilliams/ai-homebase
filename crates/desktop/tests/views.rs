//! The window's views, drawn without a window: the test harness lays the
//! interface out, and the tests read what it would show through the same
//! tree a screen reader gets, and click in it.

use std::cell::RefCell;

use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT as _, Queryable as _};
use homebase_api::{
    Approvals, AuditEntry, BalanceSource, BalanceView, ClientView, Detail, Event, EventKind,
    KeyView, Money, PendingChange, PendingState, ProviderSpec, ProviderView, RequestSummary, Role,
    Settings, Source, Status, SurfaceSpec, Usage, UsageBy, UsageReport, UsageRow,
};
use homebase_app_state::{
    Action, Link, Loadable, Model, ModelsState, Period, Tab, UsageSheet, describe,
};
use homebase_desktop::view::{self, Intent};
use serde_json::json;

const NOW: i64 = 1_798_073_923;

fn provider(name: &str, url: &str) -> ProviderView {
    ProviderView {
        name: name.to_owned(),
        source: Source::Stored,
        template: None,
        enabled: true,
        spec: ProviderSpec {
            openai: Some(SurfaceSpec::new(url)),
            ..ProviderSpec::default()
        },
        has_key: false,
        key: None,
        created_at: NOW - 86_400 * 9,
        updated_at: NOW - 3600,
    }
}

fn money(amount: &str) -> Money {
    Money {
        amount: amount.parse().unwrap(),
        currency: "USD".to_owned(),
    }
}

fn balance(provider: &str, source: BalanceSource, amounts: Vec<Money>) -> BalanceView {
    BalanceView {
        provider: provider.to_owned(),
        source,
        amounts,
        parts: Vec::new(),
        as_of: Some(NOW - 120),
        stale: false,
        error: None,
        available: None,
        estimate: None,
    }
}

fn request(seq: u64, provider: &str, status: u16, completed: bool) -> Event {
    Event {
        seq,
        ts_ms: (NOW as u64 - 600 + seq * 30) * 1000,
        kind: EventKind::RequestFinished(RequestSummary {
            provider: provider.to_owned(),
            surface: "openai".to_owned(),
            client: "macbook".to_owned(),
            method: "POST".to_owned(),
            path: "/v1/chat/completions".to_owned(),
            status,
            bytes: 880 * seq,
            ms: 310 * seq,
            completed,
            usage: (seq == 1).then(|| Usage {
                model: Some("deepseek-flash".into()),
                input_tokens: Some(200),
                output_tokens: Some(340),
                cache_read_tokens: Some(1000),
                ..Usage::default()
            }),
        }),
    }
}

const APPROVE: &str = "https://gateway.example.ts.net/ui/approve/c0ffee";

/// A gateway in the middle of ordinary use, with made-up values throughout.
fn sample() -> Model {
    let mut model = Model::new("/run/homebase/homebase.sock", NOW);
    model.link = Link::Live;
    model.status = Some(Status {
        version: "0.4.0".into(),
        api_version: 1,
        uptime_secs: 3 * 86_400 + 7 * 3600,
        listen: "127.0.0.1:8787".into(),
        open_access: false,
        providers: 3,
        providers_enabled: 2,
        clients: 2,
        master_key_source: "systemd credential".into(),
        persistent: true,
        event_seq: 42,
        approvals: Approvals {
            enforced: true,
            pending: 1,
            ..Approvals::default()
        },
    });
    model.settings = Some(Settings {
        public_url: Some("https://gateway.example.ts.net:8787".into()),
        public_url_from_config: false,
    });

    let mut deepseek = provider("deepseek", "https://api.deepseek.example/v1");
    deepseek.template = Some("deepseek".into());
    deepseek.has_key = true;
    deepseek.key = Some(KeyView {
        hint: "9f3c".into(),
        fingerprint: "a1b2c3d4".into(),
        set_at: NOW - 86_400 * 2,
        origins: vec!["https://api.deepseek.example".into()],
        unbound_surfaces: Vec::new(),
    });
    let acme = provider("acme", "https://api.acme.example/v1");
    let mut speech = provider("speech", "http://127.0.0.1:8105/v1");
    speech.enabled = false;
    model.providers = vec![deepseek, acme, speech];
    model.balances.insert(
        "deepseek".into(),
        balance("deepseek", BalanceSource::ProviderApi, vec![money("12.34")]),
    );
    model.balances.insert(
        "acme".into(),
        balance("acme", BalanceSource::Unknown, Vec::new()),
    );
    model.models.insert(
        "deepseek".into(),
        ModelsState::Loaded {
            models: vec!["deepseek-flash".into(), "deepseek-think".into()],
            fetched_at: NOW - 30,
        },
    );

    let row = |provider: &str, model: &str, requests: u64, cost: &str| UsageRow {
        provider: Some(provider.to_owned()),
        model: Some(model.to_owned()),
        requests,
        metered: requests,
        input_tokens: 182_000,
        cache_read_tokens: 1_204_000,
        output_tokens: 31_400,
        cost: vec![money(cost)],
        ..UsageRow::default()
    };
    let mut spoken = row("speech", "fish-drama-3", 2, "0.0100");
    spoken.input_tokens = 0;
    spoken.cache_read_tokens = 0;
    spoken.output_tokens = 0;
    spoken.characters = 1_200;
    let mut total = row("", "", 14, "0.0521");
    total.provider = None;
    total.model = None;
    total.characters = 1_200;
    total.failed = 1;
    model.usage = Some(UsageSheet {
        period: Period::Day,
        report: UsageReport {
            since: NOW - 86_400,
            until: NOW,
            by: vec![UsageBy::Provider, UsageBy::Model],
            rows: vec![row("deepseek", "deepseek-flash", 12, "0.0421"), spoken],
            total,
        },
    });

    model.clients = Loadable::Ready(vec![
        ClientView {
            name: "ci".into(),
            role: Role::Read,
            source: Source::Config,
            prefix: "hb_52ab".into(),
            created_at: NOW - 86_400 * 40,
        },
        ClientView {
            name: "macbook".into(),
            role: Role::Inference,
            source: Source::Stored,
            prefix: "hb_c0de".into(),
            created_at: NOW - 3 * 3600,
        },
    ]);
    model.activity = [
        request(2, "acme", 502, true),
        request(1, "deepseek", 200, true),
    ]
    .into();
    model.audit = vec![
        AuditEntry {
            id: 3,
            ts: NOW - 400,
            actor: "local-socket".into(),
            action: "client.create".into(),
            target: "macbook".into(),
            detail: json!({"role": "inference"}),
        },
        AuditEntry {
            id: 2,
            ts: NOW - 86_400 * 2,
            actor: "local-socket".into(),
            action: "provider.key.set".into(),
            target: "deepseek".into(),
            detail: json!({"fingerprint": "a1b2c3d4"}),
        },
    ];
    model.pending = vec![
        PendingChange {
            id: "c0ffee".into(),
            action: "provider.update".into(),
            target: "acme".into(),
            summary: "Send acme's requests somewhere else".into(),
            details: vec![Detail {
                label: "OpenAI format, now".into(),
                value: "https://api.acme.example/v1".into(),
            }],
            requested_by: "client:agent (mcp)".into(),
            requested_at: NOW - 300,
            expires_at: NOW + 86_100,
            state: PendingState::Pending,
            approve_url: Some(APPROVE.into()),
            decided_at: None,
            decided_by: None,
            note: None,
        },
        PendingChange {
            id: "decaf".into(),
            action: "provider.remove".into(),
            target: "old".into(),
            summary: "Remove the provider \"old\"".into(),
            details: Vec::new(),
            requested_by: "local-socket".into(),
            requested_at: NOW - 7200,
            expires_at: NOW + 79_200,
            state: PendingState::Approved,
            approve_url: None,
            decided_at: Some(NOW - 7000),
            decided_by: Some("passkey:phone".into()),
            note: None,
        },
    ];
    model
}

/// Everything the window shows for `model`, as text, with what the reader
/// clicked on the way (nothing, unless `click` names something).
fn shown(model: &Model, click: Option<&str>) -> (Vec<String>, Vec<Intent>) {
    let asked = RefCell::new(Vec::new());
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_ui(|ui| {
            asked.borrow_mut().extend(view::draw(ui, model));
        });
    harness.run();
    if let Some(label) = click {
        asked.borrow_mut().clear();
        // A button of that name if there is one, else the text itself (a
        // row of a table is clicked on what it says).
        match harness.query_by_role_and_label(egui::accesskit::Role::Button, label) {
            Some(button) => button.click(),
            None => harness.get_by_label(label).click(),
        }
        harness.run();
    }
    let labels = harness
        .root()
        .query_all_by(|_| true)
        .filter_map(|node| {
            // A button has a label; plain text is the value of its node.
            let node = node.accesskit_node();
            node.label().or_else(|| node.value())
        })
        // Text that wraps is reported a line at a time.
        .map(|words| words.replace(" \n", " ").replace('\n', " "))
        .collect();
    drop(harness);
    (labels, asked.into_inner())
}

fn on(tab: Tab) -> Model {
    let mut model = sample();
    model.tab = tab;
    model
}

#[track_caller]
fn has(labels: &[String], expected: &[&str]) {
    for words in expected {
        assert!(
            labels.iter().any(|label| label.contains(words)),
            "{words:?} is not shown among:\n{}",
            labels.join("\n")
        );
    }
}

#[test]
fn every_view_shows_what_the_gateway_holds() {
    let (labels, asked) = shown(&on(Tab::Providers), None);
    assert_eq!(asked, [], "drawing asks for nothing");
    has(
        &labels,
        &[
            "homebase",
            "/run/homebase/homebase.sock",
            "gateway 0.4.0",
            "live",
            "Approvals (1)",
            // The list.
            "acme",
            "speech",
            "12.34 USD",
            "...9f3c",
            // The selected provider, in the shared words.
            "switched on · kept in the registry · from the deepseek template",
            "https://api.deepseek.example/v1",
            "ends in 9f3c · fingerprint a1b2c3d4 · stored 2d ago",
            "sent only to https://api.deepseek.example",
            "12.34 USD · reported by the provider · read 2m ago",
            "12 requests · 182.0k in · 31.4k out · 1.20M cached · about 0.0421 USD in the last 24 hours",
            "2 models, listed 30s ago",
            "deepseek-flash, deepseek-think",
            view::READ_ONLY,
        ],
    );

    let (labels, _) = shown(&on(Tab::Usage), None);
    has(
        &labels,
        &[
            "the last 24 hours",
            "the last 30 days",
            "All providers: 14 requests · 1 failed · 182.0k in · 1.20M cached · 31.4k out · 1.2k chars · about 0.0521 USD",
            "It is an estimate, not a bill.",
            "deepseek-flash",
            "fish-drama-3",
            // A column for what is not tokens, because the period has some.
            "Chars",
            "1.2k",
            "0.0100 USD",
        ],
    );
    assert!(!labels.iter().any(|l| l == "Audio" || l == "Images"));

    let (labels, _) = shown(&on(Tab::Clients), None);
    has(
        &labels,
        &["ci", "read", "hb_52ab…", "config", "macbook", "inference"],
    );

    let (labels, _) = shown(&on(Tab::Activity), None);
    has(
        &labels,
        &[
            "Activity since this window connected (2)",
            "POST /v1/chat/completions",
            "502",
            "200 / 340 / 1.0k",
            "310 ms",
        ],
    );

    let (labels, _) = shown(&on(Tab::Audit), None);
    has(
        &labels,
        &[
            "client.create",
            "provider.key.set",
            "Entry 3 · 6m ago · local-socket · client.create · macbook",
            "{\"role\":\"inference\"}",
        ],
    );

    let (labels, _) = shown(&on(Tab::Status), None);
    let status = describe::status(&sample()).unwrap().plain();
    assert!(status.contains("Up for: 3d 07h"), "{status}");
    has(
        &labels,
        &[
            "homebase 0.4.0 · admin API v1",
            "3d 07h",
            "https://gateway.example.ts.net:8787/v1 serves every provider",
            "off: every request needs a client key",
            // The way to act on it is named in this interface's terms.
            "1 change is waiting for a passkey: see Approvals",
        ],
    );

    let (labels, _) = shown(&on(Tab::Approvals), None);
    has(
        &labels,
        &[
            "waiting",
            "approved",
            "Send acme's requests somewhere else",
            "client:agent (mcp) · 5m ago",
            "Not made yet. Approve it with a passkey, in a browser, at:",
            APPROVE,
            "Open the approval page",
            "Copy the link",
        ],
    );
}

#[test]
fn what_is_missing_is_said_in_words() {
    // A provider with no key and no balance figure: what to do about each
    // is a command, since this window changes nothing.
    let mut model = on(Tab::Providers);
    model.selected.provider = 1;
    let (labels, _) = shown(&model, None);
    has(
        &labels,
        &[
            "none stored; enter one with `homebase provider set-key`",
            "not known: the provider reports none here. Enter what its website shows with `homebase balance set`",
        ],
    );

    // A gateway that cannot be reached says so in place of every view.
    let mut model = Model::new("/tmp/nowhere.sock", NOW);
    model.link = Link::Lost("connection refused".into());
    let (labels, _) = shown(&model, None);
    has(
        &labels,
        &[
            "The gateway at /tmp/nowhere.sock cannot be reached: connection refused.",
            "disconnected",
        ],
    );

    // Nothing loaded yet, nothing recorded, nothing waiting.
    let mut model = Model::new("/tmp/quiet.sock", NOW);
    let (labels, _) = shown(&model, None);
    has(&labels, &["Loading…", "connecting"]);
    model.status = sample().status;
    model.status.as_mut().unwrap().approvals = Approvals::default();
    model.clients = Loadable::Forbidden("this key has the role inference".into());
    for (tab, words) in [
        (
            Tab::Providers,
            "No providers yet. Add one with `homebase provider add`.",
        ),
        (Tab::Usage, "Loading…"),
        (
            Tab::Clients,
            "may not see client keys. (this key has the role inference)",
        ),
        (
            Tab::Activity,
            "Nothing yet. Requests appear here as they finish",
        ),
        (Tab::Audit, "No changes have been recorded yet."),
        (Tab::Approvals, "Approvals are off: no passkey is enrolled"),
    ] {
        model.tab = tab;
        let (labels, _) = shown(&model, None);
        has(&labels, &[words]);
    }

    // A decided change offers no page to approve it on.
    let mut model = on(Tab::Approvals);
    model.selected.approval = 1;
    let (labels, _) = shown(&model, None);
    has(&labels, &["approved by passkey:phone · 1h ago, and made"]);
    assert!(!labels.iter().any(|l| l == "Open the approval page"));
    // Nor does one whose time ran out while the window was open, or one
    // whose address is not a web page.
    let mut model = on(Tab::Approvals);
    model.now = NOW + 90_000;
    let (labels, _) = shown(&model, None);
    has(&labels, &["nobody approved it within a day"]);
    assert!(!labels.iter().any(|l| l == "Open the approval page"));
    let mut model = on(Tab::Approvals);
    model.pending[0].approve_url = Some("file:///etc/passwd".into());
    let (labels, _) = shown(&model, None);
    assert!(!labels.iter().any(|l| l == "Open the approval page"));
}

#[test]
fn clicks_come_back_as_what_was_asked_for() {
    let act = |action| vec![Intent::Act(action)];
    let providers = on(Tab::Providers);
    assert_eq!(
        shown(&providers, Some("Usage")).1,
        act(Action::GoTab(Tab::Usage))
    );
    assert_eq!(
        shown(&providers, Some("Approvals (1)")).1,
        act(Action::GoTab(Tab::Approvals))
    );
    // The view already in front is not asked for again.
    assert_eq!(shown(&providers, Some("Providers")).1, []);
    assert_eq!(shown(&providers, Some("Refresh")).1, act(Action::Refresh));
    assert_eq!(shown(&providers, Some("acme")).1, act(Action::Select(1)));
    assert_eq!(
        shown(&providers, Some("List its models")).1,
        act(Action::Models)
    );

    let usage = on(Tab::Usage);
    assert_eq!(
        shown(&usage, Some("the last 7 days")).1,
        act(Action::ShowPeriod(Period::Week))
    );
    assert_eq!(
        shown(&usage, Some("fish-drama-3")).1,
        act(Action::Select(1))
    );

    assert_eq!(
        shown(&on(Tab::Clients), Some("macbook")).1,
        act(Action::Select(1))
    );
    assert_eq!(
        shown(&on(Tab::Audit), Some("provider.key.set")).1,
        act(Action::Select(1))
    );

    let approvals = on(Tab::Approvals);
    assert_eq!(
        shown(&approvals, Some("Remove the provider \"old\"")).1,
        act(Action::Select(1))
    );
    assert_eq!(
        shown(&approvals, Some("Open the approval page")).1,
        [Intent::Open(APPROVE.into())]
    );
    assert_eq!(
        shown(&approvals, Some("Copy the link")).1,
        [Intent::Copy(APPROVE.into())]
    );
}

#[test]
fn the_window_offers_nothing_that_changes_the_gateway() {
    use egui::accesskit::Role as Node;
    for tab in Tab::ALL {
        let model = on(tab);
        let harness = Harness::builder()
            .with_size(egui::vec2(1120.0, 720.0))
            .build_ui(|ui| {
                view::draw(ui, &model);
            });
        let buttons: Vec<String> = harness
            .root()
            .query_all_by(|node| node.role() == Node::Button)
            .filter_map(|node| node.accesskit_node().label())
            .collect();
        for button in &buttons {
            assert!(
                [
                    "Refresh",
                    "List its models",
                    "Open the approval page",
                    "Copy the link",
                ]
                .contains(&button.as_str())
                    || Tab::ALL.iter().any(|t| button.starts_with(t.title()))
                    || button.starts_with("the last ")
                    || button == "today (UTC)",
                "{button:?} on {tab:?} is not one of the buttons that only read"
            );
        }
        assert!(buttons.iter().any(|b| b == "Refresh"), "{buttons:?}");
    }
}

/// Not a check: pictures of every view, light and dark, for a person to
/// look at after changing how something is drawn. They are written under
/// the build's temporary folder and compared with nothing.
#[cfg(feature = "pictures")]
#[test]
#[ignore = "renders pictures to look at; needs a graphics adapter"]
fn pictures_of_every_view() {
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("pictures");
    std::fs::create_dir_all(&folder).unwrap();
    for theme in [egui::Theme::Light, egui::Theme::Dark] {
        for tab in Tab::ALL {
            let model = on(tab);
            let mut harness = Harness::builder()
                .with_size(egui::vec2(1120.0, 720.0))
                .with_pixels_per_point(2.0)
                .wgpu()
                .build_ui(|ui| {
                    ui.ctx().set_theme(theme);
                    view::draw(ui, &model);
                });
            harness.run();
            let name = format!("{theme:?}-{}.png", tab.title().replace(' ', "-")).to_lowercase();
            harness.render().unwrap().save(folder.join(&name)).unwrap();
        }
    }
    println!("pictures are in {}", folder.display());
}
