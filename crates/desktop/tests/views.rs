//! The window's views, drawn without a window: the test harness lays the
//! interface out, and the tests read what it would show through the same
//! tree a screen reader gets, and click in it.

use std::cell::RefCell;

use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT as _, Queryable as _};
use homebase_api::{
    Approvals, AuditEntry, BalanceSource, BalanceView, ClientConfig, ClientView, CreatedClient,
    Decimal, Detail, Event, EventKind, KeyView, LimitMetric, LimitPeriod, LimitSpec, LimitView,
    McpServerSpec, McpServerView, McpTestResult, Money, PendingChange, PendingState, ProviderSpec,
    ProviderView, RequestSummary, Role, Settings, Snippet, Source, Status, SurfaceSpec,
    TemplateView, Usage, UsageBy, UsageReport, UsageRow,
};
use homebase_app_state::{
    Action, Command, Link, Loadable, Loaded, McpTestState, Modal, Model, ModelsState, Msg, Outcome,
    Period, Tab, UsageSheet, describe, update,
};
use homebase_desktop::ask;
use homebase_desktop::connect::{Edit, Form, Place};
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
        signing: None,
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
            rpc_method: None,
            rpc_name: None,
            remote: None,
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
        mcp_servers: 2,
        mcp_servers_enabled: 1,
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
            mcp: Vec::new(),
            allow: vec!["*".into()],
            disabled: false,
            expires_at: None,
            note: None,
            last_used_at: None,
            limits: Vec::new(),
            rotated_at: None,
            old_key: None,
        },
        ClientView {
            name: "macbook".into(),
            role: Role::Inference,
            source: Source::Stored,
            prefix: "hb_c0de".into(),
            created_at: NOW - 3 * 3600,
            mcp: vec!["notes".into()],
            allow: vec!["*".into()],
            disabled: false,
            expires_at: None,
            note: None,
            last_used_at: None,
            limits: Vec::new(),
            rotated_at: None,
            old_key: None,
        },
    ]);
    // One MCP server in use, and one the config file declares.
    model.mcp_servers = vec![
        McpServerView {
            name: "notes".into(),
            source: Source::Stored,
            enabled: true,
            spec: McpServerSpec::new("https://mcp.notes.example/mcp"),
            has_key: true,
            key: Some(KeyView {
                hint: "9f3c".into(),
                fingerprint: "77aa01bc".into(),
                set_at: NOW - 86_400,
                origins: vec!["https://mcp.notes.example".into()],
                unbound_surfaces: Vec::new(),
            }),
            created_at: NOW - 86_400,
            updated_at: NOW - 86_400,
        },
        McpServerView {
            name: "search".into(),
            source: Source::Config,
            enabled: false,
            spec: McpServerSpec::new("https://search.example/api/mcp"),
            has_key: true,
            key: None,
            created_at: 0,
            updated_at: 0,
        },
    ];
    model.mcp_tests.insert(
        "notes".into(),
        McpTestState::Done {
            result: McpTestResult {
                server: "notes".into(),
                ok: true,
                latency_ms: 231,
                protocol: Some("2026-07-28".into()),
                implementation: Some("notes-mcp 2.1.0".into()),
                tools: Some(7),
                error: None,
            },
            at: NOW - 40,
        },
    );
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
            view::QUIET,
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

/// The Client keys view with a third key selected: one held to some models
/// and servers, with a note, an expiry and three limits, of which what was
/// used has been read.
fn limited_key() -> Model {
    let limit = |rule: &str, metric: LimitMetric, amount: &str, period: LimitPeriod| LimitSpec {
        rule: rule.into(),
        metric,
        amount: amount.parse().unwrap(),
        currency: (metric == LimitMetric::Cost).then(|| "USD".to_owned()),
        period,
    };
    let limits = vec![
        limit("*", LimitMetric::Requests, "600", LimitPeriod::Hour),
        limit(
            "openai/gpt-5*",
            LimitMetric::Tokens,
            "2000000",
            LimitPeriod::Day,
        ),
        limit("openai", LimitMetric::Cost, "25", LimitPeriod::Month),
    ];
    let mut model = on(Tab::Clients);
    let Loadable::Ready(clients) = &mut model.clients else {
        unreachable!()
    };
    clients.push(ClientView {
        name: "team-ci".into(),
        role: Role::Inference,
        source: Source::Stored,
        prefix: "hb_7a1e".into(),
        created_at: NOW - 86_400 * 12,
        mcp: vec!["notes/search*".into()],
        allow: vec!["anthropic".into(), "openai/gpt-5*".into()],
        disabled: false,
        expires_at: Some(NOW + 86_400 * 30),
        note: Some("the build machines".into()),
        last_used_at: Some(NOW - 140),
        limits: limits.clone(),
        rotated_at: None,
        old_key: None,
    });
    model.selected.client = 2;
    let standing = |limit: &LimitSpec, used: &str, resets_in: i64, unmetered: u64| {
        let used: Decimal = used.parse().unwrap();
        LimitView {
            limit: limit.clone(),
            used,
            left: limit
                .amount
                .checked_sub(used)
                .filter(|left| *left > Decimal::ZERO)
                .unwrap_or(Decimal::ZERO),
            period_start: NOW - 3600,
            resets_at: NOW + resets_in,
            unmetered,
        }
    };
    update(
        &mut model,
        Msg::Loaded(Loaded::ClientLimits {
            client: "team-ci".into(),
            limits: vec![
                standing(&limits[0], "42", 1_500, 0),
                standing(&limits[1], "2000000", 9 * 3600, 3),
                standing(&limits[2], "7.2531", 86_400 * 4, 0),
            ],
        }),
    );
    model
}

#[test]
fn a_client_key_shows_what_it_may_use_and_what_it_has_used() {
    // The list says whether each key works and how many limits it has; the
    // rest is said of the one that is chosen.
    let (labels, _) = shown(&limited_key(), None);
    has(
        &labels,
        &[
            "team-ci",
            "switched on · role inference · kept in the registry",
            "in 30d (2027-01-23 00:58 UTC)",
            "the build machines",
            "starts hb_7a1e… · created 12d ago · last used 2m ago",
            "anthropic, every model",
            "openai, the models named gpt-5*",
            "notes/search*",
            "600 requests per hour",
            "42 used · 558 left · starts again in 25m",
            "2,000,000 tokens per day at openai/gpt-5*",
            "2,000,000 used · none left, so refused · starts again in 9h",
            "3 answers were not counted",
            "25.00 USD per month at openai",
            "7.25 used · 17.75 left · starts again in 4d",
            "Changed with homebase client scope",
        ],
    );
    // What it offers for the key is what it offered before.
    offers(
        &limited_key(),
        &[
            "New client key",
            "MCP servers for team-ci",
            "Remove team-ci",
        ],
        &[],
    );

    // A key that reaches everything and has no limits says so.
    let mut model = on(Tab::Clients);
    model.selected.client = 1;
    let (labels, _) = shown(&model, None);
    has(&labels, &["every provider and model", "notes"]);
    assert!(labels.iter().any(|label| label == "none"), "{labels:?}");

    // One that was switched off, and has nothing it may use.
    let mut model = limited_key();
    let Loadable::Ready(clients) = &mut model.clients else {
        unreachable!()
    };
    clients[2].disabled = true;
    clients[2].allow.clear();
    let (labels, _) = shown(&model, None);
    has(
        &labels,
        &[
            "off",
            "switched off: refused everywhere until it is switched on",
            "nothing: no rule names a provider",
        ],
    );

    // One that was given a new secret says when, and what is left of the
    // secret it had.
    let mut model = limited_key();
    let Loadable::Ready(clients) = &mut model.clients else {
        unreachable!()
    };
    clients[2].rotated_at = Some(NOW - 3 * 3600);
    clients[2].old_key = Some(homebase_api::OldKey {
        prefix: "hb_01d0".into(),
        until: NOW + 21 * 3600,
        last_used_at: None,
    });
    let (labels, _) = shown(&model, None);
    has(
        &labels,
        &[
            "starts hb_7a1e… · created 12d ago · last used 2m ago · rotated 3h ago",
            "starts hb_01d0… · stops working in 21h · not used since the rotation",
        ],
    );
    let Loadable::Ready(clients) = &mut model.clients else {
        unreachable!()
    };
    clients[2].old_key.as_mut().unwrap().last_used_at = Some(NOW - 300);
    let (labels, _) = shown(&model, None);
    has(
        &labels,
        &["starts hb_01d0… · stops working in 21h · last used 5m ago"],
    );

    // Coming to a key with limits asks the gateway what it has used.
    let mut model = limited_key();
    model.selected.client = 0;
    let commands = update(&mut model, Msg::Action(Action::Select(2)));
    assert!(
        matches!(commands.as_slice(), [Command::LoadClientLimits(name)] if name == "team-ci"),
        "{commands:?}"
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
            "none stored; store one with the button above",
            "not known: the provider reports none here. Enter what its website shows with the button above",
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
        (Tab::Providers, "No providers yet."),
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
    assert_eq!(
        shown(&providers, Some("Change gateway")).1,
        [Intent::ChooseGateway]
    );
    // A gateway that was never reached is not the end: another can be named.
    let mut away = Model::new("/run/homebase/homebase.sock", NOW);
    away.link = Link::Lost("No such file or directory".into());
    let (words, asked) = shown(&away, Some("Connect to another gateway"));
    has(
        &words,
        &["cannot be reached: No such file or directory. It is tried again"],
    );
    assert_eq!(asked, [Intent::ChooseGateway]);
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

/// The names of the buttons a view shows.
fn buttons(model: &Model) -> Vec<String> {
    let harness = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_ui(|ui| {
            view::draw(ui, model);
        });
    harness
        .root()
        .query_all_by(|node| node.role() == egui::accesskit::Role::Button)
        .filter_map(|node| node.accesskit_node().label())
        .collect()
}

#[track_caller]
fn offers(model: &Model, expected: &[&str], absent: &[&str]) {
    let shown = buttons(model);
    for name in expected {
        assert!(shown.iter().any(|b| b == name), "no {name:?} in {shown:?}");
    }
    for name in absent {
        assert!(!shown.iter().any(|b| b == name), "{name:?} in {shown:?}");
    }
}

#[test]
fn each_view_offers_what_fits_what_is_selected() {
    const READS: [&str; 5] = [
        "Add a provider",
        "Check all",
        "Check",
        "List its models",
        "Connect a harness",
    ];
    // A provider with a key that reports its own balance.
    let mut model = on(Tab::Providers);
    offers(&model, &READS, &[]);
    offers(
        &model,
        &[
            "Read balance now",
            "Replace the key",
            "Delete the key",
            "Disable",
            "Edit",
            "Remove",
        ],
        &["Store a key", "Enter a balance", "Enable"],
    );
    // One without a key, whose balance is not known.
    model.selected.provider = 1;
    offers(
        &model,
        &["Store a key", "Enter a balance", "Disable"],
        &["Replace the key", "Delete the key", "Read balance now"],
    );
    // One that is switched off.
    model.selected.provider = 2;
    offers(&model, &["Enable"], &["Disable"]);
    // What the config file declares is changed there; it can still be
    // asked about.
    model.providers[1].source = Source::Config;
    model.selected.provider = 1;
    offers(
        &model,
        &READS,
        &["Store a key", "Disable", "Enable", "Edit", "Remove"],
    );
    has(
        &shown(&model, None).0,
        &["acme is declared in the gateway's config file."],
    );
    // A provider with no balance to run out of is offered neither.
    model.balances.insert(
        "acme".into(),
        balance("acme", BalanceSource::NotApplicable, Vec::new()),
    );
    offers(&model, &READS, &["Enter a balance", "Read balance now"]);

    // However much there is to say about a provider, its buttons stay in
    // sight: they are above the facts.
    let mut model = on(Tab::Providers);
    model.models.insert(
        "deepseek".into(),
        ModelsState::Loaded {
            models: (0..400).map(|n| format!("model-number-{n}")).collect(),
            fetched_at: NOW,
        },
    );
    let harness = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_ui(|ui| {
            view::draw(ui, &model);
        });
    let remove = harness.get_by_role_and_label(egui::accesskit::Role::Button, "Remove");
    assert!(remove.rect().max.y < 400.0, "{:?}", remove.rect());
    drop(harness);

    // A client key the config file declares is removed there.
    let mut model = on(Tab::Clients);
    offers(
        &model,
        &["New client key"],
        &["Remove ci", "Remove macbook"],
    );
    model.selected.client = 1;
    offers(&model, &["New client key", "Remove macbook"], &[]);
    model.clients = Loadable::Forbidden("needs the role admin".into());
    offers(&model, &[], &["New client key"]);

    // The MCP servers a key reaches are chosen on the key, where it can be.
    let mut model = on(Tab::Clients);
    offers(&model, &[], &["MCP servers for ci"]);
    model.selected.client = 1;
    offers(&model, &["MCP servers for macbook"], &[]);

    // An MCP server the config file declares is checked here and changed
    // there.
    let mut model = on(Tab::Mcp);
    offers(
        &model,
        &[
            "Add an MCP server",
            "Check all",
            "Check",
            "Connect a harness",
            "Replace the key",
            "Delete the key",
            "Disable",
            "Edit",
            "Remove",
        ],
        &["Store a key", "Enable"],
    );
    model.selected.mcp = 1;
    offers(
        &model,
        &["Add an MCP server", "Check", "Connect a harness"],
        &["Replace the key", "Store a key", "Enable", "Edit", "Remove"],
    );
    model.mcp_servers.clear();
    offers(&model, &["Add an MCP server"], &["Check all", "Check"]);

    // Only a change that still waits can be taken back.
    let mut model = on(Tab::Approvals);
    offers(&model, &["Take back this change"], &[]);
    model.selected.approval = 1;
    offers(
        &model,
        &[],
        &["Take back this change", "Open the approval page"],
    );

    // The views that only show have nothing but the ways around.
    for tab in [Tab::Usage, Tab::Activity, Tab::Audit, Tab::Status] {
        for button in buttons(&on(tab)) {
            assert!(
                button == "Refresh"
                    || button == "Change gateway"
                    || Tab::ALL.iter().any(|t| button.starts_with(t.title()))
                    || button.starts_with("the last ")
                    || button == "today (UTC)",
                "{button:?} on {tab:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The window with the shared logic behind it
// ---------------------------------------------------------------------------

/// What a window is made of, without a gateway: the model, and what the
/// logic asked a gateway for.
struct Desk {
    model: Model,
    commands: Vec<Command>,
    copied: Vec<String>,
}

type Window = Harness<'static, Desk>;

fn window(model: Model) -> Window {
    let desk = Desk {
        model,
        commands: Vec::new(),
        copied: Vec::new(),
    };
    let mut window = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_ui_state(
            |ui, desk: &mut Desk| {
                for intent in view::draw(ui, &desk.model) {
                    match intent {
                        Intent::Act(action) => {
                            let commands = update(&mut desk.model, Msg::Action(action));
                            desk.commands.extend(commands);
                        }
                        Intent::Copy(text) => desk.copied.push(text),
                        Intent::Open(url) => panic!("nothing here opens {url}"),
                        Intent::ChooseGateway => panic!("nothing here asks for a gateway"),
                    }
                }
            },
            desk,
        );
    window.run();
    window
}

/// Click a button of that name, or failing that the text itself.
#[track_caller]
fn press(window: &mut Window, label: &str) {
    match window.query_by_role_and_label(egui::accesskit::Role::Button, label) {
        Some(button) => button.click(),
        None => window.get_by_label(label).click(),
    }
    window.run();
}

/// Put `text` in place of what the text box named `label` holds.
#[track_caller]
fn fill(window: &mut Window, label: &str, text: &str) {
    use egui::accesskit::Role;
    let find = |window: &Window| {
        window
            .query_all_by(|node| {
                matches!(node.role(), Role::TextInput | Role::PasswordInput)
                    && node.label().as_deref() == Some(label)
            })
            .next()
            .unwrap_or_else(|| panic!("no text box named {label}"))
            .focus();
    };
    find(window);
    window.run();
    window.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    window.run();
    window.get_by(|node| node.is_focused()).type_text(text);
    window.run();
}

/// Everything the window says.
fn said(window: &Window) -> Vec<String> {
    window
        .root()
        .query_all_by(|_| true)
        .filter_map(|node| {
            let node = node.accesskit_node();
            node.label().or_else(|| node.value())
        })
        .map(|words| words.replace(" \n", " ").replace('\n', " "))
        .collect()
}

/// The commands asked for since the last look.
fn asked(window: &mut Window) -> Vec<Command> {
    std::mem::take(&mut window.state_mut().commands)
}

fn deliver(window: &mut Window, outcome: Outcome) {
    let desk = window.state_mut();
    let commands = update(&mut desk.model, Msg::Done(outcome));
    desk.commands.extend(commands);
    window.run();
}

fn template(id: &str, name: &str) -> TemplateView {
    TemplateView {
        id: id.into(),
        display_name: name.into(),
        docs_url: None,
        key_url: Some(format!("https://{id}.example/keys")),
        needs_key: true,
        notes: vec!["Prices are per million tokens.".into()],
        spec: provider(id, &format!("https://api.{id}.example/v1")).spec,
    }
}

#[test]
fn a_provider_is_added_edited_and_removed_through_dialogs() {
    let mut model = on(Tab::Providers);
    model.templates = vec![template("deepseek", "DeepSeek"), template("groq", "Groq")];
    let mut window = window(model);

    // The list of what to start from says what each needs.
    press(&mut window, "Add a provider");
    has(
        &said(&window),
        &[
            "Groq",
            "openai · needs an API key, from https://groq.example/keys",
            "Something else",
            "give its base URLs yourself",
        ],
    );
    // Nothing behind a dialog can be clicked.
    press(&mut window, "Refresh");
    assert!(asked(&mut window).is_empty());
    assert!(window.state().model.modal.is_some());

    // A template asks for a name only, and suggests one that is free.
    press(&mut window, "Groq");
    has(
        &said(&window),
        &["Add Groq", "lower-case; it becomes the path prefix"],
    );
    press(&mut window, "Add the provider");
    let commands = asked(&mut window);
    let [Command::CreateProvider(create)] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!(
        (create.name.as_str(), create.template.as_deref()),
        ("groq", Some("groq"))
    );
    assert!(window.state().model.modal.is_none());

    // Without a template every address is asked for, and what is wrong
    // with an answer is said in the dialog.
    press(&mut window, "Add a provider");
    press(&mut window, "Something else");
    has(
        &said(&window),
        &[
            "OpenAI base URL",
            "Anthropic base URL",
            "First-byte timeout",
        ],
    );
    press(&mut window, "Add the provider");
    has(&said(&window), &["give it a name"]);
    assert!(asked(&mut window).is_empty());
    fill(&mut window, "Name", "acme");
    press(&mut window, "Add the provider");
    has(&said(&window), &["the name acme is already in use"]);
    fill(&mut window, "Name", "box");
    fill(&mut window, "OpenAI base URL", "http://127.0.0.1:9000/v1");
    fill(&mut window, "First-byte timeout", "600");
    // Enter in a text box is the dialog's yes.
    window.key_press(egui::Key::Enter);
    window.run();
    let commands = asked(&mut window);
    let [Command::CreateProvider(create)] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    let spec = create.spec.as_ref().unwrap();
    assert_eq!(create.name, "box");
    assert_eq!(
        spec.openai.as_ref().unwrap().base_url,
        "http://127.0.0.1:9000/v1"
    );
    assert_eq!(spec.first_byte_timeout_secs, Some(600.0));

    // Editing starts from what the provider has; escape changes nothing.
    press(&mut window, "Edit");
    has(
        &said(&window),
        &["Edit deepseek", "https://api.deepseek.example/v1"],
    );
    window.key_press(egui::Key::Escape);
    window.run();
    assert!(window.state().model.modal.is_none());
    press(&mut window, "Edit");
    fill(
        &mut window,
        "OpenAI base URL",
        "https://api.deepseek.example/beta",
    );
    press(&mut window, "Save");
    let commands = asked(&mut window);
    let [Command::UpdateProvider { name, update, .. }] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!(name, "deepseek");
    assert_eq!(
        update
            .spec
            .as_ref()
            .unwrap()
            .openai
            .as_ref()
            .unwrap()
            .base_url,
        "https://api.deepseek.example/beta"
    );

    // What needs no dialog is asked for at once.
    for (button, expected) in [
        ("Disable", "enabled: Some(false)"),
        ("Check", "Test(\"deepseek\")"),
    ] {
        press(&mut window, button);
        let commands = format!("{:?}", asked(&mut window));
        assert!(commands.contains(expected), "{button}: {commands}");
    }
    press(&mut window, "Check all");
    assert_eq!(
        asked(&mut window).len(),
        2,
        "one check for each enabled provider"
    );
    press(&mut window, "Read balance now");
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::RefreshBalance(name)] if name == "deepseek"
    ));

    // Removing asks first, and says what goes with it.
    press(&mut window, "Remove");
    has(
        &said(&window),
        &[
            "Remove the provider deepseek?",
            "Its stored API key is deleted with it.",
        ],
    );
    press(&mut window, "Cancel");
    assert!(asked(&mut window).is_empty());
    press(&mut window, "Remove");
    // The button behind the dialog has the same name; the dialog's is the
    // one that can be clicked, and it is drawn last.
    window
        .query_all_by_role_and_label(egui::accesskit::Role::Button, "Remove")
        .last()
        .unwrap()
        .click();
    window.run();
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::RemoveProvider(name)] if name == "deepseek"
    ));

    // A balance is entered for a provider that reports none.
    press(&mut window, "acme");
    press(&mut window, "Enter a balance");
    has(&said(&window), &["Starting balance of acme"]);
    fill(&mut window, "Balance", "25.50");
    press(&mut window, "Save");
    let commands = asked(&mut window);
    let [Command::SetAnchor { name, anchor }] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!(
        (
            name.as_str(),
            anchor.amount.to_string(),
            anchor.currency.as_str()
        ),
        ("acme", "25.5".to_owned(), "USD")
    );
}

#[test]
fn a_key_is_typed_without_being_shown() {
    const KEY: &str = "sk-test-0123456789";
    let mut model = on(Tab::Providers);
    model.selected.provider = 1;
    let mut window = window(model);

    press(&mut window, "Store a key");
    has(
        &said(&window),
        &["API key for acme", "It is never displayed"],
    );
    // Nothing typed: there is no key to store.
    press(&mut window, "Store the key");
    assert!(asked(&mut window).is_empty());
    assert!(window.state().model.modal.is_some());

    // A pasted key often comes with a line break.
    fill(&mut window, "Key", &format!("{KEY}\n"));
    let words = said(&window);
    has(&words, &["18 characters"]);
    assert!(
        !words.iter().any(|w| w.contains("sk-test")),
        "the key can be read off the window: {words:?}"
    );
    press(&mut window, "Store the key");
    let commands = asked(&mut window);
    let [Command::SetKey { name, key }] = commands.as_slice() else {
        panic!("unexpected commands");
    };
    assert_eq!((name.as_str(), key.expose()), ("acme", KEY));
    assert!(window.state().model.modal.is_none());

    // A stored key is deleted only after a yes.
    press(&mut window, "deepseek");
    press(&mut window, "Delete the key");
    has(&said(&window), &["Delete the stored API key of deepseek?"]);
    window
        .query_all_by_role_and_label(egui::accesskit::Role::Button, "Delete the key")
        .last()
        .unwrap()
        .click();
    window.run();
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::ClearKey(name)] if name == "deepseek"
    ));

    // A replacement the gateway keeps for approval is shown where it is
    // approved, and can be taken back from there.
    press(&mut window, "Replace the key");
    fill(&mut window, "Key", KEY);
    press(&mut window, "Store the key");
    asked(&mut window);
    let mut held = window.state().model.pending[0].clone();
    held.id = "feedbeef".into();
    held.summary = "Replace the API key of \"deepseek\"".into();
    deliver(&mut window, Outcome::Held(held));
    asked(&mut window);
    assert_eq!(window.state().model.tab, Tab::Approvals);
    has(
        &said(&window),
        &[
            "Not done yet: this change waits for approval with a passkey.",
            "Replace the API key of \"deepseek\"",
            "Open the approval page",
        ],
    );
    press(&mut window, "Take back this change");
    has(&said(&window), &["Take back this change?"]);
    press(&mut window, "Take it back");
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::WithdrawPending(id)] if id == "feedbeef"
    ));
}

#[test]
fn an_mcp_server_is_registered_keyed_and_granted_through_the_window() {
    const KEY: &str = "mcp-test-0123456789";
    let mut window = window(on(Tab::Mcp));
    has(
        &said(&window),
        &[
            "MCP servers",
            "ok 7 tools",
            "/mcp/notes",
            "https://mcp.notes.example/mcp",
            "Authorization: Bearer",
            "sent only to https://mcp.notes.example",
            "the client key macbook",
            "ok · 7 tools · notes-mcp 2.1.0 · protocol 2026-07-28 · 231 ms · 40s ago",
        ],
    );

    // Adding one is a form, checked before anything is sent.
    press(&mut window, "Add an MCP server");
    fill(&mut window, "Name", "notes");
    press(&mut window, "Add the MCP server");
    has(&said(&window), &["the name notes is already in use"]);
    fill(&mut window, "Name", "tools");
    press(&mut window, "Add the MCP server");
    has(&said(&window), &["give the server's address"]);
    assert!(asked(&mut window).is_empty());
    fill(&mut window, "Address", "https://tools.example/mcp");
    fill(&mut window, "Key header", "x-api-key");
    press(&mut window, "Add the MCP server");
    let commands = asked(&mut window);
    let [Command::CreateMcpServer(create)] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!(create.name, "tools");
    assert_eq!(create.spec.url, "https://tools.example/mcp");
    assert_eq!(
        serde_json::to_value(&create.spec.auth).unwrap(),
        json!("x-api-key")
    );
    let mut added = window.state().model.mcp_servers[0].clone();
    added.name = "tools".into();
    added.spec = create.spec.clone();
    added.has_key = false;
    added.key = None;
    deliver(
        &mut window,
        Outcome::McpServerSaved {
            server: added,
            what: "added",
        },
    );
    asked(&mut window);
    // It is the one shown now, with what is still to do.
    has(
        &said(&window),
        &[
            "tools added.",
            "/mcp/tools",
            "none stored; store one with the button above",
            "no client key: nothing can call it yet.",
        ],
    );

    // Its key is typed without being shown.
    press(&mut window, "Store a key");
    has(
        &said(&window),
        &[
            "Key for the MCP server tools",
            "only send it to this server's current address",
        ],
    );
    fill(&mut window, "Key", &format!("{KEY}\n"));
    let words = said(&window);
    has(&words, &["19 characters"]);
    assert!(
        !words.iter().any(|w| w.contains("mcp-test")),
        "the key can be read off the window: {words:?}"
    );
    press(&mut window, "Store the key");
    let commands = asked(&mut window);
    let [Command::SetMcpKey { name, key }] = commands.as_slice() else {
        panic!("unexpected commands");
    };
    assert_eq!((name.as_str(), key.expose()), ("tools", KEY));

    // A check that fails says why, in the gateway's words.
    press(&mut window, "Check");
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::TestMcp(name)] if name == "tools"
    ));
    has(&said(&window), &["checking…"]);
    deliver(
        &mut window,
        Outcome::McpTested {
            server: "tools".into(),
            result: Ok(McpTestResult {
                server: "tools".into(),
                ok: false,
                latency_ms: 90,
                protocol: None,
                implementation: None,
                tools: None,
                error: Some("the MCP server rejected the stored key".into()),
            }),
        },
    );
    has(
        &said(&window),
        &["failed", "tools: the MCP server rejected the stored key"],
    );

    // Settings for a harness come from the gateway.
    press(&mut window, "Connect a harness");
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::McpClientConfig(name)] if name == "tools"
    ));
    deliver(
        &mut window,
        Outcome::McpClientConfig {
            server: "tools".into(),
            result: Ok(ClientConfig {
                provider: "tools".into(),
                gateway_url: "https://gateway.example.ts.net:8787".into(),
                snippets: vec![Snippet {
                    harness: "claude-code".into(),
                    title: "Claude Code".into(),
                    language: "sh".into(),
                    content: "claude mcp add --transport http tools https://gateway.example.ts.net:8787/mcp/tools".into(),
                }],
                notes: Vec::new(),
            }),
        },
    );
    has(&said(&window), &["Connect to tools", "Claude Code"]);
    press(&mut window, "Copy these settings");
    assert!(window.state().copied[0].contains("/mcp/tools"));
    press(&mut window, "Close");

    // Removing asks first, and says what goes with it.
    press(&mut window, "Remove");
    has(
        &said(&window),
        &[
            "Remove the MCP server tools?",
            "every client key loses its grant of it",
        ],
    );
    window
        .query_all_by_role_and_label(egui::accesskit::Role::Button, "Remove")
        .last()
        .unwrap()
        .click();
    window.run();
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::RemoveMcpServer(name)] if name == "tools"
    ));

    // Which servers a client key reaches is set on the key.
    press(&mut window, "Client keys");
    press(&mut window, "macbook");
    has(&said(&window), &["MCP servers", "notes"]);
    press(&mut window, "MCP servers for macbook");
    has(&said(&window), &["all for every one, now and later"]);
    fill(&mut window, "MCP servers", "notes, nowhere");
    press(&mut window, "Save");
    has(&said(&window), &["there is no MCP server named nowhere"]);
    assert!(asked(&mut window).is_empty());
    fill(&mut window, "MCP servers", "all");
    press(&mut window, "Save");
    let commands = asked(&mut window);
    let [Command::SetClientGrants { name, mcp }] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!(
        (name.as_str(), mcp.as_slice()),
        ("macbook", &["*".to_owned()][..])
    );
    // A grant waits for a passkey where one is enrolled.
    let mut held = window.state().model.pending[0].clone();
    held.id = "9ran7".into();
    held.summary = "Let the client key \"macbook\" reach every MCP server".into();
    deliver(&mut window, Outcome::Held(held));
    assert_eq!(window.state().model.tab, Tab::Approvals);
    has(
        &said(&window),
        &["Let the client key \"macbook\" reach every MCP server"],
    );
}

#[test]
fn a_client_key_is_made_and_shown_once_and_a_harness_is_set_up() {
    let mut window = window(on(Tab::Clients));

    press(&mut window, "New client key");
    has(&said(&window), &["what will use this key, e.g. laptop"]);
    fill(&mut window, "Name", "laptop");
    press(&mut window, "read");
    press(&mut window, "Create the key");
    let commands = asked(&mut window);
    let [Command::CreateClient(create)] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!((create.name.as_str(), create.role), ("laptop", Role::Read));

    // The gateway answers with the key, which is shown this once.
    let Loadable::Ready(clients) = &window.state().model.clients else {
        panic!()
    };
    let mut client = clients[1].clone();
    client.name = "laptop".into();
    client.role = Role::Read;
    deliver(
        &mut window,
        Outcome::ClientCreated(CreatedClient {
            client,
            key: "hb_made-up-client-key".into(),
        }),
    );
    has(
        &said(&window),
        &[
            "Created the client key laptop, with the role read.",
            "hb_made-up-client-key",
            "This is the only time it is shown",
        ],
    );
    press(&mut window, "Copy the key");
    assert_eq!(window.state().copied, ["hb_made-up-client-key"]);
    press(&mut window, "Done");
    assert!(window.state().model.modal.is_none());
    assert!(!said(&window).iter().any(|w| w.contains("hb_made-up")));
    asked(&mut window);

    // Removing one asks first.
    press(&mut window, "macbook");
    press(&mut window, "Remove macbook");
    has(&said(&window), &["Remove the client key macbook?"]);
    press(&mut window, "Remove");
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::RemoveClient(name)] if name == "macbook"
    ));

    // Settings for a harness: asked of the gateway, then shown to copy.
    press(&mut window, "Providers");
    press(&mut window, "Connect a harness");
    assert!(matches!(
        asked(&mut window).as_slice(),
        [Command::ClientConfig(name)] if name == "deepseek"
    ));
    has(&said(&window), &["Connect to deepseek", "Loading…"]);
    let snippet = |title: &str, content: &str| Snippet {
        harness: title.to_lowercase(),
        title: title.into(),
        language: "sh".into(),
        content: content.into(),
    };
    deliver(
        &mut window,
        Outcome::ClientConfig {
            provider: "deepseek".into(),
            result: Ok(ClientConfig {
                provider: "deepseek".into(),
                gateway_url: "https://gateway.example.ts.net:8787".into(),
                snippets: vec![
                    snippet("Claude Code", "export ANTHROPIC_BASE_URL=one"),
                    snippet("Codex", "base_url = \"two\""),
                ],
                notes: vec!["Put a client key where the settings say so.".into()],
            }),
        },
    );
    has(
        &said(&window),
        &[
            "through https://gateway.example.ts.net:8787",
            "export ANTHROPIC_BASE_URL=one",
            "· Put a client key where the settings say so.",
        ],
    );
    press(&mut window, "Codex");
    has(&said(&window), &["base_url = \"two\""]);
    press(&mut window, "Copy these settings");
    assert_eq!(window.state().copied.last().unwrap(), "base_url = \"two\"");
    press(&mut window, "Close");
    assert!(window.state().model.modal.is_none());
    assert!(asked(&mut window).is_empty());
    // Nothing is left of a dialog once it is closed.
    assert_eq!(window.state().model.modal, None::<Modal>);
}

// ---------------------------------------------------------------------------
// The form that asks for a gateway
// ---------------------------------------------------------------------------

/// The form with what a window does with it, short of trying the gateway:
/// edits are applied, and what is wrong with the form is said.
struct Asking {
    form: Form,
    can_go_back: bool,
    tried: usize,
    went_back: bool,
}

type FormWindow = Harness<'static, Asking>;

fn asking(form: Form, can_go_back: bool) -> FormWindow {
    let state = Asking {
        form,
        can_go_back,
        tried: 0,
        went_back: false,
    };
    let mut window = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_ui_state(
            |ui, state: &mut Asking| {
                for asked in ask::draw(ui, &state.form, state.can_go_back) {
                    match asked {
                        ask::Asked::Edit(edit) => state.form.edit(edit),
                        ask::Asked::Connect => match state.form.target() {
                            Ok(_) => state.tried += 1,
                            Err(error) => state.form.error = Some(error),
                        },
                        ask::Asked::Cancel => state.went_back = true,
                    }
                }
            },
            state,
        );
    window.run();
    window
}

/// Everything a harness's window says.
fn says<S>(window: &Harness<'_, S>) -> Vec<String> {
    window
        .root()
        .query_all_by(|_| true)
        .filter_map(|node| {
            let node = node.accesskit_node();
            node.label().or_else(|| node.value())
        })
        .map(|words| words.replace(" \n", " ").replace('\n', " "))
        .collect()
}

#[track_caller]
fn click(window: &mut FormWindow, label: &str) {
    match window.query_by_role_and_label(egui::accesskit::Role::Button, label) {
        Some(button) => button.click(),
        None => window.get_by_label(label).click(),
    }
    window.run();
}

#[track_caller]
fn write(window: &mut FormWindow, label: &str, text: &str) {
    use egui::accesskit::Role;
    window
        .query_all_by(|node| {
            matches!(node.role(), Role::TextInput | Role::PasswordInput)
                && node.label().as_deref() == Some(label)
        })
        .next()
        .unwrap_or_else(|| panic!("no text box named {label}"))
        .focus();
    window.run();
    window.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    window.run();
    window.get_by(|node| node.is_focused()).type_text(text);
    window.run();
}

#[test]
fn the_form_asks_for_a_gateway_and_says_what_is_wrong() {
    let mut form = Form::here(std::path::Path::new("/run/homebase/homebase.sock"));
    form.why = Some("No gateway was found on this machine.".into());
    let mut window = asking(form, false);
    let words = says(&window);
    has(
        &words,
        &[
            "Connect to a gateway",
            "No gateway was found on this machine.",
            "Admin socket",
            "/run/homebase/homebase.sock",
            "Connect",
        ],
    );
    // There is nothing to go back to, and nothing about an address yet.
    for absent in ["Cancel", "Client key", "Address"] {
        assert!(!words.iter().any(|w| w == absent), "{absent} in {words:?}");
    }

    // A socket: the path as typed is what is tried.
    write(&mut window, "Admin socket", "/tmp/elsewhere.sock");
    click(&mut window, "Connect");
    assert_eq!(window.state().tried, 1);
    assert_eq!(window.state().form.socket, "/tmp/elsewhere.sock");

    // Another machine: an address and a key.
    click(&mut window, "On another machine");
    assert_eq!(window.state().form.place, Place::Elsewhere);
    has(
        &says(&window),
        &[
            "Address",
            "Client key",
            "Keep the key in this computer's keychain",
        ],
    );
    click(&mut window, "Connect");
    has(&says(&window), &["give the gateway's address"]);
    write(&mut window, "Address", "mega:8787");
    click(&mut window, "Connect");
    has(
        &says(&window),
        &["write the address with https:// in front"],
    );
    assert_eq!(window.state().tried, 1, "nothing was tried meanwhile");

    // An address that is not encrypted is pointed out, and is the reader's
    // call.
    write(&mut window, "Address", "http://mega:8787");
    let words = says(&window);
    has(&words, &["This address is not encrypted."]);
    assert!(!words.iter().any(|w| w.contains("https:// in front")));
    write(&mut window, "Address", "https://gateway.example.ts.net");
    assert!(!says(&window).iter().any(|w| w.contains("not encrypted")));

    // The key is counted and never said.
    write(&mut window, "Client key", "hb_made-up-key-0123");
    let words = says(&window);
    has(&words, &["19 characters"]);
    assert!(
        !words.iter().any(|w| w.contains("hb_made")),
        "the key can be read off the window: {words:?}"
    );
    assert_eq!(window.state().form.key.expose(), "hb_made-up-key-0123");
    assert!(window.state().form.keep_key);
    click(&mut window, "Keep the key in this computer's keychain");
    assert!(!window.state().form.keep_key);

    // Enter in a text box is one attempt.
    write(&mut window, "Address", "https://gateway.example.ts.net");
    window.key_press(egui::Key::Enter);
    window.run();
    assert_eq!(window.state().tried, 2);
}

#[test]
fn the_form_waits_while_it_tries_and_lets_the_reader_go_back() {
    let mut form = Form::elsewhere("https://gateway.example.ts.net");
    form.error = Some("the gateway client key was not recognised".into());
    let mut window = asking(form.clone(), true);
    has(
        &says(&window),
        &["the gateway client key was not recognised", "Cancel"],
    );
    // What was said about the last attempt goes with the next edit.
    write(&mut window, "Client key", "hb_another");
    assert!(!says(&window).iter().any(|w| w.contains("not recognised")));
    click(&mut window, "Cancel");
    assert!(window.state().went_back);

    // While an attempt is under way there is nothing to press but the way
    // back, and nothing can be typed.
    form.trying = true;
    form.error = None;
    let mut window = asking(form, true);
    let words = says(&window);
    has(&words, &["Connecting…"]);
    assert!(!words.iter().any(|w| w == "Connect"), "{words:?}");
    click(&mut window, "Connecting…");
    click(&mut window, "On this machine");
    assert_eq!(window.state().tried, 0);
    assert_eq!(window.state().form.place, Place::Elsewhere);
    assert_eq!(
        window.state().form,
        {
            let mut same = Form::elsewhere("https://gateway.example.ts.net");
            same.trying = true;
            same
        },
        "an edit got through while the form was trying"
    );
    let _ = Edit::KeepKey(true);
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
    let picture = |theme: egui::Theme, name: &str, model: &Model| {
        let mut harness = Harness::builder()
            .with_size(egui::vec2(1120.0, 720.0))
            .with_pixels_per_point(2.0)
            .wgpu()
            .build_ui(|ui| {
                ui.ctx().set_theme(theme);
                view::draw(ui, model);
            });
        harness.run();
        let name = format!("{theme:?}-{name}.png").to_lowercase();
        harness.render().unwrap().save(folder.join(&name)).unwrap();
    };
    for theme in [egui::Theme::Light, egui::Theme::Dark] {
        for tab in Tab::ALL {
            picture(theme, &tab.title().replace(' ', "-"), &on(tab));
        }
        picture(theme, "client-key-with-limits", &limited_key());
    }

    // Each dialog, reached the way a reader reaches it.
    let opened = |tab: Tab, actions: &[Action]| {
        let mut model = on(tab);
        model.templates = vec![template("deepseek", "DeepSeek"), template("groq", "Groq")];
        for action in actions {
            update(&mut model, Msg::Action(action.clone()));
        }
        model
    };
    let fill = |field: usize, text: &str| Action::Fill {
        field,
        text: text.into(),
    };
    let mut connect = opened(Tab::Providers, &[Action::Connect]);
    update(
        &mut connect,
        Msg::Done(Outcome::ClientConfig {
            provider: "deepseek".into(),
            result: Ok(ClientConfig {
                provider: "deepseek".into(),
                gateway_url: "https://gateway.example.ts.net:8787".into(),
                snippets: ["Claude Code", "Codex", "curl"]
                    .map(|title| Snippet {
                        harness: title.to_lowercase(),
                        title: title.into(),
                        language: "sh".into(),
                        content: "export ANTHROPIC_BASE_URL=https://gateway.example.ts.net:8787/deepseek\nexport ANTHROPIC_API_KEY=<a client key>\nclaude".into(),
                    })
                    .into(),
                notes: vec!["Put a client key where the settings say so.".into()],
            }),
        }),
    );
    let mut made = opened(Tab::Clients, &[]);
    let Loadable::Ready(clients) = &made.clients else {
        panic!()
    };
    let client = clients[1].clone();
    update(
        &mut made,
        Msg::Done(Outcome::ClientCreated(CreatedClient {
            client,
            key: "hb_made-up-client-key-0123456789abcdef".into(),
        })),
    );
    let dialogs = [
        ("dialog-templates", opened(Tab::Providers, &[Action::Add])),
        (
            "dialog-add",
            opened(
                Tab::Providers,
                &[
                    Action::Add,
                    Action::Select(2),
                    Action::Confirm,
                    fill(0, "acme"),
                    fill(1, "https://api.example.com/v1"),
                    Action::Confirm,
                ],
            ),
        ),
        ("dialog-edit", opened(Tab::Providers, &[Action::Edit])),
        (
            "dialog-key",
            opened(
                Tab::Providers,
                &[Action::SetKey, fill(0, "sk-test-0123456789")],
            ),
        ),
        ("dialog-remove", opened(Tab::Providers, &[Action::Remove])),
        (
            "dialog-balance",
            opened(
                Tab::Providers,
                &[Action::Select(1), Action::StartingBalance],
            ),
        ),
        ("dialog-connect", connect),
        ("dialog-client", opened(Tab::Clients, &[Action::Add])),
        ("dialog-new-key", made),
    ];
    for theme in [egui::Theme::Light, egui::Theme::Dark] {
        for (name, model) in &dialogs {
            picture(theme, name, model);
        }
    }

    // The form that asks for a gateway.
    let mut nothing = Form::here(std::path::Path::new(
        "/Users/someone/Library/Application Support/homebase/homebase.sock",
    ));
    nothing.why = Some("No gateway was found on this machine.".into());
    let mut refused = Form::elsewhere("http://mega:8787");
    refused.edit(Edit::Key("hb_made-up-key-0123".into()));
    refused.error = Some("the gateway client key was not recognised".into());
    let mut trying = Form::elsewhere("https://gateway.example.ts.net");
    trying.trying = true;
    for theme in [egui::Theme::Light, egui::Theme::Dark] {
        for (name, form, back) in [
            ("ask-here", &nothing, false),
            ("ask-refused", &refused, true),
            ("ask-trying", &trying, false),
        ] {
            let mut harness = Harness::builder()
                .with_size(egui::vec2(1120.0, 720.0))
                .with_pixels_per_point(2.0)
                .wgpu()
                .build_ui(|ui| {
                    ui.ctx().set_theme(theme);
                    ask::draw(ui, form, back);
                });
            harness.run();
            let name = format!("{theme:?}-{name}.png").to_lowercase();
            harness.render().unwrap().save(folder.join(&name)).unwrap();
        }
    }
    println!("pictures are in {}", folder.display());
}
