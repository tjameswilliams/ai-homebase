//! The terminal interface: what each screen looks like (snapshots), and a
//! whole management session driven through the real key bindings against a
//! running gateway.

mod common;

use std::collections::VecDeque;
use std::time::Duration;

use common::passkey::{Browser, Passkey};
use common::{UPSTREAM_KEY, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase::tui::{keys, view};
use homebase_api::{
    AddPasskey, Anchor, Approvals, AuditEntry, BalanceKind, BalancePart, BalanceSource,
    BalanceSpec, BalanceView, Change, ClientConfig, ClientView, CreateClient, CreateProvider,
    Decimal, Detail, EstimateView, Event, EventKind, KeyView, LimitMetric, LimitPeriod, LimitSpec,
    LimitView, McpServerSpec, McpServerView, McpTestResult, Money, NamedAuth, PendingChange,
    PendingState, ProviderSpec, ProviderView, RequestSummary, Role, Settings, Snippet, Source,
    Status, SurfaceSpec, TemplateView, TestResult, UpdateProvider, Usage, UsageBy, UsageReport,
    UsageRow,
};
use homebase_app_state::{
    Action, Command, Link, Loadable, Loaded, McpTestState, Modal, Model, ModelsState, Msg, Outcome,
    Period, ProviderStats, Session, Tab, TestState, UsageSheet, update,
};
use homebase_client::{Client, Endpoint};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::json;

const NOW: i64 = 1_798_073_923;

fn render(model: &Model, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| view::draw(frame, model)).unwrap();
    terminal.backend().to_string()
}

fn surface(url: &str) -> Option<SurfaceSpec> {
    Some(SurfaceSpec::new(url))
}

fn provider(name: &str, spec: ProviderSpec) -> ProviderView {
    ProviderView {
        name: name.to_owned(),
        source: Source::Stored,
        template: None,
        enabled: true,
        spec,
        has_key: false,
        key: None,
        signing: None,
        created_at: NOW - 86_400 * 9,
        updated_at: NOW - 3600,
    }
}

fn money(amount: &str, currency: &str) -> Money {
    Money {
        amount: amount.parse().unwrap(),
        currency: currency.to_owned(),
    }
}

fn balance(provider: &str, source: BalanceSource, amounts: Vec<Money>) -> BalanceView {
    BalanceView {
        provider: provider.to_owned(),
        source,
        amounts,
        parts: Vec::new(),
        as_of: None,
        stale: false,
        error: None,
        available: None,
        estimate: None,
    }
}

fn usage_row(provider: &str, model: &str, requests: u64, tokens: [u64; 3], cost: &str) -> UsageRow {
    UsageRow {
        provider: Some(provider.to_owned()),
        model: Some(model.to_owned()),
        requests,
        metered: requests,
        input_tokens: tokens[0],
        cache_read_tokens: tokens[1],
        output_tokens: tokens[2],
        cost: if cost.is_empty() {
            Vec::new()
        } else {
            vec![money(cost, "USD")]
        },
        ..UsageRow::default()
    }
}

fn request(seq: u64, provider: &str, path: &str, status: u16, completed: bool) -> Event {
    Event {
        seq,
        ts_ms: (NOW as u64 - 600 + seq * 30) * 1000,
        kind: EventKind::RequestFinished(RequestSummary {
            provider: provider.to_owned(),
            surface: "openai".to_owned(),
            client: "macbook".to_owned(),
            method: "POST".to_owned(),
            path: path.to_owned(),
            status,
            bytes: 880 * seq * seq,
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

/// A gateway in the middle of ordinary use, with made-up values throughout.
fn sample() -> Model {
    let mut model = Model::new("unix:/run/homebase/homebase.sock", NOW);
    model.link = Link::Live;
    model.status = Some(Status {
        version: "0.1.0".into(),
        api_version: 1,
        uptime_secs: 3 * 86_400 + 7 * 3600,
        listen: "127.0.0.1:8787".into(),
        open_access: false,
        providers: 4,
        providers_enabled: 3,
        clients: 2,
        mcp_servers: 2,
        mcp_servers_enabled: 1,
        master_key_source: "systemd credential".into(),
        persistent: true,
        event_seq: 42,
        approvals: Default::default(),
    });
    model.settings = Some(Settings {
        public_url: Some("https://gateway.example.ts.net:8787".into()),
        public_url_from_config: false,
    });

    let mut deepseek = provider(
        "deepseek",
        ProviderSpec {
            openai: surface("https://api.deepseek.example/v1"),
            anthropic: surface("https://api.deepseek.example/anthropic"),
            ..ProviderSpec::default()
        },
    );
    deepseek.template = Some("deepseek".into());
    deepseek.has_key = true;
    deepseek.key = Some(KeyView {
        hint: "9f3c".into(),
        fingerprint: "a1b2c3d4".into(),
        set_at: NOW - 86_400 * 2,
        origins: vec!["https://api.deepseek.example".into()],
        unbound_surfaces: Vec::new(),
    });
    let mut gpu = provider(
        "gpu-box",
        ProviderSpec {
            openai: surface("http://gpu-box:8100/v1"),
            first_byte_timeout_secs: Some(1200.0),
            ..ProviderSpec::default()
        },
    );
    gpu.source = Source::Config;
    let mut moved = provider(
        "openai",
        ProviderSpec {
            openai: surface("https://api.openai.example/v1"),
            ..ProviderSpec::default()
        },
    );
    moved.enabled = false;
    moved.has_key = true;
    moved.key = Some(KeyView {
        hint: "77aa".into(),
        fingerprint: "0f0e0d0c".into(),
        set_at: NOW - 86_400 * 30,
        origins: vec!["https://old.openai.example".into()],
        unbound_surfaces: vec!["openai".into()],
    });
    let speech = provider(
        "speech",
        ProviderSpec {
            raw: surface("https://api.speech.example"),
            ..ProviderSpec::default()
        },
    );
    model.providers = vec![deepseek, gpu, moved, speech];

    model.templates = ["DeepSeek", "Moonshot", "OpenAI"]
        .into_iter()
        .map(|name| TemplateView {
            id: name.to_lowercase(),
            display_name: name.to_owned(),
            docs_url: None,
            key_url: Some(format!(
                "https://platform.{}.example/keys",
                name.to_lowercase()
            )),
            needs_key: true,
            notes: vec!["Serves both the OpenAI and the Anthropic format.".into()],
            spec: ProviderSpec {
                openai: surface("https://x.example/v1"),
                anthropic: surface("https://x.example/anthropic"),
                ..ProviderSpec::default()
            },
        })
        .collect();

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

    // One MCP server in use, and one that was only just registered.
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
            source: Source::Stored,
            enabled: false,
            spec: McpServerSpec {
                auth: Some(homebase_api::AuthSpec::Named(NamedAuth::XApiKey)),
                idle_timeout_secs: Some(60.0),
                ..McpServerSpec::new("https://search.example/api/mcp")
            },
            has_key: false,
            key: None,
            created_at: NOW - 600,
            updated_at: NOW - 600,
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
    model.mcp_stats.insert(
        "notes".into(),
        ProviderStats {
            requests: 12,
            failed: 1,
            bytes: 48_211,
            last_ms: 180,
        },
    );

    model.tests.insert(
        "deepseek".into(),
        TestState::Done {
            result: TestResult {
                provider: "deepseek".into(),
                ok: true,
                status: Some(200),
                latency_ms: 412,
                models: Some(2),
                error: None,
            },
            at: NOW - 30,
        },
    );
    model.tests.insert("gpu-box".into(), TestState::Running);
    model.tests.insert(
        "speech".into(),
        TestState::Done {
            result: TestResult {
                provider: "speech".into(),
                ok: false,
                status: Some(401),
                latency_ms: 96,
                models: None,
                error: Some("the provider answered 401: it wants a key".into()),
            },
            at: NOW - 30,
        },
    );
    model.models.insert(
        "deepseek".into(),
        ModelsState::Loaded {
            models: vec!["deepseek-flash".into(), "deepseek-v4-pro".into()],
            fetched_at: NOW - 45,
        },
    );

    let events = [
        request(1, "deepseek", "/v1/chat/completions", 200, true),
        request(2, "gpu-box", "/v1/audio/speech", 200, false),
        Event {
            seq: 3,
            ts_ms: (NOW as u64 - 510) * 1000,
            kind: EventKind::ProviderChanged {
                name: "openai".into(),
                change: Change::Disabled,
            },
        },
        Event {
            seq: 4,
            ts_ms: (NOW as u64 - 480) * 1000,
            kind: EventKind::ClientChanged {
                name: "macbook".into(),
                change: Change::Created,
            },
        },
        request(5, "deepseek", "/anthropic/v1/messages", 429, true),
    ];
    for event in events {
        update(&mut model, Msg::Event(event));
    }

    // One balance of each kind.
    let mut reported = balance(
        "deepseek",
        BalanceSource::ProviderApi,
        vec![money("12.34", "USD")],
    );
    reported.as_of = Some(NOW - 180);
    reported.available = Some(true);
    reported.parts = vec![
        BalancePart {
            label: "granted".into(),
            money: money("2", "USD"),
        },
        BalancePart {
            label: "topped up".into(),
            money: money("10.34", "USD"),
        },
    ];
    let mut estimated = balance(
        "openai",
        BalanceSource::Estimated,
        vec![money("23.03958", "USD")],
    );
    estimated.estimate = Some(EstimateView {
        anchor: Anchor {
            amount: "25".parse().unwrap(),
            currency: "USD".into(),
            at: NOW - 86_400 * 5,
        },
        spent: "1.96042".parse().unwrap(),
        requests: 14,
        uncosted: 2,
        problem: None,
    });
    for view in [
        reported,
        balance("gpu-box", BalanceSource::NotApplicable, Vec::new()),
        estimated,
        balance("speech", BalanceSource::Unknown, Vec::new()),
    ] {
        model.balances.insert(view.provider.clone(), view);
    }

    let mut unpriced = usage_row("gpu-box", "whisper-large", 3, [0, 0, 0], "");
    unpriced.metered = 0;
    unpriced.unread = 2;
    unpriced.failed = 1;
    let mut local = usage_row("gpu-box", "qwen3-coder", 40, [1_840_000, 0, 96_300], "");
    local.unpriced = 40;
    let mut total = usage_row("", "", 62, [2_072_500, 1_204_000, 140_920], "0.2143");
    (total.provider, total.model) = (None, None);
    total.failed = 2;
    total.unread = 2;
    total.unpriced = 40;
    model.usage = Some(UsageSheet {
        period: Period::Day,
        report: UsageReport {
            since: NOW - 86_400,
            until: NOW,
            by: vec![UsageBy::Provider, UsageBy::Model],
            rows: vec![
                {
                    let mut row = usage_row(
                        "deepseek",
                        "deepseek-flash",
                        12,
                        [182_000, 1_204_000, 31_400],
                        "0.0421",
                    );
                    row.failed = 1;
                    row
                },
                usage_row(
                    "deepseek",
                    "deepseek-v4-pro",
                    7,
                    [50_500, 0, 13_220],
                    "0.1722",
                ),
                local,
                unpriced,
            ],
            total,
        },
    });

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
            ts: NOW - 500,
            actor: "ci".into(),
            action: "provider.disable".into(),
            target: "openai".into(),
            detail: json!({}),
        },
        AuditEntry {
            id: 1,
            ts: NOW - 86_400 * 2,
            actor: "local-socket".into(),
            action: "provider.key.set".into(),
            target: "deepseek".into(),
            detail: json!({"fingerprint": "a1b2c3d4"}),
        },
    ];
    model
}

fn act(model: &mut Model, action: Action) {
    update(model, Msg::Action(action));
}

#[test]
fn the_usage_view_shows_what_is_not_counted_in_tokens() {
    let mut model = sample();
    act(&mut model, Action::NextTab);
    let sheet = model.usage.as_mut().unwrap();
    let mut spoken = usage_row("speech", "fish-drama-3", 5, [0, 0, 0], "0.0031");
    spoken.characters = 206_400;
    let mut heard = usage_row("speech", "whisper-1", 9, [0, 0, 0], "");
    (heard.audio_ms, heard.unpriced) = (3_725_000, 9);
    let mut drawn = usage_row("openai", "gpt-image-1", 2, [1_200, 0, 8_400], "0.2400");
    drawn.images = 4;
    let total = &mut sheet.report.total;
    total.requests += 16;
    total.unpriced += 9;
    (total.characters, total.audio_ms, total.images) = (206_400, 3_725_000, 4);
    // A model that both speaks and listens has two counts to show.
    let mut both = usage_row("speech", "voice-chat", 1, [0, 0, 0], "");
    (both.characters, both.audio_ms) = (1_200, 42_000);
    sheet.report.rows.extend([drawn, spoken, both, heard]);
    // The columns are there because the period has some of each; a row
    // without any shows a dash.
    insta::assert_snapshot!("usage_other_counts", render(&model, 124, 22));
    // Where they would crowd out the names, they share one column.
    insta::assert_snapshot!("usage_other_counts_narrow", render(&model, 104, 24));
    // With only speech in the period, only its column is added.
    let sheet = model.usage.as_mut().unwrap();
    (sheet.report.total.audio_ms, sheet.report.total.images) = (0, 0);
    sheet.report.rows.truncate(5);
    sheet.report.rows.remove(4);
    sheet
        .report
        .rows
        .push(usage_row("speech", "fish-drama-3", 5, [0, 0, 0], ""));
    sheet.report.rows[4].characters = 206_400;
    insta::assert_snapshot!("usage_speech_only", render(&model, 110, 20));
}

fn waiting_change(id: &str, summary: &str, details: &[(&str, &str)], asked: i64) -> PendingChange {
    PendingChange {
        id: id.into(),
        action: "provider.update".into(),
        target: "openai".into(),
        summary: summary.into(),
        details: details
            .iter()
            .map(|(label, value)| Detail {
                label: (*label).into(),
                value: (*value).into(),
            })
            .collect(),
        requested_by: "client:agent (mcp)".into(),
        requested_at: asked,
        expires_at: asked + 86_400,
        state: PendingState::Pending,
        approve_url: Some(format!("https://gateway.example.ts.net/ui/approve/{id}")),
        decided_at: None,
        decided_by: None,
        note: None,
    }
}

#[test]
fn the_approvals_view_looks_like_this() {
    let mut model = sample();
    act(&mut model, Action::GoTab(Tab::Approvals));
    // No passkey: the view says how to turn approvals on.
    insta::assert_snapshot!("approvals_off", render(&model, 100, 16));
    model.status.as_mut().unwrap().approvals = Approvals {
        enforced: true,
        passkeys: 2,
        origin: Some("https://gateway.example.ts.net".into()),
        pending: 0,
    };
    insta::assert_snapshot!("approvals_nothing_waiting", render(&model, 100, 16));

    let moved = waiting_change(
        "5a1f0c2e9b7d4e6f8a0b1c2d3e4f5a6b",
        "Change where the provider \"openai\" sends requests",
        &[
            ("Sends requests to now", "https://api.openai.com:443"),
            ("Would send requests to", "https://openai.example.net:443"),
            (
                "Stored key",
                "stays bound to the old addresses; the new ones get it only if it is entered again",
            ),
        ],
        NOW - 240,
    );
    let mut approved = waiting_change(
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "Create the client key \"laptop-admin\" with the admin role",
        &[(
            "The new key",
            "shown once, on the approval page, to whoever approves",
        )],
        NOW - 7200,
    );
    approved.requested_by = "local-socket".into();
    (approved.state, approved.approve_url) = (PendingState::Approved, None);
    (approved.decided_at, approved.decided_by) = (Some(NOW - 7100), Some("passkey:phone".into()));
    let mut failed = waiting_change(
        "11112222333344445555666677778888",
        "Remove the provider \"speech\"",
        &[("Stored key", "none")],
        NOW - 90_000,
    );
    (failed.state, failed.approve_url) = (PendingState::Failed, None);
    (failed.decided_at, failed.decided_by) = (Some(NOW - 80_000), Some("passkey:phone".into()));
    failed.note = Some("no provider named \"speech\"".into());
    let mut ran_out = waiting_change(
        "99998888777766665555444433332222",
        "Replace the key of the provider \"deepseek\"",
        &[],
        NOW - 100_000,
    );
    ran_out.requested_by = "client:dashboard".into();
    update(
        &mut model,
        Msg::Loaded(Loaded::Pending(vec![approved, ran_out, failed, moved])),
    );
    // The waiting change is first and selected, with its link; the tab says
    // one is waiting.
    insta::assert_snapshot!("approvals_waiting", render(&model, 100, 26));
    // A narrow window shortens the tab titles and wraps the link.
    insta::assert_snapshot!("approvals_waiting_narrow", render(&model, 72, 28));
    // What became of earlier ones: approved, failed, and one nobody
    // approved in time.
    act(&mut model, Action::Down);
    insta::assert_snapshot!("approvals_approved", render(&model, 100, 20));
    act(&mut model, Action::Down);
    let screen = render(&model, 100, 20);
    assert!(
        screen.contains("but it could not be made: no provider named \"speech\""),
        "{screen}"
    );
    act(&mut model, Action::Down);
    let screen = render(&model, 100, 20);
    assert!(
        screen.contains("nobody approved it within a day"),
        "{screen}"
    );
    assert!(screen.contains("expired"), "{screen}");
    // Taking the waiting one back is asked about first.
    act(&mut model, Action::Top);
    act(&mut model, Action::Remove);
    insta::assert_snapshot!("approvals_take_back", render(&model, 100, 26));
    // Wherever the reader is, the tab bar says something is waiting.
    act(&mut model, Action::Cancel);
    act(&mut model, Action::GoTab(Tab::Providers));
    let screen = render(&model, 100, 26);
    assert!(screen.contains("7 Approvals (1)"), "{screen}");
    // Every tab title fits the narrowest window the layout is made for,
    // where the titles give up their numbers to stay on the line.
    let narrowest = render(&model, view::MIN_SIZE.0, 20);
    let tabs = narrowest.lines().nth(1).unwrap();
    for title in [
        "Providers",
        "Keys",
        "Audit",
        "Status",
        "Approvals (1)",
        "MCP",
    ] {
        assert!(tabs.contains(title), "{title:?} in {tabs}");
    }
    let roomier = render(&model, 80, 20);
    let tabs = roomier.lines().nth(1).unwrap();
    for title in ["1 Providers", "3 Keys", "7 Approvals (1)", "8 MCP"] {
        assert!(tabs.contains(title), "{title:?} in {tabs}");
    }
}

#[test]
fn the_views_look_like_this() {
    let mut model = sample();
    insta::assert_snapshot!("providers_wide", render(&model, 124, 26));
    insta::assert_snapshot!("providers_narrow", render(&model, 80, 28));
    act(&mut model, Action::Down);
    act(&mut model, Action::Down);
    // Also the provider whose balance is an estimate.
    insta::assert_snapshot!("providers_key_not_sent", render(&model, 100, 26));
    act(&mut model, Action::Down);
    insta::assert_snapshot!("providers_balance_unknown", render(&model, 100, 24));
    act(&mut model, Action::NextTab);
    insta::assert_snapshot!("usage", render(&model, 110, 18));
    // Another period shows nothing of the old one while it loads.
    let asked = update(&mut model, Msg::Action(Action::Period));
    assert!(
        matches!(
            asked[..],
            [homebase_app_state::Command::LoadUsage { period: Period::Week, since }] if since == NOW - 7 * 86_400
        ),
        "{asked:?}"
    );
    let loading = render(&model, 110, 16);
    assert!(
        loading.contains("Usage in the last 7 days") && loading.contains("Loading"),
        "{loading}"
    );
    assert!(!loading.contains("deepseek-flash"), "{loading}");
    act(&mut model, Action::NextTab);
    insta::assert_snapshot!("clients", render(&model, 90, 16));
    act(&mut model, Action::NextTab);
    insta::assert_snapshot!("activity", render(&model, 100, 16));
    insta::assert_snapshot!("activity_wide", render(&model, 130, 16));
    act(&mut model, Action::NextTab);
    insta::assert_snapshot!("audit", render(&model, 100, 16));
    act(&mut model, Action::NextTab);
    insta::assert_snapshot!("status", render(&model, 100, 24));

    insta::assert_snapshot!("window_too_small", render(&model, 50, 10));
    insta::assert_snapshot!(
        "before_anything_loads",
        render(&Model::new("unix:/x.sock", NOW), 80, 16)
    );

    let mut lost = sample();
    lost.link = Link::Lost("connection refused".into());
    lost.busy = 1;
    update(
        &mut lost,
        Msg::Done(Outcome::Failed {
            what: "speech".into(),
            error: "the gateway did not answer".into(),
        }),
    );
    let screen = render(&lost, 100, 16);
    assert!(
        screen.contains("disconnected: connection refused"),
        "{screen}"
    );
    assert!(screen.contains("working"), "{screen}");
    assert!(
        screen.contains("speech: the gateway did not answer"),
        "{screen}"
    );
}

#[test]
fn the_dialogs_look_like_this() {
    let mut model = sample();
    // The keys that work everywhere and this view's own, in a window of
    // the usual height.
    act(&mut model, Action::Help);
    insta::assert_snapshot!("help", render(&model, 100, 24));
    act(&mut model, Action::Cancel);
    // No line of any view's help is cut short or dropped off the end.
    for tab in Tab::ALL {
        act(&mut model, Action::GoTab(tab));
        act(&mut model, Action::Help);
        let screen = render(&model, 80, 24);
        for (key, what) in keys::help(tab) {
            assert!(
                screen.contains(key) && screen.contains(what),
                "{what}\n{screen}"
            );
        }
        assert!(screen.contains(keys::HELP_FOOT), "{screen}");
        act(&mut model, Action::Cancel);
    }
    act(&mut model, Action::GoTab(Tab::Providers));

    act(&mut model, Action::Add);
    act(&mut model, Action::Down);
    insta::assert_snapshot!("add_pick_template", render(&model, 100, 24));
    act(&mut model, Action::Confirm);
    insta::assert_snapshot!("add_from_template", render(&model, 100, 24));
    act(&mut model, Action::Cancel);

    act(&mut model, Action::Add);
    act(&mut model, Action::Up);
    act(&mut model, Action::Confirm);
    for c in "tts".chars() {
        act(&mut model, Action::Input(c));
    }
    act(&mut model, Action::Confirm);
    insta::assert_snapshot!("add_custom_with_error", render(&model, 100, 24));
    act(&mut model, Action::Cancel);

    // Editing a provider whose values are longer than the field.
    act(&mut model, Action::Edit);
    insta::assert_snapshot!("edit", render(&model, 72, 24));
    act(&mut model, Action::Cancel);

    act(&mut model, Action::Remove);
    insta::assert_snapshot!("confirm_remove", render(&model, 100, 24));
    act(&mut model, Action::Cancel);

    act(&mut model, Action::Connect);
    insta::assert_snapshot!("connect_loading", render(&model, 100, 24));
    update(
        &mut model,
        Msg::Done(Outcome::ClientConfig {
            provider: "deepseek".into(),
            result: Ok(ClientConfig {
                provider: "deepseek".into(),
                gateway_url: "https://gateway.example.ts.net:8787".into(),
                snippets: vec![
                    Snippet {
                        harness: "claude-code".into(),
                        title: "Claude Code".into(),
                        language: "sh".into(),
                        content: "export ANTHROPIC_BASE_URL=https://gateway.example.ts.net:8787/deepseek\nexport ANTHROPIC_AUTH_TOKEN=<client key>".into(),
                    },
                    Snippet {
                        harness: "codex".into(),
                        title: "Codex".into(),
                        language: "toml".into(),
                        content: "[model_providers.deepseek]\nbase_url = \"https://gateway.example.ts.net:8787/deepseek/v1\"".into(),
                    },
                ],
                notes: vec!["Replace <client key> with a client key from this gateway.".into()],
            }),
        }),
    );
    act(&mut model, Action::Right);
    insta::assert_snapshot!("connect", render(&model, 100, 24));
    act(&mut model, Action::Cancel);

    act(&mut model, Action::GoTab(Tab::Clients));
    act(&mut model, Action::Add);
    act(&mut model, Action::NextField);
    act(&mut model, Action::Right);
    insta::assert_snapshot!("new_client_form", render(&model, 100, 20));
    act(&mut model, Action::Cancel);
    update(
        &mut model,
        Msg::Done(Outcome::ClientCreated(homebase_api::CreatedClient {
            client: ClientView {
                name: "phone".into(),
                role: Role::Inference,
                source: Source::Stored,
                prefix: "hb_feed".into(),
                created_at: NOW,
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
            key: "hb_feed00000000000000000000000000000000000000000000".into(),
        })),
    );
    insta::assert_snapshot!("new_client_key", render(&model, 100, 20));
    act(&mut model, Action::Cancel);

    // A starting balance, for the provider that reports none: speech.
    act(&mut model, Action::GoTab(Tab::Providers));
    act(&mut model, Action::Bottom);
    act(&mut model, Action::StartingBalance);
    act(&mut model, Action::Paste("lots".into()));
    act(&mut model, Action::Confirm);
    insta::assert_snapshot!("starting_balance_with_error", render(&model, 100, 24));
}

#[test]
fn the_mcp_servers_view_looks_like_this() {
    let mut model = sample();
    act(&mut model, Action::GoTab(Tab::Mcp));
    insta::assert_snapshot!("mcp_servers_wide", render(&model, 124, 20));
    insta::assert_snapshot!("mcp_servers_narrow", render(&model, 80, 24));
    // One with no key, switched off, that no client key reaches yet.
    act(&mut model, Action::Down);
    insta::assert_snapshot!("mcp_servers_just_added", render(&model, 100, 22));

    // Its key moved out from under it.
    let mut moved = sample();
    moved.mcp_servers[0].spec.url = "https://notes.example/mcp".into();
    moved.mcp_servers[0]
        .key
        .as_mut()
        .unwrap()
        .unbound_surfaces
        .push("url".into());
    act(&mut moved, Action::GoTab(Tab::Mcp));
    let screen = render(&moved, 100, 22);
    assert!(screen.contains("re-enter"), "{screen}");
    assert!(screen.contains("NOT sent: the address changed"), "{screen}");
    act(&mut moved, Action::GoTab(Tab::Status));
    let screen = render(&moved, 100, 30);
    assert!(
        screen.contains("The stored key of the MCP server notes is not being sent"),
        "{screen}"
    );

    let mut none = sample();
    none.mcp_servers.clear();
    act(&mut none, Action::GoTab(Tab::Mcp));
    insta::assert_snapshot!("mcp_servers_none", render(&none, 100, 16));

    // Every view stays on the bar, down to the narrowest window.
    for width in [70, 71, 72, 80, 100, 124] {
        let bar = render(&none, width, 16);
        let bar = bar.lines().nth(1).unwrap();
        assert!(bar.contains("MCP") && bar.contains("Providers"), "{bar}");
    }

    // Adding one: a form, checked before anything is sent.
    act(&mut model, Action::Add);
    for c in "notes".chars() {
        act(&mut model, Action::Input(c));
    }
    act(&mut model, Action::Confirm);
    insta::assert_snapshot!("mcp_add_with_error", render(&model, 100, 22));
    act(&mut model, Action::Cancel);
    act(&mut model, Action::Edit);
    insta::assert_snapshot!("mcp_edit", render(&model, 100, 22));
    act(&mut model, Action::Cancel);
    act(&mut model, Action::Remove);
    insta::assert_snapshot!("mcp_confirm_remove", render(&model, 100, 22));
    act(&mut model, Action::Cancel);

    // Its key is typed as a provider's is: never drawn.
    const KEY: &str = "mcp-live-looking-4Hq8sWz2";
    act(&mut model, Action::SetKey);
    act(&mut model, Action::Paste(format!(" {KEY}\n")));
    let screen = render(&model, 100, 22);
    insta::assert_snapshot!("mcp_key_entry", screen);
    for piece in [KEY, &KEY[..6], &KEY[KEY.len() - 4..]] {
        assert!(!screen.contains(piece), "the screen shows part of the key");
    }
    act(&mut model, Action::Cancel);

    // Which servers a client key reaches is set on the key.
    act(&mut model, Action::GoTab(Tab::Clients));
    act(&mut model, Action::Edit);
    let screen = render(&model, 100, 16);
    assert!(
        screen.contains("declared in the gateway's config file"),
        "{screen}"
    );
    assert!(model.modal.is_none());
    act(&mut model, Action::Down);
    act(&mut model, Action::Edit);
    for c in ", serch".chars() {
        act(&mut model, Action::Input(c));
    }
    act(&mut model, Action::Confirm);
    insta::assert_snapshot!("client_grants_with_error", render(&model, 100, 18));
}

fn limit(rule: &str, metric: LimitMetric, amount: &str, period: LimitPeriod) -> LimitSpec {
    LimitSpec {
        rule: rule.into(),
        metric,
        amount: amount.parse().unwrap(),
        currency: (metric == LimitMetric::Cost).then(|| "USD".to_owned()),
        period,
    }
}

fn standing(limit: &LimitSpec, used: &str, resets_in: i64, unmetered: u64) -> LimitView {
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
}

#[test]
fn the_client_keys_view_looks_like_this() {
    let mut model = sample();
    // A key held to some models and servers, with limits, a note and an
    // expiry; and one that was switched off.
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
    let Loadable::Ready(clients) = &mut model.clients else {
        unreachable!()
    };
    clients.push(ClientView {
        name: "team-ci".into(),
        role: Role::Inference,
        source: Source::Stored,
        prefix: "hb_7a1e".into(),
        created_at: NOW - 86_400 * 12,
        mcp: vec!["notes/search*".into(), "wiki".into()],
        allow: vec!["anthropic".into(), "openai/gpt-5*".into()],
        disabled: false,
        expires_at: Some(NOW + 86_400 * 30),
        note: Some("the build machines".into()),
        last_used_at: Some(NOW - 140),
        limits: limits.clone(),
        rotated_at: None,
        old_key: None,
    });
    clients.push(ClientView {
        name: "old-laptop".into(),
        role: Role::Inference,
        source: Source::Stored,
        prefix: "hb_0b5e".into(),
        created_at: NOW - 86_400 * 200,
        mcp: Vec::new(),
        allow: Vec::new(),
        disabled: true,
        expires_at: Some(NOW - 86_400 * 3),
        note: None,
        last_used_at: None,
        limits: Vec::new(),
        rotated_at: None,
        old_key: None,
    });

    // A key with no limits asks nothing of the gateway when it comes into
    // view; one with limits has what it used read.
    let reads = |commands: &[Command]| -> Vec<String> {
        commands
            .iter()
            .filter_map(|command| match command {
                Command::LoadClientLimits(name) => Some(name.clone()),
                _ => None,
            })
            .collect()
    };
    let to = |model: &mut Model, action| reads(&update(model, Msg::Action(action)));
    assert!(to(&mut model, Action::GoTab(Tab::Clients)).is_empty());
    assert!(to(&mut model, Action::Down).is_empty());
    assert_eq!(to(&mut model, Action::Down), ["team-ci"]);
    // Until that arrives, the limits are shown as they were set.
    let waiting = render(&model, 124, 24);
    assert!(waiting.contains("600 requests per hour"), "{waiting}");
    assert!(waiting.contains("reading what is used"), "{waiting}");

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
    insta::assert_snapshot!("clients_wide", render(&model, 124, 24));
    insta::assert_snapshot!("clients_narrow", render(&model, 84, 30));

    // It is read again while the key stays in view: when requests have
    // finished, and when the keys are listed anew after a change.
    model.unsettled = true;
    assert_eq!(reads(&update(&mut model, Msg::Tick(NOW + 2))), ["team-ci"]);
    let listed = model.client_list().to_vec();
    assert_eq!(
        reads(&update(&mut model, Msg::Loaded(Loaded::Clients(listed)))),
        ["team-ci"]
    );
    // Not from another view.
    assert!(to(&mut model, Action::GoTab(Tab::Usage)).is_empty());
    model.unsettled = true;
    assert!(reads(&update(&mut model, Msg::Tick(NOW + 7))).is_empty());
    assert_eq!(to(&mut model, Action::GoTab(Tab::Clients)), ["team-ci"]);

    // A key that was switched off, and has expired too.
    act(&mut model, Action::Down);
    insta::assert_snapshot!("clients_switched_off", render(&model, 124, 24));

    // What was read is not kept for a key whose limits were taken away.
    let mut listed = model.client_list().to_vec();
    listed[2].limits.clear();
    update(&mut model, Msg::Loaded(Loaded::Clients(listed)));
    assert!(model.client_limits.is_empty());
}

#[test]
fn a_key_being_entered_is_never_drawn() {
    const KEY: &str = "sk-live-looking-7Q2xXvB81kPz";
    let mut model = sample();
    act(&mut model, Action::SetKey);
    let empty = render(&model, 100, 24);
    act(&mut model, Action::Paste(format!("{KEY}\n")));
    let screen = render(&model, 100, 24);
    insta::assert_snapshot!("key_entry", screen);
    assert!(screen.contains(&format!("{} characters", KEY.len())));
    assert!(empty != screen);
    for width in [70, 100, 200] {
        let screen = render(&model, width, 30);
        for piece in [KEY, &KEY[..6], &KEY[KEY.len() - 4..]] {
            assert!(!screen.contains(piece), "the screen shows part of the key");
        }
    }
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[test]
fn keys_mean_what_the_help_says() {
    use homebase_app_state::InputMode::*;
    let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
    for mode in [Normal, Text, Confirm, List, Dismiss] {
        assert_eq!(keys::action(ctrl_c, mode), Some(Action::Quit));
    }
    // Letters are commands only when nothing is being typed.
    assert_eq!(
        keys::action(key(KeyCode::Char('q')), Normal),
        Some(Action::Quit)
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('q')), Text),
        Some(Action::Input('q'))
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('d')), Normal),
        Some(Action::Remove)
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('d')), Text),
        Some(Action::Input('d'))
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('2')), Normal),
        Some(Action::GoTab(Tab::Usage))
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('4')), Normal),
        Some(Action::GoTab(Tab::Activity))
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('6')), Normal),
        Some(Action::GoTab(Tab::Status))
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('7')), Normal),
        Some(Action::GoTab(Tab::Approvals))
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('8')), Normal),
        Some(Action::GoTab(Tab::Mcp))
    );
    assert_eq!(keys::action(key(KeyCode::Char('9')), Normal), None);
    assert_eq!(
        keys::action(key(KeyCode::Char('b')), Normal),
        Some(Action::Balance)
    );
    assert_eq!(
        keys::action(key(KeyCode::Char('B')), Normal),
        Some(Action::StartingBalance)
    );
    // Enter alone never answers a yes-or-no question.
    assert_eq!(keys::action(key(KeyCode::Enter), Confirm), None);
    assert_eq!(
        keys::action(key(KeyCode::Char('y')), Confirm),
        Some(Action::Confirm)
    );
    assert_eq!(
        keys::action(key(KeyCode::Esc), Confirm),
        Some(Action::Cancel)
    );
    assert_eq!(keys::action(key(KeyCode::Char('s')), Dismiss), None);
    assert_eq!(keys::action(key(KeyCode::Esc), Text), Some(Action::Cancel));

    // Every key the help lists for the main views does something there.
    for c in [
        'r', 'T', 'a', 'e', 's', 'x', ' ', 't', 'm', 'b', 'B', 'c', 'd', 'p', 'g', 'G', 'j', 'k',
        '?', 'q',
    ] {
        assert!(
            keys::action(key(KeyCode::Char(c)), Normal).is_some(),
            "{c:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// A whole session against a running gateway
// ---------------------------------------------------------------------------

struct Driver {
    session: Session,
    /// Every screen drawn along the way.
    screens: VecDeque<String>,
}

impl Driver {
    fn draw(&mut self) -> &str {
        self.screens.push_back(render(&self.session.model, 110, 30));
        self.screens.back().unwrap()
    }

    fn press(&mut self, code: KeyCode) {
        if let Some(action) = keys::action(key(code), self.session.model.input_mode()) {
            self.session.act(action);
        }
        self.draw();
    }

    fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.press(KeyCode::Char(c));
        }
    }

    async fn until(&mut self, what: &str, done: impl Fn(&Model) -> bool) {
        let waiting = async {
            while !done(&self.session.model) {
                self.session.next().await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .is_err()
        {
            panic!(
                "timed out waiting until {what}\n{}",
                render(&self.session.model, 110, 30)
            );
        }
        self.draw();
    }
}

fn socket_client(running: &common::Running) -> Client {
    Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_key_has_used_is_shown_as_it_is_used() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    admin
        .create_provider(&CreateProvider {
            name: "m".into(),
            spec: Some(ProviderSpec {
                openai: surface(&format!("http://{}/m", mock.addr)),
                ..ProviderSpec::default()
            }),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    let secret = admin
        .create_client(&CreateClient {
            name: "caller".into(),
            role: Role::Inference,
            allow: Some(vec!["m/gpt-*".into()]),
            ..CreateClient::default()
        })
        .await
        .unwrap()
        .key;
    let requests = limit("m", LimitMetric::Requests, "3", LimitPeriod::Hour);
    admin
        .set_client_limits("caller", std::slice::from_ref(&requests))
        .await
        .unwrap();
    let ask = async || {
        reqwest::Client::new()
            .post(format!("http://{}/m/chat/completions", running.addr))
            .bearer_auth(&secret)
            .json(&json!({"model": "gpt-x", "messages": []}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(ask().await, 200);

    let mut ui = Driver {
        session: Session::start(socket_client(&running)),
        screens: VecDeque::new(),
    };
    ui.until("the keys are listed", |m| m.client_list().len() == 1)
        .await;
    // Nothing is read of a key that is not being looked at.
    assert!(ui.session.model.client_limits.is_empty());
    let used = |m: &Model, count: i64| {
        m.client_limits
            .get("caller")
            .is_some_and(|limits| limits.len() == 1 && limits[0].used == Decimal::from_int(count))
    };

    ui.press(KeyCode::Char('3'));
    ui.until("what the key used is read", |m| used(m, 1)).await;
    let screen = ui.draw().to_owned();
    for said in [
        "switched on · role inference",
        "m, the models named gpt-*",
        "3 requests per hour at m",
        "1 used · 2 left · starts again in",
    ] {
        assert!(
            screen.contains(said),
            "{said:?} is not on the screen:\n{screen}"
        );
    }

    // More use is picked up while the key stays on screen, and so is the
    // limit being reached.
    assert_eq!(ask().await, 200);
    assert_eq!(ask().await, 200);
    assert_eq!(ask().await, 429);
    ui.until("the rest is read", |m| used(m, 3)).await;
    assert!(ui.draw().contains("3 used · none left, so refused"));

    // A change made elsewhere shows too: a limit raised, a key switched off.
    admin
        .set_client_limits(
            "caller",
            &[limit("m", LimitMetric::Requests, "10", LimitPeriod::Hour)],
        )
        .await
        .unwrap();
    ui.until("the new limit is read", |m| {
        m.client_limits
            .get("caller")
            .is_some_and(|limits| limits[0].limit.amount == Decimal::from_int(10))
    })
    .await;
    assert!(ui.draw().contains("10 requests per hour at m"));
    admin
        .update_client(
            "caller",
            &homebase_api::UpdateClient {
                disabled: Some(true),
                ..homebase_api::UpdateClient::default()
            },
        )
        .await
        .unwrap();
    ui.until("the key is seen to be off", |m| m.client_list()[0].disabled)
        .await;
    assert!(ui.draw().contains("switched off: refused everywhere"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_is_managed_from_the_keyboard() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let mut ui = Driver {
        session: Session::start(socket_client(&running)),
        screens: VecDeque::new(),
    };
    ui.until("everything has loaded", |m| {
        m.link == Link::Live
            && m.status.is_some()
            && !m.templates.is_empty()
            && m.clients == Loadable::Ready(Vec::new())
    })
    .await;
    assert!(ui.draw().contains("No providers yet"));

    // Add a provider by hand: a, "something else", name, base URL, enter.
    ui.press(KeyCode::Char('a'));
    ui.press(KeyCode::Up);
    ui.press(KeyCode::Enter);
    ui.type_text("m");
    ui.press(KeyCode::Tab);
    ui.type_text(&format!("http://{}/m", mock.addr));
    ui.press(KeyCode::Enter);
    ui.until("the provider is listed", |m| m.providers.len() == 1)
        .await;
    assert_eq!(ui.session.model.providers[0].name, "m");

    // Without a key the provider refuses the test request.
    ui.press(KeyCode::Char('t'));
    ui.until("the test has run", |m| {
        matches!(m.tests.get("m"), Some(TestState::Done { .. }))
    })
    .await;
    let Some(TestState::Done { result, .. }) = ui.session.model.tests.get("m") else {
        unreachable!()
    };
    assert!(!result.ok);
    assert_eq!(result.status, Some(401));

    // Enter the key: s, paste, enter.
    ui.press(KeyCode::Char('s'));
    ui.session.act(Action::Paste(format!("{UPSTREAM_KEY}\n")));
    assert!(
        ui.draw()
            .contains(&format!("{} characters", UPSTREAM_KEY.len()))
    );
    ui.press(KeyCode::Enter);
    ui.until("the key is stored", |m| m.providers[0].has_key)
        .await;
    let hint = &ui.session.model.providers[0].key.as_ref().unwrap().hint;
    assert!(UPSTREAM_KEY.ends_with(hint.as_str()));

    ui.press(KeyCode::Char('t'));
    ui.until(
        "the test passes",
        |m| matches!(m.tests.get("m"), Some(TestState::Done { result, .. }) if result.ok),
    )
    .await;
    ui.press(KeyCode::Char('m'));
    ui.until("its models are listed", |m| {
        matches!(m.models.get("m"), Some(ModelsState::Loaded { models, .. }) if !models.is_empty())
    })
    .await;

    // Traffic through the gateway shows up by itself.
    let response = reqwest::get(format!("{}/m/v1/models", running.url()))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    ui.until("the request is counted", |m| {
        m.stats.get("m").is_some_and(|s| s.requests == 1)
    })
    .await;
    ui.press(KeyCode::Char('4'));
    assert!(ui.draw().contains("GET /v1/models"));
    // ...and in the usage view, once the request log has it.
    ui.press(KeyCode::Char('2'));
    ui.until("usage shows the request", |m| {
        m.usage_report().is_some_and(|r| r.total.requests == 1)
    })
    .await;
    let screen = ui.draw();
    assert!(screen.contains("Usage in the last 24 hours"), "{screen}");
    assert!(screen.contains("All providers: 1 requests"), "{screen}");
    ui.press(KeyCode::Char('1'));

    // The provider reports no balance until it is told where one is read;
    // then the figure arrives by itself, and b reads it again.
    assert_eq!(
        ui.session.model.balances["m"].source,
        BalanceSource::Unknown
    );
    ui.press(KeyCode::Char('b'));
    assert!(ui.draw().contains("m does not report a balance here"));
    let mut with_balance = ui.session.model.providers[0].spec.clone();
    with_balance.balance = Some(BalanceSpec::of(
        BalanceKind::Deepseek,
        format!("http://{}/m/balance", mock.addr),
    ));
    socket_client(&running)
        .update_provider(
            "m",
            &UpdateProvider {
                spec: Some(with_balance),
                enabled: None,
            },
        )
        .await
        .unwrap();
    ui.until("the balance shows up", |m| {
        m.balances.get("m").is_some_and(|b| !b.amounts.is_empty())
    })
    .await;
    let screen = ui.draw();
    assert!(
        screen.contains("7.50 USD · reported by the provider"),
        "{screen}"
    );
    ui.press(KeyCode::Char('b'));
    assert!(ui.session.model.reading.contains("m"));
    ui.until("the balance was read again", |m| m.reading.is_empty())
        .await;
    assert!(ui.draw().contains("m: balance read: 7.50 USD"));
    // It reports its own, so there is nothing to enter by hand.
    ui.press(KeyCode::Char('B'));
    assert!(ui.session.model.modal.is_none());

    // So does a change made by someone else.
    socket_client(&running)
        .create_provider(&CreateProvider {
            name: "other".into(),
            template: None,
            spec: Some(ProviderSpec {
                raw: surface("https://other.example"),
                ..ProviderSpec::default()
            }),
            enabled: None,
        })
        .await
        .unwrap();
    ui.until("the other provider appears", |m| m.providers.len() == 2)
        .await;
    // The selection stayed on the provider it was on.
    assert_eq!(ui.session.model.selected_provider().unwrap().name, "m");

    // Settings for a harness.
    ui.press(KeyCode::Char('c'));
    ui.until("client settings arrive", |m| {
        matches!(&m.modal, Some(Modal::Connect { config: Some(c), .. }) if !c.snippets.is_empty())
    })
    .await;
    assert!(ui.draw().contains("/m"));
    ui.press(KeyCode::Esc);

    // The other provider reports no balance: enter one read off its site.
    ui.press(KeyCode::Down);
    ui.press(KeyCode::Char('B'));
    ui.press(KeyCode::Enter);
    assert!(ui.draw().contains("give the balance"));
    ui.type_text("25.5");
    ui.press(KeyCode::Enter);
    ui.until("the estimate shows up", |m| {
        m.balances
            .get("other")
            .is_some_and(|b| b.source == BalanceSource::Estimated)
    })
    .await;
    let screen = ui.draw();
    assert!(screen.contains("~25.50 USD"), "{screen}");
    assert!(screen.contains("ESTIMATE"), "{screen}");
    // An empty amount takes it away again.
    ui.press(KeyCode::Char('B'));
    for _ in 0..4 {
        ui.press(KeyCode::Backspace);
    }
    ui.press(KeyCode::Enter);
    ui.until("the estimate is gone", |m| {
        m.balances
            .get("other")
            .is_some_and(|b| b.source == BalanceSource::Unknown)
    })
    .await;
    ui.press(KeyCode::Up);

    // A client key: shown once, then only its beginning.
    ui.press(KeyCode::Char('3'));
    ui.press(KeyCode::Char('a'));
    ui.type_text("laptop");
    ui.press(KeyCode::Enter);
    ui.until("the new key is shown", |m| {
        matches!(m.modal, Some(Modal::NewClientKey { .. }))
    })
    .await;
    let Some(Modal::NewClientKey {
        key: client_key, ..
    }) = &ui.session.model.modal
    else {
        unreachable!()
    };
    let client_key = client_key.expose().to_owned();
    assert!(ui.draw().contains(&client_key));
    ui.press(KeyCode::Enter);
    ui.until("the key is listed", |m| m.client_list().len() == 1)
        .await;
    assert!(!ui.draw().contains(&client_key));
    // The key works, and from now on a request without one is refused.
    let http = reqwest::Client::new();
    let url = format!("{}/m/v1/models", running.url());
    assert_eq!(http.get(&url).send().await.unwrap().status(), 401);
    assert_eq!(
        http.get(&url)
            .bearer_auth(&client_key)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Switch the provider off, then remove it; removal asks first.
    ui.press(KeyCode::Char('1'));
    ui.press(KeyCode::Char(' '));
    ui.until("the provider is off", |m| !m.providers[0].enabled)
        .await;
    ui.press(KeyCode::Char('d'));
    ui.press(KeyCode::Enter);
    assert!(ui.draw().contains("Remove the provider m?"));
    ui.press(KeyCode::Char('y'));
    ui.until("the provider is gone", |m| m.providers.len() == 1)
        .await;
    assert_eq!(ui.session.model.providers[0].name, "other");

    // All of it is in the audit log.
    ui.press(KeyCode::Char('5'));
    ui.until("the audit log has caught up", |m| {
        m.audit
            .iter()
            .any(|e| e.action.contains("remove") || e.action.contains("delete"))
    })
    .await;
    let actions: Vec<&str> = ui
        .session
        .model
        .audit
        .iter()
        .map(|e| e.action.as_str())
        .collect();
    assert!(actions.len() >= 6, "{actions:?}");
    for action in [
        "balance.refresh",
        "balance.set_anchor",
        "balance.clear_anchor",
    ] {
        assert!(actions.contains(&action), "{actions:?}");
    }

    // The provider's key was pasted, sealed and used, and never drawn.
    assert!(ui.screens.len() > 60);
    for screen in &ui.screens {
        assert!(!screen.contains(UPSTREAM_KEY));
        assert!(!screen.contains(&UPSTREAM_KEY[..12]));
    }

    ui.press(KeyCode::Char('q'));
    assert!(ui.session.model.quit);
}

/// A change that has to wait is followed in the interface: asked for with
/// the keyboard, shown with its link, approved with a passkey in a browser,
/// and seen to be made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_waits_is_followed_from_the_keyboard() {
    let running = spawn_with_socket(Config::default()).await;
    let local = socket_client(&running);
    local
        .create_provider(&CreateProvider {
            name: "m".into(),
            template: None,
            spec: Some(ProviderSpec {
                openai: surface("http://127.0.0.1:9/v1"),
                ..ProviderSpec::default()
            }),
            enabled: None,
        })
        .await
        .unwrap();
    let origin = format!("http://localhost:{}", running.addr.port());
    let browser = Browser::new(running.url());
    let phone = Passkey::new(&origin);
    let enrolment = local
        .add_passkey(&AddPasskey {
            name: "phone".into(),
            url: Some(origin.clone()),
        })
        .await
        .unwrap();
    assert_eq!(browser.enrol(&enrolment.url, &phone).await.0, 200);

    let mut ui = Driver {
        session: Session::start(socket_client(&running)),
        screens: VecDeque::new(),
    };
    ui.until("everything has loaded", |m| {
        m.link == Link::Live
            && m.providers.len() == 1
            && m.status.as_ref().is_some_and(|s| s.approvals.enforced)
    })
    .await;
    ui.press(KeyCode::Char('7'));
    assert!(ui.draw().contains("Nothing is waiting"));
    ui.press(KeyCode::Char('1'));

    // Remove the provider: d, y. It is not removed; the interface goes to
    // the change and shows where it is approved.
    ui.press(KeyCode::Char('d'));
    ui.press(KeyCode::Char('y'));
    ui.until("the change is held", |m| {
        m.tab == Tab::Approvals && m.waiting() == 1
    })
    .await;
    let change = ui.session.model.selected_change().unwrap().clone();
    let link = change.approve_url.clone().unwrap();
    assert!(link.starts_with(&format!("{origin}/ui/approve/")), "{link}");
    let screen = ui.draw().to_owned();
    assert!(screen.contains("Remove the provider \"m\""), "{screen}");
    assert!(screen.contains(&link), "{screen}");
    assert!(screen.contains("7 Approvals (1)"), "{screen}");
    assert!(
        screen.contains("waits for approval with a passkey"),
        "{screen}"
    );
    assert_eq!(ui.session.model.providers.len(), 1);
    assert_eq!(local.providers().await.unwrap().len(), 1);

    // Approved in a browser, it is made, and the interface sees both.
    let (status, done) = browser.approve(&link, &phone).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    ui.until("the interface sees it approved and made", |m| {
        m.waiting() == 0
            && m.providers.is_empty()
            && m.pending
                .first()
                .is_some_and(|c| c.state == PendingState::Approved)
            && m.status.as_ref().is_some_and(|s| s.approvals.pending == 0)
    })
    .await;
    let screen = ui.draw().to_owned();
    assert!(screen.contains("approved by passkey:phone"), "{screen}");
    assert!(!screen.contains("7 Approvals ("), "{screen}");

    // A change someone else asks for appears by itself, and can be taken
    // back from here: d, y.
    let asked = local
        .create_client(&CreateClient {
            name: "agent".into(),
            role: Role::Admin,
            ..CreateClient::default()
        })
        .await;
    assert!(matches!(
        asked,
        Err(homebase_client::Error::ApprovalNeeded(_))
    ));
    ui.until("the new change shows up", |m| m.waiting() == 1)
        .await;
    assert_eq!(
        ui.session.model.selected.approval, 1,
        "the reader's place is kept"
    );
    ui.press(KeyCode::Char('g'));
    let screen = ui.draw().to_owned();
    assert!(
        screen.contains("Create the client key \"agent\" with the admin role"),
        "{screen}"
    );
    ui.press(KeyCode::Char('d'));
    assert!(ui.draw().contains("Take back this change?"));
    ui.press(KeyCode::Char('y'));
    ui.until("the change is taken back", |m| {
        m.waiting() == 0 && m.pending.iter().any(|c| c.state == PendingState::Denied)
    })
    .await;
    assert!(local.clients().await.unwrap().is_empty());
    assert!(local.pending(false).await.unwrap().is_empty());
    let page = browser
        .post(
            &format!("{origin}/ui/approve/{}", ui.session.model.pending[1].id),
            "begin",
            &json!({}),
        )
        .await;
    assert_eq!(page.0, 409, "a change taken back cannot be approved");
}

/// An interface that draws only when told to (a window) is told, from
/// another thread, each time there is news, and takes it without waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interface_that_sleeps_is_woken_by_news() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let local = socket_client(&running);
    let (woken, mut wakes) = tokio::sync::mpsc::unbounded_channel();
    let mut session = Session::start_with(socket_client(&running), move || {
        let _ = woken.send(());
    });
    // Nothing is applied until the interface asks.
    assert!(session.model.status.is_none());

    // What a window does: sleep until woken, then take what has arrived.
    async fn until(
        session: &mut Session,
        wakes: &mut tokio::sync::mpsc::UnboundedReceiver<()>,
        what: &str,
        done: impl Fn(&Model) -> bool,
    ) {
        let waiting = async {
            while !done(&session.model) {
                wakes.recv().await.expect("the session stopped waking");
                session.poll();
            }
        };
        if tokio::time::timeout(Duration::from_secs(10), waiting)
            .await
            .is_err()
        {
            panic!("timed out waiting until {what}");
        }
    }
    until(&mut session, &mut wakes, "everything has loaded", |m| {
        m.link == Link::Live && m.status.is_some() && !m.templates.is_empty()
    })
    .await;
    assert!(!session.poll(), "nothing more has arrived");

    // A change made elsewhere reaches it the same way.
    local
        .create_provider(&CreateProvider {
            name: "m".into(),
            spec: Some(ProviderSpec {
                openai: surface(&format!("http://{}/m", mock.addr)),
                ..ProviderSpec::default()
            }),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    until(&mut session, &mut wakes, "the provider is listed", |m| {
        m.providers.len() == 1
    })
    .await;

    // What a click asks for: a row, and a period of usage.
    session.act(Action::GoTab(Tab::Usage));
    session.act(Action::ShowPeriod(Period::Week));
    assert!(
        session.model.usage_report().is_none(),
        "the week is being loaded"
    );
    until(&mut session, &mut wakes, "the week's usage is shown", |m| {
        m.usage_report().is_some()
    })
    .await;
    session.act(Action::GoTab(Tab::Providers));
    session.act(Action::Select(7));
    assert_eq!(
        session.model.selected.provider, 0,
        "a click cannot leave the list"
    );

    // Once the interface is gone, nothing is left running to wake it.
    drop(session);
    let stopped = async { while wakes.recv().await.is_some() {} };
    tokio::time::timeout(Duration::from_secs(5), stopped)
        .await
        .expect("the session kept waking an interface that is gone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_mcp_server_is_managed_from_the_keyboard() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let mut ui = Driver {
        session: Session::start(socket_client(&running)),
        screens: VecDeque::new(),
    };
    ui.until("everything has loaded", |m| {
        m.link == Link::Live && m.status.is_some() && m.clients == Loadable::Ready(Vec::new())
    })
    .await;
    ui.press(KeyCode::Char('8'));
    assert!(ui.draw().contains("No MCP servers yet"));

    // Add one: a, name, address, enter.
    ui.press(KeyCode::Char('a'));
    ui.type_text("tools");
    ui.press(KeyCode::Tab);
    ui.type_text(&format!("http://{}/echo", mock.addr));
    ui.press(KeyCode::Enter);
    ui.until("the server is listed", |m| m.mcp_servers.len() == 1)
        .await;
    let screen = ui.draw();
    assert!(screen.contains("/mcp/tools"), "{screen}");
    assert!(
        screen.contains("none stored (press s to enter one)"),
        "{screen}"
    );
    assert!(
        screen.contains("no client key: nothing can call it yet"),
        "{screen}"
    );

    // Its key: s, paste, enter. Only how long it is appears.
    ui.press(KeyCode::Char('s'));
    ui.session.act(Action::Paste(format!("{UPSTREAM_KEY}\n")));
    assert!(
        ui.draw()
            .contains(&format!("{} characters", UPSTREAM_KEY.len()))
    );
    ui.press(KeyCode::Enter);
    ui.until("the key is stored", |m| m.mcp_servers[0].has_key)
        .await;
    assert!(
        ui.draw()
            .contains(&format!("sent only to http://{}", mock.addr))
    );

    // The mock answers, but not as an MCP server, and the check says so.
    ui.press(KeyCode::Char('t'));
    ui.until("the check has run", |m| {
        matches!(m.mcp_tests.get("tools"), Some(McpTestState::Done { .. }))
    })
    .await;
    let Some(McpTestState::Done { result, .. }) = ui.session.model.mcp_tests.get("tools") else {
        unreachable!()
    };
    assert!(!result.ok && result.error.is_some());
    assert!(ui.draw().contains("failed"));

    // A client key, and the server granted to it: 3, a, name, enter; e.
    ui.press(KeyCode::Char('3'));
    ui.press(KeyCode::Char('a'));
    ui.type_text("laptop");
    ui.press(KeyCode::Enter);
    ui.until("the new key is shown", |m| {
        matches!(m.modal, Some(Modal::NewClientKey { .. }))
    })
    .await;
    let Some(Modal::NewClientKey { key, .. }) = &ui.session.model.modal else {
        unreachable!()
    };
    let client_key = key.expose().to_owned();
    ui.press(KeyCode::Enter);
    ui.until("the key is listed", |m| m.client_list().len() == 1)
        .await;
    let call = || async {
        reqwest::Client::new()
            .post(format!("{}/mcp/tools", running.url()))
            .bearer_auth(&client_key)
            .header("content-type", "application/json")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .send()
            .await
            .unwrap()
            .status()
    };
    assert_eq!(call().await, 403);

    ui.press(KeyCode::Char('e'));
    ui.type_text("tols");
    ui.press(KeyCode::Enter);
    assert!(
        ui.draw()
            .contains("there is no MCP server named tols; there is: tools")
    );
    ui.press(KeyCode::Backspace);
    ui.press(KeyCode::Backspace);
    ui.type_text("ols");
    ui.press(KeyCode::Enter);
    ui.until("the grant is listed", |m| {
        m.client_list()[0].mcp == ["tools"]
    })
    .await;
    assert!(ui.draw().contains("client key laptop reaches: tools"));
    assert_eq!(call().await, 200);

    // The call shows on the server's own view, and not as a provider's.
    ui.press(KeyCode::Char('8'));
    ui.until("the call is counted", |m| {
        m.mcp_stats.get("tools").is_some_and(|s| s.requests == 1)
    })
    .await;
    let screen = ui.draw();
    assert!(screen.contains("the client key laptop"), "{screen}");
    assert!(screen.contains("1 calls (0 failed)"), "{screen}");
    assert!(ui.session.model.stats.is_empty());
    ui.press(KeyCode::Char('4'));
    assert!(ui.draw().contains("POST tools/list"));
    ui.press(KeyCode::Char('8'));

    // Settings for a harness.
    ui.press(KeyCode::Char('c'));
    ui.until("client settings arrive", |m| {
        matches!(&m.modal, Some(Modal::Connect { config: Some(c), .. }) if !c.snippets.is_empty())
    })
    .await;
    assert!(ui.draw().contains("/mcp/tools"));
    ui.press(KeyCode::Esc);

    // Off, and the grant goes with the server when it is removed.
    ui.press(KeyCode::Char(' '));
    ui.until("it is switched off", |m| !m.mcp_servers[0].enabled)
        .await;
    assert_eq!(call().await, 503);
    ui.press(KeyCode::Char('x'));
    ui.press(KeyCode::Char('y'));
    ui.until("the key is deleted", |m| !m.mcp_servers[0].has_key)
        .await;
    ui.press(KeyCode::Char('d'));
    assert!(ui.draw().contains("Remove the MCP server tools?"));
    ui.press(KeyCode::Char('y'));
    ui.until("it is gone, and the grant with it", |m| {
        m.mcp_servers.is_empty() && m.client_list()[0].mcp.is_empty()
    })
    .await;
    assert!(ui.draw().contains("No MCP servers yet"));

    // One added by someone else appears by itself.
    socket_client(&running)
        .create_mcp_server(&homebase_api::CreateMcpServer {
            name: "other".into(),
            spec: McpServerSpec::new("https://other.example/mcp"),
            enabled: None,
        })
        .await
        .unwrap();
    ui.until("the other server appears", |m| m.mcp_servers.len() == 1)
        .await;
}
