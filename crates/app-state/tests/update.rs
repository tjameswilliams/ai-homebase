//! The update function, exercised without a gateway or a screen.

use homebase_api::{
    Anchor, AuthSpec, BalanceKind, BalanceSource, BalanceSpec, BalanceView, Change, ClientConfig,
    ClientView, CreatedClient, EstimateView, Event, EventKind, KeyView, McpServerSpec,
    McpServerView, Money, NamedAuth, PricingSpec, ProviderSpec, ProviderView, RequestSummary, Role,
    Snippet, Source, SurfaceSpec, TemplateView, TestResult, UsageBy, UsageReport, UsageRow,
};
use homebase_app_state::{
    ACTIVITY_LIMIT, Action, Command, FormPurpose, InputMode, Link, Loadable, Loaded, McpTestState,
    Modal, Model, Msg, NoticeKind, Outcome, Period, Tab, TestState, describe, update,
};

const NOW: i64 = 1_798_000_000;

fn provider(name: &str) -> ProviderView {
    ProviderView {
        name: name.to_owned(),
        source: Source::Stored,
        template: None,
        enabled: true,
        spec: ProviderSpec {
            openai: Some(SurfaceSpec::new(format!("https://{name}.example/v1"))),
            ..ProviderSpec::default()
        },
        has_key: false,
        key: None,
        signing: None,
        created_at: NOW - 100,
        updated_at: NOW - 100,
    }
}

fn template(id: &str) -> TemplateView {
    TemplateView {
        id: id.to_owned(),
        display_name: id.to_uppercase(),
        docs_url: None,
        key_url: None,
        needs_key: true,
        notes: Vec::new(),
        spec: provider(id).spec,
    }
}

fn model_with(providers: &[&str]) -> Model {
    let mut model = Model::new("test", NOW);
    update(
        &mut model,
        Msg::Loaded(Loaded::Providers(
            providers.iter().map(|n| provider(n)).collect(),
        )),
    );
    update(
        &mut model,
        Msg::Loaded(Loaded::Templates(vec![
            template("deepseek"),
            template("openai"),
        ])),
    );
    update(&mut model, Msg::Loaded(Loaded::Clients(Vec::new())));
    model
}

fn act(model: &mut Model, action: Action) -> Vec<Command> {
    update(model, Msg::Action(action))
}

fn type_text(model: &mut Model, text: &str) {
    for c in text.chars() {
        assert!(act(model, Action::Input(c)).is_empty());
    }
}

fn clear_field(model: &mut Model) {
    for _ in 0..64 {
        act(model, Action::Backspace);
    }
}

fn form(model: &Model) -> &homebase_app_state::Form {
    match &model.modal {
        Some(Modal::Form(form)) => form,
        other => panic!("expected a form, found {other:?}"),
    }
}

fn request(seq: u64, provider: &str, status: u16, completed: bool) -> Event {
    Event {
        seq,
        ts_ms: 1_798_000_000_000 + seq,
        kind: EventKind::RequestFinished(RequestSummary {
            provider: provider.to_owned(),
            surface: "openai".to_owned(),
            client: "laptop".to_owned(),
            method: "POST".to_owned(),
            path: "/v1/chat/completions".to_owned(),
            status,
            bytes: 1000,
            ms: 250,
            completed,
            usage: None,
            rpc_method: None,
            rpc_name: None,
            remote: None,
        }),
    }
}

#[test]
fn a_provider_is_added_from_a_template_under_a_free_name() {
    let mut model = model_with(&["deepseek"]);
    assert_eq!(model.input_mode(), InputMode::Normal);
    assert!(act(&mut model, Action::Add).is_empty());
    assert_eq!(model.input_mode(), InputMode::List);
    // The list wraps: up from the first entry is "something else".
    act(&mut model, Action::Up);
    assert_eq!(model.modal, Some(Modal::PickTemplate { selected: 2 }));
    act(&mut model, Action::Down);
    act(&mut model, Action::Confirm);

    // "deepseek" is taken, so the suggested name is the next free one.
    let form = form(&model);
    assert_eq!(form.fields.len(), 1);
    assert_eq!(form.fields[0].value, "deepseek-2");
    assert_eq!(model.input_mode(), InputMode::Text);

    // A name already in use is refused before anything is sent.
    clear_field(&mut model);
    type_text(&mut model, "deepseek");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("already in use"));
    clear_field(&mut model);
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("give it a name"));

    type_text(&mut model, "ds");
    let commands = act(&mut model, Action::Confirm);
    let [Command::CreateProvider(request)] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(request.name, "ds");
    assert_eq!(request.template.as_deref(), Some("deepseek"));
    assert!(request.spec.is_none());
    assert!(model.modal.is_none());

    // The gateway's answer selects the new provider and says what is next.
    let mut created = provider("ds");
    created.template = Some("deepseek".into());
    update(
        &mut model,
        Msg::Done(Outcome::ProviderSaved {
            provider: created,
            what: "added",
        }),
    );
    assert_eq!(model.selected_provider().unwrap().name, "ds");
    assert!(model.notice.as_ref().unwrap().text.contains("Press s"));
}

fn form_error(model: &Model) -> String {
    form(model).error.clone().expect("the form shows an error")
}

#[test]
fn a_custom_provider_form_is_checked_and_becomes_a_description() {
    let mut model = model_with(&[]);
    act(&mut model, Action::Add);
    act(&mut model, Action::Up);
    act(&mut model, Action::Confirm);
    assert_eq!(form(&model).purpose, FormPurpose::AddCustom);
    let labels: Vec<&str> = form(&model).fields.iter().map(|f| f.label).collect();
    assert_eq!(labels[0], "Name");

    type_text(&mut model, "speech");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("at least one base URL"));
    // Typing clears the complaint.
    act(&mut model, Action::NextField);
    act(&mut model, Action::NextField);
    type_text(&mut model, "https://r.example/v1");
    assert!(form(&model).error.is_none());
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("needs an OpenAI base URL"));

    clear_field(&mut model);
    // Raw base URL, with its own key header; pasted text is cleaned.
    for _ in 0..2 {
        act(&mut model, Action::NextField);
    }
    act(
        &mut model,
        Action::Paste("  https://tts.example/api\n".into()),
    );
    act(&mut model, Action::NextField);
    type_text(&mut model, "xi-api-key");
    act(&mut model, Action::NextField);
    type_text(&mut model, "soon");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("number of seconds"));
    clear_field(&mut model);
    type_text(&mut model, "1200");
    // Focus wraps backwards past the first field.
    for _ in 0..6 {
        act(&mut model, Action::PrevField);
    }
    assert_eq!(form(&model).focus, 0);

    let commands = act(&mut model, Action::Confirm);
    let [Command::CreateProvider(request)] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(request.name, "speech");
    assert!(request.template.is_none());
    let spec = request.spec.as_ref().unwrap();
    assert!(spec.openai.is_none() && spec.anthropic.is_none());
    let raw = spec.raw.as_ref().unwrap();
    assert_eq!(raw.base_url, "https://tts.example/api");
    assert_eq!(
        raw.auth,
        Some(AuthSpec::Custom {
            header: "xi-api-key".into(),
            scheme: None
        })
    );
    assert_eq!(spec.first_byte_timeout_secs, Some(1200.0));
    assert_eq!(spec.idle_timeout_secs, None);
}

#[test]
fn editing_keeps_the_settings_the_form_does_not_show() {
    let mut model = model_with(&[]);
    let mut existing = provider("m");
    existing.spec.openai.as_mut().unwrap().extra_paths = vec!["/tokenize".into()];
    existing.spec.connect_timeout_secs = Some(3.0);
    update(
        &mut model,
        Msg::Loaded(Loaded::Providers(vec![existing.clone()])),
    );

    act(&mut model, Action::Edit);
    let form = form(&model);
    assert!(form.fields.iter().all(|f| f.label != "Name"));
    assert_eq!(form.fields[0].value, "https://m.example/v1");

    // Move to the first-byte timeout and set it.
    for _ in 0..5 {
        act(&mut model, Action::NextField);
    }
    type_text(&mut model, "900");
    let commands = act(&mut model, Action::Confirm);
    let [Command::UpdateProvider { name, update, .. }] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(name, "m");
    assert_eq!(update.enabled, None);
    let mut expected = existing.spec.clone();
    expected.first_byte_timeout_secs = Some(900.0);
    assert_eq!(update.spec.as_ref(), Some(&expected));
}

#[test]
fn a_key_is_entered_without_ever_being_printable() {
    const KEY: &str = "sk-test-0123456789";
    let mut model = model_with(&["m"]);
    assert!(act(&mut model, Action::SetKey).is_empty());
    assert_eq!(model.input_mode(), InputMode::Text);

    // Nothing entered: enter does not send an empty key.
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(model.modal.is_some());

    type_text(&mut model, "sk-tesX");
    act(&mut model, Action::Backspace);
    // Pasted text arrives with a newline and stray spaces; spaces typed by
    // hand are dropped too.
    act(&mut model, Action::Input(' '));
    act(&mut model, Action::Paste("t-0123 456789\r\n\u{1b}".into()));
    let Some(Modal::KeyEntry { input, .. }) = &model.modal else {
        panic!()
    };
    assert_eq!(input.len(), KEY.len());
    assert!(
        !format!("{model:?}").contains("sk-test"),
        "the model's debug output shows the key"
    );

    let commands = act(&mut model, Action::Confirm);
    let [Command::SetKey { name, key }] = commands.as_slice() else {
        panic!("unexpected commands");
    };
    assert_eq!(name, "m");
    assert_eq!(key.expose(), KEY);
    assert!(
        !format!("{commands:?}").contains("sk-test"),
        "the command's debug output shows the key"
    );
    assert!(model.modal.is_none());

    // Escape throws a half-typed key away.
    act(&mut model, Action::SetKey);
    type_text(&mut model, "abc");
    assert!(act(&mut model, Action::Cancel).is_empty());
    assert!(model.modal.is_none());
}

#[test]
fn destructive_actions_wait_for_a_yes() {
    let mut model = model_with(&["a", "b"]);
    act(&mut model, Action::Down);
    assert!(act(&mut model, Action::Remove).is_empty());
    assert_eq!(model.input_mode(), InputMode::Confirm);
    // Any other key leaves the question standing; "no" closes it.
    assert!(act(&mut model, Action::Down).is_empty());
    assert!(model.modal.is_some());
    assert!(act(&mut model, Action::Cancel).is_empty());
    assert!(model.modal.is_none());

    act(&mut model, Action::Remove);
    let commands = act(&mut model, Action::Confirm);
    assert!(matches!(commands.as_slice(), [Command::RemoveProvider(name)] if name == "b"));
    update(&mut model, Msg::Done(Outcome::ProviderRemoved("b".into())));
    assert_eq!(model.providers.len(), 1);
    assert_eq!(model.selected.provider, 0);

    // There is no stored key to delete, so no question is asked.
    assert!(act(&mut model, Action::ClearKey).is_empty());
    assert!(model.modal.is_none());
    let mut keyed = provider("a");
    keyed.has_key = true;
    keyed.key = Some(KeyView {
        hint: "cdef".into(),
        fingerprint: "ab12".into(),
        set_at: NOW,
        origins: vec!["https://a.example".into()],
        unbound_surfaces: Vec::new(),
    });
    update(&mut model, Msg::Loaded(Loaded::Providers(vec![keyed])));
    act(&mut model, Action::ClearKey);
    let commands = act(&mut model, Action::Confirm);
    assert!(matches!(commands.as_slice(), [Command::ClearKey(name)] if name == "a"));

    // Switching on and off is routine and asks nothing.
    let commands = act(&mut model, Action::ToggleEnabled);
    let [Command::UpdateProvider { update, what, .. }] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!((update.enabled, *what), (Some(false), "disabled"));
}

#[test]
fn what_the_config_file_declares_is_read_only() {
    let mut model = model_with(&[]);
    let mut declared = provider("fixed");
    declared.source = Source::Config;
    update(&mut model, Msg::Loaded(Loaded::Providers(vec![declared])));
    for action in [
        Action::Edit,
        Action::Remove,
        Action::SetKey,
        Action::ClearKey,
        Action::ToggleEnabled,
    ] {
        assert!(act(&mut model, action.clone()).is_empty(), "{action:?}");
        assert!(model.modal.is_none(), "{action:?}");
        let notice = model.notice.take().expect("an explanation");
        assert_eq!(notice.kind, NoticeKind::Error);
        assert!(notice.text.contains("config file"));
    }
    // Reading it is still fine.
    assert!(matches!(
        act(&mut model, Action::Test).as_slice(),
        [Command::Test(_)]
    ));
    assert_eq!(model.tests.get("fixed"), Some(&TestState::Running));
}

#[test]
fn a_client_key_is_created_shown_once_and_removed() {
    let mut model = model_with(&[]);
    act(&mut model, Action::GoTab(Tab::Clients));
    act(&mut model, Action::Add);
    type_text(&mut model, "laptop");
    act(&mut model, Action::NextField);
    // The role is chosen, not typed.
    type_text(&mut model, "zzz");
    act(&mut model, Action::Right);
    act(&mut model, Action::Right);
    act(&mut model, Action::Left);
    let commands = act(&mut model, Action::Confirm);
    let [Command::CreateClient(request)] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(
        (request.name.as_str(), request.role),
        ("laptop", Role::Read)
    );

    let view = ClientView {
        name: "laptop".into(),
        role: Role::Read,
        source: Source::Stored,
        prefix: "hb_1234".into(),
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
    };
    let commands = update(
        &mut model,
        Msg::Done(Outcome::ClientCreated(CreatedClient {
            client: view.clone(),
            key: "hb_1234secret".into(),
        })),
    );
    assert!(matches!(commands.as_slice(), [Command::LoadClients]));
    assert_eq!(model.input_mode(), InputMode::Dismiss);
    assert!(!format!("{model:?}").contains("hb_1234secret"));
    act(&mut model, Action::Cancel);
    assert!(model.modal.is_none());

    update(&mut model, Msg::Loaded(Loaded::Clients(vec![view])));
    act(&mut model, Action::Remove);
    let commands = act(&mut model, Action::Confirm);
    assert!(matches!(commands.as_slice(), [Command::RemoveClient(name)] if name == "laptop"));

    // A key that may not list client keys says so instead of showing none.
    update(
        &mut model,
        Msg::Loaded(Loaded::ClientsForbidden("no".into())),
    );
    assert_eq!(model.clients, Loadable::Forbidden("no".into()));
    assert!(act(&mut model, Action::Remove).is_empty());
}

#[test]
fn the_event_feed_keeps_lists_counters_and_place() {
    let mut model = model_with(&["a", "b"]);
    assert!(update(&mut model, Msg::Event(request(1, "a", 200, true))).is_empty());
    update(&mut model, Msg::Event(request(2, "a", 502, true)));
    update(&mut model, Msg::Event(request(3, "a", 200, false)));
    let stats = &model.stats["a"];
    assert_eq!((stats.requests, stats.failed, stats.bytes), (3, 2, 3000));
    assert_eq!(model.last_event, Some(3));
    // Newest first.
    assert_eq!(model.activity[0].seq, 3);

    // A reader who has moved down stays on the same event as more arrive.
    act(&mut model, Action::GoTab(Tab::Activity));
    act(&mut model, Action::Down);
    assert_eq!(model.activity[model.selected.activity].seq, 2);
    update(&mut model, Msg::Event(request(4, "b", 200, true)));
    assert_eq!(model.activity[model.selected.activity].seq, 2);

    // A change made anywhere reloads what it touches.
    let commands = update(
        &mut model,
        Msg::Event(Event {
            seq: 5,
            ts_ms: 0,
            kind: EventKind::ProviderChanged {
                name: "a".into(),
                change: Change::Removed,
            },
        }),
    );
    assert!(matches!(
        commands.as_slice(),
        [
            Command::LoadProviders,
            Command::LoadStatus,
            Command::LoadAudit,
            Command::LoadBalances
        ]
    ));
    assert!(!model.stats.contains_key("a"));

    // The list is bounded.
    for seq in 6..(ACTIVITY_LIMIT as u64 + 50) {
        update(&mut model, Msg::Event(request(seq, "b", 200, true)));
    }
    assert_eq!(model.activity.len(), ACTIVITY_LIMIT);

    // Missed events: start over from the gateway's current state.
    let commands = update(
        &mut model,
        Msg::Event(Event {
            seq: 0,
            ts_ms: 0,
            kind: EventKind::Reset,
        }),
    );
    assert!(matches!(
        commands.as_slice(),
        [Command::LoadAll, Command::LoadUsage { .. }]
    ));
}

#[test]
fn reloading_keeps_the_selection_on_the_same_provider() {
    let mut model = model_with(&["a", "c"]);
    act(&mut model, Action::Bottom);
    assert_eq!(model.selected_provider().unwrap().name, "c");
    update(
        &mut model,
        Msg::Loaded(Loaded::Providers(vec![
            provider("a"),
            provider("b"),
            provider("c"),
        ])),
    );
    assert_eq!(model.selected_provider().unwrap().name, "c");
    // If it is gone, the selection stays inside the list.
    update(
        &mut model,
        Msg::Loaded(Loaded::Providers(vec![provider("a")])),
    );
    assert_eq!(model.selected_provider().unwrap().name, "a");
    act(&mut model, Action::PageDown);
    assert_eq!(model.selected.provider, 0);
}

#[test]
fn the_connection_clock_and_results_are_tracked() {
    let mut model = model_with(&["a"]);
    assert_eq!(model.link, Link::Connecting);
    // The first connection needs no second load; a reconnection does.
    assert!(update(&mut model, Msg::Link(Link::Live)).is_empty());
    assert!(update(&mut model, Msg::Link(Link::Lost("gone".into()))).is_empty());
    assert!(matches!(
        update(&mut model, Msg::Link(Link::Live)).as_slice(),
        [Command::LoadAll, Command::LoadUsage { .. }]
    ));

    update(&mut model, Msg::Busy(1));
    update(&mut model, Msg::Busy(1));
    update(&mut model, Msg::Busy(-1));
    assert_eq!(model.busy, 1);

    // A failed test is recorded and explained; the notice goes away later.
    update(
        &mut model,
        Msg::Done(Outcome::Tested {
            provider: "a".into(),
            result: Ok(TestResult {
                provider: "a".into(),
                ok: false,
                status: Some(401),
                latency_ms: 12,
                models: None,
                error: Some("the provider refused the key".into()),
            }),
        }),
    );
    assert!(matches!(model.tests["a"], TestState::Done { at: NOW, .. }));
    assert!(
        model
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("refused the key")
    );
    assert!(update(&mut model, Msg::Tick(NOW + 1)).is_empty());
    assert!(model.notice.is_some());
    update(&mut model, Msg::Tick(NOW + 13));
    assert!(model.notice.is_none());
    // Every so often the status is fetched again.
    let due = (NOW + 15) / 15 * 15;
    assert!(matches!(
        update(&mut model, Msg::Tick(due)).as_slice(),
        [Command::LoadStatus]
    ));

    // Testing everything skips what is switched off.
    let mut off = provider("off");
    off.enabled = false;
    update(
        &mut model,
        Msg::Loaded(Loaded::Providers(vec![provider("a"), off])),
    );
    assert!(matches!(
        act(&mut model, Action::TestAll).as_slice(),
        [Command::Test(name)] if name == "a"
    ));

    // The second request for models asks the provider afresh.
    assert!(matches!(
        act(&mut model, Action::Models).as_slice(),
        [Command::Models { refresh: false, .. }]
    ));
    update(
        &mut model,
        Msg::Done(Outcome::Models {
            provider: "a".into(),
            result: Ok(homebase_api::ModelsView {
                provider: "a".into(),
                models: vec!["one".into()],
                fetched_at: NOW,
                cached: false,
            }),
        }),
    );
    assert!(matches!(
        act(&mut model, Action::Models).as_slice(),
        [Command::Models { refresh: true, .. }]
    ));

    // Quitting works from inside a dialog too.
    act(&mut model, Action::SetKey);
    assert!(!model.quit);
    act(&mut model, Action::Quit);
    assert!(model.quit);
}

fn balance(provider: &str, source: BalanceSource, amount: Option<&str>) -> BalanceView {
    BalanceView {
        provider: provider.to_owned(),
        source,
        amounts: amount
            .map(|amount| Money {
                amount: amount.parse().unwrap(),
                currency: "USD".into(),
            })
            .into_iter()
            .collect(),
        parts: Vec::new(),
        as_of: None,
        stale: false,
        error: None,
        available: None,
        estimate: None,
    }
}

fn report(rows: &[(&str, &str, u64)]) -> UsageReport {
    let rows: Vec<UsageRow> = rows
        .iter()
        .map(|(provider, model, requests)| UsageRow {
            provider: Some((*provider).to_owned()),
            model: Some((*model).to_owned()),
            requests: *requests,
            ..UsageRow::default()
        })
        .collect();
    UsageReport {
        since: NOW - 86_400,
        until: NOW,
        by: vec![UsageBy::Provider, UsageBy::Model],
        total: UsageRow {
            requests: rows.iter().map(|r| r.requests).sum(),
            ..UsageRow::default()
        },
        rows,
    }
}

#[test]
fn balances_and_usage_follow_the_gateway_without_flooding_it() {
    let mut model = model_with(&["a", "b"]);
    update(&mut model, Msg::Link(Link::Live));

    // Every full reload brings usage for the period shown with it.
    let commands = act(&mut model, Action::Refresh);
    assert!(
        matches!(
            commands[..],
            [Command::LoadAll, Command::LoadUsage { period: Period::Day, since }] if since == NOW - 86_400
        ),
        "{commands:?}"
    );

    // A balance the gateway has just read is fetched.
    let event = Event {
        seq: 1,
        ts_ms: 0,
        kind: EventKind::BalanceChanged {
            provider: "a".into(),
        },
    };
    let commands = update(&mut model, Msg::Event(event));
    assert!(
        matches!(commands[..], [Command::LoadBalances]),
        "{commands:?}"
    );
    update(
        &mut model,
        Msg::Loaded(Loaded::Balances(vec![
            balance("a", BalanceSource::ProviderApi, Some("12.34")),
            balance("b", BalanceSource::Unknown, None),
        ])),
    );
    assert_eq!(model.balances["a"].amounts[0].amount.to_string(), "12.34");

    // However many requests finish, usage and balances are asked for once,
    // at the next five-second mark, and not again until there is more.
    let quiet = NOW + 1 - (NOW + 1) % 60 + 61; // not a multiple of 5, 15 or 60
    assert!(update(&mut model, Msg::Tick(quiet)).is_empty());
    for seq in 2..200 {
        assert!(update(&mut model, Msg::Event(request(seq, "a", 200, true))).is_empty());
    }
    assert!(model.unsettled);
    assert!(update(&mut model, Msg::Tick(quiet + 1)).is_empty());
    let commands = update(&mut model, Msg::Tick(quiet + 4));
    assert!(
        matches!(
            commands[..],
            [Command::LoadBalances, Command::LoadUsage { period: Period::Day, since }] if since == quiet + 4 - 86_400
        ),
        "{commands:?}"
    );
    assert!(!model.unsettled);
    assert!(update(&mut model, Msg::Tick(quiet + 9)).is_empty());
    // With no traffic at all, once a minute.
    let minute = quiet + 59;
    assert_eq!(minute % 60, 0);
    let commands = update(&mut model, Msg::Tick(minute));
    assert!(
        commands.iter().any(|c| matches!(c, Command::LoadBalances))
            && commands
                .iter()
                .any(|c| matches!(c, Command::LoadUsage { .. })),
        "{commands:?}"
    );
    // A gateway that cannot be reached is not asked anything.
    update(&mut model, Msg::Event(request(300, "a", 200, true)));
    update(&mut model, Msg::Link(Link::Lost("gone".into())));
    assert!(update(&mut model, Msg::Tick(minute + 60)).is_empty());

    // A removed provider's balance goes with it.
    let event = Event {
        seq: 301,
        ts_ms: 0,
        kind: EventKind::ProviderChanged {
            name: "a".into(),
            change: Change::Removed,
        },
    };
    let commands = update(&mut model, Msg::Event(event));
    assert!(commands.iter().any(|c| matches!(c, Command::LoadBalances)));
    assert!(!model.balances.contains_key("a"));
}

#[test]
fn the_usage_view_changes_period_and_keeps_its_place() {
    let mut model = model_with(&["a"]);
    // The key means nothing on other views.
    assert!(act(&mut model, Action::Period).is_empty());
    assert_eq!(model.period, Period::Day);

    act(&mut model, Action::GoTab(Tab::Usage));
    let day = report(&[("a", "m1", 3), ("a", "m2", 5), ("b", "m1", 1)]);
    update(
        &mut model,
        Msg::Loaded(Loaded::Usage {
            period: Period::Day,
            report: day.clone(),
        }),
    );
    act(&mut model, Action::Down);
    act(&mut model, Action::Down);
    act(&mut model, Action::Down); // stops at the last row
    assert_eq!(model.selected.usage, 2);
    // A fresh report with a new row above keeps the same row selected.
    update(
        &mut model,
        Msg::Loaded(Loaded::Usage {
            period: Period::Day,
            report: report(&[
                ("a", "m0", 1),
                ("a", "m1", 3),
                ("a", "m2", 5),
                ("b", "m1", 2),
            ]),
        }),
    );
    assert_eq!(model.selected.usage, 3);

    // Another period: asked for at once, and the old report is not shown
    // under the new heading while it loads.
    let commands = act(&mut model, Action::Period);
    assert!(
        matches!(
            commands[..],
            [Command::LoadUsage { period: Period::Week, since }] if since == NOW - 7 * 86_400
        ),
        "{commands:?}"
    );
    assert_eq!(model.usage_report(), None);
    assert_eq!(model.selected.usage, 0);
    // A late answer for the old period does not pass for the new one.
    update(
        &mut model,
        Msg::Loaded(Loaded::Usage {
            period: Period::Day,
            report: day,
        }),
    );
    assert_eq!(model.usage_report(), None);
    update(
        &mut model,
        Msg::Loaded(Loaded::Usage {
            period: Period::Week,
            report: report(&[("a", "m1", 30)]),
        }),
    );
    assert_eq!(model.usage_report().unwrap().total.requests, 30);

    // Periods come round again, and today starts at midnight UTC.
    for expected in [Period::Month, Period::Today, Period::Day] {
        act(&mut model, Action::Period);
        assert_eq!(model.period, expected);
    }
    assert_eq!(Period::Today.since(NOW), NOW - NOW % 86_400);
    assert_eq!(Period::Month.since(NOW), NOW - 30 * 86_400);
}

#[test]
fn a_balance_is_read_or_entered_depending_on_where_it_comes_from() {
    let mut model = model_with(&["est", "none", "own", "unknown"]);
    let mut estimated = balance("est", BalanceSource::Estimated, Some("20"));
    estimated.estimate = Some(EstimateView {
        anchor: Anchor {
            amount: "25.5".parse().unwrap(),
            currency: "EUR".into(),
            at: NOW - 1000,
        },
        spent: "5.5".parse().unwrap(),
        requests: 3,
        uncosted: 0,
        problem: None,
    });
    update(
        &mut model,
        Msg::Loaded(Loaded::Balances(vec![
            estimated,
            balance("none", BalanceSource::NotApplicable, None),
            balance("own", BalanceSource::ProviderApi, Some("12.34")),
            balance("unknown", BalanceSource::Unknown, None),
        ])),
    );
    let select = |model: &mut Model, name: &str| {
        let index = model.providers.iter().position(|p| p.name == name).unwrap();
        model.selected.provider = index;
    };
    let notice = |model: &Model| model.notice.clone().map(|n| n.text).unwrap_or_default();

    // A provider that reports its balance: b asks it, B has nothing to do.
    select(&mut model, "own");
    let commands = act(&mut model, Action::Balance);
    assert!(matches!(&commands[..], [Command::RefreshBalance(name)] if name == "own"));
    assert!(model.reading.contains("own"));
    let mut failed = balance("own", BalanceSource::ProviderApi, Some("12.34"));
    failed.stale = true;
    failed.error = Some("the provider rejected the key".into());
    let commands = update(
        &mut model,
        Msg::Done(Outcome::Balance {
            provider: "own".into(),
            what: "balance read:",
            result: Ok(failed),
        }),
    );
    assert!(matches!(commands[..], [Command::LoadAudit]));
    assert!(model.reading.is_empty());
    // The figure that could not be refreshed is not announced as read.
    assert_eq!(notice(&model), "own: the provider rejected the key");
    assert_eq!(model.notice.as_ref().unwrap().kind, NoticeKind::Error);
    assert!(model.balances["own"].stale);
    update(
        &mut model,
        Msg::Done(Outcome::Balance {
            provider: "own".into(),
            what: "balance read:",
            result: Ok(balance("own", BalanceSource::ProviderApi, Some("11"))),
        }),
    );
    assert_eq!(notice(&model), "own: balance read: 11.00 USD");
    update(
        &mut model,
        Msg::Done(Outcome::Balance {
            provider: "own".into(),
            what: "balance read:",
            result: Err("forbidden".into()),
        }),
    );
    assert_eq!(notice(&model), "own: forbidden");
    assert_eq!(model.balances["own"].amounts[0].amount.to_string(), "11");
    assert!(act(&mut model, Action::StartingBalance).is_empty());
    assert!(model.modal.is_none());
    assert!(notice(&model).contains("reports its own balance"));

    // Nothing to run out of: neither key does anything but say so.
    select(&mut model, "none");
    for action in [Action::Balance, Action::StartingBalance] {
        assert!(act(&mut model, action).is_empty());
        assert!(model.modal.is_none());
        assert!(notice(&model).contains("no balance to run out of"));
    }

    // Unknown: b points at B, and B opens a form that is checked.
    select(&mut model, "unknown");
    assert!(act(&mut model, Action::Balance).is_empty());
    assert!(notice(&model).contains("Press B"));
    act(&mut model, Action::StartingBalance);
    assert_eq!(model.input_mode(), InputMode::Text);
    assert_eq!(
        form(&model).purpose,
        FormPurpose::StartingBalance {
            name: "unknown".into(),
            entered: false
        }
    );
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("give the balance"));
    type_text(&mut model, "12,50");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("not an amount"));
    clear_field(&mut model);
    type_text(&mut model, " 12.50 ");
    act(&mut model, Action::NextField);
    clear_field(&mut model);
    type_text(&mut model, "us dollars");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("currency code"));
    clear_field(&mut model);
    type_text(&mut model, "eur");
    let commands = act(&mut model, Action::Confirm);
    let [Command::SetAnchor { name, anchor }] = &commands[..] else {
        panic!("{commands:?}");
    };
    assert_eq!(name, "unknown");
    assert_eq!(anchor.amount.to_string(), "12.5");
    assert_eq!(anchor.currency, "EUR");
    assert_eq!(anchor.at, None);
    assert!(model.modal.is_none());

    // Estimated: the form starts from what was entered, and emptying the
    // amount takes the starting balance away.
    select(&mut model, "est");
    act(&mut model, Action::StartingBalance);
    let fields: Vec<&str> = form(&model)
        .fields
        .iter()
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(fields, ["25.5", "EUR"]);
    clear_field(&mut model);
    let commands = act(&mut model, Action::Confirm);
    assert!(matches!(&commands[..], [Command::ClearAnchor(name)] if name == "est"));
}

#[test]
fn editing_a_provider_keeps_its_balance_address_and_prices() {
    let mut model = model_with(&["a"]);
    let mut with_extras = provider("a");
    with_extras.spec.balance = Some(BalanceSpec::of(
        BalanceKind::Deepseek,
        "https://a.example/user/balance",
    ));
    with_extras.spec.pricing = Some(PricingSpec {
        currency: "USD".into(),
        ..PricingSpec::default()
    });
    update(
        &mut model,
        Msg::Loaded(Loaded::Providers(vec![with_extras.clone()])),
    );
    act(&mut model, Action::Edit);
    act(&mut model, Action::NextField);
    type_text(&mut model, "https://a.example/responses");
    let commands = act(&mut model, Action::Confirm);
    let [Command::UpdateProvider { update, .. }] = &commands[..] else {
        panic!("{commands:?}");
    };
    let spec = update.spec.as_ref().unwrap();
    assert_eq!(spec.balance, with_extras.spec.balance);
    assert_eq!(spec.pricing, with_extras.spec.pricing);
    assert!(spec.openai.as_ref().unwrap().responses_base_url.is_some());
}

fn change(id: &str, state: homebase_api::PendingState, asked: i64) -> homebase_api::PendingChange {
    use homebase_api::{Detail, PendingState};
    homebase_api::PendingChange {
        id: id.to_owned(),
        action: "provider.remove".into(),
        target: "deepseek".into(),
        summary: format!("Remove the provider \"{id}\""),
        details: vec![Detail {
            label: "Stored key".into(),
            value: "removed with it".into(),
        }],
        requested_by: "client:agent".into(),
        requested_at: asked,
        expires_at: asked + 86_400,
        state,
        approve_url: (state == PendingState::Pending)
            .then(|| format!("https://gateway.example.ts.net/ui/approve/{id}")),
        decided_at: (state != PendingState::Pending).then_some(asked + 60),
        decided_by: (state != PendingState::Pending).then(|| "passkey:phone".to_owned()),
        note: None,
    }
}

#[test]
fn a_change_kept_for_approval_is_shown_where_it_can_be_approved() {
    use homebase_api::PendingState::{Approved, Denied, Pending};
    let mut model = model_with(&["deepseek", "openai"]);
    // Approvals keeps the number people know it by: what came later is after it.
    assert_eq!(Tab::ALL.len(), 8);
    assert_eq!(Tab::ALL[6], Tab::Approvals);

    // Waiting changes come first, newest first, then what was decided.
    update(
        &mut model,
        Msg::Loaded(Loaded::Pending(vec![
            change("old-approved", Approved, NOW - 5000),
            change("older-waiting", Pending, NOW - 900),
            change("ran-out", Pending, NOW - 90_000),
            change("newer-waiting", Pending, NOW - 30),
        ])),
    );
    let order: Vec<&str> = model.pending.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        order,
        ["newer-waiting", "older-waiting", "old-approved", "ran-out"]
    );
    // One whose day ran out is not waiting, whatever the gateway said when
    // it was loaded.
    assert_eq!(model.waiting(), 2);
    assert_eq!(
        model.change_state(&model.pending[3]),
        homebase_api::PendingState::Expired
    );

    // Removing a provider is confirmed, sent, and comes back held: the
    // model goes to the change, which is not made.
    act(&mut model, Action::Remove);
    let commands = act(&mut model, Action::Confirm);
    assert!(matches!(&commands[..], [Command::RemoveProvider(name)] if name == "deepseek"));
    let commands = update(
        &mut model,
        Msg::Done(Outcome::Held(change("held-now", Pending, NOW))),
    );
    assert!(commands.iter().any(|c| matches!(c, Command::LoadPending)));
    assert_eq!(model.tab, Tab::Approvals);
    assert_eq!(model.selected_change().unwrap().id, "held-now");
    assert_eq!(model.providers.len(), 2, "nothing was removed");
    assert_eq!(model.waiting(), 3);
    let notice = model.notice.as_ref().unwrap();
    assert_eq!(notice.kind, NoticeKind::Info);
    assert!(
        notice.text.contains("waits for approval"),
        "{}",
        notice.text
    );

    // A dialog that was open for the request is closed, not left hanging.
    model.modal = Some(Modal::Help);
    update(
        &mut model,
        Msg::Done(Outcome::Held(change("held-now", Pending, NOW))),
    );
    assert!(model.modal.is_none());
    assert_eq!(model.waiting(), 3, "the same change is not listed twice");

    // A reload keeps the reader on the same change as rows move.
    act(&mut model, Action::Down);
    assert_eq!(model.selected_change().unwrap().id, "newer-waiting");
    update(
        &mut model,
        Msg::Loaded(Loaded::Pending(vec![
            change("held-now", Approved, NOW),
            change("newer-waiting", Pending, NOW - 30),
            change("another", Pending, NOW - 10),
        ])),
    );
    assert_eq!(model.selected_change().unwrap().id, "newer-waiting");
    assert_eq!(model.selected.approval, 1);

    // The feed says approvals changed: the list is fetched again.
    let commands = update(
        &mut model,
        Msg::Event(Event {
            seq: 9,
            ts_ms: 0,
            kind: EventKind::ApprovalsChanged,
        }),
    );
    assert!(commands.iter().any(|c| matches!(c, Command::LoadPending)));
    assert!(commands.iter().any(|c| matches!(c, Command::LoadStatus)));

    // While something waits, the list is refreshed each minute, so a change
    // approved or expired elsewhere does not stay "waiting" here.
    update(&mut model, Msg::Link(Link::Live));
    let at = NOW + 60 - NOW % 60;
    let commands = update(&mut model, Msg::Tick(at));
    assert!(commands.iter().any(|c| matches!(c, Command::LoadPending)));
    let commands = update(&mut model, Msg::Tick(at + 1));
    assert!(!commands.iter().any(|c| matches!(c, Command::LoadPending)));

    // Taking a waiting change back is asked about first.
    assert!(act(&mut model, Action::Remove).is_empty());
    assert_eq!(model.input_mode(), InputMode::Confirm);
    assert!(act(&mut model, Action::Cancel).is_empty());
    assert!(model.modal.is_none());
    act(&mut model, Action::Remove);
    let commands = act(&mut model, Action::Confirm);
    assert!(matches!(&commands[..], [Command::WithdrawPending(id)] if id == "newer-waiting"));
    update(
        &mut model,
        Msg::Done(Outcome::Withdrawn(change(
            "newer-waiting",
            Denied,
            NOW - 30,
        ))),
    );
    assert_eq!(model.waiting(), 1);
    assert!(
        model
            .notice
            .as_ref()
            .unwrap()
            .text
            .starts_with("taken back")
    );
    // It moved down among the decided ones; the selection stayed on it.
    assert_eq!(model.selected_change().unwrap().id, "newer-waiting");

    // A change that is not waiting cannot be taken back, and nothing in
    // this view adds, edits or approves.
    assert!(act(&mut model, Action::Remove).is_empty());
    assert!(model.modal.is_none());
    for action in [Action::Add, Action::Edit, Action::SetKey, Action::Confirm] {
        assert!(act(&mut model, action).is_empty());
        assert!(model.modal.is_none());
    }

    // With nothing waiting, the minute's refresh is not asked for.
    update(&mut model, Msg::Loaded(Loaded::Pending(Vec::new())));
    assert_eq!(model.selected.approval, 0);
    let commands = update(&mut model, Msg::Tick(at + 60));
    assert!(!commands.iter().any(|c| matches!(c, Command::LoadPending)));
}

/// A window's text box holds a whole field and its lists are clicked, where
/// a terminal sends one key at a time.
#[test]
fn a_window_fills_fields_whole_and_chooses_by_clicking() {
    fn fill(model: &mut Model, label: &str, text: &str) {
        let field = form(model)
            .fields
            .iter()
            .position(|f| f.label == label)
            .unwrap_or_else(|| panic!("no field {label}"));
        let action = Action::Fill {
            field,
            text: text.into(),
        };
        assert!(act(model, action).is_empty());
    }
    let mut model = model_with(&["m"]);

    // A click goes to a row of the list of templates, and never past it.
    act(&mut model, Action::Add);
    act(&mut model, Action::Select(1));
    assert_eq!(model.modal, Some(Modal::PickTemplate { selected: 1 }));
    act(&mut model, Action::Select(9));
    assert_eq!(model.modal, Some(Modal::PickTemplate { selected: 2 }));
    act(&mut model, Action::Confirm);
    assert_eq!(form(&model).purpose, FormPurpose::AddCustom);

    // What is refused is said, and the next edit takes the words away.
    fill(&mut model, "Name", "m");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert!(form_error(&model).contains("already in use"));
    fill(&mut model, "Name", "box");
    assert_eq!(form(&model).error, None);
    // Each edit replaces what the field held; a line break cannot get in.
    fill(&mut model, "OpenAI base URL", "http://one.example/v1");
    fill(&mut model, "OpenAI base URL", "http://two.example\r\n/v1");
    assert_eq!(
        form(&model).focus,
        1,
        "the field being edited is the current one"
    );
    assert!(
        act(
            &mut model,
            Action::Fill {
                field: 99,
                text: "x".into()
            }
        )
        .is_empty(),
        "a field that is not there is not an error"
    );
    let commands = act(&mut model, Action::Confirm);
    let [Command::CreateProvider(create)] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!(create.name, "box");
    let spec = create.spec.as_ref().unwrap();
    assert_eq!(
        spec.openai.as_ref().unwrap().base_url,
        "http://two.example/v1"
    );

    // A choice takes one of its options and nothing else.
    act(&mut model, Action::GoTab(Tab::Clients));
    act(&mut model, Action::Add);
    fill(&mut model, "Name", "laptop");
    fill(&mut model, "Role", "read");
    fill(&mut model, "Role", "owner");
    let commands = act(&mut model, Action::Confirm);
    let [Command::CreateClient(create)] = commands.as_slice() else {
        panic!("unexpected commands: {commands:?}");
    };
    assert_eq!((create.name.as_str(), create.role), ("laptop", Role::Read));

    // A key: each edit replaces it, without spaces or line breaks.
    act(&mut model, Action::GoTab(Tab::Providers));
    act(&mut model, Action::SetKey);
    for text in ["sk-test-99 99\n", "sk-test-9", "sk-te st-0123456789\r\n"] {
        act(
            &mut model,
            Action::Fill {
                field: 0,
                text: text.into(),
            },
        );
    }
    assert!(!format!("{model:?}").contains("sk-test"));
    let commands = act(&mut model, Action::Confirm);
    let [Command::SetKey { name, key }] = commands.as_slice() else {
        panic!("unexpected commands");
    };
    assert_eq!((name.as_str(), key.expose()), ("m", "sk-test-0123456789"));

    // The settings for a harness: a click goes to one of them.
    act(&mut model, Action::Connect);
    update(
        &mut model,
        Msg::Done(Outcome::ClientConfig {
            provider: "m".into(),
            result: Ok(homebase_api::ClientConfig {
                provider: "m".into(),
                gateway_url: "http://127.0.0.1:8787".into(),
                snippets: ["one", "two"]
                    .map(|title| homebase_api::Snippet {
                        harness: title.into(),
                        title: title.into(),
                        language: "sh".into(),
                        content: title.into(),
                    })
                    .into(),
                notes: Vec::new(),
            }),
        }),
    );
    act(&mut model, Action::Select(1));
    assert!(matches!(
        model.modal,
        Some(Modal::Connect { selected: 1, .. })
    ));
    act(&mut model, Action::Select(5));
    assert!(matches!(
        model.modal,
        Some(Modal::Connect { selected: 1, .. })
    ));
}

// ---------------------------------------------------------------------------
// Proxied MCP servers
// ---------------------------------------------------------------------------

fn mcp_server(name: &str, source: Source) -> McpServerView {
    McpServerView {
        name: name.to_owned(),
        source,
        enabled: true,
        spec: McpServerSpec::new(format!("https://{name}.example/mcp")),
        has_key: false,
        key: None,
        created_at: NOW,
        updated_at: NOW,
    }
}

fn client(name: &str, source: Source, mcp: &[&str]) -> ClientView {
    ClientView {
        name: name.to_owned(),
        role: Role::Inference,
        source,
        prefix: "hb_0000".into(),
        created_at: NOW,
        mcp: mcp.iter().map(|s| (*s).to_owned()).collect(),
        allow: vec!["*".into()],
        disabled: false,
        expires_at: None,
        note: None,
        last_used_at: None,
        limits: Vec::new(),
        rotated_at: None,
        old_key: None,
    }
}

fn model_with_mcp() -> Model {
    let mut model = model_with(&["deepseek"]);
    update(
        &mut model,
        Msg::Loaded(Loaded::McpServers(vec![
            mcp_server("declared", Source::Config),
            mcp_server("notes", Source::Stored),
        ])),
    );
    update(
        &mut model,
        Msg::Loaded(Loaded::Clients(vec![
            client("ci", Source::Config, &[]),
            client("laptop", Source::Stored, &["notes"]),
        ])),
    );
    act(&mut model, Action::GoTab(Tab::Mcp));
    model
}

#[test]
fn an_mcp_server_is_added_changed_and_removed() {
    let mut model = model_with_mcp();
    assert_eq!(Tab::ALL[7], Tab::Mcp);

    // What the config file declares is changed there, but can be checked.
    for action in [
        Action::Edit,
        Action::Remove,
        Action::SetKey,
        Action::ClearKey,
        Action::ToggleEnabled,
    ] {
        assert!(act(&mut model, action).is_empty());
        assert!(model.modal.is_none());
        assert!(model.notice.take().unwrap().text.contains("config file"));
    }
    assert!(matches!(
        act(&mut model, Action::Test).as_slice(),
        [Command::TestMcp(name)] if name == "declared"
    ));
    assert_eq!(model.mcp_tests["declared"], McpTestState::Running);

    // A new one needs a free name and an address.
    act(&mut model, Action::Add);
    type_text(&mut model, "notes");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert_eq!(
        form(&model).error.as_deref(),
        Some("the name notes is already in use")
    );
    // A provider of the same name is no obstacle: the names are apart.
    clear_field(&mut model);
    type_text(&mut model, "deepseek");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert_eq!(
        form(&model).error.as_deref(),
        Some("give the server's address")
    );
    act(&mut model, Action::NextField);
    type_text(&mut model, "https://tools.example/mcp");
    act(&mut model, Action::NextField);
    type_text(&mut model, "X-Tools-Key");
    act(&mut model, Action::NextField);
    type_text(&mut model, "soon");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert_eq!(
        form(&model).error.as_deref(),
        Some("First-byte timeout must be a number of seconds")
    );
    clear_field(&mut model);
    let commands = act(&mut model, Action::Confirm);
    let [Command::CreateMcpServer(create)] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(create.name, "deepseek");
    assert_eq!(create.spec.url, "https://tools.example/mcp");
    assert_eq!(
        create.spec.auth,
        Some(AuthSpec::Custom {
            header: "X-Tools-Key".into(),
            scheme: None
        })
    );
    assert!(model.modal.is_none());

    // Saved: it is listed in order and selected, with what to do next.
    let mut saved = mcp_server("deepseek", Source::Stored);
    saved.spec = create.spec.clone();
    update(
        &mut model,
        Msg::Done(Outcome::McpServerSaved {
            server: saved,
            what: "added",
        }),
    );
    let names: Vec<&str> = model.mcp_servers.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["declared", "deepseek", "notes"]);
    assert_eq!(model.selected_mcp_server().unwrap().name, "deepseek");
    assert!(
        model
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("Enter its key")
    );

    // Editing keeps what the form does not show: a scheme before the key.
    model.mcp_servers[1].spec.auth = Some(AuthSpec::Custom {
        header: "X-Tools-Key".into(),
        scheme: Some("Token".into()),
    });
    act(&mut model, Action::Edit);
    assert_eq!(form(&model).fields[1].value, "X-Tools-Key");
    let commands = act(&mut model, Action::Confirm);
    let [
        Command::UpdateMcpServer {
            name,
            update: sent,
            what: "updated",
        },
    ] = commands.as_slice()
    else {
        panic!("{commands:?}");
    };
    assert_eq!(name, "deepseek");
    assert_eq!(
        sent.spec.as_ref().unwrap().auth,
        Some(AuthSpec::Custom {
            header: "X-Tools-Key".into(),
            scheme: Some("Token".into())
        })
    );
    // The words a person writes for the usual headers are understood.
    act(&mut model, Action::Edit);
    act(&mut model, Action::NextField);
    clear_field(&mut model);
    type_text(&mut model, "none");
    let commands = act(&mut model, Action::Confirm);
    let [Command::UpdateMcpServer { update: sent, .. }] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(
        sent.spec.as_ref().unwrap().auth,
        Some(AuthSpec::Named(NamedAuth::None))
    );

    // Its key goes to the MCP server of that name, not the provider.
    act(&mut model, Action::SetKey);
    assert!(act(&mut model, Action::Confirm).is_empty());
    act(&mut model, Action::Paste(" a-key\n".into()));
    let commands = act(&mut model, Action::Confirm);
    let [Command::SetMcpKey { name, key }] = commands.as_slice() else {
        panic!("unexpected commands");
    };
    assert_eq!((name.as_str(), key.expose()), ("deepseek", "a-key"));
    assert!(act(&mut model, Action::ClearKey).is_empty());
    assert!(model.modal.is_none(), "there is no stored key to delete");

    // Switching, checking, connecting.
    assert!(matches!(
        act(&mut model, Action::ToggleEnabled).as_slice(),
        [Command::UpdateMcpServer { name, update, what: "disabled" }]
            if name == "deepseek" && update.enabled == Some(false) && update.spec.is_none()
    ));
    let commands = act(&mut model, Action::TestAll);
    assert_eq!(
        commands.len(),
        3,
        "every enabled MCP server, and no provider"
    );
    assert!(commands.iter().all(|c| matches!(c, Command::TestMcp(_))));
    assert!(matches!(
        act(&mut model, Action::Connect).as_slice(),
        [Command::McpClientConfig(name)] if name == "deepseek"
    ));
    // Settings for the provider of the same name are not these.
    let config = |title: &str| ClientConfig {
        provider: "deepseek".into(),
        gateway_url: "http://127.0.0.1:8787".into(),
        snippets: vec![Snippet {
            harness: "claude-code".into(),
            title: title.into(),
            language: "sh".into(),
            content: String::new(),
        }],
        notes: Vec::new(),
    };
    update(
        &mut model,
        Msg::Done(Outcome::ClientConfig {
            provider: "deepseek".into(),
            result: Ok(config("for the provider")),
        }),
    );
    assert!(matches!(
        &model.modal,
        Some(Modal::Connect { config: None, .. })
    ));
    update(
        &mut model,
        Msg::Done(Outcome::McpClientConfig {
            server: "deepseek".into(),
            result: Ok(config("for the server")),
        }),
    );
    assert!(matches!(
        &model.modal,
        Some(Modal::Connect { config: Some(c), .. }) if c.snippets[0].title == "for the server"
    ));
    act(&mut model, Action::Cancel);

    // Removing asks first; when it is gone, so is what was known of it.
    act(&mut model, Action::Remove);
    assert!(matches!(
        &model.modal,
        Some(Modal::Confirm { question, .. }) if question == "Remove the MCP server deepseek?"
    ));
    assert!(matches!(
        act(&mut model, Action::Confirm).as_slice(),
        [Command::RemoveMcpServer(name)] if name == "deepseek"
    ));
    let commands = update(
        &mut model,
        Msg::Done(Outcome::McpServerRemoved("deepseek".into())),
    );
    assert!(matches!(commands.as_slice(), [Command::LoadClients]));
    assert!(!model.mcp_tests.contains_key("deepseek"));
    assert_eq!(model.mcp_servers.len(), 2);
    // The provider of that name is untouched throughout.
    assert_eq!(model.providers.len(), 1);
}

#[test]
fn a_client_key_is_granted_mcp_servers() {
    let mut model = model_with_mcp();
    act(&mut model, Action::GoTab(Tab::Clients));

    // A key the config file declares has its grants there.
    assert!(act(&mut model, Action::Edit).is_empty());
    assert!(model.modal.is_none());
    assert!(model.notice.take().unwrap().text.contains("config file"));

    act(&mut model, Action::Down);
    act(&mut model, Action::Edit);
    assert_eq!(form(&model).fields[0].value, "notes");
    // A name that is not a server is more likely a slip than a plan.
    type_text(&mut model, " nots");
    assert!(act(&mut model, Action::Confirm).is_empty());
    assert_eq!(
        form(&model).error.as_deref(),
        Some("there is no MCP server named nots; there is: declared, notes")
    );
    // Commas, spaces and repeats are all the same list.
    clear_field(&mut model);
    type_text(&mut model, "notes,declared  notes");
    let commands = act(&mut model, Action::Confirm);
    let [Command::SetClientGrants { name, mcp }] = commands.as_slice() else {
        panic!("{commands:?}");
    };
    assert_eq!(
        (name.as_str(), mcp.as_slice()),
        ("laptop", &["notes".to_owned(), "declared".to_owned()][..])
    );

    // `all` is every server, now and later; it is shown as written.
    act(&mut model, Action::Edit);
    clear_field(&mut model);
    type_text(&mut model, "notes, all");
    let commands = act(&mut model, Action::Confirm);
    assert!(matches!(
        commands.as_slice(),
        [Command::SetClientGrants { mcp, .. }] if mcp.as_slice() == ["*"]
    ));
    let commands = update(
        &mut model,
        Msg::Done(Outcome::ClientGranted(client(
            "laptop",
            Source::Stored,
            &["*"],
        ))),
    );
    assert!(matches!(commands.as_slice(), [Command::LoadClients]));
    assert_eq!(
        model.notice.as_ref().unwrap().text,
        "client key laptop reaches: all"
    );
    update(
        &mut model,
        Msg::Loaded(Loaded::Clients(vec![
            client("ci", Source::Config, &[]),
            client("laptop", Source::Stored, &["*"]),
        ])),
    );
    act(&mut model, Action::Edit);
    assert_eq!(form(&model).fields[0].value, "all");
    // Empty takes every grant away.
    clear_field(&mut model);
    assert!(matches!(
        act(&mut model, Action::Confirm).as_slice(),
        [Command::SetClientGrants { mcp, .. }] if mcp.is_empty()
    ));

    // The server's own view says who reaches it.
    let notes = model.mcp_servers[1].clone();
    let sheet = describe::mcp_server(&model, &notes).plain();
    assert!(
        sheet.contains("Reached by: the client key laptop"),
        "{sheet}"
    );
    update(
        &mut model,
        Msg::Loaded(Loaded::Clients(vec![client("ci", Source::Config, &[])])),
    );
    let sheet = describe::mcp_server(&model, &notes).plain();
    assert!(
        sheet.contains("no client key: nothing can call it yet"),
        "{sheet}"
    );
}

#[test]
fn calls_to_an_mcp_server_are_counted_apart_from_a_providers() {
    let mut model = model_with_mcp();
    let mut call = request(1, "notes", 200, true);
    let EventKind::RequestFinished(summary) = &mut call.kind else {
        unreachable!()
    };
    summary.surface = "mcp".into();
    assert!(update(&mut model, Msg::Event(call)).is_empty());
    assert_eq!(model.mcp_stats["notes"].requests, 1);
    assert!(model.stats.is_empty());
    // It moved no usage figure and no balance, so nothing is read again.
    assert!(!model.unsettled);
    update(&mut model, Msg::Event(request(2, "deepseek", 200, true)));
    assert_eq!(model.stats["deepseek"].requests, 1);
    assert!(model.unsettled);

    // A change to a server reloads the servers and the keys that reach them.
    let commands = update(
        &mut model,
        Msg::Event(Event {
            seq: 3,
            ts_ms: 0,
            kind: EventKind::McpServerChanged {
                name: "notes".into(),
                change: Change::Removed,
            },
        }),
    );
    assert!(matches!(
        commands.as_slice(),
        [
            Command::LoadMcpServers,
            Command::LoadClients,
            Command::LoadStatus,
            Command::LoadAudit
        ]
    ));
    assert!(model.mcp_stats.is_empty());
}
