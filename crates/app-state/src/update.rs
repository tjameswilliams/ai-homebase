//! Every change to the model happens here, as a pure function of the model
//! and a message, so it can be tested without a gateway or a screen.

use homebase_api::{
    AuditEntry, AuthSpec, BalanceSource, BalanceView, Change, ClientConfig, ClientView,
    CreateClient, CreateProvider, CreatedClient, Decimal, Event, EventKind, ModelsView,
    PendingChange, PendingState, ProviderSpec, ProviderView, Role, SetAnchor, Settings, Source,
    Status, SurfaceSpec, TemplateView, TestResult, UpdateProvider, UsageReport,
};

use crate::model::{
    Confirmed, Field, FieldKind, Form, FormPurpose, Link, Loadable, Modal, Model, ModelsState,
    NoticeKind, Period, SecretText, Tab, TestState, UsageSheet,
};

/// What the user asked for, whatever key or button said so.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Quit,
    Help,
    Refresh,
    NextTab,
    PrevTab,
    GoTab(Tab),
    Up,
    Down,
    PageUp,
    PageDown,
    Top,
    Bottom,
    /// Go to one row of the current view's list, as a click does.
    Select(usize),
    Left,
    Right,
    Add,
    Edit,
    Remove,
    SetKey,
    ClearKey,
    ToggleEnabled,
    Test,
    TestAll,
    Models,
    Connect,
    /// Ask the provider for its balance now.
    Balance,
    /// Enter a balance for a provider that does not report one.
    StartingBalance,
    /// Show usage for the next period.
    Period,
    /// Show usage for one period, as a menu does.
    ShowPeriod(Period),
    /// Enter, or "yes".
    Confirm,
    /// Escape, or "no".
    Cancel,
    NextField,
    PrevField,
    Input(char),
    Backspace,
    Paste(String),
    /// Replace what one field of the open dialog holds, as a text box does
    /// after every edit. The dialog that asks for a key has one field.
    Fill {
        field: usize,
        text: String,
    },
}

/// Something read from the gateway.
#[derive(Debug)]
pub enum Loaded {
    Status(Status),
    Settings(Settings),
    Providers(Vec<ProviderView>),
    Templates(Vec<TemplateView>),
    Clients(Vec<ClientView>),
    /// The key this client presents may not list client keys.
    ClientsForbidden(String),
    Audit(Vec<AuditEntry>),
    /// Changes kept for approval, waiting and decided.
    Pending(Vec<PendingChange>),
    Balances(Vec<BalanceView>),
    Usage {
        period: Period,
        report: UsageReport,
    },
    Failed {
        what: &'static str,
        error: String,
    },
}

/// The result of something the user asked the gateway to do.
#[derive(Debug)]
pub enum Outcome {
    ProviderSaved {
        provider: ProviderView,
        what: &'static str,
    },
    ProviderRemoved(String),
    /// A balance was read, entered or taken away.
    Balance {
        provider: String,
        what: &'static str,
        result: Result<BalanceView, String>,
    },
    ClientCreated(CreatedClient),
    ClientRemoved(String),
    /// The gateway took the change and did not make it: it waits for a
    /// passkey.
    Held(PendingChange),
    /// A waiting change was taken back.
    Withdrawn(PendingChange),
    Tested {
        provider: String,
        result: Result<TestResult, String>,
    },
    Models {
        provider: String,
        result: Result<ModelsView, String>,
    },
    ClientConfig {
        provider: String,
        result: Result<ClientConfig, String>,
    },
    Failed {
        what: String,
        error: String,
    },
}

#[derive(Debug)]
pub enum Msg {
    Action(Action),
    /// The current time, about once a second.
    Tick(i64),
    /// A request to the gateway started (+1) or finished (-1).
    Busy(i32),
    Loaded(Loaded),
    Event(Event),
    Link(Link),
    Done(Outcome),
}

/// Work for the runtime. An interface starts with [`Command::LoadAll`].
#[derive(Debug)]
pub enum Command {
    LoadAll,
    LoadProviders,
    LoadClients,
    LoadStatus,
    LoadAudit,
    LoadPending,
    LoadBalances,
    /// Usage broken down by provider and model, from `since` until now.
    LoadUsage {
        period: Period,
        since: i64,
    },
    RefreshBalance(String),
    SetAnchor {
        name: String,
        anchor: SetAnchor,
    },
    ClearAnchor(String),
    CreateProvider(CreateProvider),
    UpdateProvider {
        name: String,
        update: UpdateProvider,
        what: &'static str,
    },
    RemoveProvider(String),
    SetKey {
        name: String,
        key: SecretText,
    },
    ClearKey(String),
    Test(String),
    Models {
        name: String,
        refresh: bool,
    },
    ClientConfig(String),
    CreateClient(CreateClient),
    RemoveClient(String),
    /// Take back the waiting change with this id.
    WithdrawPending(String),
}

pub fn update(model: &mut Model, msg: Msg) -> Vec<Command> {
    let mut commands = step(model, msg);
    // The usage report depends on the period shown, which only the model
    // knows, so it rides along with every full reload.
    if commands.iter().any(|c| matches!(c, Command::LoadAll)) {
        commands.push(load_usage(model));
    }
    commands
}

/// The command that loads usage for the period the model shows.
pub fn load_usage(model: &Model) -> Command {
    Command::LoadUsage {
        period: model.period,
        since: model.period.since(model.now),
    }
}

fn step(model: &mut Model, msg: Msg) -> Vec<Command> {
    match msg {
        // Leaving always works, whatever is open.
        Msg::Action(Action::Quit) => {
            model.quit = true;
            Vec::new()
        }
        Msg::Action(action) => match model.modal.take() {
            Some(modal) => {
                let (modal, commands) = in_modal(model, modal, action);
                // A handler may have opened another dialog; that one wins.
                if model.modal.is_none() {
                    model.modal = modal;
                }
                commands
            }
            None => on_action(model, action),
        },
        Msg::Tick(now) => {
            model.now = now;
            if model.notice.as_ref().is_some_and(|n| n.expires_at <= now) {
                model.notice = None;
            }
            if model.link != Link::Live {
                return Vec::new();
            }
            let mut commands = Vec::new();
            // Keeps the uptime and counts fresh, and notices a dead gateway.
            if now % 15 == 0 {
                commands.push(Command::LoadStatus);
            }
            // Traffic moves usage and estimated balances; pick that up soon,
            // but at most every few seconds however busy the gateway is.
            // Without traffic, a minute keeps the period and ages current.
            if (model.unsettled && now % 5 == 0) || now % 60 == 0 {
                model.unsettled = false;
                commands.push(Command::LoadBalances);
                commands.push(load_usage(model));
            }
            // A waiting change may have been approved elsewhere while the
            // feed was quiet, and it stops waiting after a day.
            if now % 60 == 0
                && model
                    .pending
                    .iter()
                    .any(|change| change.state == PendingState::Pending)
            {
                commands.push(Command::LoadPending);
            }
            commands
        }
        Msg::Busy(delta) => {
            model.busy = model.busy.saturating_add_signed(delta);
            Vec::new()
        }
        Msg::Loaded(loaded) => {
            on_loaded(model, loaded);
            Vec::new()
        }
        Msg::Event(event) => on_event(model, event),
        Msg::Link(link) => {
            // Whatever was missed while the feed was down is fetched again.
            let resync = link == Link::Live && matches!(model.link, Link::Lost(_));
            model.link = link;
            if resync {
                vec![Command::LoadAll]
            } else {
                Vec::new()
            }
        }
        Msg::Done(outcome) => on_done(model, outcome),
    }
}

// ---------------------------------------------------------------------------
// Data arriving
// ---------------------------------------------------------------------------

fn on_loaded(model: &mut Model, loaded: Loaded) {
    match loaded {
        Loaded::Status(status) => model.status = Some(status),
        Loaded::Settings(settings) => model.settings = Some(settings),
        Loaded::Templates(templates) => model.templates = templates,
        Loaded::Providers(providers) => {
            // Stay on the same provider even if rows moved around it.
            let selected = model.selected_provider().map(|p| p.name.clone());
            model.providers = providers;
            if let Some(index) =
                selected.and_then(|name| model.providers.iter().position(|p| p.name == name))
            {
                model.selected.provider = index;
            }
        }
        Loaded::Clients(clients) => {
            let selected = model.selected_client().map(|c| c.name.clone());
            model.clients = Loadable::Ready(clients);
            if let Some(index) =
                selected.and_then(|name| model.client_list().iter().position(|c| c.name == name))
            {
                model.selected.client = index;
            }
        }
        Loaded::ClientsForbidden(why) => model.clients = Loadable::Forbidden(why),
        Loaded::Audit(audit) => model.audit = audit,
        Loaded::Pending(pending) => model.set_pending(pending),
        Loaded::Balances(balances) => {
            model.balances = balances
                .into_iter()
                .map(|balance| (balance.provider.clone(), balance))
                .collect();
        }
        Loaded::Usage { period, report } => {
            // Stay on the same row even if rows appeared around it.
            let key = |row: &homebase_api::UsageRow| (row.provider.clone(), row.model.clone());
            let selected = model
                .usage_report()
                .and_then(|held| held.rows.get(model.selected.usage))
                .map(key);
            model.usage = Some(UsageSheet { period, report });
            if let Some(index) = selected.and_then(|selected| {
                model
                    .usage_report()
                    .and_then(|held| held.rows.iter().position(|row| key(row) == selected))
            }) {
                model.selected.usage = index;
            }
        }
        Loaded::Failed { what, error } => {
            model.say(NoticeKind::Error, format!("could not load {what}: {error}"));
        }
    }
    model.clamp_selections();
}

fn on_event(model: &mut Model, event: Event) -> Vec<Command> {
    let commands = match &event.kind {
        EventKind::ProviderChanged { name, change } => {
            if *change == Change::Removed {
                model.tests.remove(name);
                model.models.remove(name);
                model.stats.remove(name);
                model.balances.remove(name);
            }
            vec![
                Command::LoadProviders,
                Command::LoadStatus,
                Command::LoadAudit,
                Command::LoadBalances,
            ]
        }
        EventKind::ClientChanged { .. } => {
            vec![
                Command::LoadClients,
                Command::LoadStatus,
                Command::LoadAudit,
            ]
        }
        EventKind::RequestFinished(_) => Vec::new(),
        EventKind::BalanceChanged { .. } => vec![Command::LoadBalances],
        EventKind::ApprovalsChanged => vec![
            Command::LoadPending,
            Command::LoadStatus,
            Command::LoadAudit,
        ],
        // Events were missed; nothing held here can be trusted.
        EventKind::Reset => return vec![Command::LoadAll],
        // Removing a server takes its grants away from client keys.
        EventKind::McpServerChanged { .. } => vec![
            Command::LoadClients,
            Command::LoadStatus,
            Command::LoadAudit,
        ],
        // From a newer gateway: nothing this build shows depends on it.
        EventKind::Unknown => Vec::new(),
    };
    model.last_event = Some(event.seq);
    model.record(event);
    commands
}

fn on_done(model: &mut Model, outcome: Outcome) -> Vec<Command> {
    match outcome {
        Outcome::ProviderSaved { provider, what } => {
            let name = provider.name.clone();
            let needs_key = what == "added" && !provider.has_key;
            match model.providers.iter().position(|p| p.name == name) {
                Some(index) => model.providers[index] = provider,
                None => {
                    model.providers.push(provider);
                    model.providers.sort_by(|a, b| a.name.cmp(&b.name));
                }
            }
            if let Some(index) = model.providers.iter().position(|p| p.name == name) {
                model.selected.provider = index;
            }
            model.say(
                NoticeKind::Info,
                if needs_key {
                    format!("{name} added. Press s to enter its API key, if it needs one.")
                } else {
                    format!("{name}: {what}")
                },
            );
        }
        Outcome::ProviderRemoved(name) => {
            model.providers.retain(|p| p.name != name);
            model.clamp_selections();
            model.say(NoticeKind::Info, format!("{name} removed"));
        }
        Outcome::Balance {
            provider,
            what,
            result,
        } => {
            model.reading.remove(&provider);
            match result {
                Ok(balance) => {
                    match &balance.error {
                        Some(error) => {
                            model.say(NoticeKind::Error, format!("{provider}: {error}"));
                        }
                        None => model.say(
                            NoticeKind::Info,
                            format!(
                                "{provider}: {what} {}",
                                crate::format::balance_short(&balance)
                            ),
                        ),
                    }
                    model.balances.insert(provider, balance);
                }
                Err(error) => model.say(NoticeKind::Error, format!("{provider}: {error}")),
            }
            return vec![Command::LoadAudit];
        }
        Outcome::ClientCreated(created) => {
            model.modal = Some(Modal::NewClientKey {
                name: created.client.name.clone(),
                role: created.client.role,
                key: SecretText::new(created.key.clone()),
            });
            return vec![Command::LoadClients];
        }
        Outcome::ClientRemoved(name) => {
            model.say(NoticeKind::Info, format!("client key {name} removed"));
            return vec![Command::LoadClients];
        }
        Outcome::Held(change) => {
            // Not made, and not refused: show where it is approved.
            let id = change.id.clone();
            model.put_change(change);
            if let Some(index) = model.pending.iter().position(|held| held.id == id) {
                model.selected.approval = index;
            }
            model.modal = None;
            model.tab = Tab::Approvals;
            model.say(
                NoticeKind::Info,
                "Not done yet: this change waits for approval with a passkey.",
            );
            return vec![Command::LoadPending, Command::LoadStatus];
        }
        Outcome::Withdrawn(change) => {
            model.say(NoticeKind::Info, format!("taken back: {}", change.summary));
            model.put_change(change);
            model.clamp_selections();
            return vec![Command::LoadStatus];
        }
        Outcome::Tested { provider, result } => {
            let state = match result {
                Ok(result) => {
                    if !result.ok {
                        model.say(
                            NoticeKind::Error,
                            format!(
                                "{provider}: {}",
                                result.error.as_deref().unwrap_or("the test failed")
                            ),
                        );
                    }
                    TestState::Done {
                        result,
                        at: model.now,
                    }
                }
                Err(error) => {
                    model.say(NoticeKind::Error, format!("{provider}: {error}"));
                    TestState::Failed {
                        error,
                        at: model.now,
                    }
                }
            };
            model.tests.insert(provider, state);
        }
        Outcome::Models { provider, result } => {
            let state = match result {
                Ok(view) => ModelsState::Loaded {
                    models: view.models,
                    fetched_at: view.fetched_at,
                },
                Err(error) => ModelsState::Failed(error),
            };
            model.models.insert(provider, state);
        }
        Outcome::ClientConfig { provider, result } => {
            if let Some(Modal::Connect {
                provider: open,
                config,
                selected,
            }) = &mut model.modal
                && *open == provider
            {
                match result {
                    Ok(loaded) => {
                        *selected = 0;
                        *config = Some(loaded);
                    }
                    Err(error) => {
                        model.modal = None;
                        model.say(NoticeKind::Error, format!("{provider}: {error}"));
                    }
                }
            }
        }
        Outcome::Failed { what, error } => {
            model.say(NoticeKind::Error, format!("{what}: {error}"));
        }
    }
    Vec::new()
}

// ---------------------------------------------------------------------------
// Input with no dialog open
// ---------------------------------------------------------------------------

fn on_action(model: &mut Model, action: Action) -> Vec<Command> {
    let tabs = Tab::ALL.len();
    match action {
        Action::Quit => model.quit = true,
        Action::Help => model.modal = Some(Modal::Help),
        Action::Refresh => return vec![Command::LoadAll],
        Action::NextTab | Action::Right => model.tab = Tab::ALL[(model.tab.index() + 1) % tabs],
        Action::PrevTab | Action::Left => {
            model.tab = Tab::ALL[(model.tab.index() + tabs - 1) % tabs];
        }
        Action::GoTab(tab) => model.tab = tab,
        Action::Up
        | Action::Down
        | Action::PageUp
        | Action::PageDown
        | Action::Top
        | Action::Bottom
        | Action::Select(_) => move_selection(model, &action),
        Action::TestAll => {
            let names: Vec<String> = model
                .providers
                .iter()
                .filter(|p| p.enabled)
                .map(|p| p.name.clone())
                .collect();
            return names
                .into_iter()
                .map(|name| {
                    model.tests.insert(name.clone(), TestState::Running);
                    Command::Test(name)
                })
                .collect();
        }
        Action::Period if model.tab == Tab::Usage => {
            model.period = model.period.next();
            model.selected.usage = 0;
            return vec![load_usage(model)];
        }
        Action::ShowPeriod(period) => {
            if model.period != period {
                model.period = period;
                model.selected.usage = 0;
                return vec![load_usage(model)];
            }
        }
        action => match model.tab {
            Tab::Providers => return on_provider_action(model, action),
            Tab::Clients => return on_client_action(model, action),
            Tab::Approvals => on_approval_action(model, action),
            _ => {}
        },
    }
    Vec::new()
}

fn move_selection(model: &mut Model, action: &Action) {
    let rows = model.rows(model.tab);
    let tab = model.tab;
    let Some(selected) = model.selection_mut(tab) else {
        return;
    };
    let last = rows.saturating_sub(1);
    *selected = match action {
        Action::Up => selected.saturating_sub(1),
        Action::Down => (*selected + 1).min(last),
        Action::PageUp => selected.saturating_sub(10),
        Action::PageDown => (*selected + 10).min(last),
        Action::Top => 0,
        Action::Select(row) => (*row).min(last),
        _ => last,
    };
}

/// Nothing here approves a change: that takes a passkey, in a browser.
fn on_approval_action(model: &mut Model, action: Action) {
    if action != Action::Remove {
        return;
    }
    let Some(change) = model.selected_change().cloned() else {
        return;
    };
    if model.change_state(&change) != PendingState::Pending {
        model.say(NoticeKind::Info, "This change is not waiting any more.");
        return;
    }
    model.modal = Some(Modal::Confirm {
        question: "Take back this change?".into(),
        detail: format!(
            "{}. It will not be made, and its approval page stops working.",
            change.summary
        ),
        action: Confirmed::WithdrawPending(change.id),
    });
}

/// The selected provider, if it can be changed from here.
fn editable_provider(model: &mut Model) -> Option<ProviderView> {
    let provider = model.selected_provider()?.clone();
    if provider.source == Source::Config {
        model.say(
            NoticeKind::Error,
            format!(
                "{} is declared in the gateway's config file and can only be changed there",
                provider.name
            ),
        );
        return None;
    }
    Some(provider)
}

fn on_provider_action(model: &mut Model, action: Action) -> Vec<Command> {
    match action {
        Action::Add => model.modal = Some(Modal::PickTemplate { selected: 0 }),
        Action::Edit => {
            if let Some(provider) = editable_provider(model) {
                model.modal = Some(Modal::Form(provider_form(
                    format!("Edit {}", provider.name),
                    FormPurpose::Edit {
                        name: provider.name.clone(),
                        original: provider.spec.clone(),
                    },
                    &provider.spec,
                )));
            }
        }
        Action::Remove => {
            if let Some(provider) = editable_provider(model) {
                model.modal = Some(Modal::Confirm {
                    question: format!("Remove the provider {}?", provider.name),
                    detail: "Its stored API key is deleted with it. Clients using it start getting errors at once.".into(),
                    action: Confirmed::RemoveProvider(provider.name),
                });
            }
        }
        Action::SetKey => {
            if let Some(provider) = editable_provider(model) {
                model.modal = Some(Modal::KeyEntry {
                    provider: provider.name,
                    input: SecretText::default(),
                });
            }
        }
        Action::ClearKey => {
            if let Some(provider) = editable_provider(model) {
                if provider.key.is_none() {
                    model.say(
                        NoticeKind::Info,
                        format!("{} has no stored key", provider.name),
                    );
                } else {
                    model.modal = Some(Modal::Confirm {
                        question: format!("Delete the stored API key of {}?", provider.name),
                        detail: "Requests to it go out without a key until a new one is entered."
                            .into(),
                        action: Confirmed::ClearKey(provider.name),
                    });
                }
            }
        }
        Action::ToggleEnabled => {
            if let Some(provider) = editable_provider(model) {
                let enable = !provider.enabled;
                return vec![Command::UpdateProvider {
                    name: provider.name,
                    update: UpdateProvider {
                        spec: None,
                        enabled: Some(enable),
                    },
                    what: if enable { "enabled" } else { "disabled" },
                }];
            }
        }
        Action::Test => {
            if let Some(name) = model.selected_provider().map(|p| p.name.clone()) {
                model.tests.insert(name.clone(), TestState::Running);
                return vec![Command::Test(name)];
            }
        }
        Action::Models => {
            if let Some(name) = model.selected_provider().map(|p| p.name.clone()) {
                // Ask the provider again only when a list is already shown.
                let refresh = matches!(model.models.get(&name), Some(ModelsState::Loaded { .. }));
                model.models.insert(name.clone(), ModelsState::Loading);
                return vec![Command::Models { name, refresh }];
            }
        }
        Action::Balance => {
            if let Some(name) = model.selected_provider().map(|p| p.name.clone()) {
                match model.balances.get(&name).map(|b| b.source) {
                    Some(BalanceSource::ProviderApi) => {
                        model.reading.insert(name.clone());
                        return vec![Command::RefreshBalance(name)];
                    }
                    Some(BalanceSource::NotApplicable) => model.say(
                        NoticeKind::Info,
                        format!("{name} is set up as having no balance to run out of"),
                    ),
                    _ => model.say(
                        NoticeKind::Info,
                        format!(
                            "{name} does not report a balance here. Press B to enter one from its website."
                        ),
                    ),
                }
            }
        }
        Action::StartingBalance => {
            if let Some(name) = model.selected_provider().map(|p| p.name.clone()) {
                let held = model.balances.get(&name);
                match held.map(|b| b.source) {
                    Some(BalanceSource::ProviderApi) => model.say(
                        NoticeKind::Info,
                        format!("{name} reports its own balance; press b to read it now"),
                    ),
                    Some(BalanceSource::NotApplicable) => model.say(
                        NoticeKind::Info,
                        format!("{name} is set up as having no balance to run out of"),
                    ),
                    _ => {
                        let anchor = held.and_then(|b| b.estimate.as_ref()).map(|e| &e.anchor);
                        model.modal = Some(Modal::Form(Form {
                            title: format!("Starting balance of {name}"),
                            fields: vec![
                                Field::text(
                                    BALANCE,
                                    anchor.map(|a| a.amount.to_string()).unwrap_or_default(),
                                    "what the provider's website shows right now; empty removes it",
                                ),
                                Field::text(
                                    CURRENCY,
                                    anchor.map_or("USD", |a| a.currency.as_str()),
                                    "e.g. USD; metered cost in this currency is subtracted from now on",
                                ),
                            ],
                            focus: 0,
                            purpose: FormPurpose::StartingBalance {
                                name,
                                entered: anchor.is_some(),
                            },
                            error: None,
                        }));
                    }
                }
            }
        }
        Action::Connect | Action::Confirm => {
            if let Some(name) = model.selected_provider().map(|p| p.name.clone()) {
                model.modal = Some(Modal::Connect {
                    provider: name.clone(),
                    config: None,
                    selected: 0,
                });
                return vec![Command::ClientConfig(name)];
            }
        }
        _ => {}
    }
    Vec::new()
}

fn on_client_action(model: &mut Model, action: Action) -> Vec<Command> {
    match action {
        Action::Add => {
            model.modal = Some(Modal::Form(Form {
                title: "New client key".into(),
                fields: vec![
                    Field::text(NAME, "", "what will use this key, e.g. laptop"),
                    Field {
                        label: ROLE,
                        value: Role::Inference.to_string(),
                        hint: "inference: call providers only · read: also view · operate: also test and switch · admin: everything",
                        kind: FieldKind::Choice(
                            [Role::Inference, Role::Read, Role::Operate, Role::Admin]
                                .iter()
                                .map(Role::to_string)
                                .collect(),
                        ),
                    },
                ],
                focus: 0,
                purpose: FormPurpose::AddClient,
                error: None,
            }));
        }
        Action::Remove => {
            if let Some(client) = model.selected_client().cloned() {
                if client.source == Source::Config {
                    model.say(
                        NoticeKind::Error,
                        format!(
                            "{} is declared in the gateway's config file and can only be removed there",
                            client.name
                        ),
                    );
                } else {
                    model.modal = Some(Modal::Confirm {
                        question: format!("Remove the client key {}?", client.name),
                        detail: "Whatever uses it is refused from the next request on.".into(),
                        action: Confirmed::RemoveClient(client.name),
                    });
                }
            }
        }
        _ => {}
    }
    Vec::new()
}

// ---------------------------------------------------------------------------
// Forms
// ---------------------------------------------------------------------------

const NAME: &str = "Name";
const ROLE: &str = "Role";
const OPENAI: &str = "OpenAI base URL";
const RESPONSES: &str = "Responses base URL";
const ANTHROPIC: &str = "Anthropic base URL";
const RAW: &str = "Raw base URL";
const RAW_HEADER: &str = "Raw key header";
const BALANCE: &str = "Balance";
const CURRENCY: &str = "Currency";
const FIRST_BYTE: &str = "First-byte timeout";
const IDLE: &str = "Idle timeout";

fn provider_form(title: String, purpose: FormPurpose, spec: &ProviderSpec) -> Form {
    let url = |surface: &Option<SurfaceSpec>| {
        surface
            .as_ref()
            .map(|s| s.base_url.clone())
            .unwrap_or_default()
    };
    let secs = |value: Option<f64>| value.map(|v| v.to_string()).unwrap_or_default();
    let raw_header = match spec.raw.as_ref().and_then(|s| s.auth.as_ref()) {
        Some(AuthSpec::Custom { header, .. }) => header.clone(),
        _ => String::new(),
    };
    let mut fields = Vec::new();
    if !matches!(purpose, FormPurpose::Edit { .. }) {
        fields.push(Field::text(
            NAME,
            "",
            "lower-case; it becomes the path prefix",
        ));
    }
    fields.extend([
        Field::text(OPENAI, url(&spec.openai), "e.g. https://api.example.com/v1"),
        Field::text(
            RESPONSES,
            spec.openai
                .as_ref()
                .and_then(|s| s.responses_base_url.clone())
                .unwrap_or_default(),
            "only if the Responses format lives under a different base",
        ),
        Field::text(
            ANTHROPIC,
            url(&spec.anthropic),
            "clients append /v1/messages",
        ),
        Field::text(
            RAW,
            url(&spec.raw),
            "a service with its own API; every path is forwarded",
        ),
        Field::text(
            RAW_HEADER,
            raw_header,
            "e.g. xi-api-key; empty sends Authorization: Bearer",
        ),
        Field::text(
            FIRST_BYTE,
            secs(spec.first_byte_timeout_secs),
            "seconds; default 300; raise it for models loaded on demand",
        ),
        Field::text(
            IDLE,
            secs(spec.idle_timeout_secs),
            "seconds; default 300; 0 disables",
        ),
    ]);
    Form {
        title,
        fields,
        focus: 0,
        purpose,
        error: None,
    }
}

fn value<'a>(form: &'a Form, label: &str) -> &'a str {
    form.fields
        .iter()
        .find(|f| f.label == label)
        .map(|f| f.value.trim())
        .unwrap_or_default()
}

/// Lay a provider form over the description it started from, so that
/// settings the form does not show (extra paths, auth schemes) are kept.
fn spec_from_form(form: &Form, mut spec: ProviderSpec) -> Result<ProviderSpec, String> {
    fn set(slot: &mut Option<SurfaceSpec>, url: &str) {
        match (slot.as_mut(), url.is_empty()) {
            (_, true) => *slot = None,
            (Some(surface), false) => surface.base_url = url.to_owned(),
            (None, false) => *slot = Some(SurfaceSpec::new(url)),
        }
    }
    set(&mut spec.openai, value(form, OPENAI));
    set(&mut spec.anthropic, value(form, ANTHROPIC));
    set(&mut spec.raw, value(form, RAW));

    let responses = value(form, RESPONSES);
    match (&mut spec.openai, responses.is_empty()) {
        (Some(openai), empty) => {
            openai.responses_base_url = (!empty).then(|| responses.to_owned());
        }
        (None, false) => return Err(format!("{RESPONSES} needs an {OPENAI}")),
        (None, true) => {}
    }
    let header = value(form, RAW_HEADER);
    match (&mut spec.raw, header.is_empty()) {
        (Some(raw), false) => {
            raw.auth = Some(AuthSpec::Custom {
                header: header.to_owned(),
                scheme: None,
            });
        }
        (Some(raw), true) => {
            if matches!(raw.auth, Some(AuthSpec::Custom { .. })) {
                raw.auth = None;
            }
        }
        (None, false) => return Err(format!("{RAW_HEADER} needs a {RAW}")),
        (None, true) => {}
    }
    let secs = |label: &str| -> Result<Option<f64>, String> {
        match value(form, label) {
            "" => Ok(None),
            text => match text.parse::<f64>() {
                Ok(v) if v >= 0.0 && v.is_finite() => Ok(Some(v)),
                _ => Err(format!("{label} must be a number of seconds")),
            },
        }
    };
    spec.first_byte_timeout_secs = secs(FIRST_BYTE)?;
    spec.idle_timeout_secs = secs(IDLE)?;
    if spec.surfaces().next().is_none() {
        return Err("give at least one base URL".into());
    }
    Ok(spec)
}

fn new_name(model: &Model, form: &Form) -> Result<String, String> {
    let name = value(form, NAME);
    if name.is_empty() {
        return Err("give it a name".into());
    }
    let taken = match form.purpose {
        FormPurpose::AddClient => model.client_list().iter().any(|c| c.name == name),
        _ => model.providers.iter().any(|p| p.name == name),
    };
    if taken {
        return Err(format!("the name {name} is already in use"));
    }
    Ok(name.to_owned())
}

fn submit(model: &Model, form: &Form) -> Result<Command, String> {
    Ok(match &form.purpose {
        FormPurpose::AddFromTemplate { template } => Command::CreateProvider(CreateProvider {
            name: new_name(model, form)?,
            template: Some(template.clone()),
            spec: None,
            enabled: None,
        }),
        FormPurpose::AddCustom => Command::CreateProvider(CreateProvider {
            name: new_name(model, form)?,
            template: None,
            spec: Some(spec_from_form(form, ProviderSpec::default())?),
            enabled: None,
        }),
        FormPurpose::Edit { name, original } => Command::UpdateProvider {
            name: name.clone(),
            update: UpdateProvider {
                spec: Some(spec_from_form(form, original.clone())?),
                enabled: None,
            },
            what: "updated",
        },
        FormPurpose::StartingBalance { name, entered } => {
            let amount = value(form, BALANCE);
            if amount.is_empty() {
                if !entered {
                    return Err("give the balance the provider's website shows".into());
                }
                return Ok(Command::ClearAnchor(name.clone()));
            }
            let amount: Decimal = amount
                .parse()
                .map_err(|_| format!("{amount:?} is not an amount; write it like 25 or 25.50"))?;
            let currency = value(form, CURRENCY).to_ascii_uppercase();
            let short = (1..=12).contains(&currency.len());
            if !short || !currency.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err("give a currency code such as USD".into());
            }
            Command::SetAnchor {
                name: name.clone(),
                anchor: SetAnchor {
                    amount,
                    currency,
                    at: None,
                },
            }
        }
        FormPurpose::AddClient => Command::CreateClient(CreateClient {
            name: new_name(model, form)?,
            role: value(form, ROLE)
                .parse()
                .map_err(|_| "choose a role".to_owned())?,
        }),
    })
}

/// Text that is safe to put into a single-line field.
fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

// ---------------------------------------------------------------------------
// Input with a dialog open
// ---------------------------------------------------------------------------

/// Handle an action while `modal` is open. Returns the dialog to keep open,
/// if any.
fn in_modal(model: &mut Model, modal: Modal, action: Action) -> (Option<Modal>, Vec<Command>) {
    match modal {
        Modal::Help => match action {
            Action::Confirm | Action::Cancel | Action::Help => (None, Vec::new()),
            _ => (Some(Modal::Help), Vec::new()),
        },
        Modal::NewClientKey { name, role, key } => match action {
            Action::Confirm | Action::Cancel => (None, Vec::new()),
            _ => (Some(Modal::NewClientKey { name, role, key }), Vec::new()),
        },
        Modal::PickTemplate { selected } => {
            let choices = model.templates.len() + 1;
            let selected = match action {
                Action::Up => (selected + choices - 1) % choices,
                Action::Down => (selected + 1) % choices,
                Action::Select(row) => row.min(choices - 1),
                Action::Cancel => return (None, Vec::new()),
                Action::Confirm => {
                    let form = match model.templates.get(selected) {
                        Some(template) => {
                            // Suggest the template's own name while it is free.
                            let taken = |name: &str| model.providers.iter().any(|p| p.name == name);
                            let mut name = template.id.clone();
                            let mut n = 2;
                            while taken(&name) {
                                name = format!("{}-{n}", template.id);
                                n += 1;
                            }
                            Form {
                                title: format!("Add {}", template.display_name),
                                fields: vec![Field::text(
                                    NAME,
                                    name,
                                    "lower-case; it becomes the path prefix",
                                )],
                                focus: 0,
                                purpose: FormPurpose::AddFromTemplate {
                                    template: template.id.clone(),
                                },
                                error: None,
                            }
                        }
                        None => provider_form(
                            "Add a provider".into(),
                            FormPurpose::AddCustom,
                            &ProviderSpec::default(),
                        ),
                    };
                    return (Some(Modal::Form(form)), Vec::new());
                }
                _ => selected,
            };
            (Some(Modal::PickTemplate { selected }), Vec::new())
        }
        Modal::Form(mut form) => {
            let count = form.fields.len();
            match action {
                Action::Cancel => return (None, Vec::new()),
                Action::Confirm => match submit(model, &form) {
                    Ok(command) => return (None, vec![command]),
                    Err(error) => form.error = Some(error),
                },
                Action::NextField | Action::Down => form.focus = (form.focus + 1) % count,
                Action::PrevField | Action::Up => form.focus = (form.focus + count - 1) % count,
                Action::Fill { field, text } => {
                    if let Some(held) = form.fields.get_mut(field) {
                        match &held.kind {
                            FieldKind::Text => held.value = clean(&text),
                            FieldKind::Choice(options) => {
                                if options.contains(&text) {
                                    held.value = text;
                                }
                            }
                        }
                        form.focus = field;
                        form.error = None;
                    }
                }
                action => {
                    form.error = None;
                    let field = &mut form.fields[form.focus];
                    match (&field.kind, action) {
                        (FieldKind::Text, Action::Input(c)) if !c.is_control() => {
                            field.value.push(c);
                        }
                        (FieldKind::Text, Action::Paste(text)) => {
                            field.value.push_str(clean(&text).trim());
                        }
                        (FieldKind::Text, Action::Backspace) => {
                            field.value.pop();
                        }
                        (
                            FieldKind::Choice(options),
                            step @ (Action::Left | Action::Right | Action::Input(' ')),
                        ) => {
                            let at = options.iter().position(|o| *o == field.value).unwrap_or(0);
                            let next = match step {
                                Action::Left => (at + options.len() - 1) % options.len(),
                                _ => (at + 1) % options.len(),
                            };
                            field.value = options[next].clone();
                        }
                        _ => {}
                    }
                }
            }
            (Some(Modal::Form(form)), Vec::new())
        }
        Modal::KeyEntry {
            provider,
            mut input,
        } => {
            match action {
                Action::Cancel => return (None, Vec::new()),
                Action::Confirm if input.is_empty() => {
                    model.say(NoticeKind::Error, "no key was entered");
                }
                Action::Confirm => {
                    return (
                        None,
                        vec![Command::SetKey {
                            name: provider,
                            key: input,
                        }],
                    );
                }
                Action::Input(c) if !c.is_control() && !c.is_whitespace() => {
                    input.push_str(c.encode_utf8(&mut [0; 4]));
                }
                // A pasted key often comes with a trailing newline or spaces.
                Action::Paste(text) => {
                    let pasted: String = clean(&text).split_whitespace().collect();
                    input.push_str(&pasted);
                }
                Action::Backspace => input.pop(),
                Action::Fill { mut text, .. } => {
                    // In place, so that no second copy of a key is made.
                    text.retain(|c| !c.is_control() && !c.is_whitespace());
                    input = SecretText::new(text);
                }
                _ => {}
            }
            (Some(Modal::KeyEntry { provider, input }), Vec::new())
        }
        Modal::Confirm {
            question,
            detail,
            action: confirmed,
        } => match action {
            Action::Confirm => {
                let command = match confirmed {
                    Confirmed::RemoveProvider(name) => Command::RemoveProvider(name),
                    Confirmed::ClearKey(name) => Command::ClearKey(name),
                    Confirmed::RemoveClient(name) => Command::RemoveClient(name),
                    Confirmed::WithdrawPending(id) => Command::WithdrawPending(id),
                };
                (None, vec![command])
            }
            Action::Cancel => (None, Vec::new()),
            _ => (
                Some(Modal::Confirm {
                    question,
                    detail,
                    action: confirmed,
                }),
                Vec::new(),
            ),
        },
        Modal::Connect {
            provider,
            config,
            selected,
        } => {
            let count = config.as_ref().map_or(1, |c| c.snippets.len().max(1));
            let selected = match action {
                Action::Cancel | Action::Confirm => return (None, Vec::new()),
                Action::Left | Action::Up | Action::PrevField => (selected + count - 1) % count,
                Action::Right | Action::Down | Action::NextField => (selected + 1) % count,
                Action::Select(row) => row.min(count - 1),
                _ => selected,
            };
            (
                Some(Modal::Connect {
                    provider,
                    config,
                    selected,
                }),
                Vec::new(),
            )
        }
    }
}
