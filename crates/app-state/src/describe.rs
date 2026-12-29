//! What an interface says about the model, in words, with nothing about
//! how the words are drawn.
//!
//! A terminal and a window show the same facts: where a balance comes from,
//! why a key is not being sent, what became of a change. The words are
//! decided here once. An interface chooses the colours ([`Tone`]) and adds
//! how to act on a line in its own terms ([`Hint`]).

use homebase_api::{
    ALL_PROVIDERS, AuditEntry, BalanceSource, ClientView, McpServerView, Money, PendingChange,
    PendingState, ProviderView, RequestSummary, Source, UsageReport, UsageRow, grant_reaches,
};

use crate::format;
use crate::model::{Link, Loadable, McpTestState, Model, ModelsState, TestState};

/// How much a piece of text matters, for an interface to colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    /// Of less interest than what is around it.
    Dim,
    Good,
    /// Worth a look.
    Warn,
    Bad,
    /// A heading, or the thing the reader came for.
    Strong,
}

/// Something the reader can do about a line. Each interface says how, in
/// its own terms (a key to press, a button, a command), after the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hint {
    /// Ask the provider for its balance again.
    ReadBalanceAgain,
    /// Enter a key where none is stored.
    EnterKey,
    /// Enter the key again, after the address it was entered for changed.
    EnterKeyAgain,
    /// Enter a balance read off the provider's own site.
    EnterStartingBalance,
    /// Look at the changes waiting for approval.
    SeeApprovals,
    /// Say which client keys may reach an MCP server.
    GrantToClient,
}

/// One line of a sheet of facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A value beside its label. An empty label continues the row above.
    Row {
        label: String,
        text: String,
        tone: Tone,
        hint: Option<Hint>,
    },
    /// A label of any length with its value.
    Pair {
        label: String,
        value: String,
    },
    /// Text across the whole width.
    Text {
        text: String,
        tone: Tone,
    },
    Gap,
}

/// Facts under each other, as an interface shows them in a detail pane.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lines(pub Vec<Line>);

impl Lines {
    fn row(&mut self, label: &str, text: impl Into<String>) {
        self.styled(label, text, Tone::Plain);
    }

    fn styled(&mut self, label: &str, text: impl Into<String>, tone: Tone) {
        self.0.push(Line::Row {
            label: label.to_owned(),
            text: text.into(),
            tone,
            hint: None,
        });
    }

    fn hinted(&mut self, label: &str, text: impl Into<String>, tone: Tone, hint: Hint) {
        self.0.push(Line::Row {
            label: label.to_owned(),
            text: text.into(),
            tone,
            hint: Some(hint),
        });
    }

    fn pair(&mut self, label: &str, value: &str) {
        self.0.push(Line::Pair {
            label: label.to_owned(),
            value: value.to_owned(),
        });
    }

    fn text(&mut self, text: impl Into<String>, tone: Tone) {
        self.0.push(Line::Text {
            text: text.into(),
            tone,
        });
    }

    fn gap(&mut self) {
        self.0.push(Line::Gap);
    }

    /// Everything the sheet says, a line each, for a test to read.
    pub fn plain(&self) -> String {
        self.0
            .iter()
            .map(|line| match line {
                Line::Row { label, text, .. } if label.is_empty() => text.clone(),
                Line::Row { label, text, .. } => format!("{label}: {text}"),
                Line::Pair { label, value } => format!("{label}: {value}"),
                Line::Text { text, .. } => text.clone(),
                Line::Gap => String::new(),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

/// The last check of a provider, for a list.
pub fn check_summary(model: &Model, name: &str) -> (String, Tone) {
    match model.tests.get(name) {
        None => ("-".into(), Tone::Dim),
        Some(TestState::Running) => ("testing…".into(), Tone::Warn),
        Some(TestState::Done { result, .. }) if result.ok => (
            format!("ok {}", format::millis(result.latency_ms)),
            Tone::Good,
        ),
        Some(TestState::Done { result, .. }) => (
            match result.status {
                Some(status) => format!("failed {status}"),
                None => "failed".into(),
            },
            Tone::Bad,
        ),
        Some(TestState::Failed { .. }) => ("error".into(), Tone::Bad),
    }
}

/// A provider's balance for a list: short, and never an estimate or an old
/// figure without saying so.
pub fn balance_cell(model: &Model, name: &str) -> (String, Tone) {
    if model.reading.contains(name) {
        return ("reading…".into(), Tone::Warn);
    }
    let Some(balance) = model.balances.get(name) else {
        return ("-".into(), Tone::Dim);
    };
    let figure = || {
        let first = balance
            .amounts
            .first()
            .map(format::money)
            .unwrap_or_default();
        match balance.amounts.len() {
            0 | 1 => first,
            more => format!("{first} +{}", more - 1),
        }
    };
    match balance.source {
        BalanceSource::NotApplicable => ("none".into(), Tone::Dim),
        BalanceSource::Unknown => ("?".into(), Tone::Dim),
        BalanceSource::Estimated => (format!("~{}", figure()), Tone::Plain),
        BalanceSource::ProviderApi if balance.amounts.is_empty() => {
            if balance.error.is_some() {
                ("unreadable".into(), Tone::Bad)
            } else {
                ("not read yet".into(), Tone::Dim)
            }
        }
        BalanceSource::ProviderApi if balance.stale => (format!("{} old", figure()), Tone::Warn),
        BalanceSource::ProviderApi => (figure(), Tone::Good),
    }
}

fn balance_detail(sheet: &mut Lines, model: &Model, name: &str) {
    let Some(balance) = model.balances.get(name) else {
        return;
    };
    match balance.source {
        BalanceSource::ProviderApi => {
            if balance.amounts.is_empty() {
                let (text, tone) = match &balance.error {
                    Some(_) => ("could not be read from the provider", Tone::Bad),
                    None => ("not read yet", Tone::Dim),
                };
                sheet.styled("Balance", text, tone);
            } else {
                let read = balance.as_of.map_or_else(String::new, |at| {
                    format!(" · read {}", format::ago(model.now, at))
                });
                sheet.styled(
                    "Balance",
                    format!(
                        "{} · reported by the provider{read}",
                        format::monies(&balance.amounts)
                    ),
                    if balance.stale {
                        Tone::Warn
                    } else {
                        Tone::Plain
                    },
                );
                if !balance.parts.is_empty() {
                    let parts: Vec<String> = balance
                        .parts
                        .iter()
                        .map(|p| format!("{} {}", p.label, format::money(&p.money)))
                        .collect();
                    sheet.styled("", parts.join(" · "), Tone::Dim);
                }
            }
            if let Some(error) = &balance.error {
                sheet.styled("", format!("last attempt failed: {error}"), Tone::Bad);
            } else if balance.stale && !balance.amounts.is_empty() {
                sheet.hinted("", "this figure is old", Tone::Warn, Hint::ReadBalanceAgain);
            }
            if balance.available == Some(false) {
                sheet.styled(
                    "",
                    "the provider says the account cannot be used",
                    Tone::Bad,
                );
            }
        }
        BalanceSource::Estimated => {
            sheet.row(
                "Balance",
                format!(
                    "about {} · ESTIMATE worked out here, not a figure from the provider",
                    format::monies(&balance.amounts)
                ),
            );
            if let Some(estimate) = &balance.estimate {
                sheet.styled(
                    "",
                    format!(
                        "{} entered for {}, less {} metered over {} requests since",
                        format::money(&Money {
                            amount: estimate.anchor.amount,
                            currency: estimate.anchor.currency.clone(),
                        }),
                        &format::date_time(estimate.anchor.at)[..10],
                        format::amount(estimate.spent),
                        estimate.requests
                    ),
                    Tone::Dim,
                );
                if estimate.uncosted > 0 {
                    sheet.styled(
                        "",
                        format!(
                            "{} of those requests could not be costed (no usage in the answer, or no price for the model), so the real balance is lower",
                            estimate.uncosted
                        ),
                        Tone::Warn,
                    );
                }
                if let Some(problem) = &estimate.problem {
                    sheet.styled("", problem, Tone::Warn);
                }
            }
        }
        BalanceSource::NotApplicable => {
            sheet.styled("Balance", "none to run out of", Tone::Dim);
        }
        BalanceSource::Unknown => {
            sheet.hinted(
                "Balance",
                "not known: the provider reports none here.",
                Tone::Dim,
                Hint::EnterStartingBalance,
            );
        }
    }
}

/// Everything that went through one provider in a report.
fn provider_total(report: &UsageReport, name: &str) -> UsageRow {
    let mut total = UsageRow::default();
    for row in report
        .rows
        .iter()
        .filter(|r| r.provider.as_deref() == Some(name))
    {
        total.requests += row.requests;
        total.input_tokens += row.input_tokens;
        total.output_tokens += row.output_tokens;
        total.cache_read_tokens += row.cache_read_tokens;
        total.cache_write_tokens += row.cache_write_tokens;
        total.characters += row.characters;
        total.audio_ms += row.audio_ms;
        total.images += row.images;
        total.unpriced += row.unpriced;
        for money in &row.cost {
            match total.cost.iter_mut().find(|m| m.currency == money.currency) {
                Some(sum) => {
                    sum.amount = sum.amount.checked_add(money.amount).unwrap_or(sum.amount)
                }
                None => total.cost.push(money.clone()),
            }
        }
    }
    total
}

/// What went through one provider in the period the usage view shows.
fn usage_detail(sheet: &mut Lines, model: &Model, name: &str) {
    let Some(report) = model.usage_report() else {
        return;
    };
    let total = provider_total(report, name);
    if total.requests == 0 {
        return;
    }
    let mut parts = vec![
        format!("{} requests", total.requests),
        format!("{} in", format::tokens(total.input_tokens)),
        format!("{} out", format::tokens(total.output_tokens)),
    ];
    let cached = total.cache_read_tokens + total.cache_write_tokens;
    if cached > 0 {
        parts.push(format!("{} cached", format::tokens(cached)));
    }
    parts.extend(format::row_other_counts(&total));
    if !total.cost.is_empty() {
        parts.push(format!("about {}", format::monies(&total.cost)));
    }
    sheet.row(
        "Usage",
        format!("{} in {}", parts.join(" · "), model.period.title()),
    );
}

/// All that is known about one provider.
pub fn provider(model: &Model, p: &ProviderView) -> Lines {
    let mut sheet = Lines::default();
    let mut state = vec![
        if p.enabled {
            "switched on"
        } else {
            "switched off"
        }
        .to_owned(),
    ];
    state.push(format!("kept in the {}", format::source(p.source)));
    if let Some(template) = &p.template {
        state.push(format!("from the {template} template"));
    }
    sheet.styled(
        "State",
        state.join(" · "),
        if p.enabled { Tone::Plain } else { Tone::Warn },
    );
    sheet.row("Clients use", format!("/{}/…", p.name));
    for (kind, surface) in p.spec.surfaces() {
        sheet.row(kind, &surface.base_url);
        if let Some(responses) = &surface.responses_base_url {
            sheet.row("", format!("Responses format at {responses}"));
        }
    }
    match &p.key {
        Some(key) => {
            sheet.row(
                "API key",
                format!(
                    "ends in {} · fingerprint {} · stored {}",
                    if key.hint.is_empty() { "?" } else { &key.hint },
                    key.fingerprint,
                    format::ago(model.now, key.set_at)
                ),
            );
            if !key.origins.is_empty() {
                sheet.row("", format!("sent only to {}", key.origins.join(", ")));
            }
            if !key.unbound_surfaces.is_empty() {
                sheet.hinted(
                    "",
                    format!(
                        "NOT sent for {}: the base URL changed after the key was entered.",
                        key.unbound_surfaces.join(", ")
                    ),
                    Tone::Warn,
                    Hint::EnterKeyAgain,
                );
            }
        }
        None if p.has_key => sheet.row("API key", "set in the gateway's config file"),
        None => match &p.signing {
            Some(signing) => sheet.row(
                "API key",
                format!("none: requests are {}", signing.in_words()),
            ),
            None => sheet.hinted("API key", "none stored", Tone::Dim, Hint::EnterKey),
        },
    }
    balance_detail(&mut sheet, model, &p.name);
    usage_detail(&mut sheet, model, &p.name);
    let mut timeouts = Vec::new();
    if let Some(secs) = p.spec.first_byte_timeout_secs {
        timeouts.push(format!("first byte {secs} s"));
    }
    if let Some(secs) = p.spec.idle_timeout_secs {
        timeouts.push(format!("idle {secs} s"));
    }
    if !timeouts.is_empty() {
        sheet.row("Timeouts", timeouts.join(" · "));
    }
    match model.tests.get(&p.name) {
        None => {}
        Some(TestState::Running) => sheet.styled("Check", "testing…", Tone::Warn),
        Some(TestState::Done { result, at }) => {
            let mut parts = vec![if result.ok { "ok" } else { "failed" }.to_owned()];
            if let Some(status) = result.status {
                parts.push(format!("HTTP {status}"));
            }
            parts.push(format::millis(result.latency_ms));
            if let Some(models) = result.models {
                parts.push(format!("{models} models"));
            }
            parts.push(format::ago(model.now, *at));
            sheet.styled(
                "Check",
                parts.join(" · "),
                if result.ok { Tone::Good } else { Tone::Bad },
            );
            if let Some(error) = &result.error {
                sheet.styled("", error, Tone::Bad);
            }
        }
        Some(TestState::Failed { error, .. }) => sheet.styled("Check", error, Tone::Bad),
    }
    if let Some(stats) = model.stats.get(&p.name) {
        sheet.row(
            "Traffic",
            format!(
                "{} requests ({} failed) · {} · last took {}",
                stats.requests,
                stats.failed,
                format::bytes(stats.bytes),
                format::millis(stats.last_ms)
            ),
        );
    }
    match model.models.get(&p.name) {
        None => {}
        Some(ModelsState::Loading) => sheet.styled("Models", "asking…", Tone::Warn),
        Some(ModelsState::Failed(error)) => sheet.styled("Models", error, Tone::Bad),
        Some(ModelsState::Loaded { models, fetched_at }) => {
            const SHOWN: usize = 40;
            let mut text = models
                .iter()
                .take(SHOWN)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            if models.len() > SHOWN {
                text.push_str(&format!(", and {} more", models.len() - SHOWN));
            }
            sheet.gap();
            sheet.text(
                format!(
                    "{} models, listed {}",
                    models.len(),
                    format::ago(model.now, *fetched_at)
                ),
                Tone::Dim,
            );
            sheet.text(text, Tone::Plain);
        }
    }
    sheet
}

// ---------------------------------------------------------------------------
// MCP servers
// ---------------------------------------------------------------------------

/// The last check of an MCP server, for a list.
pub fn mcp_check_summary(model: &Model, name: &str) -> (String, Tone) {
    match model.mcp_tests.get(name) {
        None => ("-".into(), Tone::Dim),
        Some(McpTestState::Running) => ("checking…".into(), Tone::Warn),
        Some(McpTestState::Done { result, .. }) if result.ok => (
            match result.tools {
                Some(tools) => format!("ok {tools} tools"),
                None => "ok".into(),
            },
            Tone::Good,
        ),
        Some(McpTestState::Done { .. }) => ("failed".into(), Tone::Bad),
        Some(McpTestState::Failed { .. }) => ("error".into(), Tone::Bad),
    }
}

/// What to say where no MCP server is registered.
pub fn no_mcp_servers(model: &Model) -> &'static str {
    if model.status.is_none() {
        "Loading…"
    } else {
        "No MCP servers yet. One registered here is a remote MCP server that takes a fixed key: the gateway holds the key, and harnesses reach the server at /mcp/<name> with a client key that was granted it. Servers that sign each person in with OAuth stay configured in each harness."
    }
}

/// All that is known about one proxied MCP server.
pub fn mcp_server(model: &Model, s: &McpServerView) -> Lines {
    let mut sheet = Lines::default();
    sheet.styled(
        "State",
        format!(
            "{} · kept in the {}",
            if s.enabled {
                "switched on"
            } else {
                "switched off"
            },
            format::source(s.source)
        ),
        if s.enabled { Tone::Plain } else { Tone::Warn },
    );
    sheet.row("Clients use", format!("/mcp/{}", s.name));
    sheet.row("Address", &s.spec.url);
    sheet.row("Key header", format::key_header(s.spec.auth.as_ref()));
    match &s.key {
        Some(key) => {
            sheet.row(
                "Key",
                format!(
                    "ends in {} · fingerprint {} · stored {}",
                    if key.hint.is_empty() { "?" } else { &key.hint },
                    key.fingerprint,
                    format::ago(model.now, key.set_at)
                ),
            );
            if !key.origins.is_empty() {
                sheet.row("", format!("sent only to {}", key.origins.join(", ")));
            }
            if !key.unbound_surfaces.is_empty() {
                sheet.hinted(
                    "",
                    "NOT sent: the address changed after the key was entered.",
                    Tone::Warn,
                    Hint::EnterKeyAgain,
                );
            }
        }
        None if s.has_key => sheet.row("Key", "set in the gateway's config file"),
        None => sheet.hinted("Key", "none stored", Tone::Dim, Hint::EnterKey),
    }
    // Who may call it. A key reaches a server only if it was granted it.
    match &model.clients {
        Loadable::Ready(clients) => {
            let granted: Vec<&str> = clients
                .iter()
                .filter(|c| c.mcp.iter().any(|g| grant_reaches(g, &s.name)))
                .map(|c| c.name.as_str())
                .collect();
            if granted.is_empty() {
                sheet.hinted(
                    "Reached by",
                    "no client key: nothing can call it yet.",
                    Tone::Warn,
                    Hint::GrantToClient,
                );
            } else {
                sheet.row(
                    "Reached by",
                    format!(
                        "{} {}",
                        if granted.len() == 1 {
                            "the client key"
                        } else {
                            "the client keys"
                        },
                        granted.join(", ")
                    ),
                );
            }
        }
        Loadable::Loading | Loadable::Forbidden(_) => {}
    }
    let mut timeouts = Vec::new();
    if let Some(secs) = s.spec.connect_timeout_secs {
        timeouts.push(format!("connect {secs} s"));
    }
    if let Some(secs) = s.spec.first_byte_timeout_secs {
        timeouts.push(format!("first byte {secs} s"));
    }
    if let Some(secs) = s.spec.idle_timeout_secs {
        timeouts.push(format!("idle {secs} s"));
    }
    if !timeouts.is_empty() {
        sheet.row("Timeouts", timeouts.join(" · "));
    }
    match model.mcp_tests.get(&s.name) {
        None => {}
        Some(McpTestState::Running) => sheet.styled("Check", "checking…", Tone::Warn),
        Some(McpTestState::Done { result, at }) => {
            let mut parts = vec![if result.ok { "ok" } else { "failed" }.to_owned()];
            if let Some(tools) = result.tools {
                parts.push(format!("{tools} tools"));
            }
            if let Some(implementation) = &result.implementation {
                parts.push(implementation.clone());
            }
            if let Some(protocol) = &result.protocol {
                parts.push(format!("protocol {protocol}"));
            }
            parts.push(format::millis(result.latency_ms));
            parts.push(format::ago(model.now, *at));
            sheet.styled(
                "Check",
                parts.join(" · "),
                if result.ok { Tone::Good } else { Tone::Bad },
            );
            if let Some(error) = &result.error {
                sheet.styled("", error, Tone::Bad);
            }
        }
        Some(McpTestState::Failed { error, .. }) => sheet.styled("Check", error, Tone::Bad),
    }
    if let Some(stats) = model.mcp_stats.get(&s.name) {
        sheet.row(
            "Traffic",
            format!(
                "{} calls ({} failed) · {} · last took {}",
                stats.requests,
                stats.failed,
                format::bytes(stats.bytes),
                format::millis(stats.last_ms)
            ),
        );
    }
    sheet
}

// ---------------------------------------------------------------------------
// Client keys
// ---------------------------------------------------------------------------

/// What a client key may do and where it stands: whether it works, what it
/// may use, and what it has used of each of its limits.
pub fn client(model: &Model, c: &ClientView) -> Lines {
    let mut sheet = Lines::default();
    let expired = c.expired(model.now);
    let state = if c.disabled {
        "switched off: refused everywhere until it is switched on"
    } else if expired {
        "expired: refused everywhere"
    } else {
        "switched on"
    };
    sheet.styled(
        "State",
        format!(
            "{state} · role {} · kept in the {}",
            c.role,
            format::source(c.source)
        ),
        if c.disabled || expired {
            Tone::Warn
        } else {
            Tone::Plain
        },
    );
    match c.expires_at {
        Some(at) if expired => sheet.styled(
            "Expiry",
            format!(
                "expired {} ({} UTC)",
                format::ago(model.now, at),
                format::date_time(at)
            ),
            Tone::Warn,
        ),
        Some(at) => sheet.row(
            "Expiry",
            format!(
                "{} ({} UTC)",
                format::until(model.now, at),
                format::date_time(at)
            ),
        ),
        None => {}
    }
    if let Some(note) = &c.note {
        sheet.row("Note", note);
    }
    let mut key = Vec::new();
    if !c.prefix.is_empty() {
        key.push(format!("starts {}…", c.prefix));
    }
    key.push(format!("created {}", format::ago(model.now, c.created_at)));
    match c.last_used_at {
        Some(at) => key.push(format!("last used {}", format::ago(model.now, at))),
        // A key from the config file is not tracked.
        None if c.source == Source::Config => {}
        None => key.push("never used".to_owned()),
    }
    if let Some(at) = c.rotated_at {
        key.push(format!("rotated {}", format::ago(model.now, at)));
    }
    sheet.row("Key", key.join(" · "));
    // The secret it had before it was rotated, while that one still works.
    if let Some(old) = &c.old_key {
        sheet.row(
            "Old key",
            format!(
                "starts {}… · stops working {} · {}",
                old.prefix,
                format::until(model.now, old.until),
                match old.last_used_at {
                    Some(at) => format!("last used {}", format::ago(model.now, at)),
                    None => "not used since the rotation".to_owned(),
                }
            ),
        );
    }

    // What it may send inference to.
    if c.allow.iter().any(|rule| rule == ALL_PROVIDERS) {
        sheet.row("May use", "every provider and model");
    } else if c.allow.is_empty() {
        sheet.styled("May use", "nothing: no rule names a provider", Tone::Warn);
    } else {
        for (at, rule) in c.allow.iter().enumerate() {
            let text = match rule.split_once('/') {
                Some((provider, models)) => format!("{provider}, the models named {models}"),
                None => format!("{rule}, every model"),
            };
            sheet.row(if at == 0 { "May use" } else { "" }, text);
        }
    }
    if c.mcp.is_empty() {
        sheet.styled("MCP servers", "none", Tone::Dim);
    } else {
        sheet.row("MCP servers", format::grants(&c.mcp));
    }

    // What it may use of that, and what it has.
    if c.limits.is_empty() {
        sheet.styled("Limits", "none", Tone::Dim);
    }
    let standing = model.client_limits.get(&c.name);
    for (at, limit) in c.limits.iter().enumerate() {
        sheet.row(if at == 0 { "Limits" } else { "" }, format::limit(limit));
        let Some(view) = standing.and_then(|views| views.iter().find(|view| view.limit == *limit))
        else {
            sheet.styled("", "reading what is used…", Tone::Dim);
            continue;
        };
        let used_up = view.left.is_zero();
        sheet.styled(
            "",
            format!(
                "{} used · {} · starts again {}",
                format::limit_figure(limit, view.used),
                if used_up {
                    "none left, so refused".to_owned()
                } else {
                    format!("{} left", format::limit_figure(limit, view.left))
                },
                format::until(model.now, view.resets_at)
            ),
            if used_up { Tone::Warn } else { Tone::Dim },
        );
        if view.unmetered > 0 {
            sheet.styled(
                "",
                format!(
                    "{} not counted: what {} used could not be read or priced",
                    if view.unmetered == 1 {
                        "1 answer was".to_owned()
                    } else {
                        format!("{} answers were", view.unmetered)
                    },
                    if view.unmetered == 1 { "it" } else { "they" }
                ),
                Tone::Warn,
            );
        }
    }
    sheet.gap();
    sheet.text(
        "Changed with homebase client scope, enable, disable, expire, limit and unlimit.",
        Tone::Dim,
    );
    sheet
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------

/// Whether a row counts anything that is not tokens.
pub fn has_other_counts(row: &UsageRow) -> bool {
    row.characters > 0 || row.audio_ms > 0 || row.images > 0
}

/// What to say above or below a usage table: the total, and everything the
/// figures leave out.
pub fn usage_notes(report: &UsageReport) -> Vec<(String, Tone)> {
    let total = &report.total;
    let mut notes = Vec::new();
    let mut sum = vec![format!("{} requests", total.requests)];
    if total.failed > 0 {
        sum.push(format!("{} failed", total.failed));
    }
    sum.push(format!("{} in", format::tokens(total.input_tokens)));
    let cached = total.cache_read_tokens + total.cache_write_tokens;
    if cached > 0 {
        sum.push(format!("{} cached", format::tokens(cached)));
    }
    sum.push(format!("{} out", format::tokens(total.output_tokens)));
    sum.extend(format::row_other_counts(total));
    if !total.cost.is_empty() {
        sum.push(format!("about {}", format::monies(&total.cost)));
    }
    notes.push((format!("All providers: {}", sum.join(" · ")), Tone::Strong));
    if !total.cost.is_empty() {
        notes.push((
            "Cost is worked out here from what was counted and the prices set for each provider (or as reported per request). It is an estimate, not a bill.".into(),
            Tone::Dim,
        ));
    }
    if total.unpriced > 0 {
        notes.push((
            format!(
                "{} requests are missing from Cost: no price is set for what their model used. Set one with: homebase provider price <name> <model> --input <per million> --output <per million>{}",
                total.unpriced,
                if has_other_counts(total) {
                    " (for speech, audio and images: --characters, --audio-minute, --image)"
                } else {
                    ""
                }
            ),
            Tone::Warn,
        ));
    }
    if total.unread > 0 {
        notes.push((
            format!(
                "{} requests succeeded without usage the gateway could read; what they used is not counted.",
                total.unread
            ),
            Tone::Warn,
        ));
    }
    notes
}

// ---------------------------------------------------------------------------
// Activity and the audit log
// ---------------------------------------------------------------------------

/// How a finished request ended.
pub fn request_status(request: &RequestSummary) -> (String, Tone) {
    match (request.status, request.completed) {
        (status, false) => (format!("{status} cut short"), Tone::Bad),
        (status, true) if status >= 400 => (status.to_string(), Tone::Bad),
        (status, true) => (status.to_string(), Tone::Good),
    }
}

/// What a finished request used: tokens as `in / out / cached`, and what
/// is not tokens in words.
pub fn request_usage(request: &RequestSummary) -> String {
    match request.usage.as_ref().filter(|u| u.has_counts()) {
        // Speech, audio and images have no tokens to show.
        Some(u) if !u.has_tokens() => format::usage(u),
        Some(u) => format!(
            "{} / {} / {}",
            format::tokens(u.input_tokens.unwrap_or(0)),
            format::tokens(u.output_tokens.unwrap_or(0)),
            format::tokens(u.cache_read_tokens.unwrap_or(0) + u.cache_write_tokens.unwrap_or(0)),
        ),
        None => String::new(),
    }
}

/// The detail of an audit entry, or nothing where it has none.
pub fn audit_detail(entry: &AuditEntry) -> String {
    match &entry.detail {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Object(map) if map.is_empty() => String::new(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// The gateway as a whole, or nothing while its status is still loading.
pub fn status(model: &Model) -> Option<Lines> {
    let status = model.status.as_ref()?;
    let mut sheet = Lines::default();
    sheet.row(
        "Gateway",
        format!(
            "homebase {} · admin API v{}",
            status.version, status.api_version
        ),
    );
    sheet.row("Reached at", &model.endpoint);
    match &model.link {
        Link::Connecting => sheet.styled("Event feed", "connecting", Tone::Warn),
        Link::Live => sheet.styled("Event feed", "live", Tone::Good),
        Link::Lost(why) => sheet.styled("Event feed", format!("lost: {why}"), Tone::Bad),
    }
    sheet.row("Up for", format::span(status.uptime_secs));
    sheet.row("Listening", &status.listen);
    match model.settings.as_ref().and_then(|s| s.public_url.as_ref()) {
        Some(url) => sheet.row("Tailnet URL", url),
        None => sheet.styled(
            "Tailnet URL",
            "not set (`homebase tailnet setup` offers the gateway to your tailnet)",
            Tone::Dim,
        ),
    }
    let base = match model.settings.as_ref().and_then(|s| s.public_url.as_ref()) {
        Some(url) => url.trim_end_matches('/').to_owned(),
        None => format!("http://{}", status.listen),
    };
    sheet.row(
        "One address",
        format!("{base}/v1 serves every provider; models are named <provider>/<model>"),
    );
    sheet.row(
        "Providers",
        format!(
            "{} ({} switched on)",
            status.providers, status.providers_enabled
        ),
    );
    if status.mcp_servers > 0 {
        sheet.row(
            "MCP servers",
            format!(
                "{} ({} switched on)",
                status.mcp_servers, status.mcp_servers_enabled
            ),
        );
    }
    sheet.row("Client keys", status.clients.to_string());
    if status.open_access {
        sheet.styled(
            "Open access",
            "ON: programs on this machine can use the gateway without a key",
            Tone::Warn,
        );
    } else {
        sheet.row("Open access", "off: every request needs a client key");
    }
    if status.persistent {
        sheet.row("Storage", "on disk");
    } else {
        sheet.styled(
            "Storage",
            "memory only: nothing survives a restart",
            Tone::Warn,
        );
    }
    sheet.row("Master key", &status.master_key_source);
    let approvals = &status.approvals;
    if !approvals.enforced {
        sheet.row(
            "Approvals",
            "off: no passkey is enrolled, so every change is applied at once",
        );
    } else if approvals.pending == 0 {
        sheet.row(
            "Approvals",
            "on: sensitive changes wait for a passkey; nothing is waiting",
        );
    } else {
        sheet.hinted(
            "Approvals",
            format!(
                "{} waiting for a passkey",
                match approvals.pending {
                    1 => "1 change is".to_owned(),
                    n => format!("{n} changes are"),
                }
            ),
            Tone::Warn,
            Hint::SeeApprovals,
        );
    }

    let unbound: Vec<&str> = model
        .providers
        .iter()
        .filter(|p| {
            p.key
                .as_ref()
                .is_some_and(|k| !k.unbound_surfaces.is_empty())
        })
        .map(|p| p.name.as_str())
        .collect();
    if !unbound.is_empty() {
        sheet.gap();
        sheet.text(
            format!(
                "The stored key of {} is not being sent, because a base URL changed after it was entered. Enter the key again on the Providers view.",
                unbound.join(", ")
            ),
            Tone::Warn,
        );
    }
    let unbound: Vec<&str> = model
        .mcp_servers
        .iter()
        .filter(|s| {
            s.key
                .as_ref()
                .is_some_and(|k| !k.unbound_surfaces.is_empty())
        })
        .map(|s| s.name.as_str())
        .collect();
    if !unbound.is_empty() {
        sheet.gap();
        sheet.text(
            format!(
                "The stored key of the MCP server {} is not being sent, because its address changed after the key was entered. Enter the key again on the MCP servers view.",
                unbound.join(", ")
            ),
            Tone::Warn,
        );
    }
    Some(sheet)
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

/// What to say where no change has been kept for approval.
pub fn no_changes(model: &Model) -> &'static str {
    match model.status.as_ref().map(|status| &status.approvals) {
        None => "Loading…",
        Some(approvals) if !approvals.enforced => {
            "Approvals are off: no passkey is enrolled, so every change is applied at once. To have sensitive changes wait for one, run `homebase passkey add <name>` on the machine the gateway runs on."
        }
        Some(_) => {
            "Nothing is waiting. A change to where a provider sends requests, a replaced or deleted key, a removed provider, a new MCP server or a grant of one, a new admin client key or a passkey change appears here, with the page to approve it on."
        }
    }
}

/// Where a change stands, in a word.
pub fn change_state(state: PendingState) -> (&'static str, Tone) {
    match state {
        PendingState::Pending => ("waiting", Tone::Warn),
        PendingState::Approved => ("approved", Tone::Good),
        PendingState::Denied => ("denied", Tone::Dim),
        PendingState::Expired => ("expired", Tone::Dim),
        PendingState::Failed => ("failed", Tone::Bad),
    }
}

/// What a change kept for approval would do, who asked, and what became of
/// it. The address to approve a waiting change at is its own line, last.
pub fn change(model: &Model, change: &PendingChange) -> Lines {
    let mut sheet = Lines::default();
    sheet.text(&change.summary, Tone::Strong);
    for detail in &change.details {
        sheet.pair(&detail.label, &detail.value);
    }
    sheet.row(
        "Asked for by",
        format!(
            "{} · {}",
            change.requested_by,
            format::ago(model.now, change.requested_at)
        ),
    );
    let by = change.decided_by.as_deref().unwrap_or("someone");
    let when = change
        .decided_at
        .map(|at| format!(" · {}", format::ago(model.now, at)))
        .unwrap_or_default();
    match model.change_state(change) {
        PendingState::Pending => {
            let left = (change.expires_at - model.now).max(0) as u64;
            sheet.row("Waits", format!("for another {}", format::span(left)));
            sheet.gap();
            match &change.approve_url {
                Some(url) => {
                    sheet.text(
                        "Not made yet. Approve it with a passkey, in a browser, at:",
                        Tone::Warn,
                    );
                    sheet.text(url, Tone::Strong);
                }
                None => sheet.text(
                    "Not made yet, and no passkey is enrolled to approve it with. Ask for it again and it is made at once.",
                    Tone::Warn,
                ),
            }
        }
        PendingState::Approved => {
            sheet.styled(
                "Outcome",
                format!("approved by {by}{when}, and made"),
                Tone::Good,
            );
        }
        PendingState::Denied => {
            sheet.row(
                "Outcome",
                format!("denied by {by}{when}; nothing was changed"),
            );
        }
        PendingState::Expired => sheet.row(
            "Outcome",
            "nobody approved it within a day; nothing was changed",
        ),
        PendingState::Failed => {
            sheet.row("Outcome", format!("approved by {by}{when}"));
            sheet.styled(
                "",
                format!(
                    "but it could not be made: {}",
                    change.note.as_deref().unwrap_or("see the gateway's log")
                ),
                Tone::Bad,
            );
        }
    }
    sheet
}
