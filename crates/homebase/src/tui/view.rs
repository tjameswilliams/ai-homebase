//! Draws the model. It reads the model and decides nothing.

use homebase_api::{
    BalanceSource, ClientConfig, EventKind, PendingChange, PendingState, ProviderView, Role,
    UsageRow,
};
use homebase_app_state::{
    FieldKind, Form, Link, Loadable, Modal, Model, ModelsState, NoticeKind, SecretText, Tab,
    TestState, format,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Cell, Clear, Padding, Paragraph, Row, Table, TableState, Tabs, Wrap,
};

use super::keys;

/// The smallest window the layout is made for.
pub const MIN_SIZE: (u16, u16) = (70, 16);

fn dim() -> Style {
    Style::new().add_modifier(Modifier::DIM)
}
fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}
fn good() -> Style {
    Style::new().fg(Color::Green)
}
fn bad() -> Style {
    Style::new().fg(Color::Red)
}
fn warn() -> Style {
    Style::new().fg(Color::Yellow)
}
fn reversed() -> Style {
    Style::new().add_modifier(Modifier::REVERSED)
}

pub fn draw(frame: &mut Frame, model: &Model) {
    let area = frame.area();
    if area.width < MIN_SIZE.0 || area.height < MIN_SIZE.1 {
        let text = format!(
            "This window is {} x {}. homebase needs at least {} x {}.",
            area.width, area.height, MIN_SIZE.0, MIN_SIZE.1
        );
        frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), area);
        return;
    }
    let [head, tabs, body, notice, hints] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);

    header(frame, head, model);
    frame.render_widget(tab_bar(model, tabs.width), tabs);
    match model.tab {
        Tab::Providers => providers(frame, body, model),
        Tab::Usage => usage(frame, body, model),
        Tab::Clients => clients(frame, body, model),
        Tab::Activity => activity(frame, body, model),
        Tab::Audit => audit(frame, body, model),
        Tab::Status => status(frame, body, model),
        Tab::Approvals => approvals(frame, body, model),
    }
    if let Some(note) = &model.notice {
        let style = match note.kind {
            NoticeKind::Info => good(),
            NoticeKind::Error => bad(),
        };
        frame.render_widget(Line::styled(format!(" {}", note.text), style), notice);
    }
    frame.render_widget(
        Line::styled(format!(" {}", keys::hints(model, area.width)), dim()),
        hints,
    );
    if let Some(modal) = &model.modal {
        draw_modal(frame, area, model, modal);
    }
}

/// The views by number, as roomy as the window allows: whole titles, then
/// short ones, then short ones with less space between them.
fn tab_bar(model: &Model, width: u16) -> Tabs<'static> {
    let waiting = model.waiting();
    let titles = |short: bool| -> Vec<String> {
        Tab::ALL
            .iter()
            .enumerate()
            .map(|(i, tab)| {
                let title = if short {
                    tab.short_title()
                } else {
                    tab.title()
                };
                match tab {
                    // Something to do: say so wherever the reader is.
                    Tab::Approvals if waiting > 0 => format!("{} {title} ({waiting})", i + 1),
                    _ => format!("{} {title}", i + 1),
                }
            })
            .collect()
    };
    let layouts = [(false, " ", " "), (true, " ", " "), (true, "", "  ")];
    let last = (true, "", " ");
    let (short, padding, divider) = layouts
        .into_iter()
        .find(|(short, padding, divider)| {
            let titles = titles(*short);
            let used: usize = titles
                .iter()
                .map(|title| title.chars().count() + 2 * padding.len())
                .sum::<usize>()
                + divider.len() * (titles.len() - 1);
            used <= usize::from(width)
        })
        .unwrap_or(last);
    Tabs::new(titles(short))
        .select(model.tab.index())
        .highlight_style(bold().add_modifier(Modifier::REVERSED))
        .padding(padding, padding)
        .divider(divider)
}

fn header(frame: &mut Frame, area: Rect, model: &Model) {
    let (text, style) = match &model.link {
        Link::Connecting => ("connecting".to_owned(), warn()),
        Link::Live => ("live".to_owned(), good()),
        Link::Lost(why) => (format!("disconnected: {}", shorten(why, 40)), bad()),
    };
    let mut right = Vec::new();
    if model.busy > 0 {
        right.push(Span::styled("working  ", dim()));
    }
    right.push(Span::styled(format!("{text} "), style));
    let right = Line::from(right).right_aligned();

    const NAME: &str = " homebase ";
    let version = model
        .status
        .as_ref()
        .map(|s| format!("  gateway {}", s.version))
        .unwrap_or_default();
    // A long socket path gives way to the rest of the line, keeping its end.
    let room = usize::from(area.width)
        .saturating_sub(NAME.len() + version.len() + right.width() + 3)
        .max(12);
    let left = vec![
        Span::styled(NAME, bold().add_modifier(Modifier::REVERSED)),
        Span::raw(format!(" {}", keep_end(&model.endpoint, room))),
        Span::styled(version, dim()),
    ];
    frame.render_widget(Line::from(left), area);
    frame.render_widget(right, area);
}

/// `text`, or its end behind an ellipsis if it is longer than `max`.
fn keep_end(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_owned();
    }
    let end: String = text.chars().skip(count + 1 - max).collect();
    format!("…{end}")
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let head: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{head}…")
}

/// `text` broken at spaces into pieces no wider than `width`. A word that
/// is too long by itself (an address, say) is cut.
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut lines = vec![String::new()];
    let mut used = 0;
    for word in text.split(' ') {
        let mut word: Vec<char> = word.chars().collect();
        if used > 0 && used + 1 + word.len() > width {
            lines.push(String::new());
            used = 0;
        }
        while word.len() > width {
            lines.last_mut().unwrap().extend(word.drain(..width));
            lines.push(String::new());
        }
        let line = lines.last_mut().unwrap();
        if used > 0 {
            line.push(' ');
            used += 1;
        }
        used += word.len();
        line.extend(word);
    }
    lines
}

/// Like [`wrap_words`], but a value made of parts joined by " · " breaks
/// between parts in preference to inside one ("5s ago" stays together).
fn wrap_parts(text: &str, width: usize) -> Vec<String> {
    const JOIN: &str = " · ";
    if !text.contains(JOIN) {
        return wrap_words(text, width);
    }
    let width = width.max(8);
    let len = |s: &str| s.chars().count();
    let mut lines = Vec::new();
    let mut current = String::new();
    for part in text.split(JOIN) {
        if current.is_empty() {
            current = part.to_owned();
        } else if len(&current) + JOIN.len() + len(part) <= width + 2 {
            // (" · " is three columns, though five bytes.)
            current = format!("{current}{JOIN}{part}");
        } else {
            if len(&current) + 2 <= width {
                current.push_str(" ·");
            }
            lines.push(std::mem::replace(&mut current, part.to_owned()));
        }
        if len(&current) > width {
            let mut pieces = wrap_words(&current, width);
            current = pieces.pop().unwrap_or_default();
            lines.extend(pieces);
        }
    }
    lines.push(current);
    lines
}

const LABEL: usize = 13;

/// Labelled values under each other; long values wrap beside their label.
struct Sheet {
    lines: Vec<Line<'static>>,
    width: usize,
}

impl Sheet {
    /// A sheet for the inside of a bordered, padded block filling `area`.
    fn new(area: Rect) -> Self {
        Self {
            lines: Vec::new(),
            width: usize::from(area.width.saturating_sub(4)),
        }
    }

    fn row(&mut self, label: &str, value: impl AsRef<str>) {
        self.styled(label, value, Style::new());
    }

    fn styled(&mut self, label: &str, value: impl AsRef<str>, style: Style) {
        let parts = wrap_parts(value.as_ref(), self.width.saturating_sub(LABEL));
        for (i, part) in parts.into_iter().enumerate() {
            let label = if i == 0 { label } else { "" };
            self.lines.push(Line::from(vec![
                Span::styled(format!("{label:<LABEL$}"), dim()),
                Span::styled(part, style),
            ]));
        }
    }

    /// A label of any length: beside its value where it fits the label
    /// column, above it where it does not.
    fn pair(&mut self, label: &str, value: &str) {
        if label.chars().count() < LABEL {
            self.row(label, value);
        } else {
            self.lines.push(Line::styled(label.to_owned(), dim()));
            self.row("", value);
        }
    }

    fn text(&mut self, text: impl AsRef<str>, style: Style) {
        for part in wrap_words(text.as_ref(), self.width) {
            self.lines.push(Line::styled(part, style));
        }
    }

    fn gap(&mut self) {
        self.lines.push(Line::default());
    }

    fn draw(self, frame: &mut Frame, area: Rect, title: &str) {
        frame.render_widget(
            Paragraph::new(self.lines).block(titled(title).padding(Padding::horizontal(1))),
            area,
        );
    }
}

fn titled(title: impl AsRef<str>) -> Block<'static> {
    Block::bordered().title(format!(" {} ", title.as_ref()))
}

fn message(frame: &mut Frame, area: Rect, title: &str, text: impl Into<String>) {
    frame.render_widget(
        Paragraph::new(text.into())
            .wrap(Wrap { trim: true })
            .block(titled(title).padding(Padding::horizontal(1))),
        area,
    );
}

fn table<'a>(
    frame: &mut Frame,
    area: Rect,
    title: String,
    header: &[&'static str],
    widths: &[Constraint],
    rows: impl Iterator<Item = Row<'a>>,
    selected: usize,
) {
    let table = Table::new(rows, widths.iter().copied())
        .header(Row::new(header.iter().copied()).style(bold()))
        .row_highlight_style(reversed())
        .highlight_symbol("> ")
        .block(titled(title));
    let mut state = TableState::default().with_selected(Some(selected));
    frame.render_stateful_widget(table, area, &mut state);
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

fn check_summary(model: &Model, name: &str) -> (String, Style) {
    match model.tests.get(name) {
        None => ("-".into(), dim()),
        Some(TestState::Running) => ("testing…".into(), warn()),
        Some(TestState::Done { result, .. }) if result.ok => {
            (format!("ok {}", format::millis(result.latency_ms)), good())
        }
        Some(TestState::Done { result, .. }) => (
            match result.status {
                Some(status) => format!("failed {status}"),
                None => "failed".into(),
            },
            bad(),
        ),
        Some(TestState::Failed { .. }) => ("error".into(), bad()),
    }
}

/// A provider's balance for the list: short, and never an estimate or an
/// old figure without saying so.
fn balance_cell(model: &Model, name: &str) -> (String, Style) {
    if model.reading.contains(name) {
        return ("reading…".into(), warn());
    }
    let Some(balance) = model.balances.get(name) else {
        return ("-".into(), dim());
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
        BalanceSource::NotApplicable => ("none".into(), dim()),
        BalanceSource::Unknown => ("?".into(), dim()),
        BalanceSource::Estimated => (format!("~{}", figure()), Style::new()),
        BalanceSource::ProviderApi if balance.amounts.is_empty() => {
            if balance.error.is_some() {
                ("unreadable".into(), bad())
            } else {
                ("not read yet".into(), dim())
            }
        }
        BalanceSource::ProviderApi if balance.stale => (format!("{} old", figure()), warn()),
        BalanceSource::ProviderApi => (figure(), good()),
    }
}

fn balance_detail(sheet: &mut Sheet, model: &Model, name: &str) {
    let Some(balance) = model.balances.get(name) else {
        return;
    };
    match balance.source {
        BalanceSource::ProviderApi => {
            if balance.amounts.is_empty() {
                let (text, style) = match &balance.error {
                    Some(_) => ("could not be read from the provider", bad()),
                    None => ("not read yet", dim()),
                };
                sheet.styled("Balance", text, style);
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
                    if balance.stale { warn() } else { Style::new() },
                );
                if !balance.parts.is_empty() {
                    let parts: Vec<String> = balance
                        .parts
                        .iter()
                        .map(|p| format!("{} {}", p.label, format::money(&p.money)))
                        .collect();
                    sheet.styled("", parts.join(" · "), dim());
                }
            }
            if let Some(error) = &balance.error {
                sheet.styled("", format!("last attempt failed: {error}"), bad());
            } else if balance.stale && !balance.amounts.is_empty() {
                sheet.styled("", "this figure is old; press b to read it again", warn());
            }
            if balance.available == Some(false) {
                sheet.styled("", "the provider says the account cannot be used", bad());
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
                        format::money(&homebase_api::Money {
                            amount: estimate.anchor.amount,
                            currency: estimate.anchor.currency.clone(),
                        }),
                        &format::date_time(estimate.anchor.at)[..10],
                        format::amount(estimate.spent),
                        estimate.requests
                    ),
                    dim(),
                );
                if estimate.uncosted > 0 {
                    sheet.styled(
                        "",
                        format!(
                            "{} of those requests could not be costed (no usage in the answer, or no price for the model), so the real balance is lower",
                            estimate.uncosted
                        ),
                        warn(),
                    );
                }
                if let Some(problem) = &estimate.problem {
                    sheet.styled("", problem, warn());
                }
            }
        }
        BalanceSource::NotApplicable => {
            sheet.styled("Balance", "none to run out of", dim());
        }
        BalanceSource::Unknown => {
            sheet.styled(
                "Balance",
                "not known: the provider reports none here. Press B to enter what its website shows; the gateway then subtracts what it meters.",
                dim(),
            );
        }
    }
}

/// What went through one provider in the period the usage view shows.
fn usage_detail(sheet: &mut Sheet, model: &Model, name: &str) {
    let Some(report) = model.usage_report() else {
        return;
    };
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

fn providers(frame: &mut Frame, area: Rect, model: &Model) {
    if model.providers.is_empty() {
        let text = if model.status.is_none() {
            "Loading…"
        } else {
            "No providers yet. Press a to add one from a template, or by giving its base URLs."
        };
        return message(frame, area, "Providers", text);
    }
    let [list, detail] = if area.width >= 120 {
        Layout::horizontal([Constraint::Length(68), Constraint::Fill(1)]).areas(area)
    } else {
        let wanted = model.providers.len() as u16 + 3;
        Layout::vertical([
            Constraint::Length(wanted.min(area.height / 2)),
            Constraint::Fill(1),
        ])
        .areas(area)
    };
    let rows = model.providers.iter().map(|p| {
        let key = format::key_summary(p);
        let key_style = match key.as_str() {
            "re-enter" => warn(),
            "none" => dim(),
            _ => Style::new(),
        };
        let (check, check_style) = check_summary(model, &p.name);
        let (balance, balance_style) = balance_cell(model, &p.name);
        Row::new([
            Cell::from(p.name.clone()),
            if p.enabled {
                Cell::from("on").style(good())
            } else {
                Cell::from("off").style(dim())
            },
            Cell::from(key).style(key_style),
            Cell::from(balance).style(balance_style),
            Cell::from(check).style(check_style),
            Cell::from(
                model
                    .stats
                    .get(&p.name)
                    .map_or_else(|| "-".to_owned(), |s| s.requests.to_string()),
            ),
        ])
    });
    table(
        frame,
        list,
        format!("Providers ({})", model.providers.len()),
        &["Name", "On", "Key", "Balance", "Check", "Reqs"],
        &[
            Constraint::Fill(1),
            Constraint::Length(3),
            Constraint::Length(8),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(5),
        ],
        rows,
        model.selected.provider,
    );
    if let Some(provider) = model.selected_provider() {
        let mut sheet = Sheet::new(detail);
        provider_detail(&mut sheet, model, provider);
        sheet.draw(frame, detail, &provider.name);
    }
}

fn provider_detail(sheet: &mut Sheet, model: &Model, p: &ProviderView) {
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
        if p.enabled { Style::new() } else { warn() },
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
                sheet.styled(
                    "",
                    format!(
                        "NOT sent for {}: the base URL changed after the key was entered. Press s to enter it again.",
                        key.unbound_surfaces.join(", ")
                    ),
                    warn(),
                );
            }
        }
        None if p.has_key => sheet.row("API key", "set in the gateway's config file"),
        None => sheet.styled("API key", "none stored (press s to enter one)", dim()),
    }
    balance_detail(sheet, model, &p.name);
    usage_detail(sheet, model, &p.name);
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
        Some(TestState::Running) => sheet.styled("Check", "testing…", warn()),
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
                if result.ok { good() } else { bad() },
            );
            if let Some(error) = &result.error {
                sheet.styled("", error, bad());
            }
        }
        Some(TestState::Failed { error, .. }) => sheet.styled("Check", error, bad()),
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
        Some(ModelsState::Loading) => sheet.styled("Models", "asking…", warn()),
        Some(ModelsState::Failed(error)) => sheet.styled("Models", error, bad()),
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
                dim(),
            );
            sheet.text(text, Style::new());
        }
    }
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------

/// A column for what is not counted in tokens: its heading, its width, and
/// what a row shows in it, with how much there is to show.
type OtherColumn = (&'static str, u16, fn(&UsageRow) -> (u64, String));

/// The width of the usage table's other columns, with the gaps between
/// them, and the least its model column should be left with.
const USAGE_FIXED: u16 = 14 + 8 + 6 + 8 + 8 + 8 + 16 + 7;
const USAGE_MODEL: u16 = 12;

/// The columns for characters, audio and images: each is there only when
/// the period as a whole, `total`, has some. Where `room` is too little
/// for them side by side, they share one column: as wide as the longest of
/// what the `rows` show in it, but no wider than the room, so that a row
/// with two counts is cut short before the model names are.
fn other_columns(total: &UsageRow, rows: &[UsageRow], room: u16) -> Vec<OtherColumn> {
    let all: [OtherColumn; 3] = [
        ("Chars", 8, |row| {
            (row.characters, format::tokens(row.characters))
        }),
        ("Audio", 8, |row| {
            (row.audio_ms, format::audio(row.audio_ms))
        }),
        ("Images", 6, |row| (row.images, row.images.to_string())),
    ];
    let separate: Vec<OtherColumn> = all
        .into_iter()
        .filter(|(_, _, of)| of(total).0 > 0)
        .collect();
    let needed: u16 = separate.iter().map(|(_, width, _)| width + 1).sum();
    if separate.len() > 1 && needed > room {
        let shared: fn(&UsageRow) -> (u64, String) = |row| {
            let counts = format::row_other_counts(row);
            (counts.len() as u64, counts.join(", "))
        };
        let width = rows
            .iter()
            .map(|row| shared(row).1.chars().count())
            .max()
            .unwrap_or(0)
            .clamp("Other".len(), usize::from(room.saturating_sub(1)).max(12));
        return vec![("Other", width as u16, shared)];
    }
    separate
}

fn usage_cells(row: &UsageRow, other: &[OtherColumn]) -> Vec<Cell<'static>> {
    let failed = if row.failed > 0 {
        Cell::from(row.failed.to_string()).style(bad())
    } else {
        Cell::from("-").style(dim())
    };
    let count = |n: u64| {
        if n == 0 {
            Cell::from("-").style(dim())
        } else {
            Cell::from(format::tokens(n))
        }
    };
    let mut cells = vec![
        Cell::from(row.requests.to_string()),
        failed,
        count(row.input_tokens),
        count(row.cache_read_tokens + row.cache_write_tokens),
        count(row.output_tokens),
    ];
    cells.extend(other.iter().map(|(_, width, of)| match of(row) {
        (0, _) => Cell::from("-").style(dim()),
        // What does not fit says so, rather than look like all there is.
        (_, text) if text.chars().count() > usize::from(*width) => {
            let kept: String = text.chars().take(usize::from(*width) - 1).collect();
            Cell::from(format!("{kept}…"))
        }
        (_, text) => Cell::from(text),
    }));
    cells.push(if row.cost.is_empty() {
        Cell::from("-").style(dim())
    } else {
        Cell::from(format::monies(&row.cost))
    });
    cells
}

fn usage(frame: &mut Frame, area: Rect, model: &Model) {
    let title = format!("Usage in {}", model.period.title());
    let Some(report) = model.usage_report() else {
        return message(frame, area, &title, "Loading…");
    };
    if report.total.requests == 0 {
        return message(
            frame,
            area,
            &title,
            "Nothing went through the gateway in this period. Press p for a longer one.",
        );
    }
    let total = &report.total;
    let width = usize::from(area.width.saturating_sub(2));
    let mut notes: Vec<Line> = Vec::new();
    let mut note = |text: String, style: Style| {
        for part in wrap_words(&text, width) {
            notes.push(Line::styled(format!(" {part}"), style));
        }
    };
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
    note(format!("All providers: {}", sum.join(" · ")), bold());
    if !total.cost.is_empty() {
        note(
            "Cost is worked out here from what was counted and the prices set for each provider (or as reported per request). It is an estimate, not a bill.".into(),
            dim(),
        );
    }
    // The table's borders and its mark for the selected row take four.
    let room = area.width.saturating_sub(4 + USAGE_FIXED + USAGE_MODEL);
    let other = other_columns(total, &report.rows, room);
    if total.unpriced > 0 {
        note(
            format!(
                "{} requests are missing from Cost: no price is set for what their model used. Set one with: homebase provider price <name> <model> --input <per million> --output <per million>{}",
                total.unpriced,
                if other.is_empty() {
                    ""
                } else {
                    " (for speech, audio and images: --characters, --audio-minute, --image)"
                }
            ),
            warn(),
        );
    }
    if total.unread > 0 {
        note(
            format!(
                "{} requests succeeded without usage the gateway could read; what they used is not counted.",
                total.unread
            ),
            warn(),
        );
    }
    // The table keeps at least its header and three rows.
    let foot = (notes.len() as u16).min(area.height.saturating_sub(6));
    let [list, foot] =
        Layout::vertical([Constraint::Fill(1), Constraint::Length(foot)]).areas(area);

    let label = |text: &Option<String>| match text.as_deref() {
        None | Some("") => Cell::from("-").style(dim()),
        Some(text) => Cell::from(text.to_owned()),
    };
    let rows = report.rows.iter().map(|row| {
        let mut cells = vec![label(&row.provider), label(&row.model)];
        cells.extend(usage_cells(row, &other));
        Row::new(cells)
    });
    let mut header = vec![
        "Provider", "Model", "Requests", "Failed", "Input", "Cached", "Output",
    ];
    let mut widths = vec![
        Constraint::Length(14),
        Constraint::Fill(1),
        Constraint::Length(8),
        Constraint::Length(6),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(8),
    ];
    for (heading, width, _) in &other {
        header.push(heading);
        widths.push(Constraint::Length(*width));
    }
    header.push("Cost");
    widths.push(Constraint::Length(16));
    table(
        frame,
        list,
        title,
        &header,
        &widths,
        rows,
        model.selected.usage,
    );
    frame.render_widget(Paragraph::new(notes), foot);
}

// ---------------------------------------------------------------------------
// Client keys, activity, audit, status
// ---------------------------------------------------------------------------

fn clients(frame: &mut Frame, area: Rect, model: &Model) {
    let list = match &model.clients {
        Loadable::Loading => return message(frame, area, "Client keys", "Loading…"),
        Loadable::Forbidden(why) => {
            return message(
                frame,
                area,
                "Client keys",
                format!("The key this session uses may not see client keys. ({why})"),
            );
        }
        Loadable::Ready(list) => list,
    };
    if list.is_empty() {
        let open = model.status.as_ref().is_some_and(|s| s.open_access);
        return message(
            frame,
            area,
            "Client keys",
            if open {
                "No client keys yet. Until one exists, programs on this machine can use the gateway without a key, and it cannot be offered to the tailnet. Press a to create one."
            } else {
                "No client keys yet. Press a to create one."
            },
        );
    }
    let rows = list.iter().map(|c| {
        Row::new([
            c.name.clone(),
            c.role.to_string(),
            format!("{}…", c.prefix),
            format::source(c.source).to_owned(),
            format::ago(model.now, c.created_at),
        ])
    });
    table(
        frame,
        area,
        format!("Client keys ({})", list.len()),
        &["Name", "Role", "Key starts", "Kept in", "Created"],
        &[
            Constraint::Fill(1),
            Constraint::Length(10),
            Constraint::Length(14),
            Constraint::Length(9),
            Constraint::Length(10),
        ],
        rows,
        model.selected.client,
    );
}

fn activity(frame: &mut Frame, area: Rect, model: &Model) {
    let title = "Activity since this session connected";
    if model.activity.is_empty() {
        return message(
            frame,
            area,
            title,
            "Nothing yet. Requests appear here as they finish, and so do changes to providers and client keys.",
        );
    }
    let rows = model.activity.iter().map(|event| {
        let time = Cell::from(format::clock(event.ts_ms));
        match &event.kind {
            EventKind::RequestFinished(r) => {
                let (status, style) = match (r.status, r.completed) {
                    (status, false) => (format!("{status} cut short"), bad()),
                    (status, true) if status >= 400 => (status.to_string(), bad()),
                    (status, true) => (status.to_string(), good()),
                };
                Row::new([
                    time,
                    Cell::from(r.provider.clone()),
                    Cell::from(r.client.clone()),
                    Cell::from(format!("{} {}", r.method, r.path)),
                    Cell::from(status).style(style),
                    Cell::from(format::bytes(r.bytes)),
                    Cell::from(format::millis(r.ms)),
                    Cell::from(match r.usage.as_ref().filter(|u| u.has_counts()) {
                        // Speech, audio and images have no tokens to show.
                        Some(u) if !u.has_tokens() => format::usage(u),
                        Some(u) => format!(
                            "{} / {} / {}",
                            format::tokens(u.input_tokens.unwrap_or(0)),
                            format::tokens(u.output_tokens.unwrap_or(0)),
                            format::tokens(
                                u.cache_read_tokens.unwrap_or(0)
                                    + u.cache_write_tokens.unwrap_or(0)
                            ),
                        ),
                        None => String::new(),
                    }),
                ])
            }
            EventKind::ProviderChanged { name, change } => Row::new([
                time,
                Cell::from(name.clone()),
                Cell::from(""),
                Cell::from(format!("provider {}", format::change(*change))).style(warn()),
            ]),
            EventKind::ClientChanged { name, change } => Row::new([
                time,
                Cell::from(""),
                Cell::from(name.clone()),
                Cell::from(format!("client key {}", format::change(*change))).style(warn()),
            ]),
            EventKind::BalanceChanged { provider } => Row::new([
                time,
                Cell::from(provider.clone()),
                Cell::from(""),
                Cell::from("balance read").style(dim()),
            ]),
            EventKind::ApprovalsChanged => Row::new([
                time,
                Cell::from(""),
                Cell::from(""),
                Cell::from("approvals changed").style(warn()),
            ]),
            EventKind::Reset => Row::new([time]),
        }
    });
    table(
        frame,
        area,
        format!("{title} ({}) · UTC", model.activity.len()),
        &[
            "Time",
            "Provider",
            "Client",
            "Request",
            "Status",
            "Size",
            "Took",
            "In / Out / Cached",
        ],
        &[
            Constraint::Length(8),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Fill(1),
            Constraint::Length(13),
            Constraint::Length(9),
            Constraint::Length(8),
            // Dropped first when the window is narrow.
            Constraint::Max(if area.width >= 124 { 24 } else { 0 }),
        ],
        rows,
        model.selected.activity,
    );
}

fn audit_detail(entry: &homebase_api::AuditEntry) -> String {
    match &entry.detail {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Object(map) if map.is_empty() => String::new(),
        other => other.to_string(),
    }
}

fn audit(frame: &mut Frame, area: Rect, model: &Model) {
    if model.audit.is_empty() {
        return message(
            frame,
            area,
            "Audit log",
            "No changes have been recorded yet.",
        );
    }
    let [list, below] = Layout::vertical([Constraint::Fill(1), Constraint::Length(5)]).areas(area);
    let rows = model.audit.iter().map(|entry| {
        Row::new([
            format::date_time(entry.ts),
            entry.actor.clone(),
            entry.action.clone(),
            entry.target.clone(),
            audit_detail(entry),
        ])
    });
    table(
        frame,
        list,
        format!("Audit log (latest {}) · UTC", model.audit.len()),
        &["When", "Who", "What", "On", "Detail"],
        &[
            Constraint::Length(16),
            Constraint::Length(14),
            Constraint::Length(20),
            Constraint::Length(14),
            Constraint::Fill(1),
        ],
        rows,
        model.selected.audit,
    );
    // The selected entry in full: the table cuts long details short.
    if let Some(entry) = model.audit.get(model.selected.audit) {
        let mut sheet = Sheet::new(below);
        sheet.text(
            format!(
                "{} · {} · {} · {}",
                format::ago(model.now, entry.ts),
                entry.actor,
                entry.action,
                entry.target
            ),
            Style::new(),
        );
        sheet.text(audit_detail(entry), dim());
        sheet.draw(frame, below, &format!("Entry {}", entry.id));
    }
}

fn status(frame: &mut Frame, area: Rect, model: &Model) {
    let Some(status) = &model.status else {
        return message(frame, area, "Status", "Loading…");
    };
    let mut sheet = Sheet::new(area);
    sheet.row(
        "Gateway",
        format!(
            "homebase {} · admin API v{}",
            status.version, status.api_version
        ),
    );
    sheet.row("Reached at", &model.endpoint);
    match &model.link {
        Link::Connecting => sheet.styled("Event feed", "connecting", warn()),
        Link::Live => sheet.styled("Event feed", "live", good()),
        Link::Lost(why) => sheet.styled("Event feed", format!("lost: {why}"), bad()),
    }
    sheet.row("Up for", format::span(status.uptime_secs));
    sheet.row("Listening", &status.listen);
    match model.settings.as_ref().and_then(|s| s.public_url.as_ref()) {
        Some(url) => sheet.row("Tailnet URL", url),
        None => sheet.styled(
            "Tailnet URL",
            "not set (`homebase tailnet setup` offers the gateway to your tailnet)",
            dim(),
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
    sheet.row("Client keys", status.clients.to_string());
    if status.open_access {
        sheet.styled(
            "Open access",
            "ON: programs on this machine can use the gateway without a key",
            warn(),
        );
    } else {
        sheet.row("Open access", "off: every request needs a client key");
    }
    if status.persistent {
        sheet.row("Storage", "on disk");
    } else {
        sheet.styled("Storage", "memory only: nothing survives a restart", warn());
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
        sheet.styled(
            "Approvals",
            format!(
                "{} waiting for a passkey: see the Approvals view (7)",
                match approvals.pending {
                    1 => "1 change is".to_owned(),
                    n => format!("{n} changes are"),
                }
            ),
            warn(),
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
            warn(),
        );
    }
    sheet.draw(frame, area, "Status");
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

fn change_state(state: PendingState) -> (&'static str, Style) {
    match state {
        PendingState::Pending => ("waiting", warn()),
        PendingState::Approved => ("approved", good()),
        PendingState::Denied => ("denied", dim()),
        PendingState::Expired => ("expired", dim()),
        PendingState::Failed => ("failed", bad()),
    }
}

fn approvals(frame: &mut Frame, area: Rect, model: &Model) {
    if model.pending.is_empty() {
        let text = match model.status.as_ref().map(|status| &status.approvals) {
            None => "Loading…",
            Some(approvals) if !approvals.enforced => {
                "Approvals are off: no passkey is enrolled, so every change is applied at once. To have sensitive changes wait for one, run `homebase passkey add <name>` on the machine the gateway runs on."
            }
            Some(_) => {
                "Nothing is waiting. A change to where a provider sends requests, a replaced or deleted key, a removed provider, a new admin client key or a passkey change appears here, with the page to approve it on."
            }
        };
        return message(frame, area, "Approvals", text);
    }
    let wanted = model.pending.len() as u16 + 3;
    let [list, detail] = Layout::vertical([
        Constraint::Length(wanted.min(area.height / 2).max(4)),
        Constraint::Fill(1),
    ])
    .areas(area);
    let rows = model.pending.iter().map(|change| {
        let (state, style) = change_state(model.change_state(change));
        Row::new([
            Cell::from(state).style(style),
            Cell::from(change.summary.clone()),
            Cell::from(change.requested_by.clone()),
            Cell::from(format::ago(model.now, change.requested_at)),
        ])
    });
    let waiting = model.waiting();
    table(
        frame,
        list,
        format!("Approvals ({waiting} waiting)"),
        &["State", "Change", "Asked for by", "When"],
        &[
            Constraint::Length(9),
            Constraint::Fill(1),
            Constraint::Length(18),
            Constraint::Length(9),
        ],
        rows,
        model.selected.approval,
    );
    if let Some(change) = model.selected_change() {
        // Under the list at any width, so that the link stays on one line
        // wherever the window allows it.
        let mut sheet = Sheet::new(detail);
        change_detail(&mut sheet, model, change);
        sheet.draw(frame, detail, "The change");
    }
}

fn change_detail(sheet: &mut Sheet, model: &Model, change: &PendingChange) {
    sheet.text(&change.summary, bold());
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
                        warn(),
                    );
                    sheet.text(url, bold());
                }
                None => sheet.text(
                    "Not made yet, and no passkey is enrolled to approve it with. Ask for it again and it is made at once.",
                    warn(),
                ),
            }
        }
        PendingState::Approved => {
            sheet.styled(
                "Outcome",
                format!("approved by {by}{when}, and made"),
                good(),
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
                bad(),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------

/// Clear a centred box and return the space inside its border.
fn popup(frame: &mut Frame, area: Rect, title: &str, width: u16, height: u16) -> Rect {
    let width = width.min(area.width.saturating_sub(4));
    let height = height.min(area.height.saturating_sub(2));
    let rect = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let block = titled(title).padding(Padding::horizontal(1));
    let inner = block.inner(rect);
    frame.render_widget(Clear, rect);
    frame.render_widget(block, rect);
    inner
}

fn draw_modal(frame: &mut Frame, area: Rect, model: &Model, modal: &Modal) {
    match modal {
        Modal::Help => {
            let inner = popup(frame, area, "Keys", 76, keys::HELP.len() as u16 + 2);
            let lines: Vec<Line> = keys::HELP
                .iter()
                .map(|(key, what)| match (key.is_empty(), what.is_empty()) {
                    (false, true) => Line::styled(*key, bold()),
                    _ => Line::from(vec![
                        Span::styled(format!("  {key:<26}"), bold()),
                        Span::raw(*what),
                    ]),
                })
                .collect();
            frame.render_widget(Paragraph::new(lines), inner);
        }
        Modal::PickTemplate { selected } => pick_template(frame, area, model, *selected),
        Modal::Form(form) => draw_form(frame, area, form),
        Modal::KeyEntry { provider, input } => key_entry(frame, area, provider, input),
        Modal::Confirm {
            question, detail, ..
        } => {
            let inner = popup(frame, area, "Please confirm", 64, 9);
            let lines = vec![
                Line::styled(question.clone(), bold()),
                Line::default(),
                Line::raw(detail.clone()),
                Line::default(),
                Line::from(vec![
                    Span::styled("y", bold()),
                    Span::raw(" yes     "),
                    Span::styled("n", bold()),
                    Span::raw(" no"),
                ]),
            ];
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
        }
        Modal::Connect {
            provider,
            config,
            selected,
        } => connect(frame, area, provider, config.as_ref(), *selected),
        Modal::NewClientKey { name, role, key } => new_client_key(frame, area, name, *role, key),
    }
}

fn pick_template(frame: &mut Frame, area: Rect, model: &Model, selected: usize) {
    let count = model.templates.len() as u16 + 1;
    let inner = popup(frame, area, "Add a provider", 72, count + 8);
    let [list, detail] =
        Layout::vertical([Constraint::Length(count + 1), Constraint::Fill(1)]).areas(inner);
    let mut lines: Vec<Line> = model
        .templates
        .iter()
        .map(|t| format!("{:<22}{}", t.display_name, format::surfaces(&t.spec)))
        .chain(["Something else        give its base URLs yourself".to_owned()])
        .enumerate()
        .map(|(i, text)| {
            if i == selected {
                Line::styled(format!("> {text}"), reversed())
            } else {
                Line::raw(format!("  {text}"))
            }
        })
        .collect();
    lines.push(Line::default());
    frame.render_widget(Paragraph::new(lines), list);

    let notes: Vec<Line> = match model.templates.get(selected) {
        Some(template) => {
            let mut notes = vec![Line::styled(
                if template.needs_key {
                    match &template.key_url {
                        Some(url) => format!("Needs an API key, from {url}"),
                        None => "Needs an API key.".to_owned(),
                    }
                } else {
                    "Needs no API key.".to_owned()
                },
                dim(),
            )];
            notes.extend(
                template
                    .notes
                    .iter()
                    .map(|n| Line::styled(n.clone(), dim())),
            );
            notes
        }
        None => vec![Line::styled(
            "Any service with an OpenAI-format or Anthropic-format API, or its own API (speech, images, anything over HTTP).",
            dim(),
        )],
    };
    frame.render_widget(Paragraph::new(notes).wrap(Wrap { trim: true }), detail);
}

/// The end of `text` that fits in `width` columns.
fn tail(text: &str, width: usize) -> String {
    let count = text.chars().count();
    text.chars().skip(count.saturating_sub(width)).collect()
}

const LABEL_WIDTH: u16 = 21;

fn draw_form(frame: &mut Frame, area: Rect, form: &Form) {
    let fields = form.fields.len() as u16;
    let inner = popup(frame, area, &form.title, 78, fields + 7);
    let [rows, below] =
        Layout::vertical([Constraint::Length(fields + 1), Constraint::Fill(1)]).areas(inner);
    let room = usize::from(rows.width.saturating_sub(LABEL_WIDTH + 1));
    let mut lines = Vec::new();
    for (i, field) in form.fields.iter().enumerate() {
        let focused = i == form.focus;
        let label = Span::styled(
            format!("{:<width$}", field.label, width = usize::from(LABEL_WIDTH)),
            if focused { bold() } else { dim() },
        );
        let mut spans = vec![label];
        match &field.kind {
            FieldKind::Text => {
                let shown = tail(&field.value, room);
                if focused {
                    frame.set_cursor_position((
                        rows.x + LABEL_WIDTH + shown.chars().count() as u16,
                        rows.y + i as u16,
                    ));
                }
                spans.push(Span::raw(shown));
            }
            FieldKind::Choice(options) => {
                for option in options {
                    let style = if *option == field.value {
                        reversed()
                    } else {
                        dim()
                    };
                    spans.push(Span::styled(format!(" {option} "), style));
                }
                if focused {
                    spans.push(Span::styled("  (left/right)", dim()));
                }
            }
        }
        lines.push(Line::from(spans));
    }
    frame.render_widget(Paragraph::new(lines), rows);

    let mut notes = Vec::new();
    if let Some(field) = form.fields.get(form.focus) {
        notes.push(Line::styled(field.hint, dim()));
    }
    if let Some(error) = &form.error {
        notes.push(Line::styled(error.clone(), bad()));
    }
    frame.render_widget(Paragraph::new(notes).wrap(Wrap { trim: true }), below);
}

fn key_entry(frame: &mut Frame, area: Rect, provider: &str, input: &SecretText) {
    let inner = popup(frame, area, &format!("API key for {provider}"), 72, 9);
    // The key itself is never drawn: only how much of it there is.
    let dots = input.len().min(usize::from(inner.width.saturating_sub(30)));
    let count = match input.len() {
        0 => String::new(),
        1 => "  1 character".to_owned(),
        n => format!("  {n} characters"),
    };
    let lines = vec![
        Line::from(vec![
            Span::styled("Key  ", bold()),
            Span::raw("•".repeat(dots)),
            Span::styled(count, dim()),
        ]),
        Line::default(),
        Line::styled(
            "Paste or type the key, then press enter. It is never displayed, here or anywhere else: the gateway seals it and will only send it to this provider's current addresses.",
            dim(),
        ),
    ];
    frame.set_cursor_position((inner.x + 5 + dots as u16, inner.y));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn connect(
    frame: &mut Frame,
    area: Rect,
    provider: &str,
    config: Option<&ClientConfig>,
    selected: usize,
) {
    let width = area.width.saturating_sub(6).min(110);
    let height = area.height.saturating_sub(4);
    let Some(config) = config else {
        let inner = popup(frame, area, &format!("Connect to {provider}"), width, 5);
        frame.render_widget(Paragraph::new("Loading…"), inner);
        return;
    };
    let title = format!("Connect to {provider} through {}", config.gateway_url);
    let inner = popup(frame, area, &title, width, height);
    if config.snippets.is_empty() {
        frame.render_widget(
            Paragraph::new("The gateway has no settings to suggest."),
            inner,
        );
        return;
    }
    let notes: Vec<Line> = config
        .notes
        .iter()
        .map(|n| Line::styled(format!("· {n}"), dim()))
        .collect();
    let notes_height = (notes.len() as u16 * 2).min(inner.height / 3);
    let [tabs, body, below] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Fill(1),
        Constraint::Length(notes_height),
    ])
    .areas(inner);
    frame.render_widget(
        Tabs::new(config.snippets.iter().map(|s| s.title.clone()))
            .select(selected)
            .highlight_style(reversed())
            .divider(" "),
        tabs,
    );
    if let Some(snippet) = config.snippets.get(selected) {
        frame.render_widget(
            Paragraph::new(snippet.content.clone()).wrap(Wrap { trim: false }),
            body,
        );
    }
    frame.render_widget(Paragraph::new(notes).wrap(Wrap { trim: true }), below);
}

fn new_client_key(frame: &mut Frame, area: Rect, name: &str, role: Role, key: &SecretText) {
    let inner = popup(frame, area, "New client key", 72, 11);
    let lines = vec![
        Line::raw(format!(
            "Created the client key {name}, with the role {role}."
        )),
        Line::default(),
        Line::styled(format!("  {}", key.expose()), bold()),
        Line::default(),
        Line::styled(
            "Copy it now. This is the only time it is shown: the gateway keeps a fingerprint, not the key. A client sends it as its API key.",
            dim(),
        ),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_values_wrap_at_sensible_places() {
        assert_eq!(wrap_words("one two three", 7), ["one two", "three"]);
        assert_eq!(
            wrap_words("https://a.example/long", 10),
            ["https://a.", "example/lo", "ng"]
        );
        assert_eq!(wrap_words("", 10), [""]);
        // Parts stay whole when they can.
        assert_eq!(
            wrap_parts("ok · HTTP 200 · 256 ms · 11 models · 5s ago", 38),
            ["ok · HTTP 200 · 256 ms · 11 models ·", "5s ago"]
        );
        assert_eq!(wrap_parts("ok · 12 ms", 40), ["ok · 12 ms"]);
        // A part that cannot fit is broken at its words.
        assert_eq!(
            wrap_parts("a · one two three four", 9),
            ["a ·", "one two", "three", "four"]
        );
        for width in 8..60 {
            for line in wrap_parts("2 requests (1 failed) · 22.9 kB · last took 1.6 s", width) {
                assert!(line.chars().count() <= width, "{line:?} at {width}");
            }
        }
        assert_eq!(
            keep_end("/a/long/path/to/homebase.sock", 14),
            "…homebase.sock"
        );
        assert_eq!(keep_end("short", 14), "short");
    }
}
