//! Draws the model. It reads the model and decides nothing.

use homebase_api::{ClientConfig, EventKind, PendingState, Role, UsageRow};
use homebase_app_state::describe::{self, Hint, Tone};
use homebase_app_state::{
    FieldKind, Form, Kind, Link, Loadable, Modal, Model, NoticeKind, SecretText, Tab, format,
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

fn style_of(tone: Tone) -> Style {
    match tone {
        Tone::Plain => Style::new(),
        Tone::Dim => dim(),
        Tone::Good => good(),
        Tone::Warn => warn(),
        Tone::Bad => bad(),
        Tone::Strong => bold(),
    }
}

/// How to act on a line here, as it continues the line's text.
fn how_to(hint: Hint) -> &'static str {
    match hint {
        Hint::ReadBalanceAgain => "; press b to read it again",
        Hint::EnterKey => " (press s to enter one)",
        Hint::EnterKeyAgain => " Press s to enter it again.",
        Hint::EnterStartingBalance => {
            " Press B to enter what its website shows; the gateway then subtracts what it meters."
        }
        Hint::SeeApprovals => ": see the Approvals view (7)",
        Hint::GrantToClient => " Press e on a key in the Client keys view (3) to grant it.",
    }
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
        Tab::Mcp => mcp_servers(frame, body, model),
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
/// short ones, then short ones with less space between them, and in the
/// narrowest window the short titles without their numbers, so that no
/// view drops off the end.
fn tab_bar(model: &Model, width: u16) -> Tabs<'static> {
    let waiting = model.waiting();
    let titles = |short: bool, numbered: bool| -> Vec<String> {
        Tab::ALL
            .iter()
            .enumerate()
            .map(|(i, tab)| {
                let title = if short {
                    tab.short_title()
                } else {
                    tab.title()
                };
                let title = match tab {
                    // Something to do: say so wherever the reader is.
                    Tab::Approvals if waiting > 0 => format!("{title} ({waiting})"),
                    _ => title.to_owned(),
                };
                if numbered {
                    format!("{} {title}", i + 1)
                } else {
                    title
                }
            })
            .collect()
    };
    let layouts = [
        (false, true, " ", " "),
        (true, true, " ", " "),
        (true, true, "", "  "),
        (true, true, "", " "),
    ];
    let last = (true, false, "", " ");
    let (short, numbered, padding, divider) = layouts
        .into_iter()
        .find(|(short, numbered, padding, divider)| {
            let titles = titles(*short, *numbered);
            let used: usize = titles
                .iter()
                .map(|title| title.chars().count() + 2 * padding.len())
                .sum::<usize>()
                + divider.len() * (titles.len() - 1);
            used <= usize::from(width)
        })
        .unwrap_or(last);
    Tabs::new(titles(short, numbered))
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

    /// Facts worded in the shared crate, with this interface's keys added
    /// where a line can be acted on.
    fn lines(&mut self, lines: &describe::Lines) {
        for line in &lines.0 {
            match line {
                describe::Line::Row {
                    label,
                    text,
                    tone,
                    hint,
                } => {
                    let how = hint.map_or("", how_to);
                    self.styled(label, format!("{text}{how}"), style_of(*tone));
                }
                describe::Line::Pair { label, value } => self.pair(label, value),
                describe::Line::Text { text, tone } => self.text(text, style_of(*tone)),
                describe::Line::Gap => self.gap(),
            }
        }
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
    let (text, tone) = describe::check_summary(model, name);
    (text, style_of(tone))
}

fn balance_cell(model: &Model, name: &str) -> (String, Style) {
    let (text, tone) = describe::balance_cell(model, name);
    (text, style_of(tone))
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
        sheet.lines(&describe::provider(model, provider));
        sheet.draw(frame, detail, &provider.name);
    }
}

// ---------------------------------------------------------------------------
// MCP servers
// ---------------------------------------------------------------------------

fn mcp_servers(frame: &mut Frame, area: Rect, model: &Model) {
    if model.mcp_servers.is_empty() {
        let text = describe::no_mcp_servers(model);
        return message(
            frame,
            area,
            "MCP servers",
            if model.status.is_none() {
                text.to_owned()
            } else {
                format!("{text} Press a to add one.")
            },
        );
    }
    let [list, detail] = if area.width >= 120 {
        Layout::horizontal([Constraint::Length(68), Constraint::Fill(1)]).areas(area)
    } else {
        let wanted = model.mcp_servers.len() as u16 + 3;
        Layout::vertical([
            Constraint::Length(wanted.min(area.height / 2)),
            Constraint::Fill(1),
        ])
        .areas(area)
    };
    let rows = model.mcp_servers.iter().map(|s| {
        let key = format::mcp_key_summary(s);
        let key_style = match key.as_str() {
            "re-enter" => warn(),
            "none" => dim(),
            _ => Style::new(),
        };
        let (check, tone) = describe::mcp_check_summary(model, &s.name);
        Row::new([
            Cell::from(s.name.clone()),
            if s.enabled {
                Cell::from("on").style(good())
            } else {
                Cell::from("off").style(dim())
            },
            Cell::from(key).style(key_style),
            Cell::from(check).style(style_of(tone)),
            Cell::from(
                model
                    .mcp_stats
                    .get(&s.name)
                    .map_or_else(|| "-".to_owned(), |s| s.requests.to_string()),
            ),
        ])
    });
    table(
        frame,
        list,
        format!("MCP servers ({})", model.mcp_servers.len()),
        &["Name", "On", "Key", "Check", "Calls"],
        &[
            Constraint::Fill(1),
            Constraint::Length(3),
            Constraint::Length(8),
            Constraint::Length(14),
            Constraint::Length(5),
        ],
        rows,
        model.selected.mcp,
    );
    if let Some(server) = model.selected_mcp_server() {
        let mut sheet = Sheet::new(detail);
        sheet.lines(&describe::mcp_server(model, server));
        sheet.draw(frame, detail, &server.name);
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
    for (text, tone) in describe::usage_notes(report) {
        note(text, style_of(tone));
    }
    // The table's borders and its mark for the selected row take four.
    let room = area.width.saturating_sub(4 + USAGE_FIXED + USAGE_MODEL);
    let other = other_columns(total, &report.rows, room);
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
    // The keys, and beside or below them what the chosen one may do.
    let beside = area.width >= 120;
    let [keys, detail] = if beside {
        Layout::horizontal([Constraint::Length(52), Constraint::Fill(1)]).areas(area)
    } else {
        let wanted = list.len() as u16 + 3;
        Layout::vertical([
            Constraint::Length(wanted.min(area.height / 2)),
            Constraint::Fill(1),
        ])
        .areas(area)
    };
    // Beside the list, the pane says what a key may use and reach, so the
    // list keeps its room for the names.
    let rows = list.iter().map(|c| {
        let state = format::key_state(c, model.now);
        let mut cells = vec![
            Cell::from(c.name.clone()),
            Cell::from(c.role.to_string()),
            Cell::from(state).style(match state {
                "on" => good(),
                "off" => dim(),
                _ => warn(),
            }),
            if c.limits.is_empty() {
                Cell::from("-").style(dim())
            } else {
                Cell::from(c.limits.len().to_string())
            },
        ];
        if !beside {
            cells.push(if c.allow.is_empty() {
                Cell::from("nothing").style(warn())
            } else {
                Cell::from(format::scope(&c.allow))
            });
            cells.push(if c.mcp.is_empty() {
                Cell::from("-").style(dim())
            } else {
                Cell::from(format::grants(&c.mcp))
            });
        }
        Row::new(cells)
    });
    let header = ["Name", "Role", "State", "Limits", "May use", "MCP servers"];
    let widths = [
        Constraint::Fill(2),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Length(6),
        Constraint::Fill(3),
        Constraint::Fill(2),
    ];
    let shown = if beside { 4 } else { header.len() };
    table(
        frame,
        keys,
        format!("Client keys ({})", list.len()),
        &header[..shown],
        &widths[..shown],
        rows,
        model.selected.client,
    );
    if let Some(client) = model.selected_client() {
        let mut sheet = Sheet::new(detail);
        sheet.lines(&describe::client(model, client));
        sheet.draw(frame, detail, &client.name);
    }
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
                let (status, tone) = describe::request_status(r);
                let style = style_of(tone);
                Row::new([
                    time,
                    Cell::from(r.provider.clone()),
                    Cell::from(r.client.clone()),
                    Cell::from(format::request(r)),
                    Cell::from(status).style(style),
                    Cell::from(format::bytes(r.bytes)),
                    Cell::from(format::millis(r.ms)),
                    Cell::from(describe::request_usage(r)),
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
            EventKind::McpServerChanged { name, change } => Row::new([
                time,
                Cell::from(name.clone()),
                Cell::from(""),
                Cell::from(format!("MCP server {}", format::change(*change))).style(warn()),
            ]),
            EventKind::Reset | EventKind::Unknown => Row::new([time]),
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
            describe::audit_detail(entry),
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
        sheet.text(describe::audit_detail(entry), dim());
        sheet.draw(frame, below, &format!("Entry {}", entry.id));
    }
}

fn status(frame: &mut Frame, area: Rect, model: &Model) {
    let Some(lines) = describe::status(model) else {
        return message(frame, area, "Status", "Loading…");
    };
    let mut sheet = Sheet::new(area);
    sheet.lines(&lines);
    sheet.draw(frame, area, "Status");
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

fn change_state(state: PendingState) -> (&'static str, Style) {
    let (word, tone) = describe::change_state(state);
    (word, style_of(tone))
}

fn approvals(frame: &mut Frame, area: Rect, model: &Model) {
    if model.pending.is_empty() {
        let text = describe::no_changes(model);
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
        sheet.lines(&describe::change(model, change));
        sheet.draw(frame, detail, "The change");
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
            let help = keys::help(model.tab);
            // The last line stands apart where the window has a row to spare.
            let roomy = usize::from(area.height) >= help.len() + 6;
            let height = help.len() as u16 + if roomy { 4 } else { 3 };
            let inner = popup(frame, area, "Keys", 76, height);
            let mut lines: Vec<Line> = help
                .iter()
                .map(|(key, what)| match (key.is_empty(), what.is_empty()) {
                    (false, true) => Line::styled(*key, bold()),
                    _ => Line::from(vec![
                        Span::styled(format!("  {key:<26}"), bold()),
                        Span::raw(*what),
                    ]),
                })
                .collect();
            if roomy {
                lines.push(Line::default());
            }
            lines.push(Line::styled(keys::HELP_FOOT, dim()));
            frame.render_widget(Paragraph::new(lines), inner);
        }
        Modal::PickTemplate { selected } => pick_template(frame, area, model, *selected),
        Modal::Form(form) => draw_form(frame, area, form),
        Modal::KeyEntry {
            kind,
            provider,
            input,
        } => key_entry(frame, area, *kind, provider, input),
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
            ..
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

fn key_entry(frame: &mut Frame, area: Rect, kind: Kind, provider: &str, input: &SecretText) {
    let (title, sent_to) = match kind {
        Kind::Provider => (
            format!("API key for {provider}"),
            "this provider's current addresses",
        ),
        Kind::McpServer => (
            format!("Key for the MCP server {provider}"),
            "this server's current address",
        ),
    };
    let inner = popup(frame, area, &title, 72, 9);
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
            format!(
                "Paste or type the key, then press enter. It is never displayed, here or anywhere else: the gateway seals it and will only send it to {sent_to}."
            ),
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
