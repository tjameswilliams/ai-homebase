//! Draws the model in a window. It reads the model and decides nothing:
//! what the reader asks for comes back as [`Intent`]s for the caller to
//! carry out.

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder, TableRow};
use homebase_api::{EventKind, PendingState, UsageRow};
use homebase_app_state::describe::{self, Hint, Line, Lines, Tone};
use homebase_app_state::{Action, Link, Loadable, Model, NoticeKind, Period, Tab, format};

/// Something the reader asked for by clicking.
#[derive(Debug, Clone, PartialEq)]
pub enum Intent {
    /// Something for the shared logic to act on.
    Act(Action),
    /// Open this address in the reader's browser.
    Open(String),
    /// Put this text on the clipboard.
    Copy(String),
}

/// What the footer says while there is nothing else to say.
pub const READ_ONLY: &str = "This window only reads. Changes are made with the homebase command.";

/// The width of the label column of a sheet of facts.
const LABEL_WIDTH: f32 = 112.0;

type Asked = Vec<Intent>;

/// Draw everything, and return what was clicked.
pub fn draw(ui: &mut Ui, model: &Model) -> Vec<Intent> {
    let mut asked = Vec::new();
    egui::Panel::top("header").show(ui, |ui| header(ui, model, &mut asked));
    egui::Panel::bottom("footer").show(ui, |ui| footer(ui, model));
    egui::CentralPanel::default().show(ui, |ui| {
        if let (None, Link::Lost(why)) = (&model.status, &model.link) {
            return message(
                ui,
                format!(
                    "The gateway at {} cannot be reached: {why}. It is tried again every few seconds.",
                    model.endpoint
                ),
            );
        }
        match model.tab {
            Tab::Providers => providers(ui, model, &mut asked),
            Tab::Usage => usage(ui, model, &mut asked),
            Tab::Clients => clients(ui, model, &mut asked),
            Tab::Activity => activity(ui, model, &mut asked),
            Tab::Audit => audit(ui, model, &mut asked),
            Tab::Status => status(ui, model),
            Tab::Approvals => approvals(ui, model, &mut asked),
        }
    });
    asked
}

// ---------------------------------------------------------------------------
// Pieces
// ---------------------------------------------------------------------------

/// Text in the colour its tone calls for, in a light or a dark window.
fn toned(ui: &Ui, words: impl Into<String>, tone: Tone) -> RichText {
    let visuals = ui.visuals();
    let rich = RichText::new(words);
    match tone {
        Tone::Plain => rich,
        Tone::Dim => rich.weak(),
        Tone::Good if visuals.dark_mode => rich.color(Color32::from_rgb(110, 200, 125)),
        Tone::Good => rich.color(Color32::from_rgb(27, 127, 59)),
        Tone::Warn => rich.color(visuals.warn_fg_color),
        Tone::Bad => rich.color(visuals.error_fg_color),
        Tone::Strong => rich.strong(),
    }
}

/// How to act on a line, as it continues the line's text. This window
/// changes nothing, so it names the command that does.
fn how_to(hint: Hint) -> &'static str {
    match hint {
        Hint::ReadBalanceAgain => "; `homebase balance refresh` reads it again",
        Hint::EnterKey => "; enter one with `homebase provider set-key`",
        Hint::EnterKeyAgain => " Enter it again with `homebase provider set-key`.",
        Hint::EnterStartingBalance => {
            " Enter what its website shows with `homebase balance set`; the gateway then subtracts what it meters."
        }
        Hint::SeeApprovals => ": see Approvals",
    }
}

fn message(ui: &mut Ui, words: impl Into<String>) {
    ui.add_space(12.0);
    ui.add(egui::Label::new(RichText::new(words).weak()).wrap());
}

fn wrapped(ui: &mut Ui, words: impl Into<String>, tone: Tone) {
    let rich = toned(ui, words, tone);
    ui.add(egui::Label::new(rich).wrap());
}

/// A value beside its label; a long value wraps beside the label column.
fn fact(ui: &mut Ui, label: &str, words: impl Into<String>, tone: Tone) {
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(LABEL_WIDTH, 0.0),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_width(LABEL_WIDTH);
                ui.label(RichText::new(label).weak());
            },
        );
        wrapped(ui, words, tone);
    });
}

/// Facts worded in the shared crate, drawn under each other.
fn sheet(ui: &mut Ui, lines: &Lines) {
    for line in &lines.0 {
        match line {
            Line::Row {
                label,
                text,
                tone,
                hint,
            } => {
                let how = hint.map_or("", how_to);
                fact(ui, label, format!("{text}{how}"), *tone);
            }
            // A label too long for the label column goes above its value.
            Line::Pair { label, value } if label.chars().count() > 16 => {
                ui.label(RichText::new(label).weak());
                fact(ui, "", value, Tone::Plain);
            }
            Line::Pair { label, value } => fact(ui, label, value, Tone::Plain),
            Line::Text { text, tone } => wrapped(ui, text, *tone),
            Line::Gap => ui.add_space(8.0),
        }
    }
}

/// One cell of a table row: a single line, cut short where it does not fit.
fn cell(row: &mut TableRow<'_, '_>, words: impl Into<String>, tone: Tone) {
    row.col(|ui| {
        let rich = toned(ui, words, tone);
        ui.add(egui::Label::new(rich).selectable(false).truncate());
    });
}

/// A count, or a dim dash where there is none.
fn count(row: &mut TableRow<'_, '_>, n: u64) {
    if n == 0 {
        cell(row, "-", Tone::Dim);
    } else {
        cell(row, format::tokens(n), Tone::Plain);
    }
}

fn fixed(width: f32) -> Column {
    Column::initial(width).at_least(40.0).clip(true)
}

fn flexible() -> Column {
    Column::remainder().at_least(80.0).clip(true)
}

/// A table whose rows can be clicked. Returns the row that was.
fn table(
    ui: &mut Ui,
    id: &str,
    columns: &[(&str, Column)],
    rows: usize,
    selected: usize,
    mut fill: impl FnMut(usize, &mut TableRow<'_, '_>),
) -> Option<usize> {
    let height = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
    let mut clicked = None;
    let mut builder = TableBuilder::new(ui)
        .id_salt(id)
        .striped(true)
        .resizable(true)
        .cell_layout(Layout::left_to_right(Align::Center))
        .sense(Sense::click());
    for (_, column) in columns {
        builder = builder.column(*column);
    }
    builder
        .header(height, |mut header| {
            for (title, _) in columns {
                header.col(|ui| {
                    ui.add(egui::Label::new(RichText::new(*title).strong()).selectable(false));
                });
            }
        })
        .body(|body| {
            body.rows(height, rows, |mut row| {
                let index = row.index();
                row.set_selected(index == selected);
                fill(index, &mut row);
                if row.response().clicked() {
                    clicked = Some(index);
                }
            });
        });
    clicked
}

fn select(asked: &mut Asked, clicked: Option<usize>) {
    if let Some(row) = clicked {
        asked.push(Intent::Act(Action::Select(row)));
    }
}

// ---------------------------------------------------------------------------
// Header and footer
// ---------------------------------------------------------------------------

fn header(ui: &mut Ui, model: &Model, asked: &mut Asked) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("homebase").strong());
        ui.label(RichText::new(&model.endpoint).weak());
        if let Some(status) = &model.status {
            ui.label(RichText::new(format!("gateway {}", status.version)).weak());
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.button("Refresh").clicked() {
                asked.push(Intent::Act(Action::Refresh));
            }
            let (words, tone) = match &model.link {
                Link::Connecting => ("connecting".to_owned(), Tone::Warn),
                Link::Live => ("live".to_owned(), Tone::Good),
                Link::Lost(_) => ("disconnected".to_owned(), Tone::Bad),
            };
            ui.label(toned(ui, words, tone));
            if model.busy > 0 {
                ui.label(RichText::new("working").weak());
            }
        });
    });
    ui.horizontal_wrapped(|ui| {
        for tab in Tab::ALL {
            let title = match (tab, model.waiting()) {
                (Tab::Approvals, waiting) if waiting > 0 => format!("Approvals ({waiting})"),
                _ => tab.title().to_owned(),
            };
            if ui.selectable_label(model.tab == tab, title).clicked() && model.tab != tab {
                asked.push(Intent::Act(Action::GoTab(tab)));
            }
        }
    });
    ui.add_space(2.0);
}

fn footer(ui: &mut Ui, model: &Model) {
    ui.add_space(2.0);
    match &model.notice {
        Some(notice) => {
            let tone = match notice.kind {
                NoticeKind::Info => Tone::Plain,
                NoticeKind::Error => Tone::Bad,
            };
            wrapped(ui, &notice.text, tone);
        }
        None => wrapped(ui, READ_ONLY, Tone::Dim),
    }
    ui.add_space(2.0);
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

fn providers(ui: &mut Ui, model: &Model, asked: &mut Asked) {
    if model.providers.is_empty() {
        return message(
            ui,
            if model.status.is_none() {
                "Loading…"
            } else {
                "No providers yet. Add one with `homebase provider add`."
            },
        );
    }
    egui::Panel::left("provider-list")
        .resizable(true)
        .default_size(470.0)
        .show(ui, |ui| {
            let clicked = table(
                ui,
                "providers",
                &[
                    ("Name", flexible()),
                    ("On", fixed(34.0)),
                    ("Key", fixed(70.0)),
                    ("Balance", fixed(110.0)),
                    ("Check", fixed(80.0)),
                    ("Requests", fixed(64.0)),
                ],
                model.providers.len(),
                model.selected.provider,
                |index, row| {
                    let p = &model.providers[index];
                    cell(row, &p.name, Tone::Plain);
                    if p.enabled {
                        cell(row, "on", Tone::Good);
                    } else {
                        cell(row, "off", Tone::Dim);
                    }
                    let key = format::key_summary(p);
                    let key_tone = match key.as_str() {
                        "re-enter" => Tone::Warn,
                        "none" => Tone::Dim,
                        _ => Tone::Plain,
                    };
                    cell(row, key, key_tone);
                    let (balance, tone) = describe::balance_cell(model, &p.name);
                    cell(row, balance, tone);
                    let (check, tone) = describe::check_summary(model, &p.name);
                    cell(row, check, tone);
                    let requests = model
                        .stats
                        .get(&p.name)
                        .map_or_else(|| "-".to_owned(), |s| s.requests.to_string());
                    cell(row, requests, Tone::Plain);
                },
            );
            select(asked, clicked);
        });
    egui::CentralPanel::default().show(ui, |ui| {
        let Some(provider) = model.selected_provider() else {
            return;
        };
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading(&provider.name);
            ui.add_space(4.0);
            sheet(ui, &describe::provider(model, provider));
            ui.add_space(8.0);
            // Reading the list changes nothing at the provider or here.
            if ui.button("List its models").clicked() {
                asked.push(Intent::Act(Action::Models));
            }
        });
    });
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------

fn usage(ui: &mut Ui, model: &Model, asked: &mut Asked) {
    ui.horizontal_wrapped(|ui| {
        ui.label("Usage in");
        for period in [Period::Today, Period::Day, Period::Week, Period::Month] {
            if ui
                .selectable_label(model.period == period, period.title())
                .clicked()
            {
                asked.push(Intent::Act(Action::ShowPeriod(period)));
            }
        }
    });
    let Some(report) = model.usage_report() else {
        return message(ui, "Loading…");
    };
    if report.total.requests == 0 {
        return message(ui, "Nothing went through the gateway in this period.");
    }
    ui.add_space(4.0);
    for (words, tone) in describe::usage_notes(report) {
        wrapped(ui, words, tone);
    }
    ui.add_space(6.0);

    // Characters, audio and images each get a column only when the period
    // has some.
    type Other = (&'static str, f32, fn(&UsageRow) -> (u64, String));
    let all: [Other; 3] = [
        ("Chars", 70.0, |row| {
            (row.characters, format::tokens(row.characters))
        }),
        ("Audio", 80.0, |row| {
            (row.audio_ms, format::audio(row.audio_ms))
        }),
        ("Images", 60.0, |row| (row.images, row.images.to_string())),
    ];
    let other: Vec<Other> = all
        .into_iter()
        .filter(|(_, _, of)| of(&report.total).0 > 0)
        .collect();
    let mut columns = vec![
        ("Provider", fixed(120.0)),
        ("Model", flexible()),
        ("Requests", fixed(70.0)),
        ("Failed", fixed(56.0)),
        ("Input", fixed(70.0)),
        ("Cached", fixed(70.0)),
        ("Output", fixed(70.0)),
    ];
    columns.extend(
        other
            .iter()
            .map(|(title, width, _)| (*title, fixed(*width))),
    );
    columns.push(("Cost", fixed(150.0)));

    let label = |row: &mut TableRow<'_, '_>, words: &Option<String>| match words.as_deref() {
        None | Some("") => cell(row, "-", Tone::Dim),
        Some(words) => cell(row, words, Tone::Plain),
    };
    let clicked = table(
        ui,
        "usage",
        &columns,
        report.rows.len(),
        model.selected.usage,
        |index, row| {
            let line = &report.rows[index];
            label(row, &line.provider);
            label(row, &line.model);
            cell(row, line.requests.to_string(), Tone::Plain);
            if line.failed > 0 {
                cell(row, line.failed.to_string(), Tone::Bad);
            } else {
                cell(row, "-", Tone::Dim);
            }
            count(row, line.input_tokens);
            count(row, line.cache_read_tokens + line.cache_write_tokens);
            count(row, line.output_tokens);
            for (_, _, of) in &other {
                match of(line) {
                    (0, _) => cell(row, "-", Tone::Dim),
                    (_, words) => cell(row, words, Tone::Plain),
                }
            }
            if line.cost.is_empty() {
                cell(row, "-", Tone::Dim);
            } else {
                cell(row, format::monies(&line.cost), Tone::Plain);
            }
        },
    );
    select(asked, clicked);
}

// ---------------------------------------------------------------------------
// Client keys, activity, audit, status
// ---------------------------------------------------------------------------

fn clients(ui: &mut Ui, model: &Model, asked: &mut Asked) {
    let list = match &model.clients {
        Loadable::Loading => return message(ui, "Loading…"),
        Loadable::Forbidden(why) => {
            return message(
                ui,
                format!("The key this session uses may not see client keys. ({why})"),
            );
        }
        Loadable::Ready(list) => list,
    };
    if list.is_empty() {
        let open = model.status.as_ref().is_some_and(|s| s.open_access);
        return message(
            ui,
            if open {
                "No client keys yet. Until one exists, programs on this machine can use the gateway without a key, and it cannot be offered to the tailnet. Create one with `homebase client add <name>`."
            } else {
                "No client keys yet. Create one with `homebase client add <name>`."
            },
        );
    }
    let clicked = table(
        ui,
        "clients",
        &[
            ("Name", flexible()),
            ("Role", fixed(90.0)),
            ("Key starts", fixed(120.0)),
            ("Kept in", fixed(90.0)),
            ("Created", fixed(100.0)),
        ],
        list.len(),
        model.selected.client,
        |index, row| {
            let c = &list[index];
            cell(row, &c.name, Tone::Plain);
            cell(row, c.role.to_string(), Tone::Plain);
            cell(row, format!("{}…", c.prefix), Tone::Plain);
            cell(row, format::source(c.source), Tone::Plain);
            cell(row, format::ago(model.now, c.created_at), Tone::Plain);
        },
    );
    select(asked, clicked);
}

fn activity(ui: &mut Ui, model: &Model, asked: &mut Asked) {
    if model.activity.is_empty() {
        return message(
            ui,
            "Nothing yet. Requests appear here as they finish, and so do changes to providers and client keys.",
        );
    }
    wrapped(
        ui,
        format!(
            "Activity since this window connected ({}) · times are UTC",
            model.activity.len()
        ),
        Tone::Dim,
    );
    ui.add_space(4.0);
    let clicked = table(
        ui,
        "activity",
        &[
            ("Time", fixed(70.0)),
            ("Provider", fixed(110.0)),
            ("Client", fixed(110.0)),
            ("Request", flexible()),
            ("Status", fixed(100.0)),
            ("Size", fixed(76.0)),
            ("Took", fixed(70.0)),
            ("In / Out / Cached", fixed(170.0)),
        ],
        model.activity.len(),
        model.selected.activity,
        |index, row| {
            let event = &model.activity[index];
            cell(row, format::clock(event.ts_ms), Tone::Plain);
            let other = |row: &mut TableRow<'_, '_>,
                         provider: &str,
                         client: &str,
                         what: String,
                         tone: Tone| {
                cell(row, provider, Tone::Plain);
                cell(row, client, Tone::Plain);
                cell(row, what, tone);
                for _ in 0..4 {
                    cell(row, "", Tone::Plain);
                }
            };
            match &event.kind {
                EventKind::RequestFinished(r) => {
                    cell(row, &r.provider, Tone::Plain);
                    cell(row, &r.client, Tone::Plain);
                    cell(row, format!("{} {}", r.method, r.path), Tone::Plain);
                    let (status, tone) = describe::request_status(r);
                    cell(row, status, tone);
                    cell(row, format::bytes(r.bytes), Tone::Plain);
                    cell(row, format::millis(r.ms), Tone::Plain);
                    cell(row, describe::request_usage(r), Tone::Plain);
                }
                EventKind::ProviderChanged { name, change } => other(
                    row,
                    name,
                    "",
                    format!("provider {}", format::change(*change)),
                    Tone::Warn,
                ),
                EventKind::ClientChanged { name, change } => other(
                    row,
                    "",
                    name,
                    format!("client key {}", format::change(*change)),
                    Tone::Warn,
                ),
                EventKind::BalanceChanged { provider } => {
                    other(row, provider, "", "balance read".into(), Tone::Dim);
                }
                EventKind::ApprovalsChanged => {
                    other(row, "", "", "approvals changed".into(), Tone::Warn);
                }
                EventKind::Reset => other(row, "", "", String::new(), Tone::Plain),
            }
        },
    );
    select(asked, clicked);
}

fn audit(ui: &mut Ui, model: &Model, asked: &mut Asked) {
    if model.audit.is_empty() {
        return message(ui, "No changes have been recorded yet.");
    }
    // The selected entry in full: the table cuts long details short.
    if let Some(entry) = model.audit.get(model.selected.audit) {
        egui::Panel::bottom("audit-entry")
            .resizable(true)
            .default_size(96.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_space(4.0);
                    wrapped(
                        ui,
                        format!(
                            "Entry {} · {} · {} · {} · {}",
                            entry.id,
                            format::ago(model.now, entry.ts),
                            entry.actor,
                            entry.action,
                            entry.target
                        ),
                        Tone::Plain,
                    );
                    wrapped(ui, describe::audit_detail(entry), Tone::Dim);
                });
            });
    }
    egui::CentralPanel::default().show(ui, |ui| {
        let clicked = table(
            ui,
            "audit",
            &[
                ("When (UTC)", fixed(130.0)),
                ("Who", fixed(150.0)),
                ("What", fixed(150.0)),
                ("On", fixed(130.0)),
                ("Detail", flexible()),
            ],
            model.audit.len(),
            model.selected.audit,
            |index, row| {
                let entry = &model.audit[index];
                cell(row, format::date_time(entry.ts), Tone::Plain);
                cell(row, &entry.actor, Tone::Plain);
                cell(row, &entry.action, Tone::Plain);
                cell(row, &entry.target, Tone::Plain);
                cell(row, describe::audit_detail(entry), Tone::Dim);
            },
        );
        select(asked, clicked);
    });
}

fn status(ui: &mut Ui, model: &Model) {
    let Some(lines) = describe::status(model) else {
        return message(ui, "Loading…");
    };
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(4.0);
        sheet(ui, &lines);
    });
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

fn approvals(ui: &mut Ui, model: &Model, asked: &mut Asked) {
    if model.pending.is_empty() {
        return message(ui, describe::no_changes(model));
    }
    if let Some(change) = model.selected_change() {
        egui::Panel::bottom("change")
            .resizable(true)
            .default_size(260.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.add_space(4.0);
                    sheet(ui, &describe::change(model, change));
                    // Approving takes a passkey, which a browser asks for.
                    // This window only takes the reader there.
                    let waiting = model.change_state(change) == PendingState::Pending;
                    if let Some(url) = change.approve_url.as_ref().filter(|url| {
                        waiting && (url.starts_with("https://") || url.starts_with("http://"))
                    }) {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Open the approval page").clicked() {
                                asked.push(Intent::Open(url.clone()));
                            }
                            if ui.button("Copy the link").clicked() {
                                asked.push(Intent::Copy(url.clone()));
                            }
                        });
                    }
                    ui.add_space(4.0);
                });
            });
    }
    egui::CentralPanel::default().show(ui, |ui| {
        let clicked = table(
            ui,
            "approvals",
            &[
                ("State", fixed(80.0)),
                ("Change", flexible()),
                ("Asked for by", fixed(170.0)),
                ("When", fixed(90.0)),
            ],
            model.pending.len(),
            model.selected.approval,
            |index, row| {
                let change = &model.pending[index];
                let (state, tone) = describe::change_state(model.change_state(change));
                cell(row, state, tone);
                cell(row, &change.summary, Tone::Plain);
                cell(row, &change.requested_by, Tone::Plain);
                cell(
                    row,
                    format::ago(model.now, change.requested_at),
                    Tone::Plain,
                );
            },
        );
        select(asked, clicked);
    });
}
