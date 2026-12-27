//! The dialogs of the shared logic, drawn in front of the window. A text
//! box holds a whole field, so each edit goes back as the field's new text;
//! a list is clicked. What a dialog does when it is confirmed is decided in
//! `homebase-app-state`, as for the terminal interface.

use eframe::egui::{self, Align, Key, Layout, RichText, Ui};
use homebase_app_state::describe::Tone;
use homebase_app_state::{
    Action, Confirmed, FieldKind, Form, FormPurpose, Kind, Modal, Model, SecretText, format,
};

use crate::view::{Asked, Intent, toned, wrapped};

/// Where the last dialog drawn is remembered, to tell a dialog that has
/// just opened from one that was already there.
fn marker() -> egui::Id {
    egui::Id::unique("homebase-dialog-shown")
}

/// The text box a key is typed into.
fn key_box() -> egui::Id {
    egui::Id::unique("homebase-dialog-key")
}

/// No dialog is open.
pub(crate) fn closed(ctx: &egui::Context) {
    ctx.data_mut(|data| {
        data.remove::<egui::Id>(marker());
        // Whatever the text box remembers of a key goes with the dialog.
        data.remove::<egui::text_edit::TextEditState>(key_box());
    });
}

/// A copy of a secret for a text box to edit, overwritten when it goes.
struct Wiped(String);

impl Drop for Wiped {
    fn drop(&mut self) {
        // SAFETY: zero bytes are valid UTF-8.
        unsafe { self.0.as_bytes_mut().fill(0) };
    }
}

fn ask(asked: &mut Asked, action: Action) {
    asked.push(Intent::Act(action));
}

/// What tells one dialog from the next, so that each starts afresh.
fn identity(modal: &Modal) -> egui::Id {
    egui::Id::unique(match modal {
        Modal::Help => ("help", ""),
        Modal::PickTemplate { .. } => ("pick", ""),
        Modal::Form(form) => ("form", form.title.as_str()),
        Modal::KeyEntry {
            kind: Kind::Provider,
            provider,
            ..
        } => ("key", provider.as_str()),
        Modal::KeyEntry {
            kind: Kind::McpServer,
            provider,
            ..
        } => ("mcp-key", provider.as_str()),
        Modal::Confirm { question, .. } => ("confirm", question.as_str()),
        Modal::Connect {
            kind: Kind::Provider,
            provider,
            ..
        } => ("connect", provider.as_str()),
        Modal::Connect {
            kind: Kind::McpServer,
            provider,
            ..
        } => ("mcp-connect", provider.as_str()),
        Modal::NewClientKey { name, .. } => ("new-key", name.as_str()),
    })
}

pub(crate) fn draw(ctx: &egui::Context, model: &Model, modal: &Modal, asked: &mut Asked) {
    let id = identity(modal);
    let fresh = ctx.data_mut(|data| {
        let fresh = data.get_temp::<egui::Id>(marker()) != Some(id);
        data.insert_temp(marker(), id);
        fresh
    });
    let room = ctx.content_rect().size();
    let width: f32 = match modal {
        Modal::Connect { .. } => 700.0,
        Modal::Confirm { .. } | Modal::Help => 440.0,
        _ => 560.0,
    };
    egui::Modal::new(id).show(ctx, |ui| {
        ui.set_width(width.min(room.x - 64.0).max(240.0));
        // Whatever does not fit a small window is scrolled inside the dialog.
        let tall = (room.y - 190.0).max(120.0);
        match modal {
            Modal::Help => {
                ui.heading("homebase");
                wrapped(ui, "Everything this window does has a button.", Tone::Plain);
                buttons(ui, asked, &[("Close", Action::Cancel)]);
            }
            Modal::PickTemplate { .. } => pick_template(ui, model, tall, asked),
            Modal::Form(form) => draw_form(ui, form, tall, fresh, asked),
            Modal::KeyEntry {
                kind,
                provider,
                input,
            } => key_entry(ui, *kind, provider, input, fresh, asked),
            Modal::Confirm {
                question,
                detail,
                action,
            } => {
                ui.heading(question);
                ui.add_space(4.0);
                wrapped(ui, detail, Tone::Plain);
                let yes = match action {
                    Confirmed::RemoveProvider(_)
                    | Confirmed::RemoveClient(_)
                    | Confirmed::RemoveMcpServer(_) => "Remove",
                    Confirmed::ClearKey(_) | Confirmed::ClearMcpKey(_) => "Delete the key",
                    Confirmed::WithdrawPending(_) => "Take it back",
                };
                buttons(
                    ui,
                    asked,
                    &[(yes, Action::Confirm), ("Cancel", Action::Cancel)],
                );
            }
            Modal::Connect {
                provider,
                config,
                selected,
                ..
            } => {
                ui.heading(format!("Connect to {provider}"));
                let Some(config) = config else {
                    wrapped(ui, "Loading…", Tone::Dim);
                    return buttons(ui, asked, &[("Close", Action::Cancel)]);
                };
                wrapped(ui, format!("through {}", config.gateway_url), Tone::Dim);
                let Some(snippet) = config.snippets.get(*selected) else {
                    wrapped(ui, "The gateway has no settings to suggest.", Tone::Plain);
                    return buttons(ui, asked, &[("Close", Action::Cancel)]);
                };
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for (index, other) in config.snippets.iter().enumerate() {
                        if ui
                            .selectable_label(index == *selected, &other.title)
                            .clicked()
                        {
                            ask(asked, Action::Select(index));
                        }
                    }
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .max_height((tall - 110.0).max(80.0))
                    .show(ui, |ui| {
                        // Text that can be selected and not changed.
                        let mut content = snippet.content.as_str();
                        ui.add(
                            egui::TextEdit::multiline(&mut content)
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        )
                        .accessible_name("Settings");
                    });
                for note in &config.notes {
                    wrapped(ui, format!("· {note}"), Tone::Dim);
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Copy these settings").clicked() {
                        asked.push(Intent::Copy(snippet.content.clone()));
                    }
                    if ui.button("Close").clicked() {
                        ask(asked, Action::Cancel);
                    }
                });
            }
            Modal::NewClientKey { name, role, key } => {
                ui.heading("New client key");
                ui.add_space(4.0);
                wrapped(
                    ui,
                    format!("Created the client key {name}, with the role {role}."),
                    Tone::Plain,
                );
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(key.expose()).monospace().strong()).wrap());
                ui.add_space(6.0);
                wrapped(
                    ui,
                    "Copy it now. This is the only time it is shown: the gateway keeps a fingerprint, not the key. A client sends it as its API key.",
                    Tone::Dim,
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Copy the key").clicked() {
                        asked.push(Intent::Copy(key.expose().to_owned()));
                    }
                    if ui.button("Done").clicked() {
                        ask(asked, Action::Confirm);
                    }
                });
            }
        }
    });
    // Escape leaves any dialog. A click beside one does not: a slip of the
    // hand would throw away what was typed.
    if ctx.input(|input| input.key_pressed(Key::Escape)) {
        ask(asked, Action::Cancel);
    }
}

/// The row of buttons that ends a dialog.
fn buttons(ui: &mut Ui, asked: &mut Asked, all: &[(&str, Action)]) {
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        for (words, action) in all {
            if ui.button(*words).clicked() {
                ask(asked, action.clone());
            }
        }
    });
}

fn pick_template(ui: &mut Ui, model: &Model, tall: f32, asked: &mut Asked) {
    const NAME_WIDTH: f32 = 170.0;
    ui.heading("Add a provider");
    wrapped(
        ui,
        "Start from a provider the gateway knows, or give the addresses yourself.",
        Tone::Dim,
    );
    ui.add_space(6.0);
    let mut row = |ui: &mut Ui, index: usize, name: &str, about: String, more: String| {
        ui.horizontal_top(|ui| {
            let button = ui.add_sized(
                [NAME_WIDTH, ui.spacing().interact_size.y],
                egui::Button::new(name),
            );
            let button = if more.is_empty() {
                button
            } else {
                button.on_hover_text(more)
            };
            // Choosing is going to the row and saying yes.
            if button.clicked() {
                ask(asked, Action::Select(index));
                ask(asked, Action::Confirm);
            }
            wrapped(ui, about, Tone::Dim);
        });
    };
    egui::ScrollArea::vertical().max_height(tall).show(ui, |ui| {
        for (index, template) in model.templates.iter().enumerate() {
            let key = if template.needs_key {
                match &template.key_url {
                    Some(url) => format!("needs an API key, from {url}"),
                    None => "needs an API key".to_owned(),
                }
            } else {
                "needs no API key".to_owned()
            };
            row(
                ui,
                index,
                &template.display_name,
                format!("{} · {key}", format::surfaces(&template.spec)),
                template.notes.join("\n"),
            );
        }
        row(
            ui,
            model.templates.len(),
            "Something else",
            "give its base URLs yourself: any service with an OpenAI-format or Anthropic-format API, or its own API (speech, images, anything over HTTP)".to_owned(),
            String::new(),
        );
    });
    buttons(ui, asked, &[("Cancel", Action::Cancel)]);
}

/// Whether enter was pressed in a text box that has just been left.
pub(crate) fn entered(ui: &Ui, text_box: &egui::Response) -> bool {
    text_box.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter))
}

fn draw_form(ui: &mut Ui, form: &Form, tall: f32, fresh: bool, asked: &mut Asked) {
    const LABEL_WIDTH: f32 = 150.0;
    ui.heading(&form.title);
    ui.add_space(6.0);
    let first_text = form
        .fields
        .iter()
        .position(|field| field.kind == FieldKind::Text);
    egui::ScrollArea::vertical()
        .max_height(tall)
        .show(ui, |ui| {
            for (index, field) in form.fields.iter().enumerate() {
                ui.horizontal_top(|ui| {
                    let label = ui
                        .allocate_ui_with_layout(
                            egui::vec2(LABEL_WIDTH, 0.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_width(LABEL_WIDTH);
                                ui.label(field.label)
                            },
                        )
                        .inner;
                    ui.vertical(|ui| {
                        match &field.kind {
                            FieldKind::Text => {
                                let mut text = field.value.clone();
                                let text_box = ui
                                    .add(
                                        egui::TextEdit::singleline(&mut text)
                                            .id_salt(("field", index))
                                            .desired_width(f32::INFINITY),
                                    )
                                    .labelled_by(label.id);
                                if text_box.changed() {
                                    ask(asked, Action::Fill { field: index, text });
                                }
                                if fresh && first_text == Some(index) {
                                    text_box.request_focus();
                                }
                                if entered(ui, &text_box) {
                                    ask(asked, Action::Confirm);
                                }
                            }
                            FieldKind::Choice(options) => {
                                ui.horizontal_wrapped(|ui| {
                                    for option in options {
                                        if ui
                                            .selectable_label(*option == field.value, option)
                                            .clicked()
                                        {
                                            ask(
                                                asked,
                                                Action::Fill {
                                                    field: index,
                                                    text: option.clone(),
                                                },
                                            );
                                        }
                                    }
                                });
                            }
                        }
                        ui.add(egui::Label::new(RichText::new(field.hint).weak().small()).wrap());
                    });
                });
                ui.add_space(4.0);
            }
        });
    if let Some(error) = &form.error {
        ui.add_space(4.0);
        wrapped(ui, error, Tone::Bad);
    }
    let yes = match &form.purpose {
        FormPurpose::AddFromTemplate { .. } | FormPurpose::AddCustom => "Add the provider",
        FormPurpose::Edit { .. } => "Save",
        FormPurpose::AddClient => "Create the key",
        FormPurpose::AddMcpServer => "Add the MCP server",
        FormPurpose::ClientGrants { .. }
        | FormPurpose::EditMcpServer { .. }
        | FormPurpose::StartingBalance { .. } => "Save",
    };
    buttons(
        ui,
        asked,
        &[(yes, Action::Confirm), ("Cancel", Action::Cancel)],
    );
}

/// A text box for a secret. It shows a dot for each character, never the
/// secret, and gives nothing to copy. Returns the box, and the new text
/// when it was edited.
pub(crate) fn secret_box(
    ui: &mut Ui,
    id: egui::Id,
    held: &SecretText,
    width: f32,
) -> (egui::Response, Option<String>) {
    let mut text = Wiped(held.expose().to_owned());
    let text_box = ui.add(
        egui::TextEdit::singleline(&mut text.0)
            .id(id)
            .password(true)
            .desired_width(width),
    );
    // It would otherwise keep every earlier state of the secret, to undo to.
    if let Some(mut state) = egui::text_edit::TextEditState::load(ui.ctx(), id) {
        state.clear_undoer();
        state.store(ui.ctx(), id);
    }
    let edited = text_box.changed().then(|| std::mem::take(&mut text.0));
    (text_box, edited)
}

/// How much of a secret there is, which is all that is said about it.
pub(crate) fn length(held: &SecretText) -> String {
    match held.len() {
        0 => String::new(),
        1 => "1 character".to_owned(),
        n => format!("{n} characters"),
    }
}

fn key_entry(
    ui: &mut Ui,
    kind: Kind,
    provider: &str,
    input: &SecretText,
    fresh: bool,
    asked: &mut Asked,
) {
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
    ui.heading(title);
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let label = ui.label("Key");
        let (text_box, edited) = secret_box(ui, key_box(), input, 360.0);
        let text_box = text_box.labelled_by(label.id);
        if let Some(text) = edited {
            ask(asked, Action::Fill { field: 0, text });
        }
        if fresh {
            text_box.request_focus();
        }
        if entered(ui, &text_box) {
            ask(asked, Action::Confirm);
        }
        ui.label(toned(ui, length(input), Tone::Dim));
    });
    ui.add_space(6.0);
    wrapped(
        ui,
        format!(
            "Paste or type the key, then store it. It is never displayed, here or anywhere else: the gateway seals it and will only send it to {sent_to}."
        ),
        Tone::Dim,
    );
    buttons(
        ui,
        asked,
        &[
            ("Store the key", Action::Confirm),
            ("Cancel", Action::Cancel),
        ],
    );
}
