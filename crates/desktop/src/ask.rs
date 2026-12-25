//! The form that asks which gateway to show. It reads the form and decides
//! nothing: what the reader does comes back for the caller to carry out.

use eframe::egui::{self, RichText, Ui};
use homebase_app_state::describe::Tone;

use crate::connect::{Edit, Form, Place};
use crate::dialog::{entered, length, secret_box};
use crate::view::{toned, wrapped};

/// Something the reader did to the form.
#[derive(Debug, Clone, PartialEq)]
pub enum Asked {
    Edit(Edit),
    /// Try the gateway the form names.
    Connect,
    /// Go back to the gateway that was being shown.
    Cancel,
}

const WIDTH: f32 = 560.0;
const LABEL_WIDTH: f32 = 110.0;

/// One line of the form: a label, and a text box under which its hint goes.
fn row<R>(ui: &mut Ui, label: &str, hint: &str, content: impl FnOnce(&mut Ui, egui::Id) -> R) -> R {
    let mut result = None;
    ui.horizontal_top(|ui| {
        let label = ui
            .allocate_ui_with_layout(
                egui::vec2(LABEL_WIDTH, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(LABEL_WIDTH);
                    ui.label(label)
                },
            )
            .inner;
        ui.vertical(|ui| {
            result = Some(content(ui, label.id));
            if !hint.is_empty() {
                ui.add(egui::Label::new(RichText::new(hint).weak().small()).wrap());
            }
        });
    });
    ui.add_space(4.0);
    result.expect("the row was drawn")
}

/// A box for one line of text. Returns the new text when it was edited.
fn text_box(
    ui: &mut Ui,
    label: egui::Id,
    salt: &str,
    held: &str,
    asked: &mut Vec<Asked>,
) -> Option<String> {
    let mut text = held.to_owned();
    let text_box = ui
        .add(
            egui::TextEdit::singleline(&mut text)
                .id_salt(salt)
                .desired_width(f32::INFINITY),
        )
        .labelled_by(label);
    if entered(ui, &text_box) {
        asked.push(Asked::Connect);
    }
    text_box.changed().then_some(text)
}

/// Draw the form in place of the views, and return what the reader did.
/// `can_go_back` is whether a gateway is being shown behind it.
pub fn draw(ui: &mut Ui, form: &Form, can_go_back: bool) -> Vec<Asked> {
    let mut asked = Vec::new();
    egui::CentralPanel::default().show(ui, |ui| {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.set_max_width(WIDTH.min(ui.available_width()));
            ui.add_space(16.0);
            ui.heading("Connect to a gateway");
            if let Some(why) = &form.why {
                ui.add_space(2.0);
                wrapped(ui, why, Tone::Warn);
            }
            ui.add_space(10.0);
            // Nothing can be changed while an attempt is under way.
            ui.add_enabled_ui(!form.trying, |ui| fields(ui, form, &mut asked));
            if let Some(error) = &form.error {
                ui.add_space(4.0);
                wrapped(ui, error, Tone::Bad);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if form.trying {
                    ui.add_enabled(false, egui::Button::new("Connecting…"));
                } else if ui.button("Connect").clicked() {
                    asked.push(Asked::Connect);
                }
                if can_go_back && ui.button("Cancel").clicked() {
                    asked.push(Asked::Cancel);
                }
            });
        });
    });
    // One enter is one attempt, wherever it was pressed.
    if asked.iter().filter(|a| **a == Asked::Connect).count() > 1 {
        asked.dedup();
    }
    asked
}

fn fields(ui: &mut Ui, form: &Form, asked: &mut Vec<Asked>) {
    ui.horizontal(|ui| {
        for (place, words) in [
            (Place::Here, "On this machine"),
            (Place::Elsewhere, "On another machine"),
        ] {
            if ui.selectable_label(form.place == place, words).clicked() && form.place != place {
                asked.push(Asked::Edit(Edit::Place(place)));
            }
        }
    });
    ui.add_space(8.0);
    match form.place {
        Place::Here => {
            let edited = row(
                ui,
                "Admin socket",
                "the socket of a gateway on this machine; with a system service, it takes the same access as the homebase command",
                |ui, label| text_box(ui, label, "socket", &form.socket, asked),
            );
            if let Some(text) = edited {
                asked.push(Asked::Edit(Edit::Socket(text)));
            }
        }
        Place::Elsewhere => {
            let edited = row(
                ui,
                "Address",
                "as in https://gateway.example.ts.net",
                |ui, label| text_box(ui, label, "address", &form.url, asked),
            );
            if let Some(text) = edited {
                asked.push(Asked::Edit(Edit::Url(text)));
            }
            if let Some(warning) = form.warning() {
                row(ui, "", "", |ui, _| wrapped(ui, warning, Tone::Warn));
            }
            let edited = row(
                ui,
                "Client key",
                "one with the role read to look, operate to check and switch providers too, admin for everything; leave it empty to use the key kept for this address",
                |ui, label| {
                    ui.horizontal(|ui| {
                        let (text_box, edited) = secret_box(
                            ui,
                            egui::Id::unique("homebase-connect-key"),
                            &form.key,
                            330.0,
                        );
                        let text_box = text_box.labelled_by(label);
                        if entered(ui, &text_box) {
                            asked.push(Asked::Connect);
                        }
                        ui.label(toned(ui, length(&form.key), Tone::Dim));
                        edited
                    })
                    .inner
                },
            );
            if let Some(text) = edited {
                asked.push(Asked::Edit(Edit::Key(text)));
            }
            row(ui, "", "", |ui, _| {
                let mut keep = form.keep_key;
                if ui
                    .checkbox(&mut keep, "Keep the key in this computer's keychain")
                    .changed()
                {
                    asked.push(Asked::Edit(Edit::KeepKey(keep)));
                }
            });
        }
    }
}
