//! The window's loop: a session with the gateway beside the drawing.

use eframe::egui;
use homebase_app_state::Session;
use homebase_client::Client;

use crate::view::{self, Intent};

/// The application eframe runs.
pub struct App {
    session: Session,
}

impl App {
    /// Start following the gateway. Must be called inside a tokio runtime,
    /// which carries the requests while this thread draws.
    pub fn new(context: &egui::Context, client: Client) -> Self {
        // News from the gateway arrives on another thread; the window is
        // asked to draw again each time, and is otherwise left asleep.
        let wake = context.clone();
        Self {
            session: Session::start_with(client, move || wake.request_repaint()),
        }
    }
}

impl eframe::App for App {
    /// Runs before each draw, and also while the window is hidden, so that
    /// activity keeps being recorded.
    fn logic(&mut self, _context: &egui::Context, _frame: &mut eframe::Frame) {
        self.session.poll();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        for intent in view::draw(ui, &self.session.model) {
            match intent {
                Intent::Act(action) => self.session.act(action),
                Intent::Open(url) => ui.ctx().open_url(egui::OpenUrl::new_tab(url)),
                Intent::Copy(text) => ui.ctx().copy_text(text),
            }
            // What was asked for has changed the model: show it.
            ui.ctx().request_repaint();
        }
    }
}
