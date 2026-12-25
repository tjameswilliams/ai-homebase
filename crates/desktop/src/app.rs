//! The window's loop: a session with the gateway beside the drawing, or the
//! form that asks for a gateway when there is none to show.

use std::sync::mpsc::{Receiver, TryRecvError, channel};

use eframe::egui;
use homebase_app_state::Session;
use homebase_client::{Client, Endpoint};

use crate::ask;
use crate::connect::{self, Form, Memory, Start};
use crate::view::{self, Intent};

/// What the window is showing.
enum Stage {
    /// The form, and the gateway that was being shown when the reader asked
    /// for it, to go back to.
    Asking {
        form: Form,
        behind: Option<(Session, Endpoint)>,
    },
    Showing(Session, Endpoint),
}

/// The application eframe runs.
pub struct App {
    context: egui::Context,
    memory: Memory,
    stage: Stage,
    /// An attempt to reach the gateway the form names, on another thread.
    attempt: Option<Attempt>,
}

struct Attempt {
    result: Receiver<Result<Endpoint, String>>,
    task: tokio::task::JoinHandle<()>,
}

impl App {
    /// Follow one gateway, with nothing kept between runs. Must be called
    /// inside a tokio runtime, which carries the requests while this
    /// thread draws.
    pub fn new(context: &egui::Context, client: Client) -> Self {
        let endpoint = client.endpoint().clone();
        Self {
            context: context.clone(),
            memory: Memory::none(),
            stage: Stage::Showing(follow(context, client), endpoint),
            attempt: None,
        }
    }

    /// Begin as [`connect::start`] found. Must be called inside a tokio
    /// runtime.
    pub fn start(context: &egui::Context, start: Start, memory: Memory) -> Self {
        let mut app = Self {
            context: context.clone(),
            memory,
            stage: Stage::Asking {
                form: Form::elsewhere(""),
                behind: None,
            },
            attempt: None,
        };
        match start {
            Start::Show(endpoint) => {
                if let Err(error) = app.show(endpoint.clone()) {
                    let form = Form {
                        error: Some(error),
                        ..form_for(&endpoint)
                    };
                    app.stage = Stage::Asking { form, behind: None };
                }
            }
            Start::Try(form) => {
                app.stage = Stage::Asking { form, behind: None };
                app.connect();
            }
            Start::Ask(form) => app.stage = Stage::Asking { form, behind: None },
        }
        app
    }

    /// Show this gateway, or say why no client can be made for it.
    fn show(&mut self, endpoint: Endpoint) -> Result<(), String> {
        let client = Client::new(endpoint.clone()).map_err(|e| e.to_string())?;
        self.stage = Stage::Showing(follow(&self.context, client), endpoint);
        Ok(())
    }

    /// Try the gateway the form names, beside the drawing.
    fn connect(&mut self) {
        let Stage::Asking { form, .. } = &mut self.stage else {
            return;
        };
        if form.trying {
            return;
        }
        if let Err(error) = form.target() {
            form.error = Some(error);
            return;
        }
        form.trying = true;
        form.error = None;
        let (sender, receiver) = channel();
        let (form, memory, wake) = (form.clone(), self.memory.clone(), self.context.clone());
        let task = tokio::spawn(async move {
            let _ = sender.send(connect::reach(form, memory).await);
            wake.request_repaint();
        });
        self.attempt = Some(Attempt {
            result: receiver,
            task,
        });
    }

    /// Take the result of an attempt, if it has one.
    fn settle(&mut self) {
        let Some(attempt) = &self.attempt else { return };
        let result = match attempt.result.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("the attempt was cut short".into()),
        };
        self.attempt = None;
        let failed = match result {
            // The gateway being shown before, if any, is let go here.
            Ok(endpoint) => self.show(endpoint).err(),
            Err(error) => Some(error),
        };
        if let (Some(error), Stage::Asking { form, .. }) = (failed, &mut self.stage) {
            form.trying = false;
            form.error = Some(error);
        }
    }

    /// Put the form in front, filled in for the gateway being shown.
    fn choose(&mut self) {
        let stage = std::mem::replace(
            &mut self.stage,
            Stage::Asking {
                form: Form::elsewhere(""),
                behind: None,
            },
        );
        self.stage = match stage {
            Stage::Showing(session, endpoint) => Stage::Asking {
                form: form_for(&endpoint),
                behind: Some((session, endpoint)),
            },
            asking => asking,
        };
    }

    /// Leave the form for the gateway behind it.
    fn go_back(&mut self) {
        if let Stage::Asking { behind, .. } = &mut self.stage
            && let Some((session, endpoint)) = behind.take()
        {
            // An attempt still under way is called off, so that a gateway
            // the reader turned away from is not remembered.
            if let Some(attempt) = self.attempt.take() {
                attempt.task.abort();
            }
            self.stage = Stage::Showing(session, endpoint);
        }
    }
}

/// Start following a gateway. News from it arrives on another thread; the
/// window is asked to draw again each time, and is otherwise left asleep.
fn follow(context: &egui::Context, client: Client) -> Session {
    let wake = context.clone();
    Session::start_with(client, move || wake.request_repaint())
}

/// The form as it would have been filled in to reach this gateway. A key
/// is not put back into it.
fn form_for(endpoint: &Endpoint) -> Form {
    match endpoint {
        Endpoint::Unix(path) => Form::here(path),
        Endpoint::Http { base, .. } => Form::elsewhere(base),
    }
}

impl eframe::App for App {
    /// Runs before each draw, and also while the window is hidden, so that
    /// activity keeps being recorded.
    fn logic(&mut self, _context: &egui::Context, _frame: &mut eframe::Frame) {
        self.settle();
        match &mut self.stage {
            Stage::Showing(session, _)
            | Stage::Asking {
                behind: Some((session, _)),
                ..
            } => {
                session.poll();
            }
            Stage::Asking { behind: None, .. } => {}
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        match &mut self.stage {
            Stage::Asking { form, behind } => {
                for asked in ask::draw(ui, form, behind.is_some()) {
                    match asked {
                        ask::Asked::Edit(edit) => {
                            if let Stage::Asking { form, .. } = &mut self.stage {
                                form.edit(edit);
                            }
                        }
                        ask::Asked::Connect => self.connect(),
                        ask::Asked::Cancel => self.go_back(),
                    }
                    ui.ctx().request_repaint();
                }
            }
            Stage::Showing(session, _) => {
                let mut choose = false;
                for intent in view::draw(ui, &session.model) {
                    match intent {
                        Intent::Act(action) => session.act(action),
                        Intent::Open(url) => ui.ctx().open_url(egui::OpenUrl::new_tab(url)),
                        Intent::Copy(text) => ui.ctx().copy_text(text),
                        Intent::ChooseGateway => choose = true,
                    }
                    // What was asked for has changed the model: show it.
                    ui.ctx().request_repaint();
                }
                if choose {
                    self.choose();
                }
            }
        }
    }
}
