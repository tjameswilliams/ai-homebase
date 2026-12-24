//! The terminal interface: `homebase tui`.
//!
//! Everything it knows and does lives in `homebase-app-state`; this module
//! only turns keys into actions ([`keys`]) and the model into a screen
//! ([`view`]).

pub mod keys;
pub mod view;

use std::io::{IsTerminal, stdin, stdout};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use homebase_app_state::{Action, Session};
use homebase_client::Client;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event};
use ratatui::crossterm::execute;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

pub async fn run(client: Client) -> Result<()> {
    if !stdin().is_terminal() || !stdout().is_terminal() {
        bail!("`homebase tui` needs an interactive terminal; the other commands work in scripts");
    }
    // Fail with an ordinary error message while the screen is still ours to
    // print on.
    if let Err(error) = client.status().await {
        return Err(match &error {
            homebase_client::Error::Api { status, .. } if status.as_u16() == 403 => {
                anyhow::Error::new(error).context(
                    "the terminal interface needs a client key with the role read (to look) or admin (to change things)",
                )
            }
            _ => error.into(),
        });
    }

    // Terminal input is read on a plain thread: reading it is a blocking call.
    let (input_tx, mut input_rx) = unbounded_channel();
    let stop = Arc::new(AtomicBool::new(false));
    let reader = std::thread::spawn({
        let stop = stop.clone();
        move || {
            while !stop.load(Ordering::Relaxed) {
                match event::poll(Duration::from_millis(100)) {
                    Ok(false) => {}
                    Ok(true) => {
                        let Ok(event) = event::read() else { break };
                        if input_tx.send(event).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    });

    let mut session = Session::start(client);
    let mut terminal = ratatui::try_init().context("could not take over the terminal")?;
    // With bracketed paste a pasted key arrives as one piece of text and not
    // as keystrokes, so a newline inside it cannot act as the enter key.
    let _ = execute!(stdout(), EnableBracketedPaste);
    let result = event_loop(&mut terminal, &mut session, &mut input_rx).await;
    let _ = execute!(stdout(), DisableBracketedPaste);
    ratatui::restore();
    stop.store(true, Ordering::Relaxed);
    let _ = reader.join();
    result
}

async fn event_loop(
    terminal: &mut DefaultTerminal,
    session: &mut Session,
    input: &mut UnboundedReceiver<Event>,
) -> Result<()> {
    loop {
        terminal.draw(|frame| view::draw(frame, &session.model))?;
        tokio::select! {
            () = session.next() => {}
            event = input.recv() => match event {
                Some(Event::Key(key)) => {
                    if let Some(action) = keys::action(key, session.model.input_mode()) {
                        session.act(action);
                    }
                }
                Some(Event::Paste(text)) => session.act(Action::Paste(text)),
                // A resize needs nothing but the redraw at the top of the loop.
                Some(_) => {}
                None => bail!("the terminal stopped sending input"),
            },
        }
        if session.model.quit {
            return Ok(());
        }
    }
}
