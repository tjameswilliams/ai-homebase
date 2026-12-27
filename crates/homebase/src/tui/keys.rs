//! Which key means what. The meaning depends only on what kind of input the
//! model is waiting for, never on what the screen happens to show.

use homebase_app_state::{Action, InputMode, Modal, Model, Tab};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

pub fn action(key: KeyEvent, mode: InputMode) -> Option<Action> {
    if key.kind == KeyEventKind::Release {
        return None;
    }
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    if ctrl {
        return match key.code {
            KeyCode::Char('c') => Some(Action::Quit),
            // Clearing a field is a run of backspaces, handled by the caller.
            _ => None,
        };
    }
    match mode {
        InputMode::Normal => normal(key.code),
        InputMode::Text => text(key.code),
        InputMode::Confirm => match key.code {
            KeyCode::Char('y' | 'Y') => Some(Action::Confirm),
            KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => Some(Action::Cancel),
            _ => None,
        },
        InputMode::List => match key.code {
            KeyCode::Up | KeyCode::Char('k') => Some(Action::Up),
            KeyCode::Down | KeyCode::Char('j') => Some(Action::Down),
            KeyCode::Left | KeyCode::Char('h') | KeyCode::BackTab => Some(Action::Left),
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab => Some(Action::Right),
            KeyCode::Enter => Some(Action::Confirm),
            KeyCode::Esc | KeyCode::Char('q') => Some(Action::Cancel),
            _ => None,
        },
        InputMode::Dismiss => match key.code {
            KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q' | '?') => Some(Action::Cancel),
            _ => None,
        },
    }
}

fn normal(code: KeyCode) -> Option<Action> {
    Some(match code {
        KeyCode::Char('q') => Action::Quit,
        KeyCode::Char('?') => Action::Help,
        KeyCode::Char('r') => Action::Refresh,
        KeyCode::Tab => Action::NextTab,
        KeyCode::BackTab => Action::PrevTab,
        KeyCode::Char(c @ '1'..='8') => Action::GoTab(Tab::ALL[c as usize - '1' as usize]),
        KeyCode::Up | KeyCode::Char('k') => Action::Up,
        KeyCode::Down | KeyCode::Char('j') => Action::Down,
        KeyCode::Left | KeyCode::Char('h') => Action::Left,
        KeyCode::Right | KeyCode::Char('l') => Action::Right,
        KeyCode::PageUp => Action::PageUp,
        KeyCode::PageDown => Action::PageDown,
        KeyCode::Home | KeyCode::Char('g') => Action::Top,
        KeyCode::End | KeyCode::Char('G') => Action::Bottom,
        KeyCode::Char('a') => Action::Add,
        KeyCode::Char('e') => Action::Edit,
        KeyCode::Char('d') | KeyCode::Delete => Action::Remove,
        KeyCode::Char('s') => Action::SetKey,
        KeyCode::Char('x') => Action::ClearKey,
        KeyCode::Char(' ') => Action::ToggleEnabled,
        KeyCode::Char('t') => Action::Test,
        KeyCode::Char('T') => Action::TestAll,
        KeyCode::Char('m') => Action::Models,
        KeyCode::Char('c') => Action::Connect,
        KeyCode::Char('b') => Action::Balance,
        KeyCode::Char('B') => Action::StartingBalance,
        KeyCode::Char('p') => Action::Period,
        KeyCode::Enter => Action::Confirm,
        _ => return None,
    })
}

fn text(code: KeyCode) -> Option<Action> {
    Some(match code {
        KeyCode::Esc => Action::Cancel,
        KeyCode::Enter => Action::Confirm,
        KeyCode::Tab | KeyCode::Down => Action::NextField,
        KeyCode::BackTab | KeyCode::Up => Action::PrevField,
        KeyCode::Left => Action::Left,
        KeyCode::Right => Action::Right,
        KeyCode::Backspace => Action::Backspace,
        KeyCode::Char(c) => Action::Input(c),
        _ => return None,
    })
}

/// The keys worth advertising on the bottom line, for a window this wide.
pub fn hints(model: &Model, width: u16) -> &'static str {
    match &model.modal {
        Some(Modal::Help | Modal::NewClientKey { .. }) => "enter close",
        Some(Modal::PickTemplate { .. }) => "up/down move · enter choose · esc cancel",
        Some(Modal::Form(_)) => "enter save · tab next field · esc cancel",
        Some(Modal::KeyEntry { .. }) => "enter store the key · esc cancel",
        Some(Modal::Confirm { .. }) => "y yes · n no",
        Some(Modal::Connect { .. }) => "left/right other programs · esc close",
        None => match model.tab {
            Tab::Providers if width >= 116 => {
                "a add · e edit · s set key · space on/off · t test · m models · b balance · c connect · d remove · ? help · q quit"
            }
            Tab::Providers if width >= 96 => {
                "a add · e edit · s set key · t test · m models · b balance · c connect · ? all keys · q quit"
            }
            Tab::Providers => "a add · s set key · t test · c connect · ? all keys · q quit",
            Tab::Usage => {
                "p other period · up/down move · tab next view · r reload · ? all keys · q quit"
            }
            Tab::Clients => {
                "a new key · e MCP servers it reaches · d remove · tab next view · ? all keys · q quit"
            }
            Tab::Mcp if width >= 100 => {
                "a add · e edit · s set key · space on/off · t check · c connect · d remove · ? help · q quit"
            }
            Tab::Mcp => "a add · s set key · t check · c connect · ? all keys · q quit",
            Tab::Approvals => {
                "d take back · up/down move · tab next view · r reload · ? all keys · q quit"
            }
            _ => "up/down move · tab next view · r reload · ? all keys · q quit",
        },
    }
}

/// The keys that work in every view: (keys, what they do).
const EVERYWHERE: &[(&str, &str)] = &[
    ("tab / shift-tab, 1-8", "switch view"),
    ("up/down, j/k, pgup/pgdn", "move through the list"),
    ("g / G", "first / last row"),
    ("r", "reload everything"),
    ("q / ctrl-c", "quit"),
];

/// The keys of one view, under its name. Empty where a view has none of
/// its own.
fn of_view(tab: Tab) -> &'static [(&'static str, &'static str)] {
    match tab {
        Tab::Providers => &[
            ("a", "add a provider"),
            ("e", "edit base URLs and timeouts"),
            ("s", "enter or replace the API key"),
            ("x", "delete the stored API key"),
            ("space", "switch the provider on or off"),
            ("t", "test it: one model-listing request"),
            ("T", "test every enabled provider"),
            ("m", "list its models"),
            ("b", "ask the provider for its balance now"),
            ("B", "enter a balance read off its website"),
            ("c / enter", "settings for Claude Code, Codex, ..."),
            ("d", "remove it"),
        ],
        Tab::Usage => &[("p", "today, 24 hours, 7 or 30 days")],
        Tab::Clients => &[
            ("a", "create a client key; it is shown once"),
            ("e", "choose the MCP servers the key may reach"),
            ("d", "remove the key"),
        ],
        Tab::Approvals => &[("d", "take back a waiting change")],
        Tab::Mcp => &[
            ("a", "add an MCP server"),
            ("e", "edit its address, key header, timeouts"),
            ("s", "enter or replace its key"),
            ("x", "delete the stored key"),
            ("space", "switch the server on or off"),
            ("t", "check that it answers and takes its key"),
            ("T", "check every enabled server"),
            ("c / enter", "settings for Claude Code and opencode"),
            ("d", "remove it, and every grant of it"),
        ],
        Tab::Activity | Tab::Audit | Tab::Status => &[],
    }
}

/// What the help dialog lists while `tab` is shown: the keys that work
/// everywhere, then that view's own. A line with no second part is a
/// heading; an empty one is a gap.
pub fn help(tab: Tab) -> Vec<(&'static str, &'static str)> {
    let mut lines = EVERYWHERE.to_vec();
    let own = of_view(tab);
    if !own.is_empty() {
        lines.push(("", ""));
        lines.push((tab.title(), ""));
        lines.extend(own);
    }
    lines
}

/// What the help dialog says last.
pub const HELP_FOOT: &str = "Each view has keys of its own: press ? on it.";
