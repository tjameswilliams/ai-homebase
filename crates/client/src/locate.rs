//! Where a gateway on this machine is found when nobody says.

use std::path::{Path, PathBuf};

/// The admin socket of a system-wide install (`RuntimeDirectory=homebase`).
pub const SYSTEM_SOCKET: &str = "/run/homebase/homebase.sock";
/// The socket's name inside a gateway's state directory.
pub const SOCKET_NAME: &str = "homebase.sock";

/// Looks up an environment variable.
pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

/// The per-user state directory: `~/Library/Application Support/homebase`
/// on macOS, `$XDG_STATE_HOME/homebase` or `~/.local/state/homebase`
/// elsewhere. Nothing when there is no `HOME` to put it under.
pub fn default_state_dir(env: Env<'_>) -> Option<PathBuf> {
    let home = || env("HOME").map(PathBuf::from);
    if cfg!(target_os = "macos") {
        return Some(home()?.join("Library/Application Support/homebase"));
    }
    match env("XDG_STATE_HOME") {
        Some(dir) if !dir.is_empty() => Some(PathBuf::from(dir).join("homebase")),
        _ => Some(home()?.join(".local/state/homebase")),
    }
}

/// The admin socket to try, for a program that reads no config file:
/// `HOMEBASE_SOCKET`, else the socket of a gateway that runs as this user
/// if there is one, else that of a system-wide install.
pub fn socket(env: Env<'_>) -> Option<PathBuf> {
    if let Some(path) = env("HOMEBASE_SOCKET") {
        return Some(path.into());
    }
    let user = env("HOMEBASE_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| default_state_dir(env))
        .map(|dir| dir.join(SOCKET_NAME));
    match user {
        Some(path) if path.exists() => Some(path),
        // The socket's directory, not the socket: a user outside the
        // service's group cannot see into it, and should be told so rather
        // than be sent to a per-user socket that does not exist.
        _ if Path::new(SYSTEM_SOCKET).parent().is_some_and(Path::is_dir) => {
            Some(SYSTEM_SOCKET.into())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn a_named_socket_wins_and_a_running_gateway_is_found() {
        let pairs = [("HOMEBASE_SOCKET", "/tmp/x.sock"), ("HOME", "/home/u")];
        assert_eq!(socket(&env(&pairs)), Some("/tmp/x.sock".into()));

        let dir = std::env::temp_dir().join(format!("homebase-locate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let here = dir.join(SOCKET_NAME);
        std::fs::write(&here, b"").unwrap();
        let dir_text = dir.to_str().unwrap().to_owned();
        let pairs = [("HOMEBASE_STATE_DIR", dir_text.as_str())];
        assert_eq!(socket(&env(&pairs)), Some(here));
        std::fs::remove_dir_all(&dir).unwrap();

        // With nothing to go by there is nowhere to look.
        if !Path::new(SYSTEM_SOCKET).parent().is_some_and(Path::is_dir) {
            assert_eq!(socket(&env(&[])), None);
        }
    }
}
