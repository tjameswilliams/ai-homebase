//! Where the gateway keeps its state and its admin socket.

use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};

use crate::config::Config;

/// The admin socket of a system-wide install (`RuntimeDirectory=homebase`).
pub const SYSTEM_SOCKET: &str = "/run/homebase/homebase.sock";
/// The state directory of a system-wide install (`StateDirectory=homebase`).
pub const SYSTEM_STATE_DIR: &str = "/var/lib/homebase";
const SOCKET_NAME: &str = "homebase.sock";

type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

/// The per-user default: `~/Library/Application Support/homebase` on macOS,
/// `$XDG_STATE_HOME/homebase` or `~/.local/state/homebase` elsewhere.
pub fn default_state_dir(env: Env<'_>) -> Result<PathBuf> {
    let home = || {
        env("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("HOME is not set; pass --state-dir"))
    };
    if cfg!(target_os = "macos") {
        return Ok(home()?.join("Library/Application Support/homebase"));
    }
    match env("XDG_STATE_HOME") {
        Some(dir) if !dir.is_empty() => Ok(PathBuf::from(dir).join("homebase")),
        _ => Ok(home()?.join(".local/state/homebase")),
    }
}

/// An explicit choice wins, then `HOMEBASE_STATE_DIR`, the config file, the
/// directory systemd prepared (`StateDirectory=`), and last the default.
pub fn state_dir(explicit: Option<PathBuf>, config: &Config, env: Env<'_>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    if let Some(dir) = env("HOMEBASE_STATE_DIR") {
        return Ok(dir.into());
    }
    if let Some(dir) = &config.state_dir {
        return Ok(dir.clone());
    }
    if let Some(dirs) = env("STATE_DIRECTORY")
        && let Some(first) = dirs.split(':').find(|d| !d.is_empty())
    {
        return Ok(first.into());
    }
    default_state_dir(env)
}

/// Where the daemon listens for admin connections.
pub fn daemon_socket(
    explicit: Option<PathBuf>,
    config: &Config,
    state_dir: &Path,
    env: Env<'_>,
) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(path) = env("HOMEBASE_SOCKET") {
        return path.into();
    }
    if let Some(path) = &config.admin_socket {
        return path.clone();
    }
    if let Some(dirs) = env("RUNTIME_DIRECTORY")
        && let Some(first) = dirs.split(':').find(|d| !d.is_empty())
    {
        return Path::new(first).join(SOCKET_NAME);
    }
    state_dir.join(SOCKET_NAME)
}

/// Where a client should look for the daemon: the same rules, except that a
/// client has no `RUNTIME_DIRECTORY`, so it tries the system-wide socket
/// before the per-user one.
pub fn client_socket(explicit: Option<PathBuf>, config: &Config, env: Env<'_>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(path) = env("HOMEBASE_SOCKET") {
        return Ok(path.into());
    }
    if let Some(path) = &config.admin_socket {
        return Ok(path.clone());
    }
    let user = state_dir(None, config, env).map(|dir| dir.join(SOCKET_NAME));
    match user {
        Ok(path) if path.exists() => Ok(path),
        // The socket's directory, not the socket: a user outside the service's
        // group cannot see into it, and should be told so rather than be sent
        // to a per-user socket that does not exist.
        _ if Path::new(SYSTEM_SOCKET).parent().is_some_and(Path::is_dir) => {
            Ok(SYSTEM_SOCKET.into())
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
    fn state_dir_precedence() {
        let mut config = Config::default();
        let e = env(&[
            ("HOME", "/home/u"),
            ("STATE_DIRECTORY", "/var/lib/homebase:/other"),
        ]);
        assert_eq!(
            state_dir(None, &config, &e).unwrap(),
            Path::new("/var/lib/homebase")
        );

        config.state_dir = Some("/from/config".into());
        assert_eq!(
            state_dir(None, &config, &e).unwrap(),
            Path::new("/from/config")
        );

        let e = env(&[("HOME", "/home/u"), ("HOMEBASE_STATE_DIR", "/from/env")]);
        assert_eq!(
            state_dir(None, &config, &e).unwrap(),
            Path::new("/from/env")
        );
        assert_eq!(
            state_dir(Some("/explicit".into()), &config, &e).unwrap(),
            Path::new("/explicit")
        );

        let fallback = state_dir(None, &Config::default(), &env(&[("HOME", "/home/u")])).unwrap();
        assert!(fallback.starts_with("/home/u") && fallback.ends_with("homebase"));
        assert!(state_dir(None, &Config::default(), &env(&[])).is_err());
    }

    #[test]
    fn the_daemon_socket_follows_systemd_then_the_state_dir() {
        let config = Config::default();
        let state = Path::new("/state");
        assert_eq!(
            daemon_socket(
                None,
                &config,
                state,
                &env(&[("RUNTIME_DIRECTORY", "/run/homebase")])
            ),
            Path::new("/run/homebase/homebase.sock")
        );
        assert_eq!(
            daemon_socket(None, &config, state, &env(&[])),
            Path::new("/state/homebase.sock")
        );
        assert_eq!(
            daemon_socket(
                None,
                &config,
                state,
                &env(&[("HOMEBASE_SOCKET", "/x.sock")])
            ),
            Path::new("/x.sock")
        );
    }
}
