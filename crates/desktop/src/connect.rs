//! Finding the gateway to show, and asking for one when none is found.
//!
//! Everything here is decided without a window: where to start
//! ([`start`]), what the form holds and whether it can be tried ([`Form`]),
//! and the attempt itself ([`reach`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use homebase_app_state::SecretText;
use homebase_client::{Client, Endpoint, Error, locate};

use crate::remember::{self, Keys, Remembered};

/// What the command line said about where the gateway is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asked {
    pub socket: Option<PathBuf>,
    pub url: Option<String>,
}

/// Which kind of gateway the form is filled in for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// One on this machine, reached by its admin socket.
    Here,
    /// One reached over HTTP(S) with a client key.
    Elsewhere,
}

/// What the reader has typed about a gateway.
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    pub place: Place,
    pub socket: String,
    pub url: String,
    /// The client key as typed. Empty means the one kept for the address.
    pub key: SecretText,
    /// Whether to keep the key in the system's keychain.
    pub keep_key: bool,
    /// Why the reader is being asked.
    pub why: Option<String>,
    /// What is wrong with what was typed, or why the last attempt failed.
    pub error: Option<String>,
    /// An attempt is under way.
    pub trying: bool,
}

/// One change to the form.
#[derive(Debug, Clone, PartialEq)]
pub enum Edit {
    Place(Place),
    Socket(String),
    Url(String),
    Key(String),
    KeepKey(bool),
}

/// A gateway to try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Socket(PathBuf),
    Address(String),
}

impl Form {
    /// A form for a gateway on this machine.
    pub fn here(socket: &Path) -> Self {
        Self {
            place: Place::Here,
            socket: socket.display().to_string(),
            url: String::new(),
            key: SecretText::default(),
            keep_key: true,
            why: None,
            error: None,
            trying: false,
        }
    }

    /// A form for a gateway at an address.
    pub fn elsewhere(url: &str) -> Self {
        Self {
            place: Place::Elsewhere,
            url: url.to_owned(),
            ..Self::here(Path::new(locate::SYSTEM_SOCKET))
        }
    }

    pub fn edit(&mut self, edit: Edit) {
        // Text boxes hold one line.
        let line = |text: String| -> String { text.chars().filter(|c| !c.is_control()).collect() };
        match edit {
            Edit::Place(place) => self.place = place,
            Edit::Socket(text) => self.socket = line(text),
            Edit::Url(text) => self.url = line(text),
            Edit::Key(mut text) => {
                // In place, so that no second copy of a key is made.
                text.retain(|c| !c.is_control() && !c.is_whitespace());
                self.key = SecretText::new(text);
            }
            Edit::KeepKey(keep) => self.keep_key = keep,
        }
        self.error = None;
    }

    /// The gateway the form names, or what is wrong with it.
    pub fn target(&self) -> Result<Target, String> {
        match self.place {
            Place::Here => match self.socket.trim() {
                "" => Err("give the path of the gateway's admin socket".into()),
                path => Ok(Target::Socket(path.into())),
            },
            Place::Elsewhere => {
                let url = self.url.trim().trim_end_matches('/');
                if url.is_empty() {
                    return Err("give the gateway's address".into());
                }
                let host = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"));
                match host {
                    Some(host) if !host.is_empty() && !host.contains(char::is_whitespace) => {
                        Ok(Target::Address(url.to_owned()))
                    }
                    Some(_) => Err("that is not an address".into()),
                    None => Err(
                        "write the address with https:// in front, as in https://gateway.example.ts.net"
                            .into(),
                    ),
                }
            }
        }
    }

    /// Something the reader should know about the address before a key is
    /// sent to it.
    pub fn warning(&self) -> Option<&'static str> {
        let Ok(Target::Address(url)) = self.target() else {
            return None;
        };
        let rest = url.strip_prefix("http://")?;
        let host = rest.split('/').next().unwrap_or_default();
        // The port is after the last colon, except inside [an IPv6 address].
        let name = match host.rfind(':') {
            Some(colon) if !host.ends_with(']') => &host[..colon],
            _ => host,
        };
        let this_machine =
            matches!(name, "localhost" | "127.0.0.1" | "[::1]") || name.ends_with(".localhost");
        (!this_machine).then_some(
            "This address is not encrypted. The key crosses the network as it is, unless something else protects the connection, as a tailnet does.",
        )
    }
}

/// How the window begins.
#[derive(Debug, Clone)]
pub enum Start {
    /// The gateway is known: show it, and keep trying if it is away.
    Show(Endpoint),
    /// Try what the form holds, and show the form if that fails.
    Try(Form),
    /// Nothing to go by: ask.
    Ask(Form),
}

/// Where to begin: with what the command line or the environment names,
/// else with the gateway the form last connected to, else with a gateway
/// found on this machine, else by asking.
///
/// Unlike the `homebase` command this reads no config file, so a gateway
/// whose socket is somewhere unusual has to be named once.
pub fn start(asked: &Asked, env: locate::Env<'_>, remembered: Option<Remembered>) -> Start {
    if let Some(url) = asked.url.clone().or_else(|| env("HOMEBASE_URL")) {
        return match env("HOMEBASE_TOKEN").filter(|token| !token.is_empty()) {
            Some(token) => Start::Show(Endpoint::Http {
                base: url,
                token: Some(token),
            }),
            // No key was given: a kept one may fit, or none may be needed.
            None => Start::Try(Form::elsewhere(&url)),
        };
    }
    if let Some(socket) = asked
        .socket
        .clone()
        .or_else(|| env("HOMEBASE_SOCKET").map(PathBuf::from))
    {
        return Start::Show(Endpoint::Unix(socket));
    }
    match remembered {
        Some(Remembered::Socket { path }) => return Start::Show(Endpoint::Unix(path)),
        Some(Remembered::Address { url, keep_key }) => {
            return Start::Try(Form {
                keep_key,
                ..Form::elsewhere(&url)
            });
        }
        None => {}
    }
    let likely = locate::socket(env).unwrap_or_else(|| locate::SYSTEM_SOCKET.into());
    // A system service's socket may be out of this user's sight and still
    // be there, so its folder is enough.
    let found = likely.exists()
        || (likely.as_os_str() == locate::SYSTEM_SOCKET
            && likely.parent().is_some_and(Path::is_dir));
    if found {
        return Start::Show(Endpoint::Unix(likely));
    }
    Start::Ask(Form {
        why: Some("No gateway was found on this machine.".into()),
        ..Form::here(&likely)
    })
}

/// Where the window keeps things between runs.
#[derive(Clone)]
pub struct Memory {
    /// The file the last gateway is written to, if there is somewhere for
    /// it.
    pub file: Option<PathBuf>,
    pub keys: Arc<dyn Keys>,
}

impl Memory {
    /// Nothing outlives the program.
    pub fn none() -> Self {
        Self {
            file: None,
            keys: Arc::new(remember::MemoryKeys::default()),
        }
    }
}

/// How long a gateway is given to answer before the form says it did not.
const PATIENCE: Duration = Duration::from_secs(15);

/// Why the gateway did not let the window in, in words for the form.
/// `kept` is what looking for a kept key came to, when none was typed.
fn explain(error: Error, kept: Option<&Result<bool, String>>) -> String {
    match &error {
        Error::Api { kind, .. } if kind == "insufficient_role" => format!(
            "{error}. This window needs one with the role read to look, or operate or admin to change things."
        ),
        Error::Api { kind, .. } if kind == "missing_client_key" => match kept {
            Some(Ok(false)) => {
                "This gateway asks for a client key, and none is kept for this address.".into()
            }
            Some(Err(why)) => format!(
                "This gateway asks for a client key, and the keychain could not be read for a kept one: {why}"
            ),
            _ => error.to_string(),
        },
        _ => error.to_string(),
    }
}

/// Try the gateway the form names: reach it, and be let in. Then keep what
/// the form asked to have kept. Gives the endpoint to go on with.
pub async fn reach(form: Form, memory: Memory) -> Result<Endpoint, String> {
    let target = form.target()?;
    let typed = !form.key.is_empty();
    // What looking for a kept key came to: whether there was one.
    let mut kept = None;
    let endpoint = match &target {
        Target::Socket(path) => Endpoint::Unix(path.clone()),
        Target::Address(url) => {
            let key = if typed {
                Some(form.key.clone())
            } else {
                // The system may ask its owner before it hands a key over,
                // which can take as long as they like.
                let (keys, url) = (memory.keys.clone(), url.clone());
                let found = tokio::task::spawn_blocking(move || keys.get(&url))
                    .await
                    .map_err(|e| e.to_string())?;
                kept = Some(found.as_ref().map(Option::is_some).map_err(Clone::clone));
                // A keychain that cannot be read is no reason not to try: a
                // gateway with open access asks for no key.
                found.ok().flatten()
            };
            Endpoint::Http {
                base: url.clone(),
                token: key.map(|key| key.expose().to_owned()),
            }
        }
    };
    let client = Client::new(endpoint.clone()).map_err(|e| e.to_string())?;
    match tokio::time::timeout(PATIENCE, client.status()).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => return Err(explain(error, kept.as_ref())),
        Err(_) => {
            return Err(format!(
                "the gateway at {endpoint} did not answer within {} seconds",
                PATIENCE.as_secs()
            ));
        }
    }

    if let Target::Address(url) = &target {
        let (keys, url, key, keep) = (
            memory.keys.clone(),
            url.clone(),
            form.key.clone(),
            form.keep_key,
        );
        tokio::task::spawn_blocking(move || match (keep, typed) {
            (true, true) => keys.keep(&url, key.expose()),
            // Nothing new to keep; what is kept already stays.
            (true, false) => Ok(()),
            // A keychain that cannot be reached holds nothing this could
            // take away, and is no reason to keep the reader out.
            (false, _) => {
                let _ = keys.forget(&url);
                Ok(())
            }
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e: String| {
            format!(
                "The gateway accepts the key, but the keychain did not take it: {e}. Untick keeping the key to go on without."
            )
        })?;
    }
    if let Some(file) = &memory.file {
        let remembered = match target {
            Target::Socket(path) => Remembered::Socket { path },
            Target::Address(url) => Remembered::Address {
                url,
                keep_key: form.keep_key,
            },
        };
        // Not being able to write it down is no reason not to go on.
        let _ = remember::save(file, &remembered);
    }
    Ok(endpoint)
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

    /// An endpoint, for comparing: the client's own type does not compare.
    #[derive(Debug)]
    struct EndpointOf<'a>(&'a Endpoint);

    impl PartialEq for EndpointOf<'_> {
        fn eq(&self, other: &Self) -> bool {
            match (self.0, other.0) {
                (Endpoint::Unix(a), Endpoint::Unix(b)) => a == b,
                (Endpoint::Http { base: a, token: x }, Endpoint::Http { base: b, token: y }) => {
                    a == b && x == y
                }
                _ => false,
            }
        }
    }

    #[track_caller]
    fn shows(start: Start, expected: Endpoint) {
        match start {
            Start::Show(endpoint) => assert_eq!(EndpointOf(&endpoint), EndpointOf(&expected)),
            other => panic!("expected to show {expected}, got {other:?}"),
        }
    }

    #[test]
    fn what_is_named_wins_over_what_is_remembered() {
        let remembered = || {
            Some(Remembered::Address {
                url: "https://remembered.example".into(),
                keep_key: true,
            })
        };
        // An address with its key in the environment is shown at once.
        let pairs = [
            ("HOMEBASE_TOKEN", "hb_test"),
            ("HOMEBASE_SOCKET", "/tmp/s.sock"),
        ];
        let asked = Asked {
            socket: Some("/tmp/other.sock".into()),
            url: Some("https://gateway.example.ts.net:8787".into()),
        };
        shows(
            start(&asked, &env(&pairs), remembered()),
            Endpoint::Http {
                base: "https://gateway.example.ts.net:8787".into(),
                token: Some("hb_test".into()),
            },
        );
        // Without a key it is tried, with whatever key is kept for it.
        let pairs = [("HOMEBASE_URL", "http://127.0.0.1:8787")];
        let Start::Try(form) = start(&Asked::default(), &env(&pairs), remembered()) else {
            panic!("an address without a key is tried")
        };
        assert_eq!(
            (form.place, form.url.as_str()),
            (Place::Elsewhere, "http://127.0.0.1:8787")
        );
        assert!(form.key.is_empty() && form.keep_key);

        // A socket: the one named, on the command line or in the environment.
        let asked = Asked {
            socket: Some("/tmp/named.sock".into()),
            url: None,
        };
        shows(
            start(&asked, &env(&[]), remembered()),
            Endpoint::Unix("/tmp/named.sock".into()),
        );
        let pairs = [("HOMEBASE_SOCKET", "/tmp/env.sock")];
        shows(
            start(&Asked::default(), &env(&pairs), remembered()),
            Endpoint::Unix("/tmp/env.sock".into()),
        );
    }

    #[test]
    fn with_nothing_named_it_is_the_last_gateway_then_one_here_then_a_question() {
        let nowhere = tempfile::tempdir().unwrap();
        let state = nowhere.path().to_str().unwrap();
        let pairs = [("HOMEBASE_STATE_DIR", state), ("HOME", state)];

        let Start::Try(form) = start(
            &Asked::default(),
            &env(&pairs),
            Some(Remembered::Address {
                url: "https://gateway.example.ts.net".into(),
                keep_key: false,
            }),
        ) else {
            panic!("a remembered address is tried")
        };
        assert_eq!(form.url, "https://gateway.example.ts.net");
        assert!(!form.keep_key, "the form asks as it was last answered");
        shows(
            start(
                &Asked::default(),
                &env(&pairs),
                Some(Remembered::Socket {
                    path: "/tmp/last.sock".into(),
                }),
            ),
            Endpoint::Unix("/tmp/last.sock".into()),
        );

        // A system-wide install on the machine running the tests would be
        // found, rightly; the rest is about a machine without one.
        if Path::new(locate::SYSTEM_SOCKET)
            .parent()
            .is_some_and(Path::is_dir)
        {
            return;
        }
        // Nothing remembered and no gateway here: ask, and say why.
        let Start::Ask(form) = start(&Asked::default(), &env(&pairs), None) else {
            panic!("with nothing to go by, the window asks")
        };
        assert_eq!(form.place, Place::Here);
        assert_eq!(
            form.why.as_deref(),
            Some("No gateway was found on this machine.")
        );
        assert!(form.socket.ends_with("homebase.sock"), "{}", form.socket);

        // A gateway running as this user is found by its socket.
        let socket = nowhere.path().join(locate::SOCKET_NAME);
        std::fs::write(&socket, "").unwrap();
        shows(
            start(&Asked::default(), &env(&pairs), None),
            Endpoint::Unix(socket),
        );
    }

    #[test]
    fn the_form_says_what_is_wrong_with_what_was_typed() {
        let mut form = Form::here(Path::new("/run/homebase/homebase.sock"));
        assert_eq!(
            form.target(),
            Ok(Target::Socket("/run/homebase/homebase.sock".into()))
        );
        form.edit(Edit::Socket("  ".into()));
        assert!(form.target().unwrap_err().contains("admin socket"));

        form.edit(Edit::Place(Place::Elsewhere));
        assert!(form.target().unwrap_err().contains("address"));
        form.edit(Edit::Url("gateway.example.ts.net".into()));
        assert!(form.target().unwrap_err().contains("https://"));
        form.edit(Edit::Url("https://".into()));
        assert!(form.target().is_err());
        form.edit(Edit::Url("https://two words".into()));
        assert!(form.target().is_err());
        // A trailing slash and a pasted line break are no part of an address.
        form.edit(Edit::Url(
            " https://gateway.example.ts.net:8787/\r\n".into(),
        ));
        assert_eq!(
            form.target(),
            Ok(Target::Address(
                "https://gateway.example.ts.net:8787".into()
            ))
        );
        assert_eq!(form.warning(), None);

        // An edit takes away what was said about the last attempt.
        form.error = Some("the gateway client key was not recognised".into());
        form.edit(Edit::Key(" hb_made up\n".into()));
        assert_eq!(form.error, None);
        assert_eq!(form.key.expose(), "hb_madeup");
        assert!(!format!("{form:?}").contains("hb_made"));
    }

    #[test]
    fn an_address_that_is_not_encrypted_is_pointed_out_unless_it_is_this_machine() {
        let warned = |url: &str| Form::elsewhere(url).warning().is_some();
        for url in [
            "http://mega:8787",
            "http://192.168.1.20",
            "http://gateway.example.ts.net/",
            "http://[fd7a::1]:8787",
        ] {
            assert!(warned(url), "{url}");
        }
        for url in [
            "http://localhost:8787",
            "http://127.0.0.1:8787/",
            "http://[::1]:8787",
            "http://dev.localhost",
            "https://gateway.example.ts.net",
            "not an address",
        ] {
            assert!(!warned(url), "{url}");
        }
    }
}
