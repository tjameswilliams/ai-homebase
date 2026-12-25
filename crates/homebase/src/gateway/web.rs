//! What the gateway's own pages rest on: browser sessions for the status
//! page, and the links that lead to a page where a provider key is entered.
//!
//! A session is started in one of two ways. A passkey proves a person is
//! there, as it does for approvals. A link asked for by someone who may
//! already read the gateway's state (`homebase web`) signs a browser in
//! once; it is how the page is reached before any passkey exists. Either
//! way the session only reads. The one thing a session started with a
//! passkey may do besides is ask for the page where a provider key is
//! entered, and that page is also what `homebase provider key-page` links
//! to. A key entered there goes through the same door as one entered at a
//! terminal: a first key is stored, a replacement waits for a passkey.
//!
//! Nothing here survives a restart.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use homebase_api::{KeyView, PageLink, PendingChange, Source};
use serde::Serialize;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse, Url,
};

use super::approval::random_hex;
use super::{Gateway, Op, OpError, invalid, spec_origins, unique};
use crate::crypto;
use crate::store::{Audit, now};

/// How long a link to a page works.
const LINK_TTL: Duration = Duration::from_secs(15 * 60);
/// How long a browser stays signed in.
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
/// How long a browser has to answer a sign-in challenge.
const SIGNIN_TTL: Duration = Duration::from_secs(5 * 60);
/// The most of each kind held at once. When one more is asked for, the
/// oldest gives way, so nobody can keep others out by asking.
const SESSION_LIMIT: usize = 32;
const LINK_LIMIT: usize = 32;
const SIGNIN_LIMIT: usize = 64;

/// How a browser signed in.
#[derive(Clone)]
enum By {
    /// With the passkey of this id and name.
    Passkey { id: String, name: String },
    /// With a link that this caller asked for.
    Link { asked_by: String },
}

struct Session {
    by: By,
    since: Instant,
}

/// A signed-in browser, as the pages see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionView {
    /// How it signed in, in words: `the passkey "phone"`.
    pub how: String,
    /// Whether it may ask for the page where a provider key is entered:
    /// only a session a passkey started.
    pub may_enter_keys: bool,
    /// Recorded in the audit log for what it does.
    actor: String,
}

struct Ticket {
    /// The provider whose key is entered, on a ticket for that page.
    provider: Option<String>,
    asked_by: String,
    issued: Instant,
}

#[derive(Default)]
pub(super) struct Web {
    sessions: HashMap<[u8; 32], Session>,
    /// Links that sign a browser in.
    signin_links: HashMap<[u8; 32], Ticket>,
    /// Links to the page where one provider's key is entered.
    key_links: HashMap<[u8; 32], Ticket>,
    /// Sign-ins with a passkey that are under way.
    signing: HashMap<String, (PasskeyAuthentication, Instant)>,
}

impl Web {
    fn sweep(&mut self) {
        self.sessions.retain(|_, s| s.since.elapsed() < SESSION_TTL);
        self.signin_links
            .retain(|_, t| t.issued.elapsed() < LINK_TTL);
        self.key_links.retain(|_, t| t.issued.elapsed() < LINK_TTL);
        self.signing.retain(|_, (_, at)| at.elapsed() < SIGNIN_TTL);
    }
}

/// Make room for one more in `map` by dropping its oldest entries.
fn make_room<K: Clone + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    limit: usize,
    age: impl Fn(&V) -> Instant,
) {
    while map.len() >= limit {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, value)| age(value))
            .map(|(key, _)| key.clone())
        else {
            return;
        };
        map.remove(&oldest);
    }
}

/// Whether a host, as a URL or a `Host` header names it, is this machine.
pub fn is_this_machine(host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    // Without the port, if there is one.
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => match host.rsplit_once(':') {
            Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name,
            _ => host.as_str(),
        },
    };
    match name.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => name == "localhost" || name.ends_with(".localhost"),
    }
}

/// The address a link to a page may start with. A page that signs a browser
/// in, or takes a provider key, is only served over HTTPS or to this
/// machine itself.
fn page_origin(address: &str) -> anyhow::Result<String> {
    let url = Url::parse(address.trim())
        .map_err(|e| anyhow::anyhow!("{address:?} is not an address: {e}"))?;
    let host = url.host_str().unwrap_or_default();
    match url.scheme() {
        "https" if !host.is_empty() => {}
        "http" if is_this_machine(host) => {}
        _ => anyhow::bail!(
            "the gateway's pages are opened over HTTPS, or at http://localhost on the machine itself: {address:?} is neither. Say which address the gateway is opened at in a browser with --at"
        ),
    }
    Ok(url.origin().ascii_serialization())
}

/// What a browser is asked to sign in with a passkey.
#[derive(Serialize)]
pub struct SigninChallenge {
    /// Names this sign-in when the answer comes back.
    pub ceremony: String,
    #[serde(flatten)]
    pub challenge: RequestChallengeResponse,
}

/// What the page where a key is entered shows.
pub struct KeyPage {
    pub provider: String,
    /// The built-in template the provider was made from, if any.
    pub template: Option<String>,
    /// Every address the key would be sent to.
    pub origins: Vec<String>,
    /// The key stored now, which the new one would replace.
    pub current: Option<KeyView>,
    pub asked_by: String,
    /// Whether replacing a key waits for a passkey.
    pub approvals: bool,
}

/// What became of a key entered on the page.
pub enum KeyStored {
    Stored {
        /// The last characters of the key, or empty for a short one.
        hint: String,
    },
    /// It would replace a key, so it waits for approval.
    Waiting(Box<PendingChange>),
}

impl Gateway {
    fn web(&self) -> std::sync::MutexGuard<'_, Web> {
        let mut held = self.web.lock().unwrap_or_else(|e| e.into_inner());
        held.sweep();
        held
    }

    /// The address links to the gateway's pages start with: the one asked
    /// for, else where the passkeys belong, else the address clients are
    /// told to use, else this machine.
    fn page_base(&self, asked: Option<&str>) -> Op<String> {
        let address = match asked {
            Some(asked) => asked.to_owned(),
            None => match self.approval_origin()? {
                Some(origin) => origin,
                None => match self.settings()?.public_url {
                    Some(public) => public,
                    None => {
                        let listen = self.config.listen;
                        if listen.ip().is_loopback() || listen.ip().is_unspecified() {
                            format!("http://localhost:{}", listen.port())
                        } else {
                            format!("http://{listen}")
                        }
                    }
                },
            },
        };
        page_origin(&address).map_err(invalid)
    }

    // -- signing in -----------------------------------------------------------

    /// A link that signs one browser in to the status page. Whoever asks
    /// may already read what the page shows.
    pub fn signin_link(&self, actor: &str, url: Option<&str>) -> Op<PageLink> {
        let base = self.page_base(url)?;
        let code = random_hex(32)?;
        {
            let mut web = self.web();
            make_room(&mut web.signin_links, LINK_LIMIT, |t| t.issued);
            web.signin_links.insert(
                crypto::hash_client_key(&code),
                Ticket {
                    provider: None,
                    asked_by: actor.to_owned(),
                    issued: Instant::now(),
                },
            );
        }
        self.store.audit(Audit {
            actor,
            action: "web.link",
            target: "status page",
            detail: serde_json::json!({ "at": base }),
        })?;
        Ok(PageLink {
            url: format!("{base}/ui/link/{code}"),
            expires_at: now() + LINK_TTL.as_secs() as i64,
        })
    }

    /// Whether a sign-in link can still be used.
    pub fn signin_link_valid(&self, code: &str) -> bool {
        self.web()
            .signin_links
            .contains_key(&crypto::hash_client_key(code))
    }

    /// Use a sign-in link. What comes back is the session's secret, for the
    /// browser's cookie and nowhere else.
    pub fn signin_with_link(&self, code: &str) -> Op<String> {
        let ticket = self
            .web()
            .signin_links
            .remove(&crypto::hash_client_key(code))
            .ok_or_else(|| {
                OpError::NotFound(
                    "this sign-in link is not valid: it was used already, or it is more than fifteen minutes old".into(),
                )
            })?;
        self.start_session(By::Link {
            asked_by: ticket.asked_by,
        })
    }

    /// A challenge for signing in with any enrolled passkey.
    pub fn signin_begin(&self) -> Op<SigninChallenge> {
        let origin = self.approval_origin()?.ok_or_else(|| {
            OpError::Conflict(
                "no passkey is enrolled, so there is none to sign in with: ask for a link with `homebase web`".into(),
            )
        })?;
        let passkeys: Vec<Passkey> = self
            .credentials()?
            .into_iter()
            .map(|(_, passkey)| passkey)
            .collect();
        let (challenge, state) = self
            .webauthn(&origin)?
            .start_passkey_authentication(&passkeys)
            .map_err(|e| OpError::Internal(anyhow::anyhow!("starting a sign-in: {e}")))?;
        let ceremony = random_hex(16)?;
        let mut web = self.web();
        make_room(&mut web.signing, SIGNIN_LIMIT, |(_, at)| *at);
        web.signing
            .insert(ceremony.clone(), (state, Instant::now()));
        Ok(SigninChallenge {
            ceremony,
            challenge,
        })
    }

    /// Check the passkey's answer and sign the browser in.
    pub fn signin_finish(&self, ceremony: &str, answer: &PublicKeyCredential) -> Op<String> {
        let origin = self
            .approval_origin()?
            .ok_or_else(|| OpError::Conflict("no passkey is enrolled any more".into()))?;
        let (state, _) = self.web().signing.remove(ceremony).ok_or_else(|| {
            OpError::Conflict("the sign-in took too long; load the page again".into())
        })?;
        let used = self.answered(&origin, answer, &state)?;
        self.start_session(By::Passkey {
            id: used.id,
            name: used.name,
        })
    }

    fn start_session(&self, by: By) -> Op<String> {
        let token = random_hex(32)?;
        let (actor, with) = match &by {
            By::Passkey { name, .. } => (format!("passkey:{name}"), "passkey"),
            By::Link { asked_by } => (asked_by.clone(), "link"),
        };
        self.store.audit(Audit {
            actor: &actor,
            action: "web.signin",
            target: "status page",
            detail: serde_json::json!({ "with": with }),
        })?;
        let mut web = self.web();
        make_room(&mut web.sessions, SESSION_LIMIT, |s| s.since);
        web.sessions.insert(
            crypto::hash_client_key(&token),
            Session {
                by,
                since: Instant::now(),
            },
        );
        Ok(token)
    }

    /// The session a cookie names, if it is still good. One a passkey
    /// started ends when that passkey is removed.
    pub fn session(&self, token: &str) -> Option<SessionView> {
        let key = crypto::hash_client_key(token);
        let by = self.web().sessions.get(&key)?.by.clone();
        match by {
            By::Passkey { id, name } => {
                let enrolled = self
                    .store
                    .passkeys()
                    .is_ok_and(|rows| rows.iter().any(|row| row.id == id));
                if !enrolled {
                    self.web().sessions.remove(&key);
                    return None;
                }
                Some(SessionView {
                    how: format!("the passkey \u{201c}{name}\u{201d}"),
                    may_enter_keys: true,
                    actor: format!("passkey:{name}"),
                })
            }
            By::Link { asked_by } => Some(SessionView {
                how: format!("a link from {asked_by}"),
                may_enter_keys: false,
                actor: asked_by,
            }),
        }
    }

    pub fn signout(&self, token: &str) {
        self.web().sessions.remove(&crypto::hash_client_key(token));
    }

    // -- entering a key ---------------------------------------------------------

    /// A link to the page where the key of one provider is entered. Asking
    /// for it takes what storing a key takes; the key itself only ever
    /// travels from the browser to the gateway.
    pub fn key_page(&self, actor: &str, name: &str, url: Option<&str>) -> Op<PageLink> {
        let base = self.page_base(url)?;
        let code = self.key_ticket_for(actor, name)?;
        Ok(PageLink {
            url: format!("{base}/ui/key/{code}"),
            expires_at: now() + LINK_TTL.as_secs() as i64,
        })
    }

    /// The same page for a browser that signed in with a passkey, as a path
    /// on the address it is already at.
    pub fn key_page_for(&self, session: &SessionView, name: &str) -> Op<String> {
        if !session.may_enter_keys {
            return Err(OpError::Forbidden(
                "entering a key from this page takes a sign-in with a passkey; with a link the page only reads. Use `homebase provider key-page` or `homebase provider set-key`".into(),
            ));
        }
        let code = self.key_ticket_for(&session.actor, name)?;
        Ok(format!("/ui/key/{code}"))
    }

    fn key_ticket_for(&self, actor: &str, name: &str) -> Op<String> {
        let provider = self.provider(name)?;
        if provider.source == Source::Config {
            return Err(OpError::Conflict(format!(
                "{name:?} is declared in the config file, and its key is set there"
            )));
        }
        let code = random_hex(32)?;
        {
            let mut web = self.web();
            make_room(&mut web.key_links, LINK_LIMIT, |t| t.issued);
            web.key_links.insert(
                crypto::hash_client_key(&code),
                Ticket {
                    provider: Some(name.to_owned()),
                    asked_by: actor.to_owned(),
                    issued: Instant::now(),
                },
            );
        }
        self.store.audit(Audit {
            actor,
            action: "provider.key_page",
            target: name,
            detail: serde_json::json!({}),
        })?;
        Ok(code)
    }

    /// What the page a key link leads to shows, while the link is good.
    pub fn key_ticket(&self, code: &str) -> Op<KeyPage> {
        let (name, asked_by) = {
            let web = self.web();
            let ticket = web
                .key_links
                .get(&crypto::hash_client_key(code))
                .ok_or_else(no_key_link)?;
            (
                ticket.provider.clone().unwrap_or_default(),
                ticket.asked_by.clone(),
            )
        };
        let provider = self.provider(&name)?;
        Ok(KeyPage {
            origins: unique(&spec_origins(&provider.spec).map_err(invalid)?),
            provider: provider.name,
            template: provider.template,
            current: provider.key,
            asked_by,
            approvals: self.approvals()?.enforced,
        })
    }

    /// Store the key entered on the page. The link is spent once the key is
    /// stored or kept for approval; a key that is refused leaves it usable.
    pub fn key_store(&self, code: &str, key: &str) -> Op<KeyStored> {
        let hash = crypto::hash_client_key(code);
        let ticket = self.web().key_links.remove(&hash).ok_or_else(no_key_link)?;
        let name = ticket.provider.clone().unwrap_or_default();
        let actor = format!("key page ({})", ticket.asked_by);
        match self.set_key(&actor, &name, key) {
            Ok(provider) => Ok(KeyStored::Stored {
                hint: provider.key.map(|key| key.hint).unwrap_or_default(),
            }),
            Err(OpError::ApprovalNeeded(change)) => Ok(KeyStored::Waiting(change)),
            Err(refused) => {
                self.web().key_links.insert(hash, ticket);
                Err(refused)
            }
        }
    }
}

fn no_key_link() -> OpError {
    OpError::NotFound(
        "this link is not valid: it was used already, or it is more than fifteen minutes old"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_are_linked_only_over_https_or_on_this_machine() {
        for (address, origin) in [
            (
                "https://gateway.example.ts.net",
                "https://gateway.example.ts.net",
            ),
            (
                "https://gateway.example.ts.net:8443/v1/",
                "https://gateway.example.ts.net:8443",
            ),
            ("http://localhost:8787", "http://localhost:8787"),
            ("http://127.0.0.1:8787/", "http://127.0.0.1:8787"),
            ("http://[::1]:8787", "http://[::1]:8787"),
            ("https://10.0.0.5:8787", "https://10.0.0.5:8787"),
        ] {
            assert_eq!(page_origin(address).unwrap(), origin, "{address}");
        }
        for address in [
            "http://gateway.example.ts.net",
            "http://10.0.0.5:8787",
            "http://localhost.example.com",
            "ftp://localhost",
            "gateway",
            "",
        ] {
            assert!(page_origin(address).is_err(), "{address}");
        }
    }

    #[test]
    fn this_machine_is_told_from_others_by_name_or_number() {
        for host in [
            "localhost",
            "localhost:8787",
            "LOCALHOST:1",
            "app.localhost",
            "127.0.0.1",
            "127.0.0.1:8787",
            "127.8.9.1",
            "[::1]",
            "[::1]:8787",
        ] {
            assert!(is_this_machine(host), "{host}");
        }
        for host in [
            "gateway.example.ts.net",
            "gateway.example.ts.net:443",
            "localhost.example.com",
            "notlocalhost",
            "10.0.0.5:8787",
            "[fd7a::1]:8787",
            "",
        ] {
            assert!(!is_this_machine(host), "{host}");
        }
    }

    #[test]
    fn the_oldest_gives_way_when_there_is_no_room() {
        let start = Instant::now();
        let mut map: HashMap<u32, Instant> = HashMap::new();
        for n in 0..5 {
            make_room(&mut map, 3, |at| *at);
            map.insert(n, start + Duration::from_secs(u64::from(n)));
        }
        let mut kept: Vec<u32> = map.into_keys().collect();
        kept.sort_unstable();
        assert_eq!(kept, [2, 3, 4]);
    }
}
