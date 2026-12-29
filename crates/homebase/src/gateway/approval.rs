//! Approvals: a sensitive change waits until a person approves it with a
//! passkey.
//!
//! A client key, the admin socket and a tailnet identity all prove which
//! machine or account is asking, and an agent running on that machine passes
//! every one of them. A passkey assertion with user verification is the one
//! proof here that a person was present, and the gateway can check it
//! itself. So the changes that could hand a provider key to someone else,
//! lock the owner out or make a new administrator are kept as pending
//! records whoever asks for them, and are applied only when a page served
//! by the gateway returns a valid assertion for that one change.
//!
//! Approvals are enforced from the moment a passkey is enrolled. Until then
//! every change is applied at once, as before.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use homebase_api::{
    ALL_MCP_SERVERS, AddPasskey, Approvals, CreateClient, CreateMcpServer, CreateProvider,
    CreatedClient, Detail, Enrolment, EventKind, PasskeyView, PendingChange, PendingState, Role,
    RotateClient, UpdateMcpServer, UpdateProvider,
};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Url, Uuid,
    Webauthn, WebauthnBuilder,
};

use super::{DATABASE, Gateway, Op, OpError, PUBLIC_URL, invalid, spec_origins, unique};
use crate::config::validate_name;
use crate::crypto;
use crate::scope::Scope;
use crate::store::{Audit, PasskeyRow, PendingRow, Store, now};

pub use crate::store::PasskeyReset;

/// How long a change waits for approval before it is given up on.
const PENDING_TTL: i64 = 24 * 3600;
/// How many changes may wait at once.
const PENDING_LIMIT: usize = 50;
/// How long decided changes are kept to be looked at.
const KEEP_DECIDED: i64 = 30 * 24 * 3600;
/// How long the page for enrolling a passkey works.
const TICKET_TTL: Duration = Duration::from_secs(15 * 60);
/// How long a browser has to answer a challenge.
const CEREMONY_TTL: Duration = Duration::from_secs(5 * 60);
/// The most enrolments or challenges held in memory at once.
const CEREMONY_LIMIT: usize = 64;

/// The `meta` keys: the address the passkeys belong to, and the one user
/// they all identify.
const ORIGIN: &str = "approval_origin";
const USER: &str = "approval_user";

/// A sensitive change, as it is kept until it is approved. It may hold a
/// provider key, so it is only ever stored sealed.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum Operation {
    CreateProvider {
        req: CreateProvider,
    },
    UpdateProvider {
        name: String,
        req: UpdateProvider,
    },
    RemoveProvider {
        name: String,
    },
    SetKey {
        name: String,
        key: String,
    },
    ClearKey {
        name: String,
    },
    CreateClient {
        req: CreateClient,
    },
    /// A new secret for an administrator's key.
    RotateClient {
        name: String,
        req: RotateClient,
    },
    AddPasskey {
        name: String,
    },
    RemovePasskey {
        id: String,
    },
    CreateMcpServer {
        req: CreateMcpServer,
    },
    UpdateMcpServer {
        name: String,
        req: UpdateMcpServer,
    },
    RemoveMcpServer {
        name: String,
    },
    SetMcpKey {
        name: String,
        key: String,
    },
    ClearMcpKey {
        name: String,
    },
    /// The whole list of MCP servers a client key may reach from then on.
    SetClientGrants {
        name: String,
        mcp: Vec<String>,
    },
}

/// What approving a change produced, beyond the change itself.
pub enum Applied {
    Done,
    /// A client key, shown once to the person who approved it.
    Client(Box<CreatedClient>),
    /// Where the passkey that was allowed is enrolled.
    Enrolment(Enrolment),
}

/// A permission to enrol one passkey, held in memory until it is used.
struct Ticket {
    name: String,
    origin: String,
    /// Issued while no passkey existed, and good only while none does.
    first: bool,
    issued: Instant,
}

/// What is under way in browsers: nothing here survives a restart.
#[derive(Default)]
pub(super) struct Ceremonies {
    tickets: HashMap<[u8; 32], Ticket>,
    enrolling: HashMap<[u8; 32], (PasskeyRegistration, Instant)>,
    approving: HashMap<String, (PasskeyAuthentication, Instant)>,
}

impl Ceremonies {
    fn sweep(&mut self) {
        self.tickets.retain(|_, t| t.issued.elapsed() < TICKET_TTL);
        self.enrolling
            .retain(|_, (_, at)| at.elapsed() < CEREMONY_TTL);
        self.approving
            .retain(|_, (_, at)| at.elapsed() < CEREMONY_TTL);
    }

    fn full(&self) -> bool {
        self.tickets.len() + self.enrolling.len() + self.approving.len() >= CEREMONY_LIMIT
    }
}

/// The address passkeys can belong to: one a browser will give a passkey
/// to. That is an HTTPS address with a name, or this machine by name.
fn passkey_origin(address: &str) -> anyhow::Result<String> {
    let url = Url::parse(address.trim())
        .map_err(|e| anyhow::anyhow!("{address:?} is not an address: {e}"))?;
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if host.is_empty() || host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        anyhow::bail!(
            "a passkey belongs to a name, not a number: use the gateway's HTTPS name (for example the one Tailscale Serve gives it), or http://localhost on the machine itself"
        );
    }
    let local = host == "localhost" || host.ends_with(".localhost");
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => anyhow::bail!(
            "browsers only use passkeys over HTTPS, or on http://localhost: {address:?} is neither"
        ),
    }
    Ok(url.origin().ascii_serialization())
}

/// Remove every passkey of the gateway whose state is in `state_dir`, by
/// writing to its database directly: the way back when every passkey is
/// lost. Nothing but the right to write that file is asked for, which is
/// what the gateway's own user has and a client key or the admin socket
/// does not give.
pub fn reset_passkeys(
    state_dir: &std::path::Path,
    by: Option<&str>,
) -> anyhow::Result<PasskeyReset> {
    use std::os::unix::fs::MetadataExt;

    let path = state_dir.join(DATABASE);
    let before = std::fs::metadata(&path)
        .ok()
        .filter(|found| found.is_file())
        .ok_or_else(|| anyhow::anyhow!("there is no gateway database at {}", path.display()))?;
    let actor = match by {
        Some(user) => format!("passkey reset by {user}"),
        None => "passkey reset".to_owned(),
    };
    let reset = Store::reset_passkeys(&path, &actor, &[ORIGIN])?;
    // Run as root against a stopped gateway, SQLite may leave its side files
    // behind in root's name, and the gateway could not open them then.
    for suffix in ["-wal", "-shm"] {
        let mut side = path.clone().into_os_string();
        side.push(suffix);
        if let Ok(found) = std::fs::metadata(&side)
            && (found.uid(), found.gid()) != (before.uid(), before.gid())
        {
            let _ = std::os::unix::fs::chown(&side, Some(before.uid()), Some(before.gid()));
        }
    }
    Ok(reset)
}

/// A value for one page's content security policy.
pub(crate) fn page_nonce() -> String {
    random_hex(16).unwrap_or_default()
}

pub(super) fn random_hex(bytes: usize) -> anyhow::Result<String> {
    let mut raw = vec![0u8; bytes];
    aws_lc_rs::rand::fill(&mut raw)
        .map_err(|_| anyhow::anyhow!("the system random generator failed"))?;
    Ok(hex::encode(raw))
}

/// A list of granted MCP servers, as a person would say it.
fn grants_in_words(servers: &[String]) -> String {
    if servers.iter().any(|server| server == ALL_MCP_SERVERS) {
        "every MCP server, including ones added later".to_owned()
    } else if servers.is_empty() {
        "none".to_owned()
    } else {
        // `notes` is the whole server; `notes/search*` is its tools whose
        // names match. Grants are kept sorted, so a server's are together.
        let mut said: Vec<(&str, Vec<&str>)> = Vec::new();
        for grant in servers {
            let (server, tools) = match grant.split_once('/') {
                None => (grant.as_str(), None),
                Some((server, tools)) => (server, Some(tools)),
            };
            match said.last_mut() {
                Some((last, named)) if *last == server => named.extend(tools),
                _ => said.push((server, tools.into_iter().collect())),
            }
        }
        said.iter()
            .map(|(server, tools)| match tools.as_slice() {
                [] => format!("{server} (every tool)"),
                tools => format!("{server} (tools named {})", tools.join(", ")),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A length of time in its largest unit that divides it: `36 hours`.
fn span_in_words(secs: u64) -> String {
    let (count, unit) = match secs {
        s if s % 86_400 == 0 => (s / 86_400, "day"),
        s if s % 3600 == 0 => (s / 3600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

fn detail(label: &str, value: impl Into<String>) -> Detail {
    Detail {
        label: label.to_owned(),
        value: value.into(),
    }
}

fn pending_context(id: &str) -> Vec<u8> {
    format!("pending-change\n{id}").into_bytes()
}

fn passkey_view(row: &PasskeyRow) -> PasskeyView {
    PasskeyView {
        id: row.id.chars().take(12).collect(),
        name: row.name.clone(),
        added_at: row.added_at,
        used_at: row.used_at,
    }
}

impl Gateway {
    fn ceremonies(&self) -> std::sync::MutexGuard<'_, Ceremonies> {
        let mut held = self.ceremonies.lock().unwrap_or_else(|e| e.into_inner());
        held.sweep();
        held
    }

    pub(super) fn webauthn(&self, origin: &str) -> Op<Webauthn> {
        let url = Url::parse(origin).map_err(|e| OpError::Invalid(e.to_string()))?;
        let host = url
            .host_str()
            .ok_or_else(|| OpError::Invalid(format!("{origin:?} has no host")))?
            .to_owned();
        WebauthnBuilder::new(&host, &url)
            .and_then(|builder| builder.rp_name("homebase").build())
            .map_err(|e| OpError::Internal(anyhow::anyhow!("setting up passkeys: {e}")))
    }

    /// The stored passkeys, as the library reads them.
    pub(super) fn credentials(&self) -> Op<Vec<(PasskeyRow, Passkey)>> {
        let mut out = Vec::new();
        for row in self.store.passkeys()? {
            let passkey = serde_json::from_str(&row.credential).map_err(|e| {
                OpError::Internal(anyhow::anyhow!("the stored passkey {:?}: {e}", row.name))
            })?;
            out.push((row, passkey));
        }
        Ok(out)
    }

    /// The address approvals happen at: where the passkeys were enrolled.
    /// With no passkey there is none, whatever an earlier one left behind.
    pub(super) fn approval_origin(&self) -> Op<Option<String>> {
        if self.store.passkeys()?.is_empty() {
            return Ok(None);
        }
        Ok(self.store.meta(ORIGIN)?)
    }

    fn sweep_pending(&self) -> Op<()> {
        let at = now();
        if self.store.expire_pending(at, at - KEEP_DECIDED)? > 0 {
            self.events.emit(EventKind::ApprovalsChanged);
        }
        Ok(())
    }

    fn pending_view(&self, row: &PendingRow, origin: Option<&str>) -> PendingChange {
        let state = match row.state.parse() {
            Ok(PendingState::Pending) if row.expires_at <= now() => PendingState::Expired,
            Ok(state) => state,
            Err(_) => PendingState::Failed,
        };
        PendingChange {
            id: row.id.clone(),
            action: row.action.clone(),
            target: row.target.clone(),
            summary: row.summary.clone(),
            details: serde_json::from_str(&row.details).unwrap_or_default(),
            requested_by: row.actor.clone(),
            requested_at: row.created_at,
            expires_at: row.expires_at,
            state,
            approve_url: origin
                .filter(|_| state == PendingState::Pending)
                .map(|origin| format!("{origin}/ui/approve/{}", row.id)),
            decided_at: row.decided_at,
            decided_by: row.decided_by.clone(),
            note: row.note.clone(),
        }
    }

    // -- what callers see -----------------------------------------------------

    pub fn approvals(&self) -> Op<Approvals> {
        let passkeys = self.store.passkeys()?.len();
        Ok(Approvals {
            enforced: passkeys > 0,
            passkeys,
            origin: self.approval_origin()?,
            pending: self.store.pending_count()?,
        })
    }

    pub fn passkeys(&self) -> Op<Vec<PasskeyView>> {
        Ok(self.store.passkeys()?.iter().map(passkey_view).collect())
    }

    pub fn pending_changes(&self, all: bool) -> Op<Vec<PendingChange>> {
        self.sweep_pending()?;
        let origin = self.approval_origin()?;
        Ok(self
            .store
            .pending_list(all, 200)?
            .iter()
            .map(|row| self.pending_view(row, origin.as_deref()))
            .collect())
    }

    pub fn pending_change(&self, id: &str) -> Op<PendingChange> {
        self.sweep_pending()?;
        let row = self.pending_row(id)?;
        Ok(self.pending_view(&row, self.approval_origin()?.as_deref()))
    }

    fn pending_row(&self, id: &str) -> Op<PendingRow> {
        self.store
            .pending(id)?
            .ok_or_else(|| OpError::NotFound(format!("there is no pending change {id:?}")))
    }

    /// Give up a change that is waiting. Whoever may ask for a change may
    /// take it back, and so may the person looking at it.
    pub fn withdraw_pending(&self, actor: &str, id: &str) -> Op<PendingChange> {
        self.sweep_pending()?;
        let row = self.pending_row(id)?;
        let withdrawn = self.store.decide_pending(
            Audit {
                actor,
                action: "approval.deny",
                target: id,
                detail: serde_json::json!({ "action": row.action, "target": row.target }),
            },
            id,
            PendingState::Denied.as_str(),
            actor,
            None,
        )?;
        if !withdrawn {
            return Err(OpError::Conflict(format!(
                "the change {id:?} is not waiting any more"
            )));
        }
        self.ceremonies().approving.remove(id);
        self.events.emit(EventKind::ApprovalsChanged);
        self.pending_change(id)
    }

    // -- the gate -------------------------------------------------------------

    /// Let a sensitive change through, or keep it for approval. `Ok` means
    /// approvals are not enforced and the caller should go ahead; otherwise
    /// the change is now waiting, and the error says where it is approved.
    pub(super) fn gate(&self, actor: &str, op: Operation) -> Op<()> {
        if self.store.passkeys()?.is_empty() {
            return Ok(());
        }
        Err(OpError::ApprovalNeeded(Box::new(self.hold(actor, &op)?)))
    }

    fn hold(&self, actor: &str, op: &Operation) -> Op<PendingChange> {
        self.sweep_pending()?;
        if self.store.pending_count()? >= PENDING_LIMIT {
            return Err(OpError::Conflict(format!(
                "{PENDING_LIMIT} changes are already waiting for approval; approve or withdraw some first"
            )));
        }
        let (action, target, summary, details) = self.describe(op)?;
        let id = random_hex(16)?;
        let plain = serde_json::to_vec(op).map_err(anyhow::Error::from)?;
        let sealed = self.sealer.seal(&pending_context(&id), &plain)?;
        let at = now();
        let row = PendingRow {
            id: id.clone(),
            action: action.to_owned(),
            target,
            summary,
            details: serde_json::to_string(&details).map_err(anyhow::Error::from)?,
            actor: actor.to_owned(),
            created_at: at,
            expires_at: at + PENDING_TTL,
            state: PendingState::Pending.as_str().to_owned(),
            nonce: sealed.nonce.to_vec(),
            payload: sealed.ciphertext,
            decided_at: None,
            decided_by: None,
            note: None,
        };
        self.store.insert_pending(
            Audit {
                actor,
                action: "approval.request",
                target: &id,
                detail: serde_json::json!({ "action": row.action, "target": row.target }),
            },
            &row,
        )?;
        self.events.emit(EventKind::ApprovalsChanged);
        Ok(self.pending_view(&row, self.approval_origin()?.as_deref()))
    }

    /// A change in words, with what a person should check before approving.
    fn describe(&self, op: &Operation) -> Op<(&'static str, String, String, Vec<Detail>)> {
        let origins_of =
            |spec| -> Op<String> { Ok(unique(&spec_origins(spec).map_err(invalid)?).join(", ")) };
        // A provider that signs lends the gateway's own AWS credentials to
        // every client key that may reach it: say so to whoever approves.
        let signs = |spec: &homebase_api::ProviderSpec| -> Option<Detail> {
            let sign = crate::config::resolve_provider(spec, None).ok()?.sign?;
            Some(detail(
                "Signs requests with",
                format!(
                    "the gateway's own AWS credentials, for {} in {}",
                    sign.service, sign.region
                ),
            ))
        };
        let mcp_key_of = |name: &str| -> Op<Option<String>> {
            Ok(self
                .store
                .mcp_server(name)?
                .and_then(|row| row.key)
                .map(|key| key.fingerprint))
        };
        let key_of = |name: &str| -> Op<Option<String>> {
            Ok(self
                .store
                .provider(name)?
                .and_then(|row| row.key)
                .map(|key| key.fingerprint))
        };
        Ok(match op {
            Operation::CreateProvider { req } => {
                let mut details = Vec::new();
                if let Some(spec) = &req.spec {
                    details.push(detail("Sends requests to", origins_of(spec)?));
                    details.extend(signs(spec));
                } else if let Some(template) = self
                    .templates
                    .iter()
                    .find(|template| Some(&template.id) == req.template.as_ref())
                {
                    details.push(detail("Sends requests to", origins_of(&template.spec)?));
                    details.extend(signs(&template.spec));
                }
                if let Some(template) = &req.template {
                    details.push(detail("Starting from the template", template.clone()));
                }
                (
                    "provider.create",
                    req.name.clone(),
                    if req.spec.is_some() {
                        format!("Add the provider {:?} with addresses of its own", req.name)
                    } else {
                        format!(
                            "Add the provider {:?}, which signs with the gateway's AWS credentials",
                            req.name
                        )
                    },
                    details,
                )
            }
            Operation::UpdateProvider { name, req } => {
                let row = self.stored(name)?;
                let mut details = vec![detail("Sends requests to now", origins_of(&row.spec)?)];
                if let Some(spec) = &req.spec {
                    details.push(detail("Would send requests to", origins_of(spec)?));
                    details.extend(signs(spec));
                }
                if key_of(name)?.is_some() {
                    details.push(detail(
                        "Stored key",
                        "stays bound to the old addresses; the new ones get it only if it is entered again",
                    ));
                }
                (
                    "provider.update",
                    name.clone(),
                    format!("Change where the provider {name:?} sends requests"),
                    details,
                )
            }
            Operation::RemoveProvider { name } => {
                let row = self.stored(name)?;
                (
                    "provider.remove",
                    name.clone(),
                    format!("Remove the provider {name:?}"),
                    vec![
                        detail("Sends requests to", origins_of(&row.spec)?),
                        detail(
                            "Stored key",
                            if row.key.is_some() {
                                "removed with it"
                            } else {
                                "none"
                            },
                        ),
                    ],
                )
            }
            Operation::SetKey { name, key } => (
                "provider.set_key",
                name.clone(),
                format!("Replace the key of the provider {name:?}"),
                vec![
                    detail(
                        "Fingerprint of the key now",
                        key_of(name)?.unwrap_or_default(),
                    ),
                    detail(
                        "Fingerprint of the new key",
                        self.sealer.fingerprint(key.as_bytes()),
                    ),
                ],
            ),
            Operation::ClearKey { name } => (
                "provider.clear_key",
                name.clone(),
                format!("Delete the key of the provider {name:?}"),
                vec![detail(
                    "Fingerprint of the key",
                    key_of(name)?.unwrap_or_default(),
                )],
            ),
            Operation::CreateClient { req } => (
                "client.create",
                req.name.clone(),
                format!(
                    "Create the client key {:?} with the {} role",
                    req.name, req.role
                ),
                {
                    // What the key will reach is what is being approved.
                    let rules = match &req.allow {
                        Some(rules) => Scope::parse(rules).map_err(invalid)?.rules(),
                        None => Scope::everything().rules(),
                    };
                    let mut details = vec![
                        detail("May send inference to", crate::scope::in_words(&rules)),
                        detail(
                            "The new key",
                            "shown once, on the approval page, to whoever approves",
                        ),
                    ];
                    if let Some(at) = req.expires_at {
                        details.insert(
                            1,
                            detail(
                                "Stops working",
                                format!("{} UTC", homebase_app_state::format::date_time(at)),
                            ),
                        );
                    }
                    details
                },
            ),
            Operation::RotateClient { name, req } => (
                "client.rotate",
                name.clone(),
                format!("Give the client key {name:?}, an administrator's, a new secret"),
                vec![
                    detail(
                        "The secret it has now",
                        match req.keep_old_for.filter(|secs| *secs > 0) {
                            Some(secs) => format!(
                                "goes on working for {} after this is approved",
                                span_in_words(secs)
                            ),
                            None => "stops working when this is approved".to_owned(),
                        },
                    ),
                    detail(
                        "The new key",
                        "shown once, on the approval page, to whoever approves",
                    ),
                ],
            ),
            Operation::AddPasskey { name } => (
                "passkey.add",
                name.clone(),
                format!("Allow another passkey, {name:?}, to approve changes"),
                vec![detail(
                    "Next",
                    "approving gives a link, good for fifteen minutes, where the new passkey is enrolled",
                )],
            ),
            Operation::RemovePasskey { id } => {
                let rows = self.store.passkeys()?;
                let row = rows
                    .iter()
                    .find(|row| row.id == *id)
                    .ok_or_else(|| OpError::NotFound("there is no such passkey".into()))?;
                let mut details = vec![detail("Passkey", passkey_view(row).id)];
                if rows.len() == 1 {
                    details.push(detail(
                        "This is the last passkey",
                        "without one, changes are applied without approval again",
                    ));
                }
                (
                    "passkey.remove",
                    row.name.clone(),
                    format!("Remove the passkey {:?}", row.name),
                    details,
                )
            }
            Operation::CreateMcpServer { req } => (
                "mcp_server.create",
                req.name.clone(),
                format!("Add the MCP server {:?}", req.name),
                vec![
                    detail("Sends requests to", req.spec.url.clone()),
                    detail(
                        "Reached by",
                        "no client key, until one is granted this server",
                    ),
                ],
            ),
            Operation::UpdateMcpServer { name, req } => {
                let row = self.stored_mcp_server(name)?;
                let mut details = vec![detail("Sends requests to now", row.spec.url.clone())];
                if let Some(spec) = &req.spec {
                    details.push(detail("Would send requests to", spec.url.clone()));
                }
                if row.key.is_some() {
                    details.push(detail(
                        "Stored key",
                        "stays bound to the old address; the new one gets it only if it is entered again",
                    ));
                }
                (
                    "mcp_server.update",
                    name.clone(),
                    format!("Change where the MCP server {name:?} sends requests"),
                    details,
                )
            }
            Operation::RemoveMcpServer { name } => {
                let row = self.stored_mcp_server(name)?;
                (
                    "mcp_server.remove",
                    name.clone(),
                    format!("Remove the MCP server {name:?}"),
                    vec![
                        detail("Sends requests to", row.spec.url.clone()),
                        detail(
                            "Stored key",
                            if row.key.is_some() {
                                "removed with it"
                            } else {
                                "none"
                            },
                        ),
                        detail("Grants", "taken from every client key that has one"),
                    ],
                )
            }
            Operation::SetMcpKey { name, key } => (
                "mcp_server.set_key",
                name.clone(),
                format!("Replace the key of the MCP server {name:?}"),
                vec![
                    detail(
                        "Fingerprint of the key now",
                        mcp_key_of(name)?.unwrap_or_default(),
                    ),
                    detail(
                        "Fingerprint of the new key",
                        self.sealer.fingerprint(key.as_bytes()),
                    ),
                ],
            ),
            Operation::ClearMcpKey { name } => (
                "mcp_server.clear_key",
                name.clone(),
                format!("Delete the key of the MCP server {name:?}"),
                vec![detail(
                    "Fingerprint of the key",
                    mcp_key_of(name)?.unwrap_or_default(),
                )],
            ),
            Operation::SetClientGrants { name, mcp } => {
                let now = self
                    .store
                    .clients()?
                    .into_iter()
                    .find(|row| row.name == *name)
                    .map(|row| row.mcp)
                    .unwrap_or_default();
                (
                    "client.grant",
                    name.clone(),
                    format!("Let the client key {name:?} reach more MCP servers or tools"),
                    vec![
                        detail("Reaches now", grants_in_words(&now)),
                        detail("Would reach", grants_in_words(mcp)),
                        detail(
                            "Each server's key",
                            "is used for this client's calls; the client never sees it",
                        ),
                    ],
                )
            }
        })
    }

    /// Make a change that was approved.
    fn apply(&self, actor: &str, op: Operation) -> Op<Applied> {
        Ok(match op {
            Operation::CreateProvider { req } => {
                self.create_provider_now(actor, req)?;
                Applied::Done
            }
            Operation::UpdateProvider { name, req } => {
                self.update_provider_now(actor, &name, req)?;
                Applied::Done
            }
            Operation::RemoveProvider { name } => {
                self.remove_provider_now(actor, &name)?;
                Applied::Done
            }
            Operation::SetKey { name, key } => {
                self.set_key_now(actor, &name, &key)?;
                Applied::Done
            }
            Operation::ClearKey { name } => {
                self.clear_key_now(actor, &name)?;
                Applied::Done
            }
            Operation::CreateClient { req } => {
                Applied::Client(Box::new(self.create_client_now(actor, req)?))
            }
            Operation::RotateClient { name, req } => {
                Applied::Client(Box::new(self.rotate_client_now(actor, &name, req)?))
            }
            Operation::AddPasskey { name } => {
                let origin = self
                    .approval_origin()?
                    .ok_or_else(|| OpError::Conflict("no passkey is enrolled any more".into()))?;
                Applied::Enrolment(self.invite(actor, name, origin, false)?)
            }
            Operation::RemovePasskey { id } => {
                self.remove_passkey_now(actor, &id)?;
                Applied::Done
            }
            Operation::CreateMcpServer { req } => {
                self.create_mcp_server_now(actor, req)?;
                Applied::Done
            }
            Operation::UpdateMcpServer { name, req } => {
                self.update_mcp_server_now(actor, &name, req)?;
                Applied::Done
            }
            Operation::RemoveMcpServer { name } => {
                self.remove_mcp_server_now(actor, &name)?;
                Applied::Done
            }
            Operation::SetMcpKey { name, key } => {
                self.set_mcp_key_now(actor, &name, &key)?;
                Applied::Done
            }
            Operation::ClearMcpKey { name } => {
                self.clear_mcp_key_now(actor, &name)?;
                Applied::Done
            }
            Operation::SetClientGrants { name, mcp } => {
                self.set_client_grants_now(actor, &name, &mcp)?;
                Applied::Done
            }
        })
    }

    // -- passkeys -------------------------------------------------------------

    /// Begin enrolling a passkey. The first can only be asked for on the
    /// machine itself (`local`), because nothing yet exists to approve it
    /// with; every later one waits for an existing passkey.
    pub fn add_passkey(&self, actor: &str, local: bool, req: AddPasskey) -> Op<Enrolment> {
        validate_name("passkey", &req.name).map_err(invalid)?;
        let existing = self.store.passkeys()?;
        if existing.iter().any(|row| row.name == req.name) {
            return Err(OpError::Conflict(format!(
                "a passkey named {:?} already exists",
                req.name
            )));
        }
        let asked = req
            .url
            .as_deref()
            .map(passkey_origin)
            .transpose()
            .map_err(invalid)?;
        if let Some(origin) = self.approval_origin()? {
            if asked.is_some_and(|asked| asked != origin) {
                return Err(OpError::Invalid(format!(
                    "the passkeys of this gateway belong to {origin}, and a new one must too"
                )));
            }
            self.gate(actor, Operation::AddPasskey { name: req.name })?;
            return Err(OpError::Conflict("no passkey is enrolled any more".into()));
        }
        if !local {
            return Err(OpError::Forbidden(
                "the first passkey can only be enrolled from the machine the gateway runs on: run `homebase passkey add` there".into(),
            ));
        }
        let origin = match asked {
            Some(origin) => origin,
            None => {
                let public = match &self.config.public_url {
                    Some(url) => Some(url.clone()),
                    None => self.store.meta(PUBLIC_URL)?,
                };
                let public = public.ok_or_else(|| {
                    OpError::Invalid(
                        "say which address the gateway is opened at in a browser, with --url: its HTTPS name (for example the one Tailscale Serve gives it), or http://localhost:<port> on the machine itself".into(),
                    )
                })?;
                passkey_origin(&public).map_err(invalid)?
            }
        };
        self.invite(actor, req.name, origin, true)
    }

    /// Issue the page where one passkey is enrolled.
    fn invite(&self, actor: &str, name: String, origin: String, first: bool) -> Op<Enrolment> {
        let code = random_hex(32)?;
        {
            let mut held = self.ceremonies();
            if held.full() {
                return Err(OpError::Conflict(
                    "too many enrolments and approvals are under way; try again in a few minutes"
                        .into(),
                ));
            }
            held.tickets.insert(
                crypto::hash_client_key(&code),
                Ticket {
                    name: name.clone(),
                    origin: origin.clone(),
                    first,
                    issued: Instant::now(),
                },
            );
        }
        self.store.audit(Audit {
            actor,
            action: "passkey.invite",
            target: &name,
            detail: serde_json::json!({ "origin": origin }),
        })?;
        Ok(Enrolment {
            url: format!("{origin}/ui/enrol/{code}"),
            expires_at: now() + TICKET_TTL.as_secs() as i64,
        })
    }

    /// The name on a ticket that is still good, for the page to show.
    pub fn enrolment_name(&self, code: &str) -> Op<String> {
        self.ticket(code).map(|(name, _, _)| name)
    }

    fn ticket(&self, code: &str) -> Op<(String, String, bool)> {
        let held = self.ceremonies();
        let ticket = held
            .tickets
            .get(&crypto::hash_client_key(code))
            .ok_or_else(|| {
                OpError::NotFound(
                    "this enrolment link is not valid: it was used already, or it is more than fifteen minutes old".into(),
                )
            })?;
        Ok((ticket.name.clone(), ticket.origin.clone(), ticket.first))
    }

    pub fn enrol_begin(&self, code: &str) -> Op<CreationChallengeResponse> {
        let (name, origin, first) = self.ticket(code)?;
        let existing = self.credentials()?;
        if first && !existing.is_empty() {
            return Err(OpError::Conflict(
                "a passkey was enrolled since this link was made; ask for a new one".into(),
            ));
        }
        let user = match self
            .store
            .meta(USER)?
            .and_then(|id| id.parse::<Uuid>().ok())
        {
            Some(user) => user,
            None => {
                let user = Uuid::new_v4();
                self.store.set_meta(USER, &user.to_string())?;
                user
            }
        };
        let exclude = existing
            .iter()
            .map(|(_, passkey)| passkey.cred_id().clone())
            .collect();
        let (challenge, state) = self
            .webauthn(&origin)?
            .start_passkey_registration(user, "homebase", &name, Some(exclude))
            .map_err(|e| OpError::Internal(anyhow::anyhow!("starting an enrolment: {e}")))?;
        self.ceremonies()
            .enrolling
            .insert(crypto::hash_client_key(code), (state, Instant::now()));
        Ok(challenge)
    }

    pub fn enrol_finish(
        &self,
        code: &str,
        answer: &RegisterPublicKeyCredential,
    ) -> Op<PasskeyView> {
        let (name, origin, first) = self.ticket(code)?;
        let key = crypto::hash_client_key(code);
        let (state, _) = self.ceremonies().enrolling.remove(&key).ok_or_else(|| {
            OpError::Conflict("the enrolment took too long; load the page again".into())
        })?;
        let passkey = self
            .webauthn(&origin)?
            .finish_passkey_registration(answer, &state)
            .map_err(|e| OpError::Invalid(format!("the passkey was not accepted: {e}")))?;
        let existing = self.store.passkeys()?;
        if first && !existing.is_empty() {
            return Err(OpError::Conflict(
                "a passkey was enrolled since this link was made; ask for a new one".into(),
            ));
        }
        let row = PasskeyRow {
            id: hex::encode(AsRef::<[u8]>::as_ref(passkey.cred_id())),
            name: name.clone(),
            credential: serde_json::to_string(&passkey).map_err(anyhow::Error::from)?,
            added_at: now(),
            used_at: None,
        };
        // The ticket is spent whether or not the write succeeds.
        self.ceremonies().tickets.remove(&key);
        self.store.insert_passkey(
            Audit {
                actor: "enrolment page",
                action: "passkey.add",
                target: &name,
                detail: serde_json::json!({ "id": passkey_view(&row).id, "origin": origin, "first": first }),
            },
            &row,
        )?;
        if existing.is_empty() {
            self.store.set_meta(ORIGIN, &origin)?;
            tracing::info!(passkey = %name, %origin, "the first passkey is enrolled: sensitive changes now wait for approval");
        }
        self.events.emit(EventKind::ApprovalsChanged);
        Ok(passkey_view(&row))
    }

    /// Remove a passkey, named or by the start of its id. This always waits
    /// for approval: a passkey exists, so approvals are enforced.
    pub fn remove_passkey(&self, actor: &str, which: &str) -> Op<()> {
        let rows = self.store.passkeys()?;
        let mut matching = rows
            .iter()
            .filter(|row| row.name == which || (which.len() >= 6 && row.id.starts_with(which)));
        let row = matching
            .next()
            .ok_or_else(|| OpError::NotFound(format!("there is no passkey {which:?}")))?;
        if matching.next().is_some() {
            return Err(OpError::Invalid(format!(
                "{which:?} matches more than one passkey"
            )));
        }
        self.gate(actor, Operation::RemovePasskey { id: row.id.clone() })?;
        self.remove_passkey_now(actor, &row.id)
    }

    fn remove_passkey_now(&self, actor: &str, id: &str) -> Op<()> {
        let rows = self.store.passkeys()?;
        let row = rows
            .iter()
            .find(|row| row.id == id)
            .ok_or_else(|| OpError::NotFound("there is no such passkey".into()))?;
        self.store.delete_passkey(
            Audit {
                actor,
                action: "passkey.remove",
                target: &row.name,
                detail: serde_json::json!({ "id": passkey_view(row).id, "last": rows.len() == 1 }),
            },
            id,
        )?;
        if rows.len() == 1 {
            tracing::warn!(
                "the last passkey was removed: sensitive changes are applied without approval again"
            );
        }
        self.events.emit(EventKind::ApprovalsChanged);
        Ok(())
    }

    // -- approving ------------------------------------------------------------

    /// A change that can still be approved, and the address it is approved at.
    fn waiting(&self, id: &str) -> Op<(PendingRow, String)> {
        self.sweep_pending()?;
        let row = self.pending_row(id)?;
        if row.state != PendingState::Pending.as_str() {
            return Err(OpError::Conflict(format!(
                "this change is not waiting any more: it was {}",
                row.state
            )));
        }
        let origin = self.approval_origin()?.ok_or_else(|| {
            OpError::Conflict(
                "no passkey is enrolled any more, so nothing can be approved: ask for the change again and it is made at once".into(),
            )
        })?;
        Ok((row, origin))
    }

    /// A challenge for approving one change. The answer to it approves that
    /// change and no other.
    pub fn approve_begin(&self, id: &str) -> Op<RequestChallengeResponse> {
        let (_, origin) = self.waiting(id)?;
        let passkeys: Vec<Passkey> = self
            .credentials()?
            .into_iter()
            .map(|(_, passkey)| passkey)
            .collect();
        let (challenge, state) = self
            .webauthn(&origin)?
            .start_passkey_authentication(&passkeys)
            .map_err(|e| OpError::Internal(anyhow::anyhow!("starting an approval: {e}")))?;
        let mut held = self.ceremonies();
        if held.full() && !held.approving.contains_key(id) {
            return Err(OpError::Conflict(
                "too many enrolments and approvals are under way; try again in a few minutes"
                    .into(),
            ));
        }
        held.approving
            .insert(id.to_owned(), (state, Instant::now()));
        Ok(challenge)
    }

    /// Check a passkey's answer to a challenge, and say which passkey gave
    /// it. Refused unless the passkey is enrolled here and checked who was
    /// using it.
    pub(super) fn answered(
        &self,
        origin: &str,
        answer: &PublicKeyCredential,
        state: &PasskeyAuthentication,
    ) -> Op<PasskeyRow> {
        let refused =
            |why: String| OpError::Forbidden(format!("the passkey was not accepted: {why}"));
        let result = self
            .webauthn(origin)?
            .finish_passkey_authentication(answer, state)
            .map_err(|e| refused(e.to_string()))?;
        // A touch is not enough: the authenticator must have checked who it
        // was, with a fingerprint, a face or a PIN.
        if !result.user_verified() {
            return Err(refused("it did not verify who was using it".into()));
        }
        let (used, mut passkey) = self
            .credentials()?
            .into_iter()
            .find(|(_, passkey)| passkey.cred_id() == result.cred_id())
            .ok_or_else(|| refused("it is not enrolled here".into()))?;
        passkey.update_credential(&result);
        self.store.touch_passkey(
            &used.id,
            &serde_json::to_string(&passkey).map_err(anyhow::Error::from)?,
            now(),
        )?;
        Ok(used)
    }

    /// Check the passkey's answer and, if it holds, make the change. The
    /// change that comes back says what became of it: approved, or failed
    /// with the reason when it could no longer be made.
    pub fn approve_finish(
        &self,
        id: &str,
        answer: &PublicKeyCredential,
    ) -> Op<(PendingChange, Applied)> {
        let (row, origin) = self.waiting(id)?;
        let (state, _) = self.ceremonies().approving.remove(id).ok_or_else(|| {
            OpError::Conflict("the approval took too long; load the page again".into())
        })?;
        let used = self.answered(&origin, answer, &state)?;

        // Read the change before it is marked decided, which empties it.
        let plain = self
            .sealer
            .open(&pending_context(id), &row.nonce, &row.payload)?;
        let op: Operation = serde_json::from_slice(&plain).map_err(anyhow::Error::from)?;
        let by = format!("passkey:{}", used.name);
        let claimed = self.store.decide_pending(
            Audit {
                actor: &by,
                action: "approval.approve",
                target: id,
                detail: serde_json::json!({
                    "action": row.action, "target": row.target, "requested_by": row.actor,
                }),
            },
            id,
            PendingState::Approved.as_str(),
            &by,
            None,
        )?;
        if !claimed {
            return Err(OpError::Conflict(
                "this change is not waiting any more".into(),
            ));
        }
        let applied = match self.apply(&row.actor, op) {
            Ok(applied) => applied,
            Err(e) => {
                // Approved, but the world moved on while it waited.
                let why = e.to_string();
                tracing::warn!(change = %id, action = %row.action, error = %why, "an approved change could not be applied");
                self.store
                    .note_pending(id, PendingState::Failed.as_str(), Some(&why))?;
                Applied::Done
            }
        };
        self.events.emit(EventKind::ApprovalsChanged);
        Ok((self.pending_change(id)?, applied))
    }
}

/// Whether a change to a provider's description sends its key, or the
/// requests themselves, anywhere they did not go before.
pub(super) fn moves(
    old_spec: &homebase_api::ProviderSpec,
    new_spec: &homebase_api::ProviderSpec,
) -> bool {
    let (Ok(old), Ok(new)) = (spec_origins(old_spec), spec_origins(new_spec)) else {
        return true;
    };
    // Signing lends the gateway's AWS credentials to whoever may reach the
    // provider, so turning it on, or changing what is signed for, counts.
    if crate::sigv4::lends(old_spec, new_spec) {
        return true;
    }
    let old = unique(&old);
    unique(&new).iter().any(|origin| !old.contains(origin))
}

/// Whether making this client key is sensitive: only an administrator's is.
pub(super) fn makes_administrator(req: &CreateClient) -> bool {
    req.role == Role::Admin
}
