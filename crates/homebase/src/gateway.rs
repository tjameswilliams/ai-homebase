//! The registry service. Every interface (the admin API today; the MCP server
//! and the web pages later) changes the gateway through this one type, and the
//! proxy reads the snapshot it publishes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwap;
use axum::body::Body;
use homebase_api::{
    AuditEntry, Change, ClientConfig, ClientView, CreateClient, CreateProvider, CreatedClient,
    EventKind, KeyView, LimitSpec, LimitView, MAX_KEEP_OLD_SECS, ModelsView, OldKey, ProviderSpec,
    ProviderView, Role, RotateClient, Settings, Source, Status, TemplateView, TestResult,
    UpdateClient, UpdateProvider,
};
use http::{HeaderMap, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use crate::clientcfg;
use crate::config::{
    BaseUrl, Config, McpServer, Provider, check_secret, resolve_provider, validate_name,
    validate_provider_name,
};
use crate::crypto::{self, Sealer};
use crate::events::EventBus;
use crate::ledger::Ledger;
use crate::limits::{Counters, LIMITS_LIMIT, Limit};
use crate::metrics::Metrics;
use crate::proxy;
use crate::route;
use crate::scope::Scope;
use crate::secret::Secret;
use crate::store::{Audit, ClientChange, ClientRow, KeyRow, ProviderRow, Store, now};
use crate::templates;
use crate::upstream::{ClientPair, Upstreams};

mod approval;
mod mcp_servers;
mod web;

use approval::Operation;
pub(crate) use approval::page_nonce;
pub use approval::{Applied, PasskeyReset, reset_passkeys};
pub use web::{KeyPage, KeyStored, SESSION_TTL, SessionView, SigninChallenge, is_this_machine};

/// How long a provider's model list is reused before asking again.
/// The `meta` key of the stored public URL.
const PUBLIC_URL: &str = "public_url";
/// The registry's file in the state directory.
const DATABASE: &str = "homebase.db";
const MODELS_TTL: Duration = Duration::from_secs(300);
/// Budget for a model listing or a provider test.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_BODY_LIMIT: usize = 4 * 1024 * 1024;
/// The API version named in the gateway's own requests to an Anthropic-format
/// surface, which refuses a request without one. This is the version that
/// Anthropic-compatible providers also accept; a model listing is the same
/// in every version.
const ANTHROPIC_VERSION: &str = "2023-06-01";
/// Anthropic's model listing comes in pages of 20 unless more are asked for;
/// this is the most one page may hold.
const ANTHROPIC_MODELS_PAGE: &str = "limit=1000";

/// Where the registry lives.
pub enum StateLocation {
    /// A directory holding the database and, by default, the master key file.
    Dir(PathBuf),
    /// Nothing is written to disk and everything is lost on exit.
    Memory,
}

/// Why an operation was refused. The message is safe to show to the caller.
#[derive(Debug, thiserror::Error)]
pub enum OpError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Upstream(String),
    #[error("{0}")]
    Forbidden(String),
    /// The change was not made: it waits for a person to approve it.
    #[error("this change waits for approval with a passkey{}", .0.approve_url.as_ref().map(|url| format!(": {url}")).unwrap_or_default())]
    ApprovalNeeded(Box<homebase_api::PendingChange>),
    #[error("internal error; see the gateway log")]
    Internal(#[from] anyhow::Error),
}

type Op<T> = Result<T, OpError>;

// ---------------------------------------------------------------------------
// The snapshot the proxy runs on
// ---------------------------------------------------------------------------

pub struct Snapshot {
    pub providers: BTreeMap<String, Arc<ProviderEntry>>,
    /// The MCP servers proxied under `/mcp/<name>`.
    pub mcp_servers: BTreeMap<String, Arc<McpEntry>>,
    pub clients: Vec<ClientCred>,
    /// Inference needs no client key: the listener is loopback-only and no
    /// client key exists. The admin API is never open.
    pub open_access: bool,
}

pub struct ProviderEntry {
    pub provider: Provider,
    pub enabled: bool,
    /// The origins the stored key may be sent to. `None` for providers from
    /// the config file, whose key and URLs are declared side by side.
    pub key_origins: Option<BTreeSet<String>>,
    pub clients: ClientPair,
}

/// A proxied MCP server as the proxy needs it.
pub struct McpEntry {
    pub server: McpServer,
    pub enabled: bool,
    /// The origins the stored key may be sent to. `None` for servers from
    /// the config file, whose key and address are declared side by side.
    pub key_origins: Option<BTreeSet<String>>,
    pub clients: ClientPair,
}

pub struct ClientCred {
    pub name: String,
    pub hash: [u8; 32],
    pub role: Role,
    /// The MCP servers this key may reach, and which of their tools: a
    /// scope whose providers are servers and whose models are tools.
    pub mcp: Scope,
    /// The providers and models this key may send inference to.
    pub scope: Scope,
    /// Switched off by an administrator.
    pub disabled: bool,
    /// Unix seconds after which the key is refused.
    pub expires_at: Option<i64>,
    /// The limits on what the key may use.
    pub limits: Vec<Arc<Limit>>,
    /// The secret the key had before it was rotated, while it is kept.
    pub old: Option<OldCred>,
}

/// The secret a client key had before it was rotated. It is the same key
/// in every respect: whoever presents it is that client.
pub struct OldCred {
    pub hash: [u8; 32],
    /// Unix seconds after which it is refused.
    pub until: i64,
    /// Unix seconds of the latest time it was presented, 0 for never.
    /// Shared with the gateway, which writes it down from time to time.
    pub used: Arc<AtomicI64>,
}

/// An earlier secret that still works, as the gateway keeps track of it
/// between one snapshot and the next.
struct OldKeyUse {
    hash: [u8; 32],
    used: Arc<AtomicI64>,
    /// What of `used` is already in the database.
    saved: i64,
}

/// The grants of a client key, read. Grants are checked when they are
/// written, so one that cannot be read is a damaged row: it is reported,
/// and the key reaches no MCP server until it is put right.
fn grants_of(client: &str, grants: &[String]) -> Scope {
    Scope::parse_grants(grants).unwrap_or_else(|e| {
        tracing::error!(client = %client, error = format!("{e:#}"), "the stored MCP grants of a client key cannot be read and are not honoured");
        Scope::default()
    })
}

/// Why a key that was recognised is refused all the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    Disabled,
    Expired,
}

impl Unusable {
    /// The name of the refusal, as `x-homebase-error` carries it.
    pub fn kind(self) -> &'static str {
        match self {
            Unusable::Disabled => "client_key_disabled",
            Unusable::Expired => "client_key_expired",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Unusable::Disabled => {
                "this gateway client key is switched off; an administrator switches it on with: homebase client enable <client>"
            }
            Unusable::Expired => {
                "this gateway client key has expired; an administrator sets a later date with: homebase client expire <client> <when>"
            }
        }
    }
}

impl ClientCred {
    /// Whether this key was granted the MCP server `name`.
    pub fn may_reach(&self, name: &str) -> bool {
        self.mcp.access(name) != crate::scope::Access::Refused
    }

    /// Why this key is refused at `now` (Unix seconds), if it is. The proxy
    /// and the admin API both ask before they do anything for it.
    pub fn unusable(&self, now: i64) -> Option<Unusable> {
        if self.disabled {
            Some(Unusable::Disabled)
        } else if self.expires_at.is_some_and(|at| at <= now) {
            Some(Unusable::Expired)
        } else {
            None
        }
    }
}

impl Snapshot {
    /// The client whose key the request presents, if any.
    pub fn find_client(&self, headers: &HeaderMap) -> Option<&ClientCred> {
        let presented = crypto::hash_client_key(proxy::presented_key(headers)?);
        let now = now();
        // Compare against every key so timing does not reveal which matched.
        let mut found = None;
        for client in &self.clients {
            if bool::from(client.hash.ct_eq(&presented)) {
                found = Some(client);
            }
            // The secret a key had before it was rotated is that key too,
            // until the time it was given runs out.
            if let Some(old) = &client.old
                && bool::from(old.hash.ct_eq(&presented))
                && old.until > now
            {
                old.used.fetch_max(now, Ordering::Relaxed);
                found = Some(client);
            }
        }
        found
    }
}

// ---------------------------------------------------------------------------
// The gateway
// ---------------------------------------------------------------------------

pub struct Gateway {
    pub(crate) config: Config,
    pub(crate) store: Store,
    pub(crate) ledger: Ledger,
    /// What has been counted under each client key's limits.
    pub(crate) limits: Counters,
    /// What has passed since the gateway started, for a monitoring system.
    pub(crate) metrics: Arc<Metrics>,
    /// The AWS credentials that providers which sign their requests sign
    /// with. Held in memory only.
    pub(crate) aws: Arc<crate::sigv4::Keyring>,
    sealer: Sealer,
    key_source: String,
    persistent: bool,
    templates: Vec<TemplateView>,
    upstreams: Upstreams,
    snapshot: ArcSwap<Snapshot>,
    /// Serialises "write, then rebuild the snapshot".
    reload_lock: Mutex<()>,
    models: Mutex<HashMap<String, CachedModels>>,
    /// When a refusal was last written to the audit log, by client key and
    /// what it was refused: `mcp/<server>` or `provider/<name>`.
    refused_mcp: Mutex<HashMap<(String, String), Instant>>,
    /// The earlier secrets that still work, by client key, and when each
    /// was last presented.
    old_key_use: Mutex<HashMap<String, OldKeyUse>>,
    /// Enrolments and approvals under way in browsers.
    ceremonies: Mutex<approval::Ceremonies>,
    /// Browser sessions and the links that lead to the gateway's pages.
    web: Mutex<web::Web>,
    pub events: EventBus,
    closing: watch::Sender<bool>,
    started: Instant,
}

#[derive(Clone)]
struct CachedModels {
    at: Instant,
    fetched_at: i64,
    models: Vec<String>,
}

impl Gateway {
    pub fn open(config: Config, state: StateLocation) -> Result<Arc<Self>> {
        let (store, key_provider, persistent) = match state {
            StateLocation::Memory => (
                Store::in_memory()?,
                Box::new(crypto::Ephemeral) as Box<dyn crypto::MasterKeyProvider>,
                false,
            ),
            StateLocation::Dir(dir) => {
                create_private_dir(&dir)
                    .with_context(|| format!("creating the state directory {}", dir.display()))?;
                let store = Store::open(&dir.join(DATABASE))?;
                let provider = crypto::default_provider(&dir, &|name| std::env::var(name).ok());
                (store, provider, true)
            }
        };
        let key_source = key_provider.describe();
        let master = key_provider
            .load()
            .with_context(|| format!("loading the master key ({key_source})"))?;
        let sealer = Sealer::new(&master)?;
        drop(master);

        // Refuse to run with a master key that cannot open this database,
        // before anything is overwritten.
        match store.meta("master_key_check")? {
            None => store.set_meta("master_key_check", &sealer.check_value())?,
            Some(check) if check == sealer.check_value() => {}
            Some(_) => bail!(
                "the master key ({key_source}) is not the one this database was created with; \
                 restore the original key, or move the database aside to start empty"
            ),
        }

        let gateway = Self {
            metrics: Arc::default(),
            aws: Arc::default(),
            templates: templates::built_in()?,
            upstreams: Upstreams::new()?,
            snapshot: ArcSwap::from_pointee(Snapshot {
                providers: BTreeMap::new(),
                mcp_servers: BTreeMap::new(),
                clients: Vec::new(),
                open_access: false,
            }),
            reload_lock: Mutex::new(()),
            models: Mutex::new(HashMap::new()),
            refused_mcp: Mutex::default(),
            old_key_use: Mutex::default(),
            ceremonies: Mutex::default(),
            web: Mutex::default(),
            events: EventBus::new(),
            closing: watch::channel(false).0,
            started: Instant::now(),
            ledger: Ledger::default(),
            limits: Counters::default(),
            config,
            store,
            sealer,
            key_source,
            persistent,
        };
        gateway.adopt_template_balances()?;
        gateway.reload()?;
        gateway.load_readings()?;
        gateway.load_limit_usage()?;

        let snapshot = gateway.snapshot();
        if snapshot.clients.is_empty() && !gateway.config.listen.ip().is_loopback() {
            tracing::warn!(
                listen = %gateway.config.listen,
                "no client key exists, so every inference request will be refused; create one with: homebase client add <name>"
            );
        }
        Ok(Arc::new(gateway))
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    pub fn listen(&self) -> SocketAddr {
        self.config.listen
    }

    /// Resolves once the daemon starts shutting down, so long-lived admin
    /// streams can end and let it exit.
    pub fn closing(&self) -> watch::Receiver<bool> {
        self.closing.subscribe()
    }

    pub fn begin_shutdown(&self) {
        self.closing.send_replace(true);
    }

    /// A database from before balances existed holds providers whose
    /// description was copied from a template that has since gained a
    /// balance address. Give them that address, once, when it is at an
    /// address the provider already uses.
    fn adopt_template_balances(&self) -> Result<()> {
        if self.store.upgraded_from() != Some(1) {
            return Ok(());
        }
        for row in self.store.providers()? {
            let Some(template) = row
                .template
                .as_ref()
                .and_then(|id| self.templates.iter().find(|t| &t.id == id))
            else {
                continue;
            };
            let (None, Some(balance)) = (&row.spec.balance, &template.spec.balance) else {
                continue;
            };
            let before = unique(&spec_origins(&row.spec)?);
            let mut spec = row.spec.clone();
            spec.balance = Some(balance.clone());
            if unique(&spec_origins(&spec)?) != before || resolve_provider(&spec, None).is_err() {
                continue;
            }
            self.store.update_provider(
                Audit {
                    actor: "upgrade",
                    action: "provider.update",
                    target: &row.name,
                    detail: serde_json::json!({
                        "balance": balance.kind.as_str(),
                        "reason": format!("the {} template now says where the balance is read", template.id),
                    }),
                },
                &row.name,
                Some(&spec),
                None,
            )?;
            tracing::info!(provider = %row.name, "this provider's balance will now be read from the provider");
        }
        Ok(())
    }

    // -- snapshot -----------------------------------------------------------

    fn reload(&self) -> Result<()> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut providers = BTreeMap::new();

        for row in self.store.providers()? {
            if self.config.providers.contains_key(&row.name) {
                tracing::warn!(provider = %row.name, "a stored provider is hidden by one of the same name in the config file");
                continue;
            }
            match self.entry_for_row(&row) {
                Ok(entry) => {
                    providers.insert(row.name, Arc::new(entry));
                }
                Err(e) => {
                    tracing::error!(provider = %row.name, error = format!("{e:#}"), "skipping a stored provider that cannot be loaded");
                }
            }
        }
        for (name, declared) in &self.config.providers {
            let provider = declared
                .resolve()
                .with_context(|| format!("provider {name:?} in the config file"))?;
            let clients = self.upstreams.clients(provider.timeouts.connect);
            providers.insert(
                name.clone(),
                Arc::new(ProviderEntry {
                    provider,
                    enabled: true,
                    key_origins: None,
                    clients,
                }),
            );
        }

        let mcp_servers = self.mcp_entries()?;

        let mut clients: Vec<ClientCred> = self
            .config
            .clients
            .iter()
            .map(|c| ClientCred {
                name: c.name.clone(),
                hash: crypto::hash_client_key(c.key.expose()),
                role: c.role,
                mcp: grants_of(&c.name, &c.mcp),
                scope: c.allow.clone(),
                disabled: false,
                expires_at: None,
                limits: c.limits.clone(),
                old: None,
            })
            .collect();
        let at = now();
        let mut old_keys = self.old_key_use.lock().unwrap_or_else(|e| e.into_inner());
        let mut kept_old = BTreeSet::new();
        for row in self.store.clients()? {
            if clients.iter().any(|c| c.name == row.name) {
                tracing::warn!(client = %row.name, "a stored client key is hidden by one of the same name in the config file");
                continue;
            }
            // Rules are checked when they are written. Should a stored one
            // not read, the key reaches nothing rather than everything.
            let scope = Scope::parse(&row.allow).unwrap_or_else(|e| {
                tracing::error!(client = %row.name, error = format!("{e:#}"), "a stored client key's rules cannot be read; it reaches no provider");
                Scope::default()
            });
            // Limits too are checked when they are written. One that does
            // not read cannot be enforced, and the log says so.
            let limits = row
                .limits
                .iter()
                .filter_map(|spec| match Limit::new(&row.name, spec) {
                    Ok(limit) => Some(Arc::new(limit)),
                    Err(e) => {
                        tracing::error!(client = %row.name, error = format!("{e:#}"), "a stored limit cannot be read and is not enforced");
                        None
                    }
                })
                .collect();
            // An earlier secret that still works keeps the record of when
            // it was last presented across snapshots.
            let old = row.old.filter(|old| old.until > at).map(|old| {
                let known = old_keys
                    .get(&row.name)
                    .filter(|known| known.hash == old.hash)
                    .map(|known| known.used.clone());
                let used = known.unwrap_or_else(|| {
                    let saved = old.last_used_at.unwrap_or(0);
                    let used = Arc::new(AtomicI64::new(saved));
                    old_keys.insert(
                        row.name.clone(),
                        OldKeyUse {
                            hash: old.hash,
                            used: used.clone(),
                            saved,
                        },
                    );
                    used
                });
                kept_old.insert(row.name.clone());
                OldCred {
                    hash: old.hash,
                    until: old.until,
                    used,
                }
            });
            clients.push(ClientCred {
                old,
                mcp: grants_of(&row.name, &row.mcp),
                name: row.name,
                hash: row.hash,
                role: row.role,
                scope,
                disabled: row.disabled,
                expires_at: row.expires_at,
                limits,
            });
        }
        old_keys.retain(|name, _| kept_old.contains(name));
        drop(old_keys);
        // A limit that is gone takes what was counted under it.
        let live = clients
            .iter()
            .flat_map(|client| client.limits.iter().map(|limit| limit.id().clone()))
            .collect();
        self.limits.keep(&live);

        let open_access = clients.is_empty() && self.config.listen.ip().is_loopback();
        self.snapshot.store(Arc::new(Snapshot {
            providers,
            mcp_servers,
            clients,
            open_access,
        }));
        Ok(())
    }

    fn entry_for_row(&self, row: &ProviderRow) -> Result<ProviderEntry> {
        let (api_key, key_origins) = match &row.key {
            None => (None, Some(BTreeSet::new())),
            Some(key) => {
                let plain = self
                    .sealer
                    .open(
                        &key_context(&row.name, &key.origins),
                        &key.nonce,
                        &key.ciphertext,
                    )
                    .context("opening the stored provider key")?;
                let text = String::from_utf8(plain)
                    .map_err(|_| anyhow!("the stored provider key is not text"))?;
                (
                    Some(Secret::new(text)),
                    Some(key.origins.iter().cloned().collect()),
                )
            }
        };
        let provider = resolve_provider(&row.spec, api_key)?;
        let clients = self.upstreams.clients(provider.timeouts.connect);
        Ok(ProviderEntry {
            provider,
            enabled: row.enabled,
            key_origins,
            clients,
        })
    }

    /// Rebuild the snapshot after a successful write and announce the change.
    fn changed(&self, event: EventKind) -> Op<()> {
        self.reload()?;
        self.poll_soon();
        self.events.emit(event);
        Ok(())
    }

    // -- status and templates -----------------------------------------------

    pub fn status(&self) -> Status {
        let snapshot = self.snapshot();
        Status {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            api_version: homebase_api::API_VERSION,
            uptime_secs: self.started.elapsed().as_secs(),
            listen: self.config.listen.to_string(),
            open_access: snapshot.open_access,
            providers: snapshot.providers.len(),
            providers_enabled: snapshot.providers.values().filter(|p| p.enabled).count(),
            clients: snapshot.clients.len(),
            mcp_servers: snapshot.mcp_servers.len(),
            mcp_servers_enabled: snapshot.mcp_servers.values().filter(|s| s.enabled).count(),
            master_key_source: self.key_source.clone(),
            persistent: self.persistent,
            event_seq: self.events.last_seq(),
            approvals: self.approvals().unwrap_or_default(),
        }
    }

    pub fn templates(&self) -> &[TemplateView] {
        &self.templates
    }

    // -- providers ----------------------------------------------------------

    pub fn providers(&self) -> Op<Vec<ProviderView>> {
        let mut views: Vec<ProviderView> = self
            .config
            .providers
            .iter()
            .map(|(name, declared)| ProviderView {
                name: name.clone(),
                source: Source::Config,
                template: None,
                enabled: true,
                signing: signing_of(&declared.spec),
                spec: declared.spec.clone(),
                has_key: declared.api_key.is_some(),
                key: None,
                created_at: 0,
                updated_at: 0,
            })
            .collect();
        for row in self.store.providers()? {
            if !self.config.providers.contains_key(&row.name) {
                views.push(view_of(row));
            }
        }
        views.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(views)
    }

    pub fn provider(&self, name: &str) -> Op<ProviderView> {
        self.providers()?
            .into_iter()
            .find(|p| p.name == name)
            .ok_or_else(|| no_provider(name))
    }

    /// A provider that can be changed: stored, not declared in the config file.
    fn stored(&self, name: &str) -> Op<ProviderRow> {
        if self.config.providers.contains_key(name) {
            return Err(OpError::Conflict(format!(
                "provider {name:?} is declared in the config file and can only be changed there"
            )));
        }
        self.store.provider(name)?.ok_or_else(|| no_provider(name))
    }

    /// Register a provider. One made from a built-in template goes to an
    /// address the gateway already knows; one with addresses of its own is a
    /// sensitive change.
    pub fn create_provider(&self, actor: &str, req: CreateProvider) -> Op<ProviderView> {
        // A template's addresses are known ones, and it comes without a
        // key. One that signs comes with the gateway's own AWS credentials,
        // which is no routine thing to hand out.
        let (spec, _) = self.new_provider(&req)?;
        if req.spec.is_some() || spec.sign.is_some() {
            self.gate(actor, Operation::CreateProvider { req: req.clone() })?;
        }
        self.create_provider_now(actor, req)
    }

    /// Check a request for a new provider, and work out its description.
    fn new_provider(&self, req: &CreateProvider) -> Op<(ProviderSpec, Vec<(String, String)>)> {
        validate_provider_name(&req.name).map_err(invalid)?;
        if self.config.providers.contains_key(&req.name)
            || self.store.provider(&req.name)?.is_some()
        {
            return Err(OpError::Conflict(format!(
                "a provider named {:?} already exists",
                req.name
            )));
        }
        let template = match &req.template {
            None => None,
            Some(id) => Some(
                self.templates
                    .iter()
                    .find(|t| &t.id == id)
                    .ok_or_else(|| OpError::Invalid(format!("there is no template {id:?}")))?,
            ),
        };
        let spec = match (req.spec.clone(), template) {
            (Some(spec), _) => spec,
            (None, Some(template)) => template.spec.clone(),
            (None, None) => {
                return Err(OpError::Invalid(
                    "give a template, or a description with at least one surface".into(),
                ));
            }
        };
        resolve_provider(&spec, None).map_err(invalid)?;
        let origins = spec_origins(&spec).map_err(invalid)?;
        Ok((spec, origins))
    }

    fn create_provider_now(&self, actor: &str, req: CreateProvider) -> Op<ProviderView> {
        let (spec, origins) = self.new_provider(&req)?;

        self.store.insert_provider(
            Audit {
                actor,
                action: "provider.create",
                target: &req.name,
                detail: serde_json::json!({ "template": req.template, "origins": unique(&origins) }),
            },
            &req.name,
            &spec,
            req.template.as_deref(),
            req.enabled.unwrap_or(true),
        )?;
        self.changed(EventKind::ProviderChanged {
            name: req.name.clone(),
            change: Change::Created,
        })?;
        self.provider(&req.name)
    }

    /// Change a provider. Sending its requests, and so its key, somewhere
    /// they did not go before is a sensitive change.
    pub fn update_provider(
        &self,
        actor: &str,
        name: &str,
        req: UpdateProvider,
    ) -> Op<ProviderView> {
        let row = self.stored(name)?;
        if let Some(spec) = &req.spec {
            resolve_provider(spec, None).map_err(invalid)?;
            if spec.sign.is_some() && row.key.is_some() {
                return Err(OpError::Invalid(format!(
                    "the provider {name:?} has a stored key, and a provider that signs its requests sends none: remove it first with `homebase provider clear-key {name}`"
                )));
            }
            if approval::moves(&row.spec, spec) {
                self.gate(
                    actor,
                    Operation::UpdateProvider {
                        name: name.to_owned(),
                        req: req.clone(),
                    },
                )?;
            }
        }
        self.update_provider_now(actor, name, req)
    }

    fn update_provider_now(
        &self,
        actor: &str,
        name: &str,
        req: UpdateProvider,
    ) -> Op<ProviderView> {
        let row = self.stored(name)?;
        if req.spec.is_none() && req.enabled.is_none() {
            return Err(OpError::Invalid("nothing to change".into()));
        }
        let mut detail = serde_json::Map::new();
        if let Some(spec) = &req.spec {
            resolve_provider(spec, None).map_err(invalid)?;
            let origins = spec_origins(spec).map_err(invalid)?;
            detail.insert("origins".into(), serde_json::json!(unique(&origins)));
        }
        if let Some(enabled) = req.enabled {
            detail.insert("enabled".into(), enabled.into());
        }
        self.store.update_provider(
            Audit {
                actor,
                action: "provider.update",
                target: name,
                detail: detail.into(),
            },
            name,
            req.spec.as_ref(),
            req.enabled,
        )?;
        self.forget_models(name);
        if req
            .spec
            .as_ref()
            .is_some_and(|spec| spec.balance != row.spec.balance)
        {
            self.forget_reading(name, false);
        }

        let spec_changed = req.spec.as_ref().is_some_and(|spec| *spec != row.spec);
        let change = match req.enabled {
            Some(enabled) if enabled != row.enabled && !spec_changed => {
                if enabled {
                    Change::Enabled
                } else {
                    Change::Disabled
                }
            }
            _ => Change::Updated,
        };
        self.changed(EventKind::ProviderChanged {
            name: name.to_owned(),
            change,
        })?;
        self.provider(name)
    }

    pub fn remove_provider(&self, actor: &str, name: &str) -> Op<()> {
        self.stored(name)?;
        self.gate(
            actor,
            Operation::RemoveProvider {
                name: name.to_owned(),
            },
        )?;
        self.remove_provider_now(actor, name)
    }

    fn remove_provider_now(&self, actor: &str, name: &str) -> Op<()> {
        self.stored(name)?;
        self.store.delete_provider(
            Audit {
                actor,
                action: "provider.remove",
                target: name,
                detail: serde_json::Value::Null,
            },
            name,
        )?;
        self.forget_models(name);
        self.forget_reading(name, true);
        self.changed(EventKind::ProviderChanged {
            name: name.to_owned(),
            change: Change::Removed,
        })
    }

    /// Store a provider key. It is bound to the origins of the provider's
    /// current base URLs: if a URL later moves to another origin, the gateway
    /// will not send the key there until it is entered again.
    ///
    /// Entering a first key is routine. Replacing one is a sensitive change:
    /// it decides whose account every later request is charged to.
    pub fn set_key(&self, actor: &str, name: &str, key: &str) -> Op<ProviderView> {
        let row = self.stored(name)?;
        if row.spec.sign.is_some() {
            return Err(takes_no_key(name));
        }
        let checked = check_secret(key).map_err(invalid)?;
        if row.key.is_some() {
            self.gate(
                actor,
                Operation::SetKey {
                    name: name.to_owned(),
                    key: checked.expose().to_owned(),
                },
            )?;
        }
        self.set_key_now(actor, name, key)
    }

    fn set_key_now(&self, actor: &str, name: &str, key: &str) -> Op<ProviderView> {
        let row = self.stored(name)?;
        if row.spec.sign.is_some() {
            return Err(takes_no_key(name));
        }
        let key = check_secret(key).map_err(invalid)?;
        let origins = unique(&spec_origins(&row.spec).map_err(invalid)?);
        let secret = key.expose();
        let sealed = self
            .sealer
            .seal(&key_context(name, &origins), secret.as_bytes())?;
        let fingerprint = self.sealer.fingerprint(secret.as_bytes());
        let hint = if secret.len() >= 16 {
            secret[secret.len() - 4..].to_owned()
        } else {
            String::new()
        };
        self.store.set_key(
            Audit {
                actor,
                action: "provider.set_key",
                target: name,
                detail: serde_json::json!({ "fingerprint": fingerprint, "origins": origins }),
            },
            name,
            &KeyRow {
                nonce: sealed.nonce.to_vec(),
                ciphertext: sealed.ciphertext,
                origins,
                hint,
                fingerprint,
                set_at: now(),
            },
        )?;
        self.forget_models(name);
        self.forget_reading(name, false);
        self.changed(EventKind::ProviderChanged {
            name: name.to_owned(),
            change: Change::KeySet,
        })?;
        self.provider(name)
    }

    pub fn clear_key(&self, actor: &str, name: &str) -> Op<ProviderView> {
        // Deleting a key and entering another is replacing it.
        if self.stored(name)?.key.is_some() {
            self.gate(
                actor,
                Operation::ClearKey {
                    name: name.to_owned(),
                },
            )?;
        }
        self.clear_key_now(actor, name)
    }

    fn clear_key_now(&self, actor: &str, name: &str) -> Op<ProviderView> {
        self.stored(name)?;
        self.store.clear_key(
            Audit {
                actor,
                action: "provider.clear_key",
                target: name,
                detail: serde_json::Value::Null,
            },
            name,
        )?;
        self.forget_models(name);
        self.forget_reading(name, false);
        self.changed(EventKind::ProviderChanged {
            name: name.to_owned(),
            change: Change::KeyCleared,
        })?;
        self.provider(name)
    }

    // -- model discovery and health -----------------------------------------

    fn forget_models(&self, name: &str) {
        self.models
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
    }

    fn cached_models(&self, name: &str) -> Option<CachedModels> {
        self.models
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .filter(|c| c.at.elapsed() < MODELS_TTL)
            .cloned()
    }

    /// The provider's own model list, asked for with the stored key and
    /// remembered for a few minutes.
    pub async fn models(&self, name: &str, refresh: bool) -> Op<ModelsView> {
        let entry = self
            .snapshot()
            .providers
            .get(name)
            .cloned()
            .ok_or_else(|| no_provider(name))?;
        if !refresh && let Some(cached) = self.cached_models(name) {
            return Ok(ModelsView {
                provider: name.to_owned(),
                models: cached.models,
                fetched_at: cached.fetched_at,
                cached: true,
            });
        }
        let (status, body) = probe(&self.aws, &entry, "v1/models")
            .await
            .map_err(OpError::Upstream)?;
        if !status.is_success() {
            return Err(OpError::Upstream(format!(
                "the provider answered its model listing with HTTP {}",
                status.as_u16()
            )));
        }
        let models = parse_models(&body).ok_or_else(|| {
            OpError::Upstream("the provider's model listing was not in the expected format".into())
        })?;
        let fetched_at = now();
        self.models
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name.to_owned(),
                CachedModels {
                    at: Instant::now(),
                    fetched_at,
                    models: models.clone(),
                },
            );
        Ok(ModelsView {
            provider: name.to_owned(),
            models,
            fetched_at,
            cached: false,
        })
    }

    /// Check that the provider answers. The request goes to the provider's
    /// registered URL only, and the result never includes a response body.
    pub async fn test(&self, actor: &str, name: &str) -> Op<TestResult> {
        let entry = self
            .snapshot()
            .providers
            .get(name)
            .cloned()
            .ok_or_else(|| no_provider(name))?;
        let has_listing = entry.provider.openai.is_some() || entry.provider.anthropic.is_some();
        let started = Instant::now();
        let outcome = probe(
            &self.aws,
            &entry,
            if has_listing { "v1/models" } else { "" },
        )
        .await;
        let latency_ms = started.elapsed().as_millis() as u64;

        let mut result = TestResult {
            provider: name.to_owned(),
            ok: false,
            status: None,
            latency_ms,
            models: None,
            error: None,
        };
        match outcome {
            Err(message) => result.error = Some(message),
            Ok((status, body)) => {
                result.status = Some(status.as_u16());
                if !has_listing {
                    // A service with its own API shape: any answer that is not
                    // a server error shows it is reachable.
                    result.ok = !status.is_server_error();
                } else if entry.provider.sign.is_some() && !status.is_success() {
                    // Credentials were found and the request was signed, or
                    // there would be no answer to look at. Bedrock's runtime
                    // has no model listing, so an answer that is not a
                    // refusal of the signature is as much as can be asked.
                    match status.as_u16() {
                        401 | 403 => {
                            result.error =
                                Some("AWS refused the signed request: check the role's policy, the Region, and this machine's clock".into());
                        }
                        code if code >= 500 => {
                            result.error = Some(format!("the provider answered HTTP {code}"));
                        }
                        _ => result.ok = true,
                    }
                } else if !status.is_success() {
                    result.error = Some(match status.as_u16() {
                        401 | 403 => "the provider rejected the key".into(),
                        code => format!("the provider answered HTTP {code}"),
                    });
                } else {
                    match parse_models(&body) {
                        Some(models) => {
                            result.ok = true;
                            result.models = Some(models.len());
                        }
                        None => {
                            result.error =
                                Some("the provider answered, but not with a model listing".into());
                        }
                    }
                }
            }
        }
        self.store.audit(Audit {
            actor,
            action: "provider.test",
            target: name,
            detail: serde_json::json!({ "ok": result.ok, "status": result.status }),
        })?;
        Ok(result)
    }

    // -- client keys --------------------------------------------------------

    pub fn clients(&self) -> Op<Vec<ClientView>> {
        let mut views: Vec<ClientView> = self
            .config
            .clients
            .iter()
            .map(|c| ClientView {
                name: c.name.clone(),
                role: c.role,
                source: Source::Config,
                prefix: String::new(),
                created_at: 0,
                mcp: c.mcp.clone(),
                allow: c.allow.rules(),
                disabled: false,
                expires_at: None,
                note: None,
                last_used_at: None,
                limits: c.limits.iter().map(|limit| limit.spec()).collect(),
                rotated_at: None,
                old_key: None,
            })
            .collect();
        let at = now();
        let old_keys = self.old_key_use.lock().unwrap_or_else(|e| e.into_inner());
        for row in self.store.clients()? {
            if !views.iter().any(|v| v.name == row.name) {
                let mut view = client_view(&row, at);
                // What is in memory is newer than what was last written.
                if let (Some(old), Some(known)) = (&mut view.old_key, old_keys.get(&row.name)) {
                    let used = known.used.load(Ordering::Relaxed);
                    if used > old.last_used_at.unwrap_or(0) {
                        old.last_used_at = Some(used);
                    }
                }
                views.push(view);
            }
        }
        views.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(views)
    }

    /// Write down when each earlier secret was last presented, where that
    /// is later than what is written. Called on a timer with the request
    /// log, and when the gateway stops.
    pub fn flush_old_key_use(&self) {
        let mut old_keys = self.old_key_use.lock().unwrap_or_else(|e| e.into_inner());
        for (name, known) in old_keys.iter_mut() {
            let used = known.used.load(Ordering::Relaxed);
            if used <= known.saved {
                continue;
            }
            match self.store.note_old_key_use(name, &known.hash, used) {
                Ok(()) => known.saved = used,
                Err(e) => tracing::error!(
                    client = %name,
                    error = format!("{e:#}"),
                    "could not save when a client key's earlier secret was last used"
                ),
            }
        }
    }

    /// Give a client key a new secret, returned here and never again. The
    /// key stays what it was in every other way. Doing this to an
    /// administrator's key is a sensitive change, as creating one is.
    pub fn rotate_client(&self, actor: &str, name: &str, req: RotateClient) -> Op<CreatedClient> {
        if self.rotatable(name, &req)?.role == Role::Admin {
            self.gate(
                actor,
                Operation::RotateClient {
                    name: name.to_owned(),
                    req: req.clone(),
                },
            )?;
        }
        self.rotate_client_now(actor, name, req)
    }

    /// Check a request to rotate a client key, and give the key as stored.
    fn rotatable(&self, name: &str, req: &RotateClient) -> Op<ClientRow> {
        if self.config.clients.iter().any(|c| c.name == name) {
            return Err(OpError::Conflict(format!(
                "client key {name:?} is declared in the config file, and its secret is changed there"
            )));
        }
        if req
            .keep_old_for
            .is_some_and(|secs| secs > MAX_KEEP_OLD_SECS)
        {
            return Err(OpError::Invalid(format!(
                "the secret being replaced can go on working for at most {} days",
                MAX_KEEP_OLD_SECS / 86_400
            )));
        }
        self.store
            .clients()?
            .into_iter()
            .find(|row| row.name == name)
            .ok_or_else(|| no_client(name))
    }

    pub(crate) fn rotate_client_now(
        &self,
        actor: &str,
        name: &str,
        req: RotateClient,
    ) -> Op<CreatedClient> {
        self.rotatable(name, &req)?;
        let key = crypto::new_client_key()?;
        let at = now();
        let keep_old_until = req
            .keep_old_for
            .filter(|secs| *secs > 0)
            .map(|secs| at + secs as i64);
        let stored = self.store.rotate_client(
            Audit {
                actor,
                action: "client.rotate",
                target: name,
                detail: serde_json::json!({ "old_key_until": keep_old_until }),
            },
            name,
            &crypto::hash_client_key(&key),
            &key[..7],
            at,
            keep_old_until,
        )?;
        if !stored {
            return Err(no_client(name));
        }
        self.changed(EventKind::ClientChanged {
            name: name.to_owned(),
            change: Change::Updated,
        })?;
        Ok(CreatedClient {
            client: self.client(name)?,
            key,
        })
    }

    /// Stop the secret a client key had before it was rotated from working
    /// any longer.
    pub fn end_old_key(&self, actor: &str, name: &str) -> Op<ClientView> {
        if self.config.clients.iter().any(|c| c.name == name) {
            return Err(OpError::Conflict(format!(
                "client key {name:?} is declared in the config file and has one secret, the one written there"
            )));
        }
        let current = self
            .store
            .clients()?
            .into_iter()
            .find(|row| row.name == name)
            .ok_or_else(|| no_client(name))?;
        if !current.old.is_some_and(|old| old.until > now()) {
            return Err(OpError::Conflict(format!(
                "client key {name:?} has no earlier secret that still works"
            )));
        }
        self.store.end_old_key(
            Audit {
                actor,
                action: "client.end_old_key",
                target: name,
                detail: serde_json::Value::Null,
            },
            name,
        )?;
        self.changed(EventKind::ClientChanged {
            name: name.to_owned(),
            change: Change::Updated,
        })?;
        self.client(name)
    }

    /// Create a client key. The key is returned here and never again.
    /// Create a client key. One with the admin role is a sensitive change.
    pub fn create_client(&self, actor: &str, req: CreateClient) -> Op<CreatedClient> {
        if approval::makes_administrator(&req) {
            self.new_client(&req)?;
            self.gate(actor, Operation::CreateClient { req: req.clone() })?;
        }
        self.create_client_now(actor, req)
    }

    /// Check a request for a new client key, and give what it would be
    /// stored with: its rules, in their shortest form, and its note.
    fn new_client(&self, req: &CreateClient) -> Op<(Vec<String>, Option<String>)> {
        validate_name("client", &req.name).map_err(invalid)?;
        if self.clients()?.iter().any(|c| c.name == req.name) {
            return Err(OpError::Conflict(format!(
                "a client key named {:?} already exists",
                req.name
            )));
        }
        let allow = match &req.allow {
            Some(rules) => self.new_scope(rules, &[])?,
            None => Scope::everything().rules(),
        };
        if let Some(at) = req.expires_at {
            still_to_come(at)?;
        }
        let note = req.note.as_deref().map(checked_note).transpose()?.flatten();
        Ok((allow, note))
    }

    /// Check the rules for what a client key may send inference to, and
    /// give them in their shortest form. A rule for a provider that does not
    /// exist is more likely a slip of the hand than a plan, unless the key
    /// already had one for it (`current`).
    fn new_scope(&self, rules: &[String], current: &[String]) -> Op<Vec<String>> {
        let scope = Scope::parse(rules).map_err(invalid)?;
        let had = Scope::parse(current).unwrap_or_default();
        let snapshot = self.snapshot();
        for provider in scope.named_providers() {
            let kept = had.named_providers().any(|name| name == provider);
            if !kept && !snapshot.providers.contains_key(provider) {
                return Err(no_provider(provider));
            }
        }
        Ok(scope.rules())
    }

    fn create_client_now(&self, actor: &str, req: CreateClient) -> Op<CreatedClient> {
        let (allow, note) = self.new_client(&req)?;
        let key = crypto::new_client_key()?;
        let row = ClientRow {
            name: req.name.clone(),
            hash: crypto::hash_client_key(&key),
            role: req.role,
            prefix: key[..7].to_owned(),
            created_at: now(),
            mcp: Vec::new(),
            allow,
            disabled: false,
            expires_at: req.expires_at,
            note,
            last_used_at: None,
            limits: Vec::new(),
            rotated_at: None,
            old: None,
        };
        self.store.insert_client(
            Audit {
                actor,
                action: "client.create",
                target: &req.name,
                detail: serde_json::json!({
                    "role": req.role,
                    "allow": row.allow,
                    "expires_at": row.expires_at,
                }),
            },
            &row,
        )?;
        self.changed(EventKind::ClientChanged {
            name: req.name,
            change: Change::Created,
        })?;
        Ok(CreatedClient {
            client: client_view(&row, row.created_at),
            key,
        })
    }

    /// One client key, stored or from the config file.
    pub fn client(&self, name: &str) -> Op<ClientView> {
        self.clients()?
            .into_iter()
            .find(|view| view.name == name)
            .ok_or_else(|| no_client(name))
    }

    /// Change a stored client key: what it may send inference to, whether
    /// it is switched off, when it expires, its note, and the MCP servers it
    /// may reach. What `req` leaves out stays as it is.
    ///
    /// Everything but the MCP servers is applied at once, like the creation
    /// of a key that is not an administrator's. Reaching more MCP servers
    /// may wait for approval, and is asked for last: the answer then says it
    /// waits, and the rest of the request has been done.
    pub fn update_client(&self, actor: &str, name: &str, req: UpdateClient) -> Op<ClientView> {
        let UpdateClient {
            mcp,
            allow,
            disabled,
            expires_at,
            note,
        } = req;
        if allow.is_some() || disabled.is_some() || expires_at.is_some() || note.is_some() {
            self.set_client_settings(actor, name, allow, disabled, expires_at, note)?;
        }
        match mcp {
            Some(mcp) => self.set_client_grants(actor, name, &mcp),
            None => self.client(name),
        }
    }

    fn set_client_settings(
        &self,
        actor: &str,
        name: &str,
        allow: Option<Vec<String>>,
        disabled: Option<bool>,
        expires_at: Option<Option<i64>>,
        note: Option<Option<String>>,
    ) -> Op<()> {
        if self.config.clients.iter().any(|c| c.name == name) {
            return Err(OpError::Conflict(format!(
                "client key {name:?} is declared in the config file and can only be changed there"
            )));
        }
        let current = self
            .store
            .clients()?
            .into_iter()
            .find(|row| row.name == name)
            .ok_or_else(|| no_client(name))?;
        let allow = allow
            .map(|rules| self.new_scope(&rules, &current.allow))
            .transpose()?;
        if let Some(Some(at)) = expires_at {
            still_to_come(at)?;
        }
        let note = match note {
            Some(Some(text)) => Some(checked_note(&text)?),
            Some(None) => Some(None),
            None => None,
        };

        // Only what was asked for is recorded. A note is an administrator's
        // own words and stays out of the audit log.
        let mut detail = serde_json::Map::new();
        if let Some(allow) = &allow {
            detail.insert("allow".into(), serde_json::json!(allow));
        }
        if let Some(disabled) = disabled {
            detail.insert("disabled".into(), serde_json::json!(disabled));
        }
        if let Some(expires_at) = expires_at {
            detail.insert("expires_at".into(), serde_json::json!(expires_at));
        }
        if note.is_some() {
            detail.insert("note".into(), serde_json::json!("changed"));
        }
        let stored = self.store.update_client(
            Audit {
                actor,
                action: "client.update",
                target: name,
                detail: serde_json::Value::Object(detail),
            },
            name,
            ClientChange {
                allow: allow.as_deref(),
                disabled,
                expires_at,
                note: note.as_ref().map(|note| note.as_deref()),
            },
        )?;
        if !stored {
            return Err(no_client(name));
        }
        self.changed(EventKind::ClientChanged {
            name: name.to_owned(),
            change: Change::Updated,
        })
    }

    /// A client key's limits, each with where the key stands against it.
    pub fn client_limits(&self, name: &str) -> Op<Vec<LimitView>> {
        let snapshot = self.snapshot();
        let client = snapshot
            .clients
            .iter()
            .find(|client| client.name == name)
            .ok_or_else(|| no_client(name))?;
        let now = now();
        Ok(client
            .limits
            .iter()
            .map(|limit| self.limits.view(limit, now))
            .collect())
    }

    /// Replace a client key's limits. A limit that stays, whatever its new
    /// amount, keeps what was counted under it; one that is taken away and
    /// set again later starts from nothing. Applied at once, as a change to
    /// what a key may reach is, and written to the audit log.
    pub fn set_client_limits(
        &self,
        actor: &str,
        name: &str,
        limits: Vec<LimitSpec>,
    ) -> Op<Vec<LimitView>> {
        if self.config.clients.iter().any(|c| c.name == name) {
            return Err(OpError::Conflict(format!(
                "client key {name:?} is declared in the config file and can only be changed there"
            )));
        }
        if limits.len() > LIMITS_LIMIT {
            return Err(OpError::Invalid(format!(
                "a client key may have at most {LIMITS_LIMIT} limits"
            )));
        }
        let snapshot = self.snapshot();
        let current = snapshot
            .clients
            .iter()
            .find(|client| client.name == name)
            .ok_or_else(|| no_client(name))?;
        let mut checked: Vec<Limit> = Vec::new();
        for spec in &limits {
            let limit = Limit::new(name, spec).map_err(invalid)?;
            if checked.iter().any(|other| other.id() == limit.id()) {
                return Err(OpError::Invalid(format!(
                    "two limits are the same but for their amounts: {} per {} for {}",
                    spec.metric,
                    spec.period,
                    limit.spec().rule
                )));
            }
            // As for a rule: a provider nobody registered is more likely a
            // slip of the hand, unless a limit of the key already named it.
            if let Some(provider) = limit.provider() {
                let had = current
                    .limits
                    .iter()
                    .any(|old| old.provider() == Some(provider));
                if !had && !snapshot.providers.contains_key(provider) {
                    return Err(no_provider(provider));
                }
            }
            checked.push(limit);
        }
        let specs: Vec<LimitSpec> = checked.iter().map(Limit::spec).collect();
        let stored = self.store.set_client_limits(
            Audit {
                actor,
                action: "client.set_limits",
                target: name,
                detail: serde_json::json!({ "limits": specs }),
            },
            name,
            &specs,
        )?;
        if !stored {
            return Err(no_client(name));
        }
        self.changed(EventKind::ClientChanged {
            name: name.to_owned(),
            change: Change::Updated,
        })?;
        self.client_limits(name)
    }

    /// Take up what earlier runs counted under the limits that still exist,
    /// and drop what was counted under those that do not.
    fn load_limit_usage(&self) -> Result<()> {
        let snapshot = self.snapshot();
        let live: HashMap<&str, &Arc<Limit>> = snapshot
            .clients
            .iter()
            .flat_map(|client| client.limits.iter())
            .map(|limit| (limit.id().as_ref(), limit))
            .collect();
        for saved in self.store.limit_usage()? {
            match live.get(saved.id().as_str()) {
                Some(limit) => self.limits.restore(limit, &saved),
                None => self.store.forget_limit_usage(&saved)?,
            }
        }
        Ok(())
    }

    /// Write what has been counted under limits since it was last written.
    /// Called on a timer with the request log, and when the gateway stops.
    pub fn flush_limits(&self) {
        let changed = self.limits.take_changed();
        if let Err(e) = self.store.save_limit_usage(&changed) {
            tracing::error!(
                error = format!("{e:#}"),
                "could not save what was counted under client key limits"
            );
        }
    }

    pub fn remove_client(&self, actor: &str, name: &str) -> Op<()> {
        if self.config.clients.iter().any(|c| c.name == name) {
            return Err(OpError::Conflict(format!(
                "client key {name:?} is declared in the config file and can only be removed there"
            )));
        }
        let removed = self.store.delete_client(
            Audit {
                actor,
                action: "client.remove",
                target: name,
                detail: serde_json::Value::Null,
            },
            name,
        )?;
        if !removed {
            return Err(OpError::NotFound(format!(
                "there is no client key {name:?}"
            )));
        }
        self.changed(EventKind::ClientChanged {
            name: name.to_owned(),
            change: Change::Removed,
        })
    }

    // -- audit and client configuration -------------------------------------

    pub fn audit_log(&self, limit: u32) -> Op<Vec<AuditEntry>> {
        Ok(self.store.audit_log(limit.clamp(1, 1000))?)
    }

    // -- settings -----------------------------------------------------------

    pub fn settings(&self) -> Op<Settings> {
        Ok(match &self.config.public_url {
            Some(url) => Settings {
                public_url: Some(url.clone()),
                public_url_from_config: true,
            },
            None => Settings {
                public_url: self.store.meta(PUBLIC_URL)?,
                public_url_from_config: false,
            },
        })
    }

    /// Set or clear the address clients use to reach the gateway.
    pub fn set_public_url(&self, actor: &str, url: Option<&str>) -> Op<Settings> {
        if self.config.public_url.is_some() {
            return Err(OpError::Conflict(
                "public_url is set in the config file and can only be changed there".into(),
            ));
        }
        let url = match url {
            Some(url) => {
                BaseUrl::parse(url).map_err(invalid)?;
                Some(url.trim_end_matches('/').to_owned())
            }
            None => None,
        };
        self.store.set_setting(
            Audit {
                actor,
                action: "settings.public_url",
                target: "gateway",
                detail: serde_json::json!({ "public_url": url }),
            },
            PUBLIC_URL,
            url.as_deref(),
        )?;
        self.settings()
    }

    /// The address generated settings use: the one asked for, else the
    /// public URL, else where the gateway listens.
    fn gateway_url(&self, asked: Option<&str>) -> Op<String> {
        Ok(match asked {
            Some(url) => {
                BaseUrl::parse(url).map_err(invalid)?;
                url.trim_end_matches('/').to_owned()
            }
            None => self
                .settings()?
                .public_url
                .unwrap_or_else(|| format!("http://{}", self.config.listen)),
        })
    }

    /// Settings that point a harness at `name` through this gateway.
    pub fn client_config(&self, name: &str, gateway_url: Option<&str>) -> Op<ClientConfig> {
        let provider = self.provider(name)?;
        let gateway_url = self.gateway_url(gateway_url)?;
        let model = self
            .cached_models(name)
            .and_then(|c| c.models.first().cloned());
        Ok(clientcfg::build(
            &provider,
            &gateway_url,
            model.as_deref(),
            self.snapshot().open_access,
        ))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn no_client(name: &str) -> OpError {
    OpError::NotFound(format!("there is no client key {name:?}"))
}

/// The longest note a client key may carry.
const NOTE_LIMIT: usize = 200;

/// A note as it is stored: trimmed, and `None` when nothing is left.
fn checked_note(text: &str) -> Op<Option<String>> {
    let text = text.trim();
    if text.chars().count() > NOTE_LIMIT {
        return Err(OpError::Invalid(format!(
            "a note is at most {NOTE_LIMIT} characters"
        )));
    }
    if text.chars().any(char::is_control) {
        return Err(OpError::Invalid(
            "a note is one line of plain text".to_owned(),
        ));
    }
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

/// An expiry has to lie ahead: a key that should stop now is switched off.
fn still_to_come(at: i64) -> Op<()> {
    if at <= now() {
        return Err(OpError::Invalid(
            "the expiry is not in the future; to stop a key now, switch it off".to_owned(),
        ));
    }
    Ok(())
}

fn no_provider(name: &str) -> OpError {
    OpError::NotFound(format!("there is no provider {name:?}"))
}

fn invalid(e: anyhow::Error) -> OpError {
    OpError::Invalid(format!("{e:#}"))
}

/// The origin of every base URL in a description, labelled by surface.
fn spec_origins(spec: &ProviderSpec) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (kind, surface) in spec.surfaces() {
        out.push((kind.to_owned(), BaseUrl::parse(&surface.base_url)?.origin()));
        if let Some(url) = &surface.responses_base_url {
            out.push((format!("{kind} (responses)"), BaseUrl::parse(url)?.origin()));
        }
    }
    // The balance address is somewhere the key goes too.
    if let Some(uri) = spec
        .balance
        .as_ref()
        .map(crate::balance::resolve)
        .transpose()?
        .and_then(|probe| probe.uri)
        && let Some(origin) = crate::config::uri_origin(&uri)
    {
        out.push(("balance".to_owned(), origin));
    }
    Ok(out)
}

fn unique(origins: &[(String, String)]) -> Vec<String> {
    origins
        .iter()
        .map(|(_, origin)| origin.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The data a provider key's ciphertext is bound to. Changing the provider's
/// name or the origin list in the database makes the key undecryptable.
fn key_context(name: &str, origins: &[String]) -> Vec<u8> {
    format!("provider-key\n{name}\n{}", origins.join("\n")).into_bytes()
}

/// What a provider signs for, if it signs.
fn signing_of(spec: &ProviderSpec) -> Option<homebase_api::SigningView> {
    resolve_provider(spec, None)
        .ok()?
        .sign
        .map(|sign| sign.view())
}

/// A provider that signs its requests has no key, and is told so.
fn takes_no_key(name: &str) -> OpError {
    OpError::Invalid(format!(
        "the provider {name:?} signs its requests with AWS credentials and takes no key"
    ))
}

fn view_of(row: ProviderRow) -> ProviderView {
    let key = row.key.map(|key| {
        let unbound_surfaces = spec_origins(&row.spec)
            .unwrap_or_default()
            .into_iter()
            .filter(|(_, origin)| !key.origins.contains(origin))
            .map(|(surface, _)| surface)
            .collect();
        KeyView {
            hint: key.hint,
            fingerprint: key.fingerprint,
            set_at: key.set_at,
            origins: key.origins,
            unbound_surfaces,
        }
    });
    ProviderView {
        name: row.name,
        source: Source::Stored,
        template: row.template,
        enabled: row.enabled,
        signing: signing_of(&row.spec),
        spec: row.spec,
        has_key: key.is_some(),
        key,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

/// A stored key as it is shown at `at`, in Unix seconds: an earlier secret
/// whose time has run out is no longer part of it.
fn client_view(row: &ClientRow, at: i64) -> ClientView {
    ClientView {
        name: row.name.clone(),
        role: row.role,
        source: Source::Stored,
        prefix: row.prefix.clone(),
        created_at: row.created_at,
        mcp: row.mcp.clone(),
        allow: row.allow.clone(),
        disabled: row.disabled,
        expires_at: row.expires_at,
        note: row.note.clone(),
        last_used_at: row.last_used_at,
        limits: row.limits.clone(),
        rotated_at: row.rotated_at,
        old_key: row
            .old
            .as_ref()
            .filter(|old| old.until > at)
            .map(|old| OldKey {
                prefix: old.prefix.clone(),
                until: old.until,
                last_used_at: old.last_used_at,
            }),
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if dir.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// `GET <tail>` on the provider with its stored credential. Errors are short
/// descriptions that are safe to show; the body is capped.
async fn probe(
    aws: &crate::sigv4::Keyring,
    entry: &ProviderEntry,
    tail: &str,
) -> Result<(StatusCode, bytes::Bytes), String> {
    let mut route = route::resolve(&entry.provider, tail, None).map_err(|e| e.to_string())?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::ACCEPT,
        http::HeaderValue::from_static("application/json"),
    );
    // Only the gateway's own requests get these. A client's request is
    // forwarded with exactly the headers and query the client sent.
    if route.kind == route::SurfaceKind::Anthropic {
        headers.insert(
            "anthropic-version",
            http::HeaderValue::from_static(ANTHROPIC_VERSION),
        );
        if tail.ends_with("models") {
            route = route::resolve(&entry.provider, tail, Some(ANTHROPIC_MODELS_PAGE))
                .map_err(|e| e.to_string())?;
        }
    }
    proxy::attach_credential(&mut headers, entry, &route).map_err(|e| e.to_string())?;
    // The gateway's own request to a provider that signs is signed too.
    if let Some(sign) = &entry.provider.sign {
        let credentials = aws
            .credentials(&sign.region)
            .await
            .map_err(|why| format!("no AWS credentials to sign with: {why}"))?;
        crate::sigv4::sign(
            &http::Method::GET,
            &route.uri,
            &mut headers,
            b"",
            &credentials,
            sign,
            std::time::SystemTime::now(),
        )
        .map_err(|e| e.to_string())?;
    }

    let mut request = Request::new(Body::empty());
    *request.uri_mut() = route.uri;
    *request.headers_mut() = headers;

    let exchange = async {
        let response = entry.clients.main.request(request).await.map_err(|e| {
            if e.is_connect() {
                "could not connect to the provider".to_owned()
            } else {
                "the connection to the provider failed".to_owned()
            }
        })?;
        let status = response.status();
        let body = Limited::new(response.into_body(), PROBE_BODY_LIMIT)
            .collect()
            .await
            .map_err(|_| "the provider's answer was too large or was cut off".to_owned())?
            .to_bytes();
        Ok((status, body))
    };
    tokio::time::timeout(PROBE_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            format!(
                "the provider did not answer within {} s",
                PROBE_TIMEOUT.as_secs()
            )
        })?
}

/// Model IDs from an OpenAI-style or Anthropic-style listing: `data[].id`.
fn parse_models(body: &[u8]) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let data = value.get("data")?.as_array()?;
    let mut models: Vec<String> = data
        .iter()
        .filter_map(|m| m.get("id")?.as_str().map(str::to_owned))
        .collect();
    if models.is_empty() && !data.is_empty() {
        return None;
    }
    models.sort();
    models.dedup();
    Some(models)
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebase_api::SurfaceSpec;

    fn gateway() -> Arc<Gateway> {
        Gateway::open(Config::default(), StateLocation::Memory).unwrap()
    }

    fn openai(url: &str) -> ProviderSpec {
        ProviderSpec {
            openai: Some(SurfaceSpec::new(url)),
            ..ProviderSpec::default()
        }
    }

    fn create(gw: &Gateway, name: &str, spec: ProviderSpec) -> Op<ProviderView> {
        gw.create_provider(
            "test",
            CreateProvider {
                name: name.into(),
                spec: Some(spec),
                ..CreateProvider::default()
            },
        )
    }

    #[test]
    fn parses_model_listings() {
        assert_eq!(
            parse_models(br#"{"object":"list","data":[{"id":"b"},{"id":"a"},{"id":"a"}]}"#),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(parse_models(br#"{"data":[]}"#), Some(vec![]));
        // Z.ai-style failure with HTTP 200.
        assert_eq!(parse_models(br#"{"code":1001,"success":false}"#), None);
        assert_eq!(parse_models(br#"{"data":[{"name":"x"}]}"#), None);
        assert_eq!(parse_models(b"<html>"), None);
    }

    #[test]
    fn registers_from_a_template_and_validates_input() {
        let gw = gateway();
        let view = gw
            .create_provider(
                "test",
                CreateProvider {
                    name: "ds".into(),
                    template: Some("deepseek".into()),
                    ..CreateProvider::default()
                },
            )
            .unwrap();
        assert_eq!(view.template.as_deref(), Some("deepseek"));
        assert!(view.enabled && !view.has_key);
        assert_eq!(
            view.spec.anthropic.unwrap().base_url,
            "https://api.deepseek.com/anthropic"
        );

        let conflict = create(&gw, "ds", openai("https://x"));
        assert!(matches!(conflict, Err(OpError::Conflict(_))));
        for (name, spec) in [
            ("api", openai("https://x")),
            ("Bad Name", openai("https://x")),
            ("ok", openai("ftp://x")),
            ("ok", openai("https://user:pw@x")),
            ("ok", ProviderSpec::default()),
        ] {
            assert!(
                matches!(create(&gw, name, spec), Err(OpError::Invalid(_))),
                "{name} should have been refused"
            );
        }
        let unknown = gw.create_provider(
            "test",
            CreateProvider {
                name: "x".into(),
                template: Some("nope".into()),
                ..CreateProvider::default()
            },
        );
        assert!(matches!(unknown, Err(OpError::Invalid(_))));
        assert_eq!(gw.providers().unwrap().len(), 1);
    }

    #[test]
    fn a_key_is_never_returned_and_stays_bound_to_its_origin() {
        let gw = gateway();
        create(&gw, "p", openai("https://api.example.com/v1")).unwrap();
        let secret = "sk-test-0123456789abcdefWXYZ";
        let view = gw.set_key("test", "p", secret).unwrap();

        let key = view.key.clone().unwrap();
        assert_eq!(key.hint, "WXYZ");
        assert_eq!(key.origins, ["https://api.example.com:443"]);
        assert!(key.unbound_surfaces.is_empty());
        // Nothing the API can return, and nothing in the audit log, holds it.
        let everything = format!(
            "{}{}",
            serde_json::to_string(&gw.providers().unwrap()).unwrap(),
            serde_json::to_string(&gw.audit_log(100).unwrap()).unwrap()
        );
        assert!(!everything.contains(secret) && !everything.contains("0123456789abcdef"));

        // The proxy has the key, bound to the origin it was entered for.
        let entry = gw.snapshot().providers["p"].clone();
        assert_eq!(entry.provider.api_key.as_ref().unwrap().expose(), secret);
        assert!(
            entry
                .key_origins
                .as_ref()
                .unwrap()
                .contains("https://api.example.com:443")
        );

        // Same origin, different path: still bound.
        let same = UpdateProvider {
            spec: Some(openai("https://api.example.com/v2")),
            enabled: None,
        };
        assert!(
            gw.update_provider("test", "p", same)
                .unwrap()
                .key
                .unwrap()
                .unbound_surfaces
                .is_empty()
        );

        // Pointing the provider somewhere else does not take the key along.
        let moved = UpdateProvider {
            spec: Some(openai("https://evil.example.net/v1")),
            enabled: None,
        };
        let view = gw.update_provider("test", "p", moved).unwrap();
        assert_eq!(view.key.unwrap().unbound_surfaces, ["openai"]);
        let entry = gw.snapshot().providers["p"].clone();
        let route = route::resolve(&entry.provider, "v1/models", None).unwrap();
        let mut headers = HeaderMap::new();
        assert!(proxy::attach_credential(&mut headers, &entry, &route).is_err());
        assert!(headers.is_empty());

        // Entering the key again binds it to the new origin.
        let view = gw.set_key("test", "p", secret).unwrap();
        assert_eq!(view.key.unwrap().origins, ["https://evil.example.net:443"]);

        assert!(!gw.clear_key("test", "p").unwrap().has_key);
        assert!(gw.snapshot().providers["p"].provider.api_key.is_none());
        assert!(matches!(
            gw.set_key("test", "p", "has space"),
            Err(OpError::Invalid(_))
        ));
        assert!(matches!(
            gw.set_key("test", "nope", secret),
            Err(OpError::NotFound(_))
        ));
    }

    #[test]
    fn client_keys_are_shown_once_and_stored_hashed() {
        let gw = gateway();
        assert!(gw.snapshot().open_access);
        let created = gw
            .create_client(
                "test",
                CreateClient {
                    name: "laptop".into(),
                    role: Role::Operate,
                    ..CreateClient::default()
                },
            )
            .unwrap();
        assert!(created.key.starts_with("hb_"));
        assert_eq!(created.client.prefix, &created.key[..7]);

        // Creating the first key ends open access.
        let snapshot = gw.snapshot();
        assert!(!snapshot.open_access);
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", created.key.parse().unwrap());
        assert_eq!(snapshot.find_client(&headers).unwrap().role, Role::Operate);
        headers.insert("x-api-key", "hb_wrong".parse().unwrap());
        assert!(snapshot.find_client(&headers).is_none());

        let listed = serde_json::to_string(&gw.clients().unwrap()).unwrap();
        let logged = serde_json::to_string(&gw.audit_log(100).unwrap()).unwrap();
        assert!(!listed.contains(&created.key) && !logged.contains(&created.key));

        let again = gw.create_client(
            "test",
            CreateClient {
                name: "laptop".into(),
                role: Role::Read,
                ..CreateClient::default()
            },
        );
        assert!(matches!(again, Err(OpError::Conflict(_))));
        gw.remove_client("test", "laptop").unwrap();
        assert!(matches!(
            gw.remove_client("test", "laptop"),
            Err(OpError::NotFound(_))
        ));
        assert!(gw.snapshot().open_access);
    }

    #[test]
    fn changes_are_audited_and_announced() {
        let gw = gateway();
        create(&gw, "p", openai("https://a/v1")).unwrap();
        gw.update_provider(
            "test",
            "p",
            UpdateProvider {
                spec: None,
                enabled: Some(false),
            },
        )
        .unwrap();
        assert!(!gw.snapshot().providers["p"].enabled);
        gw.remove_provider("someone", "p").unwrap();
        assert!(gw.snapshot().providers.is_empty());

        let log = gw.audit_log(10).unwrap();
        let actions: Vec<&str> = log.iter().rev().map(|e| e.action.as_str()).collect();
        assert_eq!(
            actions,
            ["provider.create", "provider.update", "provider.remove"]
        );
        assert_eq!(log[0].actor, "someone");

        let (backlog, _) = gw.events.subscribe(Some(0));
        let crate::events::Backlog::Events(events) = backlog else {
            panic!("expected events")
        };
        let changes: Vec<Change> = events
            .iter()
            .filter_map(|e| match &e.kind {
                EventKind::ProviderChanged { change, .. } => Some(*change),
                _ => None,
            })
            .collect();
        assert_eq!(
            changes,
            [Change::Created, Change::Disabled, Change::Removed]
        );
    }

    #[test]
    fn providers_from_the_config_file_are_read_only() {
        let config = Config::from_toml(
            "[providers.fixed.openai]\nbase_url = \"http://127.0.0.1:1/v1\"",
            std::path::Path::new("."),
            &|_| None,
        )
        .unwrap();
        let gw = Gateway::open(config, StateLocation::Memory).unwrap();
        let view = gw.provider("fixed").unwrap();
        assert_eq!(view.source, Source::Config);
        assert!(matches!(
            gw.remove_provider("t", "fixed"),
            Err(OpError::Conflict(_))
        ));
        assert!(matches!(
            gw.set_key("t", "fixed", "sk-0123456789abcdef"),
            Err(OpError::Conflict(_))
        ));
        assert!(matches!(
            create(&gw, "fixed", openai("https://x")),
            Err(OpError::Conflict(_))
        ));
    }

    #[test]
    fn state_survives_a_restart_but_not_a_different_master_key() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let secret = "sk-persist-0123456789abcdef";
        let client_key = {
            let gw = Gateway::open(Config::default(), StateLocation::Dir(state.clone())).unwrap();
            create(&gw, "p", openai("https://api.example.com/v1")).unwrap();
            gw.set_key("test", "p", secret).unwrap();
            gw.create_client(
                "test",
                CreateClient {
                    name: "c".into(),
                    role: Role::Admin,
                    ..CreateClient::default()
                },
            )
            .unwrap()
            .key
        };
        // The key is not in any file in plain text.
        for file in std::fs::read_dir(&state).unwrap() {
            let bytes = std::fs::read(file.unwrap().path()).unwrap();
            let found = |needle: &str| bytes.windows(needle.len()).any(|w| w == needle.as_bytes());
            assert!(!found(secret) && !found(&client_key));
        }
        {
            let gw = Gateway::open(Config::default(), StateLocation::Dir(state.clone())).unwrap();
            let snapshot = gw.snapshot();
            assert_eq!(
                snapshot.providers["p"]
                    .provider
                    .api_key
                    .as_ref()
                    .unwrap()
                    .expose(),
                secret
            );
            let mut headers = HeaderMap::new();
            headers.insert(
                "authorization",
                format!("Bearer {client_key}").parse().unwrap(),
            );
            assert_eq!(snapshot.find_client(&headers).unwrap().name, "c");
            assert!(gw.status().persistent);
        }
        // Replace the master key: the gateway must refuse to start.
        std::fs::remove_file(state.join("master.key")).unwrap();
        let err = Gateway::open(Config::default(), StateLocation::Dir(state))
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("not the one this database was created with"));
    }
    #[test]
    fn an_upgrade_starts_reading_balances_where_the_template_says() {
        let dir = tempfile::tempdir().unwrap();
        let open =
            || Gateway::open(Config::default(), StateLocation::Dir(dir.path().to_owned())).unwrap();
        let from_template =
            |name: &str, template: &str, spec: Option<ProviderSpec>| CreateProvider {
                name: name.into(),
                template: Some(template.into()),
                spec,
                ..CreateProvider::default()
            };
        {
            let gw = open();
            gw.create_provider("test", from_template("ds", "deepseek", None))
                .unwrap();
            gw.set_key("test", "ds", "sk-0123456789abcdef").unwrap();
            // From a template, but pointed at another address since.
            let cn = openai("https://api.moonshot.cn/v1");
            gw.create_provider("test", from_template("cn", "moonshot", Some(cn)))
                .unwrap();
            create(&gw, "own", openai("https://api.deepseek.com")).unwrap();
        }
        // Turn the database back into one written before balances existed.
        {
            let db = rusqlite::Connection::open(dir.path().join("homebase.db")).unwrap();
            db.execute_batch(
                "UPDATE providers SET spec = json_remove(spec, '$.balance');
                 DROP TABLE requests; DROP TABLE anchors; DROP TABLE balance_readings;
                 DROP TABLE passkeys; DROP TABLE pending_changes;
                 DROP TABLE client_mcp_grants; DROP TABLE mcp_server_keys;
                 DROP TABLE mcp_servers;
                 DROP TABLE client_scopes;
                 DROP TABLE client_limits; DROP TABLE limit_usage;
                 ALTER TABLE client_keys DROP COLUMN disabled;
                 ALTER TABLE client_keys DROP COLUMN expires_at;
                 ALTER TABLE client_keys DROP COLUMN note;
                 ALTER TABLE client_keys DROP COLUMN last_used_at;
                 ALTER TABLE client_keys DROP COLUMN rotated_at;
                 ALTER TABLE client_keys DROP COLUMN old_hash;
                 ALTER TABLE client_keys DROP COLUMN old_prefix;
                 ALTER TABLE client_keys DROP COLUMN old_until;
                 ALTER TABLE client_keys DROP COLUMN old_last_used_at;
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        let gw = open();
        let ds = gw.provider("ds").unwrap();
        let balance = ds
            .spec
            .balance
            .expect("the template's balance address was adopted");
        assert_eq!(balance.kind, homebase_api::BalanceKind::Deepseek);
        assert_eq!(
            balance.url.as_deref(),
            Some("https://api.deepseek.com/user/balance")
        );
        // The stored key already covers that address; nothing new is trusted.
        let key = ds.key.unwrap();
        assert_eq!(key.origins, ["https://api.deepseek.com:443"]);
        assert!(key.unbound_surfaces.is_empty());
        // Not adopted: it would send the key somewhere it was not entered for.
        assert_eq!(gw.provider("cn").unwrap().spec.balance, None);
        // Not adopted: it never came from a template.
        assert_eq!(gw.provider("own").unwrap().spec.balance, None);
        let audit = gw.audit_log(50).unwrap();
        let by_upgrade: Vec<_> = audit.iter().filter(|a| a.actor == "upgrade").collect();
        assert_eq!(by_upgrade.len(), 1);
        assert_eq!(by_upgrade[0].target, "ds");
        // The new tables are there.
        assert!(gw.requests(5, None).unwrap().is_empty());
        // The database as it was is kept beside it, readable by the owner
        // only where the daemon's umask applies, and still at version 1.
        let backup = dir.path().join("homebase.db.before-v2");
        {
            let old = rusqlite::Connection::open(&backup).unwrap();
            let version: i64 = old
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, 1);
            let providers: i64 = old
                .query_row("SELECT COUNT(*) FROM providers", [], |r| r.get(0))
                .unwrap();
            assert_eq!(providers, 3);
            let keys: i64 = old
                .query_row("SELECT COUNT(*) FROM provider_keys", [], |r| r.get(0))
                .unwrap();
            assert_eq!(keys, 1);
            let adopted: i64 = old
                .query_row(
                    "SELECT COUNT(*) FROM providers WHERE spec LIKE '%balance%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(adopted, 0);
        }
        let written = std::fs::metadata(&backup).unwrap().modified().unwrap();

        // It happens once. A balance address taken away afterwards stays away.
        let mut spec = gw.provider("ds").unwrap().spec;
        spec.balance = None;
        gw.update_provider(
            "test",
            "ds",
            UpdateProvider {
                spec: Some(spec),
                enabled: None,
            },
        )
        .unwrap();
        drop(gw);
        assert_eq!(open().provider("ds").unwrap().spec.balance, None);
        // ...and the copy is not written again.
        assert_eq!(
            std::fs::metadata(&backup).unwrap().modified().unwrap(),
            written
        );
    }
}
