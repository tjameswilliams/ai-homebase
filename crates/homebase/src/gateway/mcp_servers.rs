//! Proxied MCP servers: third-party servers reached over HTTP with a key the
//! gateway holds, and the grants that say which client keys may reach them.
//!
//! They are a registry of their own beside the providers. A server has one
//! address and one key, no models, balance or prices; and unlike a provider
//! it is reached only by the client keys it was granted to, because its key
//! lets the caller act as the key's owner in someone else's service.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use homebase_api::{
    ALL_MCP_SERVERS, Change, ClientConfig, ClientView, CreateMcpServer, EventKind, KeyView,
    McpServerSpec, McpServerView, Snippet, Source, UpdateMcpServer,
};

use super::approval::Operation;
use super::{Gateway, McpEntry, Op, OpError, invalid};
use crate::config::{
    BaseUrl, check_secret, normalize_grants, resolve_mcp_server, validate_mcp_server_name,
};
use crate::mcp;
use crate::secret::Secret;
use crate::store::{Audit, KeyRow, McpServerRow, now};

/// How often, at most, one client key's refused calls to one server are
/// written to the audit log.
const REFUSAL_NOTED_EVERY: Duration = Duration::from_secs(600);

/// What a key's ciphertext is bound to. The prefix differs from a provider
/// key's, so a ciphertext copied from one table to the other does not open.
fn key_context(name: &str, origins: &[String]) -> Vec<u8> {
    format!("mcp-key\n{name}\n{}", origins.join("\n")).into_bytes()
}

fn no_server(name: &str) -> OpError {
    OpError::NotFound(format!("there is no MCP server {name:?}"))
}

/// `scheme://host:port` of a server's address.
fn origin_of(spec: &McpServerSpec) -> Result<String> {
    Ok(BaseUrl::parse(&spec.url).context("url")?.origin())
}

/// Whether a new description sends the server's requests, and so its key,
/// to an origin they did not go to before.
pub(super) fn moves(old: &McpServerSpec, new: &McpServerSpec) -> bool {
    match (origin_of(old), origin_of(new)) {
        (Ok(old), Ok(new)) => old != new,
        _ => true,
    }
}

fn view_of(row: McpServerRow) -> McpServerView {
    let origin = origin_of(&row.spec).ok();
    let key = row.key.map(|key| KeyView {
        unbound_surfaces: match &origin {
            Some(origin) if key.origins.contains(origin) => Vec::new(),
            _ => vec!["url".to_owned()],
        },
        hint: key.hint,
        fingerprint: key.fingerprint,
        set_at: key.set_at,
        origins: key.origins,
    });
    McpServerView {
        name: row.name,
        source: Source::Stored,
        enabled: row.enabled,
        spec: row.spec,
        has_key: key.is_some(),
        key,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

impl Gateway {
    // -- snapshot -----------------------------------------------------------

    /// The servers the proxy serves: the stored ones, then those of the
    /// config file, which win over a stored one of the same name.
    pub(super) fn mcp_entries(&self) -> Result<BTreeMap<String, Arc<McpEntry>>> {
        let mut servers = BTreeMap::new();
        for row in self.store.mcp_servers()? {
            if self.config.mcp_servers.contains_key(&row.name) {
                tracing::warn!(server = %row.name, "a stored MCP server is hidden by one of the same name in the config file");
                continue;
            }
            match self.mcp_entry_for_row(&row) {
                Ok(entry) => {
                    servers.insert(row.name, Arc::new(entry));
                }
                Err(e) => {
                    tracing::error!(server = %row.name, error = format!("{e:#}"), "skipping a stored MCP server that cannot be loaded");
                }
            }
        }
        for (name, declared) in &self.config.mcp_servers {
            let server = declared
                .resolve()
                .with_context(|| format!("MCP server {name:?} in the config file"))?;
            let clients = self.upstreams.clients(server.timeouts.connect);
            servers.insert(
                name.clone(),
                Arc::new(McpEntry {
                    server,
                    enabled: true,
                    key_origins: None,
                    clients,
                }),
            );
        }
        Ok(servers)
    }

    fn mcp_entry_for_row(&self, row: &McpServerRow) -> Result<McpEntry> {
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
                    .context("opening the stored MCP server key")?;
                let text = String::from_utf8(plain)
                    .map_err(|_| anyhow!("the stored MCP server key is not text"))?;
                (
                    Some(Secret::new(text)),
                    Some(key.origins.iter().cloned().collect()),
                )
            }
        };
        let server = resolve_mcp_server(&row.spec, api_key)?;
        let clients = self.upstreams.clients(server.timeouts.connect);
        Ok(McpEntry {
            server,
            enabled: row.enabled,
            key_origins,
            clients,
        })
    }

    fn mcp_changed(&self, name: &str, change: Change) -> Op<()> {
        self.reload()?;
        self.events.emit(EventKind::McpServerChanged {
            name: name.to_owned(),
            change,
        });
        Ok(())
    }

    // -- reading ------------------------------------------------------------

    pub fn mcp_servers(&self) -> Op<Vec<McpServerView>> {
        let mut views: Vec<McpServerView> = self
            .config
            .mcp_servers
            .iter()
            .map(|(name, declared)| McpServerView {
                name: name.clone(),
                source: Source::Config,
                enabled: true,
                spec: declared.spec.clone(),
                has_key: declared.api_key.is_some(),
                key: None,
                created_at: 0,
                updated_at: 0,
            })
            .collect();
        for row in self.store.mcp_servers()? {
            if !self.config.mcp_servers.contains_key(&row.name) {
                views.push(view_of(row));
            }
        }
        views.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(views)
    }

    pub fn mcp_server(&self, name: &str) -> Op<McpServerView> {
        self.mcp_servers()?
            .into_iter()
            .find(|s| s.name == name)
            .ok_or_else(|| no_server(name))
    }

    /// A server that can be changed: stored, not declared in the config file.
    pub(super) fn stored_mcp_server(&self, name: &str) -> Op<McpServerRow> {
        if self.config.mcp_servers.contains_key(name) {
            return Err(OpError::Conflict(format!(
                "MCP server {name:?} is declared in the config file and can only be changed there"
            )));
        }
        self.store.mcp_server(name)?.ok_or_else(|| no_server(name))
    }

    // -- changing -----------------------------------------------------------

    /// Register an MCP server. It always has an address of its own, so this
    /// is a sensitive change: the gateway will send a key there.
    pub fn create_mcp_server(&self, actor: &str, req: CreateMcpServer) -> Op<McpServerView> {
        self.new_mcp_server(&req)?;
        self.gate(actor, Operation::CreateMcpServer { req: req.clone() })?;
        self.create_mcp_server_now(actor, req)
    }

    /// Check a request for a new server, and give the origin it would use.
    fn new_mcp_server(&self, req: &CreateMcpServer) -> Op<String> {
        validate_mcp_server_name(&req.name).map_err(invalid)?;
        if self.config.mcp_servers.contains_key(&req.name)
            || self.store.mcp_server(&req.name)?.is_some()
        {
            return Err(OpError::Conflict(format!(
                "an MCP server named {:?} already exists",
                req.name
            )));
        }
        Ok(resolve_mcp_server(&req.spec, None).map_err(invalid)?.origin)
    }

    pub(super) fn create_mcp_server_now(
        &self,
        actor: &str,
        req: CreateMcpServer,
    ) -> Op<McpServerView> {
        let origin = self.new_mcp_server(&req)?;
        self.store.insert_mcp_server(
            Audit {
                actor,
                action: "mcp_server.create",
                target: &req.name,
                detail: serde_json::json!({ "origins": [origin] }),
            },
            &req.name,
            &req.spec,
            req.enabled.unwrap_or(true),
        )?;
        self.mcp_changed(&req.name, Change::Created)?;
        self.mcp_server(&req.name)
    }

    /// Change a server. Moving it to another origin is a sensitive change.
    pub fn update_mcp_server(
        &self,
        actor: &str,
        name: &str,
        req: UpdateMcpServer,
    ) -> Op<McpServerView> {
        let row = self.stored_mcp_server(name)?;
        if let Some(spec) = &req.spec {
            resolve_mcp_server(spec, None).map_err(invalid)?;
            if moves(&row.spec, spec) {
                self.gate(
                    actor,
                    Operation::UpdateMcpServer {
                        name: name.to_owned(),
                        req: req.clone(),
                    },
                )?;
            }
        }
        self.update_mcp_server_now(actor, name, req)
    }

    pub(super) fn update_mcp_server_now(
        &self,
        actor: &str,
        name: &str,
        req: UpdateMcpServer,
    ) -> Op<McpServerView> {
        let row = self.stored_mcp_server(name)?;
        if req.spec.is_none() && req.enabled.is_none() {
            return Err(OpError::Invalid("nothing to change".into()));
        }
        let mut detail = serde_json::Map::new();
        if let Some(spec) = &req.spec {
            let origin = resolve_mcp_server(spec, None).map_err(invalid)?.origin;
            detail.insert("origins".into(), serde_json::json!([origin]));
        }
        if let Some(enabled) = req.enabled {
            detail.insert("enabled".into(), enabled.into());
        }
        self.store.update_mcp_server(
            Audit {
                actor,
                action: "mcp_server.update",
                target: name,
                detail: detail.into(),
            },
            name,
            req.spec.as_ref(),
            req.enabled,
        )?;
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
        self.mcp_changed(name, change)?;
        self.mcp_server(name)
    }

    pub fn remove_mcp_server(&self, actor: &str, name: &str) -> Op<()> {
        self.stored_mcp_server(name)?;
        self.gate(
            actor,
            Operation::RemoveMcpServer {
                name: name.to_owned(),
            },
        )?;
        self.remove_mcp_server_now(actor, name)
    }

    pub(super) fn remove_mcp_server_now(&self, actor: &str, name: &str) -> Op<()> {
        self.stored_mcp_server(name)?;
        self.store.delete_mcp_server(
            Audit {
                actor,
                action: "mcp_server.remove",
                target: name,
                detail: serde_json::Value::Null,
            },
            name,
        )?;
        self.mcp_changed(name, Change::Removed)
    }

    /// Store a server's key, bound to the origin of its address. Entering a
    /// first key is routine; replacing one decides whose account every
    /// later call acts as, and is a sensitive change.
    pub fn set_mcp_key(&self, actor: &str, name: &str, key: &str) -> Op<McpServerView> {
        let row = self.stored_mcp_server(name)?;
        let checked = check_secret(key).map_err(invalid)?;
        if row.key.is_some() {
            self.gate(
                actor,
                Operation::SetMcpKey {
                    name: name.to_owned(),
                    key: checked.expose().to_owned(),
                },
            )?;
        }
        self.set_mcp_key_now(actor, name, key)
    }

    pub(super) fn set_mcp_key_now(&self, actor: &str, name: &str, key: &str) -> Op<McpServerView> {
        let row = self.stored_mcp_server(name)?;
        let key = check_secret(key).map_err(invalid)?;
        let origins = vec![origin_of(&row.spec).map_err(invalid)?];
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
        self.store.set_mcp_key(
            Audit {
                actor,
                action: "mcp_server.set_key",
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
        self.mcp_changed(name, Change::KeySet)?;
        self.mcp_server(name)
    }

    pub fn clear_mcp_key(&self, actor: &str, name: &str) -> Op<McpServerView> {
        // Deleting a key and entering another is replacing it.
        if self.stored_mcp_server(name)?.key.is_some() {
            self.gate(
                actor,
                Operation::ClearMcpKey {
                    name: name.to_owned(),
                },
            )?;
        }
        self.clear_mcp_key_now(actor, name)
    }

    pub(super) fn clear_mcp_key_now(&self, actor: &str, name: &str) -> Op<McpServerView> {
        self.stored_mcp_server(name)?;
        self.store.clear_mcp_key(
            Audit {
                actor,
                action: "mcp_server.clear_key",
                target: name,
                detail: serde_json::Value::Null,
            },
            name,
        )?;
        self.mcp_changed(name, Change::KeyCleared)?;
        self.mcp_server(name)
    }

    // -- grants -------------------------------------------------------------

    /// Replace the MCP servers a client key may reach. Letting it reach one
    /// it could not before hands it the use of that server's key, and is a
    /// sensitive change; taking servers away is not.
    pub fn set_client_grants(
        &self,
        actor: &str,
        client: &str,
        servers: &[String],
    ) -> Op<ClientView> {
        let (current, wanted) = self.new_client_grants(client, servers)?;
        if wanted.iter().any(|server| !current.contains(server)) {
            self.gate(
                actor,
                Operation::SetClientGrants {
                    name: client.to_owned(),
                    mcp: wanted.clone(),
                },
            )?;
        }
        self.set_client_grants_now(actor, client, &wanted)
    }

    /// Check a new list of grants, and give the present one beside it.
    fn new_client_grants(
        &self,
        client: &str,
        servers: &[String],
    ) -> Op<(Vec<String>, Vec<String>)> {
        if self.config.clients.iter().any(|c| c.name == client) {
            return Err(OpError::Conflict(format!(
                "client key {client:?} is declared in the config file and can only be changed there"
            )));
        }
        let current = self
            .store
            .clients()?
            .into_iter()
            .find(|row| row.name == client)
            .ok_or_else(|| OpError::NotFound(format!("there is no client key {client:?}")))?
            .mcp;
        let wanted = normalize_grants(servers).map_err(invalid)?;
        // A grant for a server that does not exist is more likely a slip of
        // the hand than a plan, unless it was already there.
        let known = self.snapshot();
        for server in &wanted {
            let exists = server == ALL_MCP_SERVERS
                || known.mcp_servers.contains_key(server)
                || self.store.mcp_server(server)?.is_some();
            if !exists && !current.contains(server) {
                return Err(no_server(server));
            }
        }
        Ok((current, wanted))
    }

    pub(super) fn set_client_grants_now(
        &self,
        actor: &str,
        client: &str,
        servers: &[String],
    ) -> Op<ClientView> {
        let (_, wanted) = self.new_client_grants(client, servers)?;
        let stored = self.store.set_client_grants(
            Audit {
                actor,
                action: "client.grant",
                target: client,
                detail: serde_json::json!({ "mcp": wanted }),
            },
            client,
            &wanted,
        )?;
        if !stored {
            return Err(OpError::NotFound(format!(
                "there is no client key {client:?}"
            )));
        }
        self.changed(EventKind::ClientChanged {
            name: client.to_owned(),
            change: Change::Updated,
        })?;
        self.clients()?
            .into_iter()
            .find(|view| view.name == client)
            .ok_or_else(|| OpError::NotFound(format!("there is no client key {client:?}")))
    }

    /// Record a call the proxy refused because the key was not granted the
    /// server. Refused calls never reach the request log. A client that keeps
    /// trying is recorded once in a while, not once a call, so it cannot
    /// fill the audit log.
    pub(crate) fn note_refused_mcp_call(&self, client: &str, server: &str) {
        {
            let mut noted = self.refused_mcp.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            noted.retain(|_, at| now.duration_since(*at) < REFUSAL_NOTED_EVERY);
            let pair = (client.to_owned(), server.to_owned());
            if noted.contains_key(&pair) {
                return;
            }
            noted.insert(pair, now);
        }
        let noted = self.store.audit(Audit {
            actor: client,
            action: "mcp_server.refused",
            target: server,
            detail: serde_json::json!({ "reason": "the client key was not granted this server" }),
        });
        if let Err(e) = noted {
            tracing::warn!(
                error = format!("{e:#}"),
                "could not record a refused MCP call"
            );
        }
    }

    // -- client configuration -----------------------------------------------

    /// Settings that point a harness at the server `name` through this gateway.
    pub fn mcp_client_config(&self, name: &str, gateway_url: Option<&str>) -> Op<ClientConfig> {
        let server = self.mcp_server(name)?;
        let gateway_url = self.gateway_url(gateway_url)?;
        let url = format!("{gateway_url}{}/{}", mcp::PATH, server.name);
        Ok(ClientConfig {
            snippets: mcp_snippets(&server.name, &url),
            provider: server.name,
            gateway_url,
            notes: vec![
                "The client key must have been granted this server: homebase client grant <client> <server>."
                    .into(),
                "Any other client: Streamable HTTP at the address above, with the header 'Authorization: Bearer <client key>'."
                    .into(),
            ],
        })
    }
}

/// Ready-to-paste settings for the harnesses that speak MCP over HTTP. The
/// client key is read from the environment, never written out.
fn mcp_snippets(name: &str, url: &str) -> Vec<Snippet> {
    vec![
        Snippet {
            harness: "claude-code".into(),
            title: "Claude Code".into(),
            language: "sh".into(),
            content: format!(
                "claude mcp add --transport http {name} {url} \\\n  --header \"Authorization: Bearer $HOMEBASE_CLIENT_KEY\"\n"
            ),
        },
        Snippet {
            harness: "opencode".into(),
            title: "opencode".into(),
            language: "sh".into(),
            content: format!(
                "opencode mcp add {name} --url {url} \\\n  --header \"Authorization=Bearer $HOMEBASE_CLIENT_KEY\"\n"
            ),
        },
    ]
}
