//! The registry database: providers, their encrypted keys, client keys and the
//! audit log. The proxy never reads it per request; it reads a snapshot that
//! the gateway rebuilds after each change.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use homebase_api::{
    Anchor, AuditEntry, Decimal, LimitSpec, McpServerSpec, ProviderSpec, RequestRecord,
    RequestSummary, Role, Usage,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::limits::Counted;
use crate::scope::{rule_columns, rule_of};

const SCHEMA_VERSION: i64 = 10;

const SCHEMA: &str = "
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE providers (
    name       TEXT PRIMARY KEY,
    spec       TEXT NOT NULL,
    template   TEXT,
    enabled    INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE provider_keys (
    provider    TEXT PRIMARY KEY REFERENCES providers(name) ON DELETE CASCADE,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL,
    origins     TEXT NOT NULL,
    hint        TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    set_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE client_keys (
    name       TEXT PRIMARY KEY,
    hash       BLOB NOT NULL UNIQUE,
    role       TEXT NOT NULL,
    prefix     TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     INTEGER NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT
) STRICT;
";

/// Added in schema version 2: the request log and what balances need.
const SCHEMA_V2: &str = "
CREATE TABLE requests (
    id                 INTEGER PRIMARY KEY,
    ts                 INTEGER NOT NULL,
    provider           TEXT NOT NULL,
    surface            TEXT NOT NULL,
    client             TEXT NOT NULL,
    method             TEXT NOT NULL,
    path               TEXT NOT NULL,
    status             INTEGER NOT NULL,
    bytes              INTEGER NOT NULL,
    ms                 INTEGER NOT NULL,
    completed          INTEGER NOT NULL,
    model              TEXT,
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    reasoning_tokens   INTEGER,
    cost_nanos         INTEGER
) STRICT;

CREATE INDEX requests_by_time ON requests (ts);
CREATE INDEX requests_by_provider ON requests (provider, ts);

CREATE TABLE anchors (
    provider TEXT PRIMARY KEY,
    amount   TEXT NOT NULL,
    currency TEXT NOT NULL,
    at       INTEGER NOT NULL,
    set_at   INTEGER NOT NULL
) STRICT;

CREATE TABLE balance_readings (
    provider TEXT PRIMARY KEY,
    reading  TEXT NOT NULL,
    as_of    INTEGER NOT NULL
) STRICT;
";

/// Added in schema version 3: what a request used that is not tokens.
const SCHEMA_V3: &str = "
ALTER TABLE requests ADD COLUMN characters INTEGER;
ALTER TABLE requests ADD COLUMN audio_ms INTEGER;
ALTER TABLE requests ADD COLUMN images INTEGER;
";

/// Added in schema version 4: passkeys, and the changes that wait for one.
const SCHEMA_V4: &str = "
CREATE TABLE passkeys (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    credential TEXT NOT NULL,
    added_at   INTEGER NOT NULL,
    used_at    INTEGER
) STRICT;

CREATE TABLE pending_changes (
    id         TEXT PRIMARY KEY,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL,
    summary    TEXT NOT NULL,
    details    TEXT NOT NULL,
    actor      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    state      TEXT NOT NULL,
    nonce      BLOB NOT NULL,
    payload    BLOB NOT NULL,
    decided_at INTEGER,
    decided_by TEXT,
    note       TEXT
) STRICT;

CREATE INDEX pending_by_state ON pending_changes (state, created_at);
";

/// Added in schema version 5: proxied MCP servers, their keys, and which
/// client keys may reach which of them.
const SCHEMA_V5: &str = "
CREATE TABLE mcp_servers (
    name       TEXT PRIMARY KEY,
    spec       TEXT NOT NULL,
    enabled    INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE mcp_server_keys (
    server      TEXT PRIMARY KEY REFERENCES mcp_servers(name) ON DELETE CASCADE,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL,
    origins     TEXT NOT NULL,
    hint        TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    set_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE client_mcp_grants (
    client TEXT NOT NULL REFERENCES client_keys(name) ON DELETE CASCADE,
    server TEXT NOT NULL,
    PRIMARY KEY (client, server)
) STRICT;

-- What a call to an MCP server was for: its JSON-RPC method and, for a
-- tool call, the tool. Never arguments or results.
ALTER TABLE requests ADD COLUMN rpc_method TEXT;
ALTER TABLE requests ADD COLUMN rpc_name TEXT;
";

/// Added in schema version 6: what a client key may send inference to, and
/// its expiry, its switch and its note. Every key that already exists keeps
/// reaching everything.
const SCHEMA_V6: &str = "
ALTER TABLE client_keys ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE client_keys ADD COLUMN expires_at INTEGER;
ALTER TABLE client_keys ADD COLUMN note TEXT;
ALTER TABLE client_keys ADD COLUMN last_used_at INTEGER;

-- One row for each rule: a provider's name and a pattern for its models,
-- each '*' where the rule does not narrow it.
CREATE TABLE client_scopes (
    client   TEXT NOT NULL REFERENCES client_keys(name) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    model    TEXT NOT NULL,
    PRIMARY KEY (client, provider, model)
) STRICT;

INSERT INTO client_scopes (client, provider, model) SELECT name, '*', '*' FROM client_keys;

CREATE INDEX requests_by_client ON requests (client, ts);
";

/// Limits on client keys, and what has been counted under each in its
/// current period. A limit is told apart by everything but its amount. The
/// counts are not tied to `client_limits`, because a key declared in the
/// config file has limits too and no row here.
const SCHEMA_V7: &str = "
CREATE TABLE client_limits (
    client   TEXT NOT NULL REFERENCES client_keys(name) ON DELETE CASCADE,
    rule     TEXT NOT NULL,
    metric   TEXT NOT NULL,
    period   TEXT NOT NULL,
    currency TEXT NOT NULL DEFAULT '',
    amount   TEXT NOT NULL,
    PRIMARY KEY (client, rule, metric, period, currency)
) STRICT;

CREATE TABLE limit_usage (
    client    TEXT NOT NULL,
    rule      TEXT NOT NULL,
    metric    TEXT NOT NULL,
    period    TEXT NOT NULL,
    currency  TEXT NOT NULL DEFAULT '',
    starts_at INTEGER NOT NULL,
    used      TEXT NOT NULL,
    unmetered INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (client, rule, metric, period, currency)
) STRICT;
";

/// Schema 8: a grant of an MCP server can be for some of its tools. The
/// table gains the tool pattern, `*` for a grant of the whole server, which
/// is what every grant was. Its primary key changes, so it is rebuilt.
const SCHEMA_V8: &str = "
CREATE TABLE client_mcp_grants_v8 (
    client TEXT NOT NULL REFERENCES client_keys(name) ON DELETE CASCADE,
    server TEXT NOT NULL,
    tool   TEXT NOT NULL DEFAULT '*',
    PRIMARY KEY (client, server, tool)
) STRICT;
INSERT INTO client_mcp_grants_v8 (client, server)
    SELECT client, server FROM client_mcp_grants;
DROP TABLE client_mcp_grants;
ALTER TABLE client_mcp_grants_v8 RENAME TO client_mcp_grants;
";

/// Schema 9: the address each request came from.
const SCHEMA_V9: &str = "
ALTER TABLE requests ADD COLUMN remote TEXT;
";

/// Schema 10: a client key can be given a new secret. The key keeps the
/// hash of the one it had before for as long as that one was told to go on
/// working, and when it was last presented.
const SCHEMA_V10: &str = "
ALTER TABLE client_keys ADD COLUMN rotated_at INTEGER;
ALTER TABLE client_keys ADD COLUMN old_hash BLOB;
ALTER TABLE client_keys ADD COLUMN old_prefix TEXT;
ALTER TABLE client_keys ADD COLUMN old_until INTEGER;
ALTER TABLE client_keys ADD COLUMN old_last_used_at INTEGER;
";

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct ProviderRow {
    pub name: String,
    pub spec: ProviderSpec,
    pub template: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub key: Option<KeyRow>,
}

#[derive(Debug, Clone)]
pub struct KeyRow {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    /// The origins the key was entered for, sorted.
    pub origins: Vec<String>,
    pub hint: String,
    pub fingerprint: String,
    pub set_at: i64,
}

/// A proxied MCP server as stored.
#[derive(Debug, Clone)]
pub struct McpServerRow {
    pub name: String,
    pub spec: McpServerSpec,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub key: Option<KeyRow>,
}

#[derive(Debug, Clone)]
pub struct ClientRow {
    pub name: String,
    pub hash: [u8; 32],
    pub role: Role,
    pub prefix: String,
    pub created_at: i64,
    /// The MCP servers the key may reach, sorted. Not written by
    /// `insert_client`: a key is created without any.
    pub mcp: Vec<String>,
    /// What the key may send inference to, as rules, sorted.
    pub allow: Vec<String>,
    pub disabled: bool,
    pub expires_at: Option<i64>,
    pub note: Option<String>,
    /// Not written by `insert_client`: the request log sets it.
    pub last_used_at: Option<i64>,
    /// Not written by `insert_client`: a key is created without any.
    pub limits: Vec<LimitSpec>,
    /// When the key was last given a new secret. Not written by
    /// `insert_client`: `rotate_client` sets it.
    pub rotated_at: Option<i64>,
    /// The secret the key had before that, if one was kept. Not written by
    /// `insert_client`. It is still here after `until` has passed; whoever
    /// reads it compares `until` with the time.
    pub old: Option<OldSecret>,
}

/// The secret a client key had before it was rotated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldSecret {
    pub hash: [u8; 32],
    pub prefix: String,
    /// Unix seconds after which it is refused.
    pub until: i64,
    pub last_used_at: Option<i64>,
}

/// What to change about a stored client key. A field left `None` is left
/// as it is.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClientChange<'a> {
    /// Replaces every rule.
    pub allow: Option<&'a [String]>,
    pub disabled: Option<bool>,
    /// `Some(None)` removes the expiry.
    pub expires_at: Option<Option<i64>>,
    /// `Some(None)` removes the note.
    pub note: Option<Option<&'a str>>,
}

/// One line of the audit log, written in the same transaction as the change
/// it records. `detail` must never contain a secret.
pub struct Audit<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub detail: serde_json::Value,
}

/// Which requests a usage query covers.
#[derive(Debug, Clone, Copy)]
pub struct UsageFilter<'a> {
    /// Unix seconds, inclusive.
    pub since: i64,
    /// Unix seconds, exclusive.
    pub until: i64,
    pub provider: Option<&'a str>,
    /// Only the requests made with this client key.
    pub client: Option<&'a str>,
    pub by_client: bool,
    pub by_day: bool,
}

/// Totals for the requests that share a provider, a model and (when asked
/// for) a client and a day, and that agree on whether the provider itself
/// reported their cost and on which things were counted for them (input
/// tokens, characters, images and so on). A price either covers every
/// request of a group or none of them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsageGroup {
    pub provider: String,
    /// Empty when no answer named a model.
    pub model: String,
    pub client: Option<String>,
    pub day: Option<String>,
    /// True when these requests carry the provider's own cost figure.
    pub cost_reported: bool,
    pub requests: u64,
    pub failed: u64,
    /// Requests for which something was counted.
    pub metered: u64,
    /// Successful inference requests for which nothing was counted at all.
    pub unread: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub characters: u64,
    pub audio_ms: u64,
    pub images: u64,
    pub bytes: u64,
    /// The sum of the provider-reported costs, in billionths.
    pub cost_nanos: i64,
}

/// A passkey as it is stored. `credential` is the library's own record of
/// it: a public key and a counter, nothing secret.
#[derive(Debug, Clone)]
pub struct PasskeyRow {
    pub id: String,
    pub name: String,
    pub credential: String,
    pub added_at: i64,
    pub used_at: Option<i64>,
}

/// A change waiting for approval, or one that waited. `payload` is the
/// change itself, sealed, and is emptied once the change is decided.
#[derive(Debug, Clone)]
pub struct PendingRow {
    pub id: String,
    pub action: String,
    pub target: String,
    pub summary: String,
    /// JSON: what to show a person before they approve.
    pub details: String,
    pub actor: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub state: String,
    pub nonce: Vec<u8>,
    pub payload: Vec<u8>,
    pub decided_at: Option<i64>,
    pub decided_by: Option<String>,
    pub note: Option<String>,
}

/// What [`Store::reset_passkeys`] took away.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PasskeyReset {
    /// The names of the passkeys that were removed.
    pub removed: Vec<String>,
    /// How many waiting changes were given up.
    pub withdrawn: usize,
}

/// The schema version that introduced passkeys and pending changes.
const PASSKEYS_SINCE: i64 = 4;

const PENDING_COLUMNS: &str = "id, action, target, summary, details, actor, created_at, expires_at,
     state, nonce, payload, decided_at, decided_by, note";

fn pending_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PendingRow> {
    Ok(PendingRow {
        id: r.get(0)?,
        action: r.get(1)?,
        target: r.get(2)?,
        summary: r.get(3)?,
        details: r.get(4)?,
        actor: r.get(5)?,
        created_at: r.get(6)?,
        expires_at: r.get(7)?,
        state: r.get(8)?,
        nonce: r.get(9)?,
        payload: r.get(10)?,
        decided_at: r.get(11)?,
        decided_by: r.get(12)?,
        note: r.get(13)?,
    })
}

pub struct Store {
    conn: Mutex<Connection>,
    /// The schema version found when the database was opened, when it was
    /// older than this build's and has just been brought up to date.
    upgraded_from: Option<i64>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("opening the database {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        Self::init(conn, Some(path)).with_context(|| format!("in the database {}", path.display()))
    }

    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?, None)
    }

    /// Remove every passkey from the database at `path` and give up the
    /// changes that were waiting for one, without a gateway: the way back
    /// when every passkey is lost. It neither creates nor upgrades a
    /// database, and one from before passkeys existed is left untouched.
    ///
    /// A running gateway reads passkeys from the database each time, so it
    /// sees the reset at once.
    pub fn reset_passkeys(path: &Path, actor: &str, forget: &[&str]) -> Result<PasskeyReset> {
        let mut conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening the database {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .with_context(|| format!("reading the database {}", path.display()))?;
        if version > SCHEMA_VERSION {
            return Err(anyhow!(
                "the database has schema version {version}, but this build understands version {SCHEMA_VERSION}; use a newer homebase"
            ));
        }
        if version < PASSKEYS_SINCE {
            return Ok(PasskeyReset::default());
        }
        let tx = conn.transaction()?;
        let removed: Vec<String> = tx
            .prepare("SELECT name FROM passkeys ORDER BY added_at, name")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        tx.execute("DELETE FROM passkeys", [])?;
        let at = now();
        let withdrawn = tx.execute(
            "UPDATE pending_changes
             SET state = 'denied', decided_at = ?1, decided_by = ?2,
                 note = 'the passkeys were reset', nonce = x'', payload = x''
             WHERE state = 'pending'",
            params![at, actor],
        )?;
        for key in forget {
            tx.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        }
        if !removed.is_empty() || withdrawn > 0 {
            let detail = serde_json::json!({ "removed": removed, "withdrawn": withdrawn });
            tx.execute(
                "INSERT INTO audit (ts, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![at, actor, "passkey.reset", "", detail.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(PasskeyReset { removed, withdrawn })
    }

    /// Where a copy of the database is left before its schema is upgraded
    /// from `version`, so that the older homebase can be put back with it.
    pub fn backup_path(path: &Path, version: i64) -> std::path::PathBuf {
        let mut name = path.file_name().unwrap_or_default().to_owned();
        name.push(format!(".before-v{}", version + 1));
        path.with_file_name(name)
    }

    fn init(conn: Connection, path: Option<&Path>) -> Result<Self> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let mut upgraded_from = None;
        // What an older database lacks, oldest first.
        let steps = [
            SCHEMA, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
            SCHEMA_V9, SCHEMA_V10,
        ];
        match version {
            SCHEMA_VERSION => {}
            0 => {
                conn.execute_batch(&format!(
                    "BEGIN; {} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;",
                    steps.concat()
                ))
                .context("creating the schema")?;
            }
            1..SCHEMA_VERSION => {
                if let Some(path) = path {
                    let backup = Self::backup_path(path, version);
                    // One left by an earlier, interrupted upgrade is the
                    // older and therefore the better copy.
                    if !backup.exists() {
                        let target = backup
                            .to_str()
                            .ok_or_else(|| anyhow!("the database path is not valid UTF-8"))?;
                        conn.execute("VACUUM INTO ?1", [target]).with_context(|| {
                            format!(
                                "copying the database to {} before upgrading it",
                                backup.display()
                            )
                        })?;
                        tracing::info!(backup = %backup.display(), "kept a copy of the database as it was before the upgrade");
                    }
                }
                conn.execute_batch(&format!(
                    "BEGIN; {} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;",
                    steps[version as usize..].concat()
                ))
                .with_context(|| {
                    format!("bringing the database up to schema version {SCHEMA_VERSION}")
                })?;
                upgraded_from = Some(version);
            }
            other => {
                return Err(anyhow!(
                    "the database has schema version {other}, but this build understands version {SCHEMA_VERSION}; use a newer homebase"
                ));
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            upgraded_from,
        })
    }

    /// The older schema version this database had until it was opened now.
    pub fn upgraded_from(&self) -> Option<i64> {
        self.upgraded_from
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `change` and write its audit line in one transaction.
    fn write<T>(
        &self,
        audit: Audit<'_>,
        change: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>,
    ) -> Result<T> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let value = change(&tx)?;
        let detail = (!audit.detail.is_null()).then(|| audit.detail.to_string());
        tx.execute(
            "INSERT INTO audit (ts, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now(), audit.actor, audit.action, audit.target, detail],
        )?;
        tx.commit()?;
        Ok(value)
    }

    // -- meta ---------------------------------------------------------------

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .lock()
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.lock().execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Set or clear a value in `meta`, with an audit line.
    pub fn set_setting(&self, audit: Audit<'_>, key: &str, value: Option<&str>) -> Result<()> {
        self.write(audit, |tx| match value {
            Some(value) => tx.execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key, value],
            ),
            None => tx.execute("DELETE FROM meta WHERE key = ?1", [key]),
        })?;
        Ok(())
    }

    // -- passkeys and pending changes ---------------------------------------

    pub fn passkeys(&self) -> Result<Vec<PasskeyRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, name, credential, added_at, used_at FROM passkeys ORDER BY added_at, id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PasskeyRow {
                id: r.get(0)?,
                name: r.get(1)?,
                credential: r.get(2)?,
                added_at: r.get(3)?,
                used_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn insert_passkey(&self, audit: Audit<'_>, passkey: &PasskeyRow) -> Result<()> {
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO passkeys (id, name, credential, added_at) VALUES (?1, ?2, ?3, ?4)",
                params![
                    passkey.id,
                    passkey.name,
                    passkey.credential,
                    passkey.added_at
                ],
            )
        })?;
        Ok(())
    }

    pub fn delete_passkey(&self, audit: Audit<'_>, id: &str) -> Result<bool> {
        Ok(self.write(audit, |tx| {
            tx.execute("DELETE FROM passkeys WHERE id = ?1", [id])
        })? > 0)
    }

    /// Note that a passkey was used, and keep what using it changed.
    pub fn touch_passkey(&self, id: &str, credential: &str, at: i64) -> Result<()> {
        self.lock().execute(
            "UPDATE passkeys SET credential = ?2, used_at = ?3 WHERE id = ?1",
            params![id, credential, at],
        )?;
        Ok(())
    }

    pub fn insert_pending(&self, audit: Audit<'_>, row: &PendingRow) -> Result<()> {
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO pending_changes (id, action, target, summary, details, actor,
                     created_at, expires_at, state, nonce, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.id,
                    row.action,
                    row.target,
                    row.summary,
                    row.details,
                    row.actor,
                    row.created_at,
                    row.expires_at,
                    row.state,
                    row.nonce,
                    row.payload
                ],
            )
        })?;
        Ok(())
    }

    pub fn pending(&self, id: &str) -> Result<Option<PendingRow>> {
        Ok(self
            .lock()
            .query_row(
                &format!("SELECT {PENDING_COLUMNS} FROM pending_changes WHERE id = ?1"),
                [id],
                pending_row,
            )
            .optional()?)
    }

    /// Changes still waiting, oldest first; or with `all`, the most recent
    /// changes whatever became of them, newest first.
    pub fn pending_list(&self, all: bool, limit: u32) -> Result<Vec<PendingRow>> {
        let conn = self.lock();
        let sql = if all {
            format!(
                "SELECT {PENDING_COLUMNS} FROM pending_changes ORDER BY created_at DESC, id LIMIT ?1"
            )
        } else {
            format!(
                "SELECT {PENDING_COLUMNS} FROM pending_changes WHERE state = 'pending'
                 ORDER BY created_at, id LIMIT ?1"
            )
        };
        let mut stmt = conn.prepare_cached(&sql)?;
        let rows = stmt.query_map([limit], pending_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn pending_count(&self) -> Result<usize> {
        let count: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM pending_changes WHERE state = 'pending'",
            [],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// Move a waiting change to `state`, and throw its payload away. False
    /// when it was not waiting any more: a change is decided once.
    pub fn decide_pending(
        &self,
        audit: Audit<'_>,
        id: &str,
        state: &str,
        by: &str,
        note: Option<&str>,
    ) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let at = now();
        let decided = tx.execute(
            "UPDATE pending_changes
             SET state = ?2, decided_at = ?3, decided_by = ?4, note = ?5,
                 nonce = x'', payload = x''
             WHERE id = ?1 AND state = 'pending' AND expires_at > ?3",
            params![id, state, at, by, note],
        )? > 0;
        // A decision that did not happen leaves no line saying it did.
        if decided {
            let detail = (!audit.detail.is_null()).then(|| audit.detail.to_string());
            tx.execute(
                "INSERT INTO audit (ts, actor, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![at, audit.actor, audit.action, audit.target, detail],
            )?;
        }
        tx.commit()?;
        Ok(decided)
    }

    /// Record what became of a change after it was approved.
    pub fn note_pending(&self, id: &str, state: &str, note: Option<&str>) -> Result<()> {
        self.lock().execute(
            "UPDATE pending_changes SET state = ?2, note = ?3 WHERE id = ?1",
            params![id, state, note],
        )?;
        Ok(())
    }

    /// Give up on changes nobody approved in time, and forget decided ones
    /// that are older than `forget_before`. Returns how many expired.
    pub fn expire_pending(&self, at: i64, forget_before: i64) -> Result<usize> {
        let conn = self.lock();
        let expired = conn.execute(
            "UPDATE pending_changes
             SET state = 'expired', decided_at = ?1, nonce = x'', payload = x''
             WHERE state = 'pending' AND expires_at <= ?1",
            [at],
        )?;
        conn.execute(
            "DELETE FROM pending_changes WHERE state != 'pending' AND created_at < ?1",
            [forget_before],
        )?;
        Ok(expired)
    }

    // -- providers ----------------------------------------------------------

    pub fn providers(&self) -> Result<Vec<ProviderRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT p.name, p.spec, p.template, p.enabled, p.created_at, p.updated_at,
                    k.nonce, k.ciphertext, k.origins, k.hint, k.fingerprint, k.set_at
             FROM providers p LEFT JOIN provider_keys k ON k.provider = p.name
             ORDER BY p.name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<Vec<u8>>>(6)?,
                r.get::<_, Option<Vec<u8>>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<i64>>(11)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                name,
                spec,
                template,
                enabled,
                created_at,
                updated_at,
                nonce,
                ct,
                origins,
                hint,
                fp,
                set_at,
            ) = row?;
            let spec: ProviderSpec = serde_json::from_str(&spec)
                .with_context(|| format!("stored description of provider {name:?}"))?;
            let key = match (nonce, ct, origins, hint, fp, set_at) {
                (
                    Some(nonce),
                    Some(ciphertext),
                    Some(origins),
                    Some(hint),
                    Some(fingerprint),
                    Some(set_at),
                ) => Some(KeyRow {
                    nonce,
                    ciphertext,
                    origins: serde_json::from_str(&origins)
                        .with_context(|| format!("stored key origins of provider {name:?}"))?,
                    hint,
                    fingerprint,
                    set_at,
                }),
                _ => None,
            };
            out.push(ProviderRow {
                name,
                spec,
                template,
                enabled,
                created_at,
                updated_at,
                key,
            });
        }
        Ok(out)
    }

    pub fn provider(&self, name: &str) -> Result<Option<ProviderRow>> {
        Ok(self.providers()?.into_iter().find(|p| p.name == name))
    }

    pub fn insert_provider(
        &self,
        audit: Audit<'_>,
        name: &str,
        spec: &ProviderSpec,
        template: Option<&str>,
        enabled: bool,
    ) -> Result<()> {
        let spec = serde_json::to_string(spec)?;
        let at = now();
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO providers (name, spec, template, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![name, spec, template, enabled, at],
            )
        })?;
        Ok(())
    }

    /// Returns false when no such provider is stored.
    pub fn update_provider(
        &self,
        audit: Audit<'_>,
        name: &str,
        spec: Option<&ProviderSpec>,
        enabled: Option<bool>,
    ) -> Result<bool> {
        let spec = spec.map(serde_json::to_string).transpose()?;
        let at = now();
        let changed = self.write(audit, |tx| {
            tx.execute(
                "UPDATE providers
                 SET spec = COALESCE(?2, spec), enabled = COALESCE(?3, enabled), updated_at = ?4
                 WHERE name = ?1",
                params![name, spec, enabled, at],
            )
        })?;
        Ok(changed > 0)
    }

    /// Remove a provider, its key, and every client key's rules that name
    /// it: a provider registered later under the same name is another
    /// provider, and nobody was given that one.
    pub fn delete_provider(&self, audit: Audit<'_>, name: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute("DELETE FROM client_scopes WHERE provider = ?1", [name])?;
            // And the limits whose rule names it: `name`, or `name/...`.
            for table in ["client_limits", "limit_usage"] {
                tx.execute(
                    &format!(
                        "DELETE FROM {table} WHERE rule = ?1
                         OR substr(rule, 1, length(?1) + 1) = ?1 || '/'"
                    ),
                    [name],
                )?;
            }
            tx.execute("DELETE FROM providers WHERE name = ?1", [name])
        })?;
        Ok(changed > 0)
    }

    pub fn set_key(&self, audit: Audit<'_>, provider: &str, key: &KeyRow) -> Result<()> {
        let origins = serde_json::to_string(&key.origins)?;
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO provider_keys (provider, nonce, ciphertext, origins, hint, fingerprint, set_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (provider) DO UPDATE SET
                     nonce = excluded.nonce, ciphertext = excluded.ciphertext,
                     origins = excluded.origins, hint = excluded.hint,
                     fingerprint = excluded.fingerprint, set_at = excluded.set_at",
                params![
                    provider,
                    key.nonce,
                    key.ciphertext,
                    origins,
                    key.hint,
                    key.fingerprint,
                    key.set_at
                ],
            )?;
            tx.execute(
                "UPDATE providers SET updated_at = ?2 WHERE name = ?1",
                params![provider, key.set_at],
            )
        })?;
        Ok(())
    }

    pub fn clear_key(&self, audit: Audit<'_>, provider: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute("DELETE FROM provider_keys WHERE provider = ?1", [provider])
        })?;
        Ok(changed > 0)
    }

    // -- client keys --------------------------------------------------------

    pub fn clients(&self) -> Result<Vec<ClientRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT name, hash, role, prefix, created_at, disabled, expires_at, note, last_used_at,
                    rotated_at, old_hash, old_prefix, old_until, old_last_used_at
             FROM client_keys ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, bool>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<i64>>(8)?,
                (
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Option<Vec<u8>>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                    r.get::<_, Option<i64>>(13)?,
                ),
            ))
        })?;
        let mut scopes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut scoped = conn.prepare(
            "SELECT client, provider, model FROM client_scopes ORDER BY client, provider, model",
        )?;
        for rule in scoped.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (client, provider, model) = rule?;
            scopes
                .entry(client)
                .or_default()
                .push(rule_of(&provider, &model));
        }
        let mut limits: BTreeMap<String, Vec<LimitSpec>> = BTreeMap::new();
        let mut limited = conn.prepare(
            "SELECT client, rule, metric, period, currency, amount FROM client_limits
             ORDER BY client, rule, metric, period, currency",
        )?;
        for limit in limited.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })? {
            let (client, rule, metric, period, currency, amount) = limit?;
            let spec = LimitSpec {
                metric: metric
                    .parse()
                    .map_err(|e| anyhow!("a stored limit of client {client:?}: {e}"))?,
                period: period
                    .parse()
                    .map_err(|e| anyhow!("a stored limit of client {client:?}: {e}"))?,
                amount: amount
                    .parse()
                    .map_err(|e| anyhow!("a stored limit of client {client:?}: {e}"))?,
                currency: (!currency.is_empty()).then_some(currency),
                rule,
            };
            limits.entry(client).or_default().push(spec);
        }
        let mut grants: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut granted = conn.prepare(
            "SELECT client, server, tool FROM client_mcp_grants ORDER BY client, server, tool",
        )?;
        for grant in granted.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (client, server, tool) = grant?;
            grants
                .entry(client)
                .or_default()
                .push(crate::scope::rule_of(&server, &tool));
        }
        let mut out = Vec::new();
        for row in rows {
            let (
                name,
                hash,
                role,
                prefix,
                created_at,
                disabled,
                expires_at,
                note,
                last_used_at,
                (rotated_at, old_hash, old_prefix, old_until, old_last_used_at),
            ) = row?;
            let old = match (old_hash, old_until) {
                (Some(hash), Some(until)) => Some(OldSecret {
                    hash: hash.try_into().map_err(|_| {
                        anyhow!("stored earlier hash of client {name:?} has the wrong length")
                    })?,
                    prefix: old_prefix.unwrap_or_default(),
                    until,
                    last_used_at: old_last_used_at,
                }),
                _ => None,
            };
            out.push(ClientRow {
                rotated_at,
                old,
                hash: hash
                    .try_into()
                    .map_err(|_| anyhow!("stored hash of client {name:?} has the wrong length"))?,
                role: role
                    .parse()
                    .map_err(|e| anyhow!("stored role of client {name:?}: {e}"))?,
                mcp: grants.remove(&name).unwrap_or_default(),
                allow: scopes.remove(&name).unwrap_or_default(),
                limits: limits.remove(&name).unwrap_or_default(),
                name,
                prefix,
                created_at,
                disabled,
                expires_at,
                note,
                last_used_at,
            });
        }
        Ok(out)
    }

    pub fn insert_client(&self, audit: Audit<'_>, client: &ClientRow) -> Result<()> {
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO client_keys
                    (name, hash, role, prefix, created_at, disabled, expires_at, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    client.name,
                    client.hash.as_slice(),
                    client.role.as_str(),
                    client.prefix,
                    client.created_at,
                    client.disabled,
                    client.expires_at,
                    client.note
                ],
            )?;
            write_scope(tx, &client.name, &client.allow)
        })?;
        Ok(())
    }

    /// Change a stored client key. Returns false when no such key is stored.
    pub fn update_client(
        &self,
        audit: Audit<'_>,
        name: &str,
        change: ClientChange<'_>,
    ) -> Result<bool> {
        self.write(audit, |tx| {
            let known: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM client_keys WHERE name = ?1)",
                [name],
                |r| r.get(0),
            )?;
            if !known {
                return Ok(false);
            }
            if let Some(disabled) = change.disabled {
                tx.execute(
                    "UPDATE client_keys SET disabled = ?2 WHERE name = ?1",
                    params![name, disabled],
                )?;
            }
            if let Some(expires_at) = change.expires_at {
                tx.execute(
                    "UPDATE client_keys SET expires_at = ?2 WHERE name = ?1",
                    params![name, expires_at],
                )?;
            }
            if let Some(note) = change.note {
                tx.execute(
                    "UPDATE client_keys SET note = ?2 WHERE name = ?1",
                    params![name, note],
                )?;
            }
            if let Some(allow) = change.allow {
                tx.execute("DELETE FROM client_scopes WHERE client = ?1", [name])?;
                write_scope(tx, name, allow)?;
            }
            Ok(true)
        })
    }

    /// Give a stored client key a new secret. With `keep_old_until`, the
    /// secret it had goes on working until then; without, it stops now.
    /// Either way a secret kept by an earlier rotation is forgotten.
    /// Returns false when no such key is stored.
    pub fn rotate_client(
        &self,
        audit: Audit<'_>,
        name: &str,
        hash: &[u8; 32],
        prefix: &str,
        at: i64,
        keep_old_until: Option<i64>,
    ) -> Result<bool> {
        // Every expression on the right reads the row as it was.
        let changed = self.write(audit, |tx| {
            tx.execute(
                "UPDATE client_keys SET
                    old_hash = CASE WHEN ?5 IS NULL THEN NULL ELSE hash END,
                    old_prefix = CASE WHEN ?5 IS NULL THEN NULL ELSE prefix END,
                    old_until = ?5,
                    old_last_used_at = NULL,
                    hash = ?2, prefix = ?3, rotated_at = ?4
                 WHERE name = ?1",
                params![name, hash.as_slice(), prefix, at, keep_old_until],
            )
        })?;
        Ok(changed > 0)
    }

    /// Forget the secret a client key had before it was rotated, so that
    /// it stops working now. Returns false when the key has none.
    pub fn end_old_key(&self, audit: Audit<'_>, name: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute(
                "UPDATE client_keys SET
                    old_hash = NULL, old_prefix = NULL, old_until = NULL, old_last_used_at = NULL
                 WHERE name = ?1 AND old_hash IS NOT NULL",
                [name],
            )
        })?;
        Ok(changed > 0)
    }

    /// Record that the earlier secret `hash` of a client key was presented
    /// at `at`. Nothing happens if the key no longer keeps that secret.
    pub fn note_old_key_use(&self, name: &str, hash: &[u8; 32], at: i64) -> Result<()> {
        self.lock().execute(
            "UPDATE client_keys SET old_last_used_at = ?3
             WHERE name = ?1 AND old_hash = ?2 AND COALESCE(old_last_used_at, 0) < ?3",
            params![name, hash.as_slice(), at],
        )?;
        Ok(())
    }

    pub fn delete_client(&self, audit: Audit<'_>, name: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute("DELETE FROM limit_usage WHERE client = ?1", [name])?;
            tx.execute("DELETE FROM client_keys WHERE name = ?1", [name])
        })?;
        Ok(changed > 0)
    }

    /// Replace the limits of a stored client key. A limit that stays keeps
    /// what was counted under it, whatever its new amount; one that goes
    /// takes its count with it. Returns false when no such key is stored.
    pub fn set_client_limits(
        &self,
        audit: Audit<'_>,
        name: &str,
        limits: &[LimitSpec],
    ) -> Result<bool> {
        let currency = |limit: &LimitSpec| limit.currency.clone().unwrap_or_default();
        self.write(audit, |tx| {
            let known: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM client_keys WHERE name = ?1)",
                [name],
                |r| r.get(0),
            )?;
            if !known {
                return Ok(false);
            }
            let had: Vec<(String, String, String, String)> = tx
                .prepare(
                    "SELECT rule, metric, period, currency FROM client_limits WHERE client = ?1",
                )?
                .query_map([name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            for (rule, metric, period, code) in had {
                let stays = limits.iter().any(|limit| {
                    limit.rule == rule
                        && limit.metric.as_str() == metric
                        && limit.period.as_str() == period
                        && currency(limit) == code
                });
                if !stays {
                    let which = params![name, rule, metric, period, code];
                    for table in ["client_limits", "limit_usage"] {
                        tx.execute(
                            &format!(
                                "DELETE FROM {table} WHERE client = ?1 AND rule = ?2
                                 AND metric = ?3 AND period = ?4 AND currency = ?5"
                            ),
                            which,
                        )?;
                    }
                }
            }
            for limit in limits {
                tx.execute(
                    "INSERT INTO client_limits (client, rule, metric, period, currency, amount)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT (client, rule, metric, period, currency)
                     DO UPDATE SET amount = excluded.amount",
                    params![
                        name,
                        limit.rule,
                        limit.metric.as_str(),
                        limit.period.as_str(),
                        currency(limit),
                        limit.amount.to_string()
                    ],
                )?;
            }
            Ok(true)
        })
    }

    /// What was counted under each limit when it was last saved.
    pub fn limit_usage(&self) -> Result<Vec<Counted>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT client, rule, metric, period, currency, starts_at, used, unmetered
             FROM limit_usage",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (client, rule, metric, period, currency, starts_at, used, unmetered) = row?;
            // A count that does not read is a count of nothing known, and
            // is left out: its limit starts from zero.
            let (Ok(metric), Ok(period), Ok(used)) = (metric.parse(), period.parse(), used.parse())
            else {
                continue;
            };
            out.push(Counted {
                client,
                rule,
                metric,
                period,
                currency,
                starts_at,
                used,
                unmetered: unmetered.max(0) as u64,
            });
        }
        Ok(out)
    }

    /// Save what has been counted under some limits, over what was saved.
    pub fn save_limit_usage(&self, counted: &[Counted]) -> Result<()> {
        if counted.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO limit_usage
                    (client, rule, metric, period, currency, starts_at, used, unmetered)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (client, rule, metric, period, currency) DO UPDATE SET
                    starts_at = excluded.starts_at, used = excluded.used,
                    unmetered = excluded.unmetered",
            )?;
            for count in counted {
                stmt.execute(params![
                    count.client,
                    count.rule,
                    count.metric.as_str(),
                    count.period.as_str(),
                    count.currency,
                    count.starts_at,
                    count.used.to_string(),
                    i64::try_from(count.unmetered).unwrap_or(i64::MAX)
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Remove the saved count of a limit that no longer exists.
    pub fn forget_limit_usage(&self, count: &Counted) -> Result<()> {
        self.lock().execute(
            "DELETE FROM limit_usage WHERE client = ?1 AND rule = ?2 AND metric = ?3
             AND period = ?4 AND currency = ?5",
            params![
                count.client,
                count.rule,
                count.metric.as_str(),
                count.period.as_str(),
                count.currency
            ],
        )?;
        Ok(())
    }

    /// Replace the MCP servers a stored client key may reach. Returns false
    /// when no such client key is stored.
    pub fn set_client_grants(
        &self,
        audit: Audit<'_>,
        name: &str,
        servers: &[String],
    ) -> Result<bool> {
        self.write(audit, |tx| {
            let known: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM client_keys WHERE name = ?1)",
                [name],
                |r| r.get(0),
            )?;
            if !known {
                return Ok(false);
            }
            tx.execute("DELETE FROM client_mcp_grants WHERE client = ?1", [name])?;
            for grant in servers {
                let (server, tool) = crate::scope::rule_columns(grant);
                tx.execute(
                    "INSERT OR IGNORE INTO client_mcp_grants (client, server, tool) VALUES (?1, ?2, ?3)",
                    params![name, server, tool],
                )?;
            }
            Ok(true)
        })
    }

    // -- MCP servers --------------------------------------------------------

    pub fn mcp_servers(&self) -> Result<Vec<McpServerRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT s.name, s.spec, s.enabled, s.created_at, s.updated_at,
                    k.nonce, k.ciphertext, k.origins, k.hint, k.fingerprint, k.set_at
             FROM mcp_servers s LEFT JOIN mcp_server_keys k ON k.server = s.name
             ORDER BY s.name",
        )?;
        let rows = stmt.query_map([], |r| {
            let key = match r.get::<_, Option<Vec<u8>>>(5)? {
                None => None,
                Some(nonce) => Some((
                    nonce,
                    r.get::<_, Vec<u8>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                )),
            };
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                key,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (name, spec, enabled, created_at, updated_at, key) = row?;
            let spec: McpServerSpec = serde_json::from_str(&spec)
                .with_context(|| format!("stored description of MCP server {name:?}"))?;
            let key = match key {
                None => None,
                Some((nonce, ciphertext, origins, hint, fingerprint, set_at)) => Some(KeyRow {
                    nonce,
                    ciphertext,
                    origins: serde_json::from_str(&origins)
                        .with_context(|| format!("stored key origins of MCP server {name:?}"))?,
                    hint,
                    fingerprint,
                    set_at,
                }),
            };
            out.push(McpServerRow {
                name,
                spec,
                enabled,
                created_at,
                updated_at,
                key,
            });
        }
        Ok(out)
    }

    pub fn mcp_server(&self, name: &str) -> Result<Option<McpServerRow>> {
        Ok(self.mcp_servers()?.into_iter().find(|s| s.name == name))
    }

    pub fn insert_mcp_server(
        &self,
        audit: Audit<'_>,
        name: &str,
        spec: &McpServerSpec,
        enabled: bool,
    ) -> Result<()> {
        let spec = serde_json::to_string(spec)?;
        let at = now();
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO mcp_servers (name, spec, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![name, spec, enabled, at],
            )
        })?;
        Ok(())
    }

    /// Returns false when no such MCP server is stored.
    pub fn update_mcp_server(
        &self,
        audit: Audit<'_>,
        name: &str,
        spec: Option<&McpServerSpec>,
        enabled: Option<bool>,
    ) -> Result<bool> {
        let spec = spec.map(serde_json::to_string).transpose()?;
        let at = now();
        let changed = self.write(audit, |tx| {
            tx.execute(
                "UPDATE mcp_servers
                 SET spec = COALESCE(?2, spec), enabled = COALESCE(?3, enabled), updated_at = ?4
                 WHERE name = ?1",
                params![name, spec, enabled, at],
            )
        })?;
        Ok(changed > 0)
    }

    /// Remove an MCP server, its key, and every grant that names it: a
    /// server registered later under the same name is a different server.
    pub fn delete_mcp_server(&self, audit: Audit<'_>, name: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute("DELETE FROM client_mcp_grants WHERE server = ?1", [name])?;
            tx.execute("DELETE FROM mcp_servers WHERE name = ?1", [name])
        })?;
        Ok(changed > 0)
    }

    pub fn set_mcp_key(&self, audit: Audit<'_>, server: &str, key: &KeyRow) -> Result<()> {
        let origins = serde_json::to_string(&key.origins)?;
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO mcp_server_keys (server, nonce, ciphertext, origins, hint, fingerprint, set_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (server) DO UPDATE SET
                     nonce = excluded.nonce, ciphertext = excluded.ciphertext,
                     origins = excluded.origins, hint = excluded.hint,
                     fingerprint = excluded.fingerprint, set_at = excluded.set_at",
                params![
                    server,
                    key.nonce,
                    key.ciphertext,
                    origins,
                    key.hint,
                    key.fingerprint,
                    key.set_at
                ],
            )?;
            tx.execute(
                "UPDATE mcp_servers SET updated_at = ?2 WHERE name = ?1",
                params![server, key.set_at],
            )
        })?;
        Ok(())
    }

    pub fn clear_mcp_key(&self, audit: Audit<'_>, server: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute("DELETE FROM mcp_server_keys WHERE server = ?1", [server])
        })?;
        Ok(changed > 0)
    }

    // -- audit --------------------------------------------------------------

    /// Record something that changed nothing in the database.
    pub fn audit(&self, audit: Audit<'_>) -> Result<()> {
        self.write(audit, |_| Ok(()))
    }

    /// The most recent entries, newest first.
    pub fn audit_log(&self, limit: u32) -> Result<Vec<AuditEntry>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, ts, actor, action, target, detail FROM audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                ts: r.get(1)?,
                actor: r.get(2)?,
                action: r.get(3)?,
                target: r.get(4)?,
                detail: r
                    .get::<_, Option<String>>(5)?
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(serde_json::Value::Null),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // -- request log --------------------------------------------------------

    /// Append finished requests, all in one transaction.
    pub fn log_requests(&self, requests: &[(i64, RequestSummary)]) -> Result<()> {
        if requests.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO requests (ts, provider, surface, client, method, path, status, bytes,
                    ms, completed, model, input_tokens, output_tokens, cache_read_tokens,
                    cache_write_tokens, reasoning_tokens, cost_nanos, characters, audio_ms,
                    images, rpc_method, rpc_name, remote)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                         ?18, ?19, ?20, ?21, ?22, ?23)",
            )?;
            // SQLite integers are signed; a count beyond that range is not real.
            let int = |value: Option<u64>| value.and_then(|v| i64::try_from(v).ok());
            for (ts, r) in requests {
                let usage = r.usage.as_ref();
                stmt.execute(params![
                    ts,
                    r.provider,
                    r.surface,
                    r.client,
                    r.method,
                    r.path,
                    r.status,
                    int(Some(r.bytes)).unwrap_or(i64::MAX),
                    int(Some(r.ms)).unwrap_or(i64::MAX),
                    r.completed,
                    usage.and_then(|u| u.model.as_deref()),
                    int(usage.and_then(|u| u.input_tokens)),
                    int(usage.and_then(|u| u.output_tokens)),
                    int(usage.and_then(|u| u.cache_read_tokens)),
                    int(usage.and_then(|u| u.cache_write_tokens)),
                    int(usage.and_then(|u| u.reasoning_tokens)),
                    usage.and_then(|u| u.cost).and_then(Decimal::to_nanos),
                    int(usage.and_then(|u| u.characters)),
                    int(usage.and_then(|u| u.audio_ms)),
                    int(usage.and_then(|u| u.images)),
                    r.rpc_method,
                    r.rpc_name,
                    r.remote,
                ])?;
            }
            // When each key was last used: the latest of these requests,
            // and never earlier than what is already recorded.
            let mut latest: BTreeMap<&str, i64> = BTreeMap::new();
            for (ts, r) in requests {
                let seen = latest.entry(r.client.as_str()).or_insert(*ts);
                *seen = (*seen).max(*ts);
            }
            let mut used = tx.prepare_cached(
                "UPDATE client_keys SET last_used_at = ?2
                 WHERE name = ?1 AND COALESCE(last_used_at, 0) < ?2",
            )?;
            for (client, ts) in latest {
                used.execute(params![client, ts])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The most recent requests, newest first.
    pub fn recent_requests(
        &self,
        limit: u32,
        provider: Option<&str>,
        client: Option<&str>,
    ) -> Result<Vec<RequestRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, ts, provider, surface, client, method, path, status, bytes, ms, completed,
                    model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
                    reasoning_tokens, cost_nanos, characters, audio_ms, images, rpc_method,
                    rpc_name, remote
             FROM requests
             WHERE (?2 IS NULL OR provider = ?2) AND (?3 IS NULL OR client = ?3)
             ORDER BY id DESC LIMIT ?1",
        )?;
        let count = |r: &rusqlite::Row<'_>, i: usize| -> rusqlite::Result<Option<u64>> {
            Ok(r.get::<_, Option<i64>>(i)?.map(|v| v.max(0) as u64))
        };
        let rows = stmt.query_map(params![limit, provider, client], |r| {
            let usage = Usage {
                model: r.get(11)?,
                input_tokens: count(r, 12)?,
                output_tokens: count(r, 13)?,
                cache_read_tokens: count(r, 14)?,
                cache_write_tokens: count(r, 15)?,
                reasoning_tokens: count(r, 16)?,
                cost: r.get::<_, Option<i64>>(17)?.map(Decimal::from_nanos),
                characters: count(r, 18)?,
                audio_ms: count(r, 19)?,
                images: count(r, 20)?,
            };
            let known = usage.model.is_some() || usage.has_counts() || usage.cost.is_some();
            Ok(RequestRecord {
                id: r.get(0)?,
                ts: r.get(1)?,
                summary: RequestSummary {
                    provider: r.get(2)?,
                    surface: r.get(3)?,
                    client: r.get(4)?,
                    method: r.get(5)?,
                    path: r.get(6)?,
                    status: r.get(7)?,
                    bytes: count(r, 8)?.unwrap_or(0),
                    ms: count(r, 9)?.unwrap_or(0),
                    completed: r.get(10)?,
                    usage: known.then_some(usage),
                    rpc_method: r.get(21)?,
                    rpc_name: r.get(22)?,
                    remote: r.get(23)?,
                },
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Totals of the logged requests in a period, grouped as [`UsageGroup`]
    /// describes.
    pub fn usage(&self, filter: UsageFilter<'_>) -> Result<Vec<UsageGroup>> {
        let client = if filter.by_client { "client" } else { "NULL" };
        let day = if filter.by_day {
            "strftime('%Y-%m-%d', ts, 'unixepoch')"
        } else {
            "NULL"
        };
        // Only fixed text is spliced in; every value is bound.
        let sql = format!(
            "SELECT provider, COALESCE(model, ''), {client}, {day}, cost_nanos IS NOT NULL,
                    COUNT(*),
                    SUM(status >= 400 OR completed = 0),
                    SUM(COALESCE(input_tokens, output_tokens, cache_read_tokens,
                                 cache_write_tokens, characters, audio_ms, images) IS NOT NULL),
                    SUM((method = 'POST' OR status = 101) AND status < 400
                        AND surface != 'raw' AND cost_nanos IS NULL
                        AND COALESCE(input_tokens, output_tokens, cache_read_tokens,
                                     cache_write_tokens, characters, audio_ms, images) IS NULL),
                    SUM(COALESCE(input_tokens, 0)), SUM(COALESCE(output_tokens, 0)),
                    SUM(COALESCE(cache_read_tokens, 0)), SUM(COALESCE(cache_write_tokens, 0)),
                    SUM(COALESCE(reasoning_tokens, 0)), SUM(bytes), SUM(COALESCE(cost_nanos, 0)),
                    SUM(COALESCE(characters, 0)), SUM(COALESCE(audio_ms, 0)),
                    SUM(COALESCE(images, 0)),
                    (COALESCE(input_tokens, 0) > 0) + 2 * (COALESCE(output_tokens, 0) > 0)
                        + 4 * (COALESCE(cache_read_tokens, 0) > 0)
                        + 8 * (COALESCE(cache_write_tokens, 0) > 0)
                        + 16 * (COALESCE(characters, 0) > 0) + 32 * (COALESCE(audio_ms, 0) > 0)
                        + 64 * (COALESCE(images, 0) > 0)
             FROM requests
             WHERE ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR provider = ?3)
               AND (?4 IS NULL OR client = ?4)
               AND surface != 'mcp'
             GROUP BY 1, 2, 3, 4, 5, 20
             ORDER BY 1, 2, 3, 4, 5, 20"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(&sql)?;
        let count = |r: &rusqlite::Row<'_>, i: usize| r.get::<_, i64>(i).map(|v| v.max(0) as u64);
        let bound = params![filter.since, filter.until, filter.provider, filter.client];
        let rows = stmt.query_map(bound, |r| {
            Ok(UsageGroup {
                provider: r.get(0)?,
                model: r.get(1)?,
                client: r.get(2)?,
                day: r.get(3)?,
                cost_reported: r.get(4)?,
                requests: count(r, 5)?,
                failed: count(r, 6)?,
                metered: count(r, 7)?,
                unread: count(r, 8)?,
                input_tokens: count(r, 9)?,
                output_tokens: count(r, 10)?,
                cache_read_tokens: count(r, 11)?,
                cache_write_tokens: count(r, 12)?,
                reasoning_tokens: count(r, 13)?,
                bytes: count(r, 14)?,
                cost_nanos: r.get(15)?,
                characters: count(r, 16)?,
                audio_ms: count(r, 17)?,
                images: count(r, 18)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Delete log entries from before `before`. Returns how many went.
    pub fn prune_requests(&self, before: i64) -> Result<usize> {
        Ok(self
            .lock()
            .execute("DELETE FROM requests WHERE ts < ?1", [before])?)
    }

    // -- balances -----------------------------------------------------------

    pub fn anchors(&self) -> Result<Vec<(String, Anchor)>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached("SELECT provider, amount, currency, at FROM anchors")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (provider, amount, currency, at) = row?;
            let amount = amount
                .parse()
                .map_err(|_| anyhow!("stored starting balance of provider {provider:?}"))?;
            out.push((
                provider,
                Anchor {
                    amount,
                    currency,
                    at,
                },
            ));
        }
        Ok(out)
    }

    pub fn set_anchor(&self, audit: Audit<'_>, provider: &str, anchor: &Anchor) -> Result<()> {
        let amount = anchor.amount.to_string();
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO anchors (provider, amount, currency, at, set_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (provider) DO UPDATE SET
                    amount = excluded.amount, currency = excluded.currency,
                    at = excluded.at, set_at = excluded.set_at",
                params![provider, amount, anchor.currency, anchor.at, now()],
            )
        })?;
        Ok(())
    }

    pub fn clear_anchor(&self, audit: Audit<'_>, provider: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute("DELETE FROM anchors WHERE provider = ?1", [provider])
        })?;
        Ok(changed > 0)
    }

    /// The last balance read from each provider, as stored text, and when.
    pub fn balance_readings(&self) -> Result<Vec<(String, String, i64)>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare_cached("SELECT provider, reading, as_of FROM balance_readings")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn save_balance_reading(&self, provider: &str, reading: &str, as_of: i64) -> Result<()> {
        self.lock().execute(
            "INSERT INTO balance_readings (provider, reading, as_of) VALUES (?1, ?2, ?3)
             ON CONFLICT (provider) DO UPDATE SET
                reading = excluded.reading, as_of = excluded.as_of",
            params![provider, reading, as_of],
        )?;
        Ok(())
    }

    /// Drop what is kept about a provider's balance, when the provider goes.
    pub fn forget_balance(&self, provider: &str) -> Result<()> {
        let conn = self.lock();
        conn.execute("DELETE FROM anchors WHERE provider = ?1", [provider])?;
        conn.execute(
            "DELETE FROM balance_readings WHERE provider = ?1",
            [provider],
        )?;
        Ok(())
    }
}

/// Write the rules of a client key's scope, which has none stored yet.
fn write_scope(tx: &Transaction<'_>, client: &str, rules: &[String]) -> rusqlite::Result<usize> {
    let mut written = 0;
    for rule in rules {
        let (provider, model) = rule_columns(rule);
        written += tx.execute(
            "INSERT OR IGNORE INTO client_scopes (client, provider, model) VALUES (?1, ?2, ?3)",
            params![client, provider, model],
        )?;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebase_api::SurfaceSpec;

    fn audit<'a>(action: &'a str, target: &'a str) -> Audit<'a> {
        Audit {
            actor: "test",
            action,
            target,
            detail: serde_json::Value::Null,
        }
    }

    fn spec(url: &str) -> ProviderSpec {
        ProviderSpec {
            openai: Some(SurfaceSpec::new(url)),
            ..ProviderSpec::default()
        }
    }

    fn key() -> KeyRow {
        KeyRow {
            nonce: vec![1; 12],
            ciphertext: vec![2; 40],
            origins: vec!["https://a:443".into()],
            hint: "wxyz".into(),
            fingerprint: "abcdef012345".into(),
            set_at: 5,
        }
    }

    fn waiting(id: &str, created_at: i64, expires_at: i64) -> PendingRow {
        PendingRow {
            id: id.into(),
            action: "provider.remove".into(),
            target: "a".into(),
            summary: "Remove the provider \"a\"".into(),
            details: "[]".into(),
            actor: "client:agent".into(),
            created_at,
            expires_at,
            state: "pending".into(),
            nonce: vec![7; 12],
            payload: vec![9; 64],
            decided_at: None,
            decided_by: None,
            note: None,
        }
    }

    #[test]
    fn a_pending_change_is_decided_once_and_then_holds_nothing() {
        let store = Store::in_memory().unwrap();
        let far = now() + 3600;
        let row = waiting("one", now(), far);
        store
            .insert_pending(audit("approval.request", "one"), &row)
            .unwrap();
        assert_eq!(store.pending("one").unwrap().unwrap().payload, vec![9; 64]);
        assert_eq!(store.pending_count().unwrap(), 1);

        let decide = |state| {
            store
                .decide_pending(
                    audit("approval.approve", "one"),
                    "one",
                    state,
                    "passkey:phone",
                    None,
                )
                .unwrap()
        };
        assert!(decide("approved"));
        // Whoever comes second, to approve or to deny, changes nothing.
        assert!(!decide("denied"));
        assert!(!decide("approved"));
        let decided = store.pending("one").unwrap().unwrap();
        assert_eq!(decided.state, "approved");
        assert_eq!(decided.decided_by.as_deref(), Some("passkey:phone"));
        assert!(decided.decided_at.is_some());
        // What was asked for, which may hold a key, is gone.
        assert!(decided.nonce.is_empty() && decided.payload.is_empty());
        assert_eq!(store.pending_count().unwrap(), 0);
        assert!(store.pending_list(false, 10).unwrap().is_empty());
        assert_eq!(store.pending_list(true, 10).unwrap().len(), 1);
        // One request and one decision are in the audit log, and no more.
        let log = store.audit_log(10).unwrap();
        assert_eq!(
            log.iter()
                .filter(|e| e.action == "approval.approve")
                .count(),
            1
        );
        assert_eq!(log.len(), 2);
        assert!(!decide("approved"));
        assert!(
            !store
                .decide_pending(audit("approval.deny", "none"), "none", "denied", "x", None)
                .unwrap()
        );
    }

    #[test]
    fn pending_changes_expire_and_old_decisions_are_forgotten() {
        let store = Store::in_memory().unwrap();
        let at = now();
        for (id, created, expires) in [
            ("stale", at - 90_000, at - 3600),
            ("fresh", at - 60, at + 3600),
            ("ancient", at - 40 * 86_400, at - 39 * 86_400),
        ] {
            store
                .insert_pending(
                    audit("approval.request", id),
                    &waiting(id, created, expires),
                )
                .unwrap();
        }
        // A change past its time cannot be decided even before the sweep.
        assert!(
            !store
                .decide_pending(
                    audit("approval.approve", "stale"),
                    "stale",
                    "approved",
                    "p",
                    None
                )
                .unwrap()
        );
        assert_eq!(store.expire_pending(at, at - 30 * 86_400).unwrap(), 2);
        let stale = store.pending("stale").unwrap().unwrap();
        assert_eq!(stale.state, "expired");
        assert!(stale.payload.is_empty());
        assert_eq!(store.pending("fresh").unwrap().unwrap().state, "pending");
        // Expired, and older than a month: no longer kept.
        assert!(store.pending("ancient").unwrap().is_none());
        assert_eq!(store.expire_pending(at, at - 30 * 86_400).unwrap(), 0);
        assert_eq!(store.pending_count().unwrap(), 1);
    }

    #[test]
    fn a_reset_removes_every_passkey_and_gives_up_what_waited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        // It does not make a database where there is none.
        assert!(Store::reset_passkeys(&path, "passkey reset", &["approval_origin"]).is_err());
        assert!(!path.exists());

        let store = Store::open(&path).unwrap();
        for (id, name, added_at) in [("aa", "phone", 5), ("bb", "laptop", 6)] {
            let row = PasskeyRow {
                id: id.into(),
                name: name.into(),
                credential: "{}".into(),
                added_at,
                used_at: None,
            };
            store
                .insert_passkey(audit("passkey.add", name), &row)
                .unwrap();
        }
        store
            .set_meta("approval_origin", "https://gw.example")
            .unwrap();
        store.set_meta("public_url", "https://gw.example").unwrap();
        let far = now() + 3600;
        for id in ["one", "two", "done"] {
            store
                .insert_pending(audit("approval.request", id), &waiting(id, now(), far))
                .unwrap();
        }
        store
            .decide_pending(
                audit("approval.approve", "done"),
                "done",
                "approved",
                "passkey:phone",
                None,
            )
            .unwrap();
        let lines = store.audit_log(100).unwrap().len();

        // While the gateway has the database open.
        let reset =
            Store::reset_passkeys(&path, "passkey reset by root", &["approval_origin"]).unwrap();
        assert_eq!(reset.removed, ["phone", "laptop"]);
        assert_eq!(reset.withdrawn, 2);
        assert!(store.passkeys().unwrap().is_empty());
        assert_eq!(store.pending_count().unwrap(), 0);
        assert_eq!(store.meta("approval_origin").unwrap(), None);
        assert_eq!(
            store.meta("public_url").unwrap().as_deref(),
            Some("https://gw.example")
        );
        let one = store.pending("one").unwrap().unwrap();
        assert_eq!(one.state, "denied");
        assert_eq!(one.decided_by.as_deref(), Some("passkey reset by root"));
        assert!(one.payload.is_empty() && one.nonce.is_empty());
        // What was decided before stays as it was decided.
        let done = store.pending("done").unwrap().unwrap();
        assert_eq!(
            (done.state.as_str(), done.decided_by.as_deref()),
            ("approved", Some("passkey:phone"))
        );
        let log = store.audit_log(100).unwrap();
        assert_eq!(log.len(), lines + 1);
        assert_eq!(log[0].action, "passkey.reset");
        assert_eq!(log[0].actor, "passkey reset by root");
        assert_eq!(
            log[0].detail,
            serde_json::json!({"removed": ["phone", "laptop"], "withdrawn": 2})
        );

        // A second reset finds nothing and writes nothing.
        let again = Store::reset_passkeys(&path, "passkey reset", &["approval_origin"]).unwrap();
        assert_eq!(again, PasskeyReset::default());
        assert_eq!(store.audit_log(100).unwrap().len(), lines + 1);
        drop(store);

        // A database from before passkeys is left alone, and one from a
        // newer build is refused.
        let raw = Connection::open(&path).unwrap();
        raw.pragma_update(None, "user_version", 3).unwrap();
        assert_eq!(
            Store::reset_passkeys(&path, "passkey reset", &[]).unwrap(),
            PasskeyReset::default()
        );
        raw.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        let refused = Store::reset_passkeys(&path, "passkey reset", &[]).unwrap_err();
        assert!(
            refused.to_string().contains("use a newer homebase"),
            "{refused}"
        );
    }

    #[test]
    fn passkeys_are_stored_by_name_and_id() {
        let store = Store::in_memory().unwrap();
        let row = |id: &str, name: &str| PasskeyRow {
            id: id.into(),
            name: name.into(),
            credential: "{}".into(),
            added_at: 5,
            used_at: None,
        };
        store
            .insert_passkey(audit("passkey.add", "phone"), &row("aa", "phone"))
            .unwrap();
        // Neither a name nor a credential is enrolled twice.
        assert!(
            store
                .insert_passkey(audit("passkey.add", "phone"), &row("bb", "phone"))
                .is_err()
        );
        assert!(
            store
                .insert_passkey(audit("passkey.add", "other"), &row("aa", "other"))
                .is_err()
        );
        store.touch_passkey("aa", "{\"n\":1}", 77).unwrap();
        let stored = store.passkeys().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            (stored[0].used_at, stored[0].credential.as_str()),
            (Some(77), "{\"n\":1}")
        );
        store
            .delete_passkey(audit("passkey.remove", "phone"), "aa")
            .unwrap();
        assert!(store.passkeys().unwrap().is_empty());
    }

    #[test]
    fn providers_round_trip_with_and_without_a_key() {
        let store = Store::in_memory().unwrap();
        store
            .insert_provider(
                audit("provider.create", "b"),
                "b",
                &spec("https://b/v1"),
                Some("tmpl"),
                true,
            )
            .unwrap();
        store
            .insert_provider(
                audit("provider.create", "a"),
                "a",
                &spec("https://a/v1"),
                None,
                false,
            )
            .unwrap();
        store
            .set_key(audit("provider.set_key", "a"), "a", &key())
            .unwrap();

        let rows = store.providers().unwrap();
        assert_eq!(
            rows.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(!rows[0].enabled && rows[1].enabled);
        assert_eq!(rows[1].template.as_deref(), Some("tmpl"));
        assert_eq!(rows[0].key.as_ref().unwrap().origins, ["https://a:443"]);
        assert!(rows[1].key.is_none());

        // A duplicate name is refused, and writes nothing to the audit log.
        let before = store.audit_log(100).unwrap().len();
        assert!(
            store
                .insert_provider(
                    audit("provider.create", "a"),
                    "a",
                    &spec("https://x"),
                    None,
                    true
                )
                .is_err()
        );
        assert_eq!(store.audit_log(100).unwrap().len(), before);

        assert!(
            store
                .update_provider(
                    audit("provider.update", "a"),
                    "a",
                    Some(&spec("https://new/v1")),
                    Some(true)
                )
                .unwrap()
        );
        let a = store.provider("a").unwrap().unwrap();
        assert!(a.enabled);
        assert_eq!(a.spec, spec("https://new/v1"));
        assert!(
            !store
                .update_provider(audit("x", "nope"), "nope", None, Some(true))
                .unwrap()
        );

        // Removing a provider removes its key with it.
        assert!(
            store
                .delete_provider(audit("provider.remove", "a"), "a")
                .unwrap()
        );
        store
            .insert_provider(
                audit("provider.create", "a"),
                "a",
                &spec("https://a/v1"),
                None,
                true,
            )
            .unwrap();
        assert!(store.provider("a").unwrap().unwrap().key.is_none());
    }

    #[test]
    fn client_keys_and_audit_log() {
        let store = Store::in_memory().unwrap();
        let client = ClientRow {
            name: "laptop".into(),
            hash: [7; 32],
            role: Role::Admin,
            prefix: "hb_1234".into(),
            created_at: 9,
            mcp: Vec::new(),
            allow: vec!["*".into()],
            disabled: false,
            expires_at: None,
            note: None,
            last_used_at: None,
            limits: Vec::new(),
            rotated_at: None,
            old: None,
        };
        store
            .insert_client(audit("client.create", "laptop"), &client)
            .unwrap();
        let clients = store.clients().unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].role, Role::Admin);
        assert_eq!(clients[0].hash, [7; 32]);
        assert!(
            store
                .delete_client(audit("client.remove", "laptop"), "laptop")
                .unwrap()
        );
        assert!(
            !store
                .delete_client(audit("client.remove", "laptop"), "laptop")
                .unwrap()
        );

        let log = store.audit_log(2).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].action, "client.remove");
        assert!(log[0].id > log[1].id);
    }

    #[test]
    fn an_older_request_log_gains_the_newer_counts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_V2} PRAGMA user_version = 2; COMMIT;"
            ))
            .unwrap();
            old.execute(
                "INSERT INTO requests (ts, provider, surface, client, method, path, status,
                    bytes, ms, completed, model, input_tokens, output_tokens)
                 VALUES (100, 'p', 'openai', 'c', 'POST', '/v1/chat/completions', 200, 9, 5, 1,
                    'm', 7, 3)",
                [],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.upgraded_from(), Some(2));
        // What was logged before is still there, with nothing invented.
        let before = store.recent_requests(5, None, None).unwrap();
        let usage = before[0].summary.usage.clone().unwrap();
        assert_eq!(
            (usage.input_tokens, usage.output_tokens),
            (Some(7), Some(3))
        );
        assert_eq!(
            (usage.characters, usage.audio_ms, usage.images),
            (None, None, None)
        );

        let request = |path: &str, usage: Usage| RequestSummary {
            provider: "p".into(),
            surface: "openai".into(),
            client: "c".into(),
            method: "POST".into(),
            path: path.into(),
            status: 200,
            bytes: 1,
            ms: 1,
            completed: true,
            usage: Some(usage),
            rpc_method: None,
            rpc_name: None,
            remote: None,
        };
        let spoken = Usage {
            model: Some("tts".into()),
            characters: Some(40),
            ..Usage::default()
        };
        let heard = Usage {
            model: Some("stt".into()),
            audio_ms: Some(90_500),
            ..Usage::default()
        };
        let drawn = Usage {
            model: Some("img".into()),
            images: Some(3),
            ..Usage::default()
        };
        let named = Usage {
            model: Some("stt".into()),
            ..Usage::default()
        };
        store
            .log_requests(&[
                (200, request("/v1/audio/speech", spoken.clone())),
                (200, request("/v1/audio/transcriptions", heard.clone())),
                (200, request("/v1/images/generations", drawn.clone())),
                (200, request("/v1/audio/transcriptions", named)),
            ])
            .unwrap();
        let logged = store.recent_requests(3, None, None).unwrap();
        assert_eq!(logged[2].summary.usage, Some(heard));
        let groups = store
            .usage(UsageFilter {
                since: 0,
                until: 1000,
                provider: None,
                client: None,
                by_client: false,
                by_day: false,
            })
            .unwrap();
        let seen: Vec<_> = groups
            .iter()
            .map(|g| {
                (
                    g.model.as_str(),
                    g.requests,
                    g.metered,
                    g.unread,
                    (g.input_tokens, g.characters, g.audio_ms, g.images),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("img", 1, 1, 0, (0, 0, 0, 3)),
                ("m", 1, 1, 0, (7, 0, 0, 0)),
                // A transcription that said nothing of its length is unread,
                // and is kept apart from the one that was measured.
                ("stt", 1, 0, 1, (0, 0, 0, 0)),
                ("stt", 1, 1, 0, (0, 0, 90_500, 0)),
                ("tts", 1, 1, 0, (0, 40, 0, 0)),
            ]
        );
        drop(store);

        // The database as it was is kept beside it, still at version 2.
        let backup = Store::backup_path(&path, 2);
        assert!(backup.ends_with("homebase.db.before-v3"));
        let old = Connection::open(&backup).unwrap();
        let version: i64 = old
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 2);
        // Opening it again upgrades nothing.
        assert_eq!(Store::open(&path).unwrap().upgraded_from(), None);
    }

    #[test]
    fn the_database_persists_and_rejects_a_newer_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let store = Store::open(&path).unwrap();
            store.set_meta("k", "v").unwrap();
            store
                .insert_provider(
                    audit("provider.create", "a"),
                    "a",
                    &spec("https://a"),
                    None,
                    true,
                )
                .unwrap();
        }
        {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.meta("k").unwrap().as_deref(), Some("v"));
            assert_eq!(store.providers().unwrap().len(), 1);
            store
                .lock()
                .pragma_update(None, "user_version", 99)
                .unwrap();
        }
        let err = Store::open(&path).err().unwrap();
        assert!(format!("{err:#}").contains("schema version 99"));
    }

    #[test]
    fn a_version_4_database_gains_mcp_servers_and_grants() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} PRAGMA user_version = 4; COMMIT;"
            ))
            .unwrap();
            old.execute(
                "INSERT INTO client_keys (name, hash, role, prefix, created_at)
                 VALUES ('laptop', ?1, 'inference', 'hb_1234', 9)",
                [vec![7u8; 32]],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.upgraded_from(), Some(4));
        // The database as it was is kept beside it.
        let backup = Store::backup_path(&path, 4);
        assert!(backup.ends_with("homebase.db.before-v5"));
        let version: i64 = Connection::open(&backup)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 4);

        // The key that was there reaches no MCP server.
        let clients = store.clients().unwrap();
        assert_eq!(clients.len(), 1);
        assert!(clients[0].mcp.is_empty());
        assert!(store.mcp_servers().unwrap().is_empty());
        drop(store);
        assert_eq!(Store::open(&path).unwrap().upgraded_from(), None);
    }

    #[test]
    fn a_version_5_database_gains_rules_that_change_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} PRAGMA user_version = 5; COMMIT;"
            ))
            .unwrap();
            for name in ["laptop", "ci"] {
                old.execute(
                    "INSERT INTO client_keys (name, hash, role, prefix, created_at)
                     VALUES (?1, ?2, 'inference', 'hb_1234', 9)",
                    params![name, vec![name.len() as u8; 32]],
                )
                .unwrap();
            }
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.upgraded_from(), Some(5));
        assert!(Store::backup_path(&path, 5).ends_with("homebase.db.before-v6"));

        // Every key that was there still reaches everything, is on, and
        // does not expire.
        let clients = store.clients().unwrap();
        assert_eq!(clients.len(), 2);
        for client in &clients {
            assert_eq!(client.allow, ["*"]);
            assert!(!client.disabled);
            assert_eq!(
                (client.expires_at, &client.note, client.last_used_at),
                (None, &None, None)
            );
        }
        drop(store);
        assert_eq!(Store::open(&path).unwrap().upgraded_from(), None);
    }

    #[test]
    fn a_version_9_database_gains_rotation_and_every_key_keeps_its_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6}
                 {SCHEMA_V7} {SCHEMA_V8} {SCHEMA_V9} PRAGMA user_version = 9; COMMIT;"
            ))
            .unwrap();
            old.execute(
                "INSERT INTO client_keys (name, hash, role, prefix, created_at)
                 VALUES ('laptop', ?1, 'inference', 'hb_1234', 9)",
                params![vec![6u8; 32]],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.upgraded_from(), Some(9));
        assert!(Store::backup_path(&path, 9).ends_with("homebase.db.before-v10"));
        let clients = store.clients().unwrap();
        assert_eq!(clients[0].hash, [6; 32]);
        assert_eq!((clients[0].rotated_at, &clients[0].old), (None, &None));
    }

    #[test]
    fn a_client_key_is_given_a_new_secret_and_keeps_at_most_one_earlier() {
        let store = Store::in_memory().unwrap();
        let row = ClientRow {
            name: "ci".into(),
            hash: [1u8; 32],
            role: Role::Inference,
            prefix: "hb_1111".into(),
            created_at: 5,
            mcp: Vec::new(),
            allow: vec!["local".into()],
            disabled: false,
            expires_at: Some(900),
            note: Some("the build machine".into()),
            last_used_at: None,
            limits: Vec::new(),
            rotated_at: None,
            old: None,
        };
        store
            .insert_client(audit("client.create", "ci"), &row)
            .unwrap();
        let read = || store.clients().unwrap().remove(0);
        let rotate = |hash: u8, prefix: &str, at: i64, keep: Option<i64>| {
            store
                .rotate_client(
                    audit("client.rotate", "ci"),
                    "ci",
                    &[hash; 32],
                    prefix,
                    at,
                    keep,
                )
                .unwrap()
        };

        // The secret it had is kept, with the time it has left.
        assert!(rotate(2, "hb_2222", 100, Some(160)));
        let now = read();
        assert_eq!((now.hash, now.prefix.as_str()), ([2; 32], "hb_2222"));
        assert_eq!(now.rotated_at, Some(100));
        assert_eq!(
            now.old,
            Some(OldSecret {
                hash: [1; 32],
                prefix: "hb_1111".into(),
                until: 160,
                last_used_at: None,
            })
        );
        // Everything else is as it was.
        assert_eq!(
            (now.created_at, now.expires_at, now.note.as_deref()),
            (5, Some(900), Some("the build machine"))
        );
        assert_eq!(now.allow, ["local"]);

        // Its use is dated, never backwards, and only while it is that one.
        store.note_old_key_use("ci", &[1; 32], 120).unwrap();
        store.note_old_key_use("ci", &[1; 32], 110).unwrap();
        store.note_old_key_use("ci", &[9; 32], 130).unwrap();
        assert_eq!(read().old.unwrap().last_used_at, Some(120));

        // The next rotation keeps the one it replaces, not the one before.
        assert!(rotate(3, "hb_3333", 200, Some(260)));
        let now = read();
        assert_eq!(now.hash, [3; 32]);
        let old = now.old.unwrap();
        assert_eq!(
            (old.hash, old.until, old.last_used_at),
            ([2; 32], 260, None)
        );

        // It can be ended, once.
        assert!(
            store
                .end_old_key(audit("client.end_old_key", "ci"), "ci")
                .unwrap()
        );
        assert_eq!(read().old, None);
        assert!(
            !store
                .end_old_key(audit("client.end_old_key", "ci"), "ci")
                .unwrap()
        );

        // A rotation that keeps nothing forgets what was kept.
        assert!(rotate(4, "hb_4444", 300, Some(360)));
        assert!(rotate(5, "hb_5555", 400, None));
        let now = read();
        assert_eq!(
            (now.hash, now.rotated_at, now.old),
            ([5; 32], Some(400), None)
        );

        // And there is nothing to rotate where there is no such key.
        assert!(
            !store
                .rotate_client(
                    audit("client.rotate", "x"),
                    "x",
                    &[7; 32],
                    "hb_7777",
                    1,
                    None
                )
                .unwrap()
        );
    }

    #[test]
    fn a_client_key_s_rules_and_state_are_changed_one_at_a_time() {
        let store = Store::in_memory().unwrap();
        let row = ClientRow {
            name: "ci".into(),
            hash: [3u8; 32],
            role: Role::Inference,
            prefix: "hb_0000".into(),
            created_at: 5,
            mcp: Vec::new(),
            allow: vec!["openai/gpt-5*".into(), "local".into()],
            disabled: false,
            expires_at: Some(900),
            note: Some("the build machine".into()),
            last_used_at: None,
            limits: Vec::new(),
            rotated_at: None,
            old: None,
        };
        store
            .insert_client(audit("client.create", "ci"), &row)
            .unwrap();
        let read = || store.clients().unwrap().remove(0);
        assert_eq!(read().allow, ["local", "openai/gpt-5*"]);

        // Only what a change names is touched.
        let off = ClientChange {
            disabled: Some(true),
            ..ClientChange::default()
        };
        assert!(
            store
                .update_client(audit("client.update", "ci"), "ci", off)
                .unwrap()
        );
        let after = read();
        assert!(after.disabled);
        assert_eq!(after.expires_at, Some(900));
        assert_eq!(after.note.as_deref(), Some("the build machine"));
        assert_eq!(after.allow, ["local", "openai/gpt-5*"]);

        // Cleared is not the same as not mentioned.
        let rules = ["*".to_owned()];
        let cleared = ClientChange {
            allow: Some(&rules),
            expires_at: Some(None),
            note: Some(None),
            ..ClientChange::default()
        };
        store
            .update_client(audit("client.update", "ci"), "ci", cleared)
            .unwrap();
        let after = read();
        assert!(after.disabled);
        assert_eq!((after.expires_at, after.note), (None, None));
        assert_eq!(after.allow, ["*"]);

        // A key that is not stored is not changed.
        assert!(
            !store
                .update_client(audit("client.update", "x"), "x", ClientChange::default())
                .unwrap()
        );

        // A provider that goes takes the rules naming it; a key that goes
        // takes all of its rules, so its name can be used again.
        let narrow = ["openai/gpt-5*".to_owned(), "local".to_owned()];
        let narrowed = ClientChange {
            allow: Some(&narrow),
            ..ClientChange::default()
        };
        store
            .update_client(audit("client.update", "ci"), "ci", narrowed)
            .unwrap();
        store
            .insert_provider(
                audit("provider.create", "local"),
                "local",
                &ProviderSpec::default(),
                None,
                true,
            )
            .unwrap();
        store
            .delete_provider(audit("provider.delete", "local"), "local")
            .unwrap();
        assert_eq!(read().allow, ["openai/gpt-5*"]);
        store
            .delete_client(audit("client.delete", "ci"), "ci")
            .unwrap();
        store
            .insert_client(audit("client.create", "ci"), &row)
            .unwrap();
        assert_eq!(read().allow, ["local", "openai/gpt-5*"]);
        assert!(!read().disabled);
    }

    #[test]
    fn limits_are_kept_by_what_tells_them_apart() {
        use homebase_api::{LimitMetric, LimitPeriod};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6} PRAGMA user_version = 6; COMMIT;"
            ))
            .unwrap();
            old.execute(
                "INSERT INTO client_keys (name, hash, role, prefix, created_at)
                 VALUES ('ci', ?1, 'inference', 'hb_1234', 9)",
                [vec![7u8; 32]],
            )
            .unwrap();
        }
        // A database from before limits gains the tables, and its keys
        // have none.
        let store = Store::open(&path).unwrap();
        assert_eq!(store.upgraded_from(), Some(6));
        assert!(Store::backup_path(&path, 6).ends_with("homebase.db.before-v7"));
        let read = || store.clients().unwrap().remove(0).limits;
        assert!(read().is_empty());
        assert!(store.limit_usage().unwrap().is_empty());

        let spec = |rule: &str, metric, amount: &str, period| LimitSpec {
            rule: rule.into(),
            metric,
            amount: amount.parse().unwrap(),
            currency: (metric == LimitMetric::Cost).then(|| "USD".to_owned()),
            period,
        };
        let tokens = spec("openai", LimitMetric::Tokens, "500", LimitPeriod::Day);
        let money = spec("*", LimitMetric::Cost, "12.5", LimitPeriod::Month);
        let rate = spec(
            "local/small-*",
            LimitMetric::Requests,
            "60",
            LimitPeriod::Minute,
        );
        let set = |limits: &[LimitSpec]| {
            store
                .set_client_limits(audit("client.set_limits", "ci"), "ci", limits)
                .unwrap()
        };
        assert!(set(&[tokens.clone(), money.clone(), rate.clone()]));
        assert_eq!(read(), [money.clone(), rate.clone(), tokens.clone()]);
        assert!(
            !store
                .set_client_limits(
                    audit("client.set_limits", "x"),
                    "x",
                    std::slice::from_ref(&tokens)
                )
                .unwrap()
        );

        // What was counted under each is saved over what was saved before.
        let counted = |limit: &LimitSpec, used: &str| Counted {
            client: "ci".into(),
            rule: limit.rule.clone(),
            metric: limit.metric,
            period: limit.period,
            currency: limit.currency.clone().unwrap_or_default(),
            starts_at: 86_400,
            used: used.parse().unwrap(),
            unmetered: 2,
        };
        store
            .save_limit_usage(&[counted(&tokens, "10"), counted(&money, "0.25")])
            .unwrap();
        store
            .save_limit_usage(&[counted(&tokens, "480"), counted(&rate, "3")])
            .unwrap();
        let saved = || {
            let mut rows = store.limit_usage().unwrap();
            rows.sort_by(|a, b| a.rule.cmp(&b.rule));
            rows
        };
        assert_eq!(
            saved(),
            [
                counted(&money, "0.25"),
                counted(&rate, "3"),
                counted(&tokens, "480")
            ]
        );

        // A new amount keeps the count; a limit that goes takes its count.
        let raised = LimitSpec {
            amount: "900".parse().unwrap(),
            ..tokens.clone()
        };
        assert!(set(&[raised.clone(), rate.clone()]));
        assert_eq!(read(), [rate.clone(), raised.clone()]);
        assert_eq!(saved(), [counted(&rate, "3"), counted(&tokens, "480")]);

        // A provider that goes takes the limits whose rule names it, by
        // itself or with a model, and no other provider's.
        store
            .set_client_limits(
                audit("client.set_limits", "ci"),
                "ci",
                &[
                    raised.clone(),
                    rate.clone(),
                    spec("local", LimitMetric::Tokens, "5", LimitPeriod::Day),
                    spec("localhost", LimitMetric::Tokens, "5", LimitPeriod::Day),
                ],
            )
            .unwrap();
        store
            .delete_provider(audit("provider.delete", "local"), "local")
            .unwrap();
        let rules: Vec<String> = read().into_iter().map(|limit| limit.rule).collect();
        assert_eq!(rules, ["localhost", "openai"]);
        assert_eq!(saved(), [counted(&tokens, "480")]);
        store.forget_limit_usage(&counted(&tokens, "0")).unwrap();
        assert!(saved().is_empty());

        // A key that goes takes its limits and their counts.
        store.save_limit_usage(&[counted(&tokens, "7")]).unwrap();
        store
            .delete_client(audit("client.delete", "ci"), "ci")
            .unwrap();
        assert!(store.limit_usage().unwrap().is_empty());
        let left: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM client_limits", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn a_database_from_before_addresses_were_logged_gains_the_column() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6} {SCHEMA_V7} {SCHEMA_V8} PRAGMA user_version = 8; COMMIT;"
            ))
            .unwrap();
            old.execute(
                "INSERT INTO requests (ts, provider, surface, client, method, path, status,
                    bytes, ms, completed)
                 VALUES (100, 'p', 'openai', 'c', 'POST', '/v1/chat/completions', 200, 9, 5, 1)",
                [],
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.upgraded_from(), Some(8));
        assert!(Store::backup_path(&path, 8).ends_with("homebase.db.before-v9"));
        assert!(Store::backup_path(&path, 8).exists());
        // What was logged before has no address, and nothing is invented.
        let before = store.recent_requests(5, None, None).unwrap();
        assert_eq!(before[0].summary.remote, None);

        let from = |remote: Option<&str>| RequestSummary {
            provider: "p".into(),
            surface: "openai".into(),
            client: "c".into(),
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            status: 200,
            bytes: 1,
            ms: 1,
            completed: true,
            usage: None,
            rpc_method: None,
            rpc_name: None,
            remote: remote.map(str::to_owned),
        };
        store
            .log_requests(&[
                (200, from(Some("100.64.0.7"))),
                (201, from(Some("2001:db8::7"))),
                (202, from(None)),
            ])
            .unwrap();
        let logged: Vec<_> = store
            .recent_requests(3, None, None)
            .unwrap()
            .into_iter()
            .map(|record| record.summary.remote)
            .collect();
        assert_eq!(
            logged,
            [
                None,
                Some("2001:db8::7".to_owned()),
                Some("100.64.0.7".to_owned())
            ]
        );
        drop(store);
        assert_eq!(Store::open(&path).unwrap().upgraded_from(), None);
    }

    #[test]
    fn a_version_7_database_keeps_its_grants_as_grants_of_whole_servers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("homebase.db");
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6} {SCHEMA_V7} PRAGMA user_version = 7; COMMIT;"
            ))
            .unwrap();
            old.execute(
                "INSERT INTO client_keys (name, hash, role, prefix, created_at)
                 VALUES ('ci', ?1, 'inference', 'hb_1234', 9)",
                [vec![7u8; 32]],
            )
            .unwrap();
            old.execute_batch(
                "INSERT INTO client_mcp_grants (client, server) VALUES ('ci', 'wiki'), ('ci', 'notes');",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.upgraded_from(), Some(7));
        assert!(Store::backup_path(&path, 7).exists());
        let read = || store.clients().unwrap().remove(0).mcp;
        assert_eq!(read(), ["notes", "wiki"]);
        // The rebuilt table takes several grants for one server, and still
        // loses a key's grants with the key.
        store
            .set_client_grants(
                audit("client.grant", "ci"),
                "ci",
                &["notes/a".to_owned(), "notes/b*".to_owned()],
            )
            .unwrap();
        assert_eq!(read(), ["notes/a", "notes/b*"]);
        store
            .delete_client(audit("client.delete", "ci"), "ci")
            .unwrap();
        let left: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM client_mcp_grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn mcp_servers_keys_and_grants() {
        let store = Store::in_memory().unwrap();
        let spec = McpServerSpec::new("https://a/mcp");
        store
            .insert_mcp_server(audit("mcp_server.create", "notes"), "notes", &spec, true)
            .unwrap();
        // A name is taken once.
        assert!(
            store
                .insert_mcp_server(audit("mcp_server.create", "notes"), "notes", &spec, true)
                .is_err()
        );
        store
            .insert_mcp_server(audit("mcp_server.create", "wiki"), "wiki", &spec, false)
            .unwrap();
        store
            .set_mcp_key(audit("mcp_server.set_key", "notes"), "notes", &key())
            .unwrap();

        let rows = store.mcp_servers().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "notes");
        assert!(rows[0].enabled && !rows[1].enabled);
        assert_eq!(rows[0].key.as_ref().unwrap().hint, "wxyz");
        assert!(rows[1].key.is_none());
        assert_eq!(store.mcp_server("wiki").unwrap().unwrap().spec, spec);
        assert!(store.mcp_server("nothing").unwrap().is_none());

        for name in ["laptop", "phone"] {
            let client = ClientRow {
                name: name.into(),
                hash: [name.len() as u8; 32],
                role: Role::Inference,
                prefix: "hb_1234".into(),
                created_at: 9,
                mcp: Vec::new(),
                allow: vec!["*".into()],
                disabled: false,
                expires_at: None,
                note: None,
                last_used_at: None,
                limits: Vec::new(),
                rotated_at: None,
                old: None,
            };
            store
                .insert_client(audit("client.create", name), &client)
                .unwrap();
        }
        let grants =
            |servers: &[&str]| -> Vec<String> { servers.iter().map(|s| (*s).to_owned()).collect() };
        assert!(
            store
                .set_client_grants(
                    audit("client.grant", "laptop"),
                    "laptop",
                    &grants(&["wiki", "notes"])
                )
                .unwrap()
        );
        assert!(
            store
                .set_client_grants(audit("client.grant", "phone"), "phone", &grants(&["*"]))
                .unwrap()
        );
        // A key that does not exist is granted nothing, and no row is left.
        assert!(
            !store
                .set_client_grants(
                    audit("client.grant", "nobody"),
                    "nobody",
                    &grants(&["notes"])
                )
                .unwrap()
        );
        let reaches = |store: &Store| -> Vec<(String, Vec<String>)> {
            store
                .clients()
                .unwrap()
                .into_iter()
                .map(|c| (c.name, c.mcp))
                .collect()
        };
        assert_eq!(
            reaches(&store),
            [
                ("laptop".to_owned(), grants(&["notes", "wiki"])),
                ("phone".to_owned(), grants(&["*"])),
            ]
        );
        // The list is replaced, not added to.
        store
            .set_client_grants(
                audit("client.grant", "laptop"),
                "laptop",
                &grants(&["notes"]),
            )
            .unwrap();
        assert_eq!(reaches(&store)[0].1, grants(&["notes"]));
        // A grant of some of a server's tools is kept as it was written,
        // beside others for the same server.
        store
            .set_client_grants(
                audit("client.grant", "laptop"),
                "laptop",
                &grants(&["notes/search*", "wiki", "notes/read_note"]),
            )
            .unwrap();
        assert_eq!(
            reaches(&store)[0].1,
            grants(&["notes/read_note", "notes/search*", "wiki"])
        );
        store
            .set_client_grants(
                audit("client.grant", "laptop"),
                "laptop",
                &grants(&["notes/search*", "notes/read_note"]),
            )
            .unwrap();

        // Removing a server takes its key and the grants that name it, and
        // leaves `all` alone.
        assert!(
            store
                .delete_mcp_server(audit("mcp_server.remove", "notes"), "notes")
                .unwrap()
        );
        assert!(
            !store
                .delete_mcp_server(audit("mcp_server.remove", "notes"), "notes")
                .unwrap()
        );
        assert_eq!(
            reaches(&store),
            [
                ("laptop".to_owned(), Vec::new()),
                ("phone".to_owned(), grants(&["*"])),
            ]
        );
        store
            .insert_mcp_server(audit("mcp_server.create", "notes"), "notes", &spec, true)
            .unwrap();
        assert!(store.mcp_server("notes").unwrap().unwrap().key.is_none());

        // Removing a key removes its grants with it.
        store
            .delete_client(audit("client.remove", "phone"), "phone")
            .unwrap();
        let left: i64 = store
            .lock()
            .query_row("SELECT count(*) FROM client_mcp_grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0);
    }

    #[test]
    fn the_request_log_keeps_what_an_mcp_call_was_for() {
        let store = Store::in_memory().unwrap();
        let call = |method: Option<&str>, name: Option<&str>| RequestSummary {
            provider: "notes".into(),
            surface: "mcp".into(),
            client: "c".into(),
            method: "POST".into(),
            path: "/".into(),
            status: 200,
            bytes: 1,
            ms: 1,
            completed: true,
            usage: None,
            rpc_method: method.map(str::to_owned),
            rpc_name: name.map(str::to_owned),
            remote: None,
        };
        store
            .log_requests(&[
                (100, call(Some("tools/call"), Some("search"))),
                (101, call(Some("tools/list"), None)),
                (102, call(None, None)),
            ])
            .unwrap();
        let seen: Vec<_> = store
            .recent_requests(5, None, None)
            .unwrap()
            .into_iter()
            .map(|r| (r.summary.rpc_method, r.summary.rpc_name))
            .collect();
        assert_eq!(
            seen,
            [
                (None, None),
                (Some("tools/list".to_owned()), None),
                (Some("tools/call".to_owned()), Some("search".to_owned())),
            ]
        );
        // None of them counts as usage.
        let groups = store
            .usage(UsageFilter {
                since: 0,
                until: 1000,
                provider: None,
                client: None,
                by_client: false,
                by_day: false,
            })
            .unwrap();
        assert!(groups.is_empty());
    }
}
