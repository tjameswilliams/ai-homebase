//! The registry database: providers, their encrypted keys, client keys and the
//! audit log. The proxy never reads it per request; it reads a snapshot that
//! the gateway rebuilds after each change.

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use homebase_api::{
    Anchor, AuditEntry, Decimal, ProviderSpec, RequestRecord, RequestSummary, Role, Usage,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

const SCHEMA_VERSION: i64 = 2;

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

#[derive(Debug, Clone)]
pub struct ClientRow {
    pub name: String,
    pub hash: [u8; 32],
    pub role: Role,
    pub prefix: String,
    pub created_at: i64,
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
    pub by_client: bool,
    pub by_day: bool,
}

/// Totals for the requests that share a provider, a model and (when asked
/// for) a client and a day, and that agree on whether the provider itself
/// reported their cost.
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
    /// Requests whose answer carried token counts.
    pub metered: u64,
    /// Successful inference requests whose answer carried no usage at all.
    pub unread: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub bytes: u64,
    /// The sum of the provider-reported costs, in billionths.
    pub cost_nanos: i64,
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
        match version {
            0 => {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA} {SCHEMA_V2} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))
                .context("creating the schema")?;
            }
            1 => {
                if let Some(path) = path {
                    let backup = Self::backup_path(path, 1);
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
                    "BEGIN; {SCHEMA_V2} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))
                .context("bringing the database up to schema version 2")?;
                upgraded_from = Some(1);
            }
            SCHEMA_VERSION => {}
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

    pub fn delete_provider(&self, audit: Audit<'_>, name: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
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
            "SELECT name, hash, role, prefix, created_at FROM client_keys ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (name, hash, role, prefix, created_at) = row?;
            out.push(ClientRow {
                hash: hash
                    .try_into()
                    .map_err(|_| anyhow!("stored hash of client {name:?} has the wrong length"))?,
                role: role
                    .parse()
                    .map_err(|e| anyhow!("stored role of client {name:?}: {e}"))?,
                name,
                prefix,
                created_at,
            });
        }
        Ok(out)
    }

    pub fn insert_client(&self, audit: Audit<'_>, client: &ClientRow) -> Result<()> {
        self.write(audit, |tx| {
            tx.execute(
                "INSERT INTO client_keys (name, hash, role, prefix, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    client.name,
                    client.hash.as_slice(),
                    client.role.as_str(),
                    client.prefix,
                    client.created_at
                ],
            )
        })?;
        Ok(())
    }

    pub fn delete_client(&self, audit: Audit<'_>, name: &str) -> Result<bool> {
        let changed = self.write(audit, |tx| {
            tx.execute("DELETE FROM client_keys WHERE name = ?1", [name])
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
                    cache_write_tokens, reasoning_tokens, cost_nanos)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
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
                ])?;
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
    ) -> Result<Vec<RequestRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(
            "SELECT id, ts, provider, surface, client, method, path, status, bytes, ms, completed,
                    model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
                    reasoning_tokens, cost_nanos
             FROM requests WHERE ?2 IS NULL OR provider = ?2
             ORDER BY id DESC LIMIT ?1",
        )?;
        let count = |r: &rusqlite::Row<'_>, i: usize| -> rusqlite::Result<Option<u64>> {
            Ok(r.get::<_, Option<i64>>(i)?.map(|v| v.max(0) as u64))
        };
        let rows = stmt.query_map(params![limit, provider], |r| {
            let usage = Usage {
                model: r.get(11)?,
                input_tokens: count(r, 12)?,
                output_tokens: count(r, 13)?,
                cache_read_tokens: count(r, 14)?,
                cache_write_tokens: count(r, 15)?,
                reasoning_tokens: count(r, 16)?,
                cost: r.get::<_, Option<i64>>(17)?.map(Decimal::from_nanos),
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
                                 cache_write_tokens) IS NOT NULL),
                    SUM(method = 'POST' AND status < 400 AND surface != 'raw'
                        AND cost_nanos IS NULL
                        AND COALESCE(input_tokens, output_tokens, cache_read_tokens,
                                     cache_write_tokens) IS NULL),
                    SUM(COALESCE(input_tokens, 0)), SUM(COALESCE(output_tokens, 0)),
                    SUM(COALESCE(cache_read_tokens, 0)), SUM(COALESCE(cache_write_tokens, 0)),
                    SUM(COALESCE(reasoning_tokens, 0)), SUM(bytes), SUM(COALESCE(cost_nanos, 0))
             FROM requests
             WHERE ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR provider = ?3)
             GROUP BY 1, 2, 3, 4, 5
             ORDER BY 1, 2, 3, 4, 5"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare_cached(&sql)?;
        let count = |r: &rusqlite::Row<'_>, i: usize| r.get::<_, i64>(i).map(|v| v.max(0) as u64);
        let rows = stmt.query_map(params![filter.since, filter.until, filter.provider], |r| {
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
}
