//! Request, response and event types of the homebase admin API (`/api/v1`).
//!
//! This crate does no I/O. The daemon, the CLI and every other interface share
//! these definitions, so they cannot drift apart.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub mod money;

pub use money::Decimal;

/// Bumped when the admin API changes incompatibly.
pub const API_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Provider description
// ---------------------------------------------------------------------------

/// Everything about a provider except its credential. The same shape is used
/// in the config file, in templates, in the database and over the API.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openai: Option<SurfaceSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anthropic: Option<SurfaceSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<SurfaceSpec>,
    /// TCP and TLS connection establishment. Default 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<f64>,
    /// Request sent until response headers arrive. Default 300.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_timeout_secs: Option<f64>,
    /// Longest silence allowed mid-stream. Default 300; 0 disables it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<f64>,
    /// How to read the prepaid balance, where the provider reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balance: Option<BalanceSpec>,
    /// Prices for estimating cost from the tokens the gateway counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<PricingSpec>,
    /// Sign each request in place of sending a stored key. A provider that
    /// signs has no key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign: Option<SignKind>,
    /// The AWS Region to sign for, when the address does not show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_region: Option<String>,
    /// The AWS service name to sign for. Default `bedrock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_service: Option<String>,
}

/// A way of signing requests to a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignKind {
    /// AWS Signature Version 4, with the credentials the AWS SDK finds where
    /// the gateway runs: the role of an instance, a task or a pod, the
    /// environment, or a profile.
    #[serde(rename = "aws-sigv4")]
    AwsSigV4,
}

impl SignKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SignKind::AwsSigV4 => "aws-sigv4",
        }
    }
}

impl std::str::FromStr for SignKind {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "aws-sigv4" => Ok(SignKind::AwsSigV4),
            other => Err(format!(
                "{other:?} is not a way of signing; the one there is: aws-sigv4"
            )),
        }
    }
}

/// What a provider that signs its requests signs for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningView {
    pub kind: SignKind,
    /// The AWS Region, as set or as read from the provider's address.
    pub region: String,
    pub service: String,
}

impl SigningView {
    /// What is signed with, and for what, in a few words.
    pub fn in_words(&self) -> String {
        format!(
            "signed with AWS credentials, for {} in {}",
            self.service, self.region
        )
    }
}

impl ProviderSpec {
    pub fn surfaces(&self) -> impl Iterator<Item = (&'static str, &SurfaceSpec)> {
        [
            ("openai", self.openai.as_ref()),
            ("anthropic", self.anthropic.as_ref()),
            ("raw", self.raw.as_ref()),
        ]
        .into_iter()
        .filter_map(|(kind, s)| s.map(|s| (kind, s)))
    }
}

/// One API surface of a provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceSpec {
    pub base_url: String,
    /// OpenAI surface only: where the Responses format lives, when it is not
    /// under `base_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responses_base_url: Option<String>,
    /// Which header carries the provider key. Defaults by surface kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthSpec>,
    /// Extra path prefixes to forward beyond the surface's own API.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_paths: Vec<String>,
}

impl SurfaceSpec {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            responses_base_url: None,
            auth: None,
            extra_paths: Vec::new(),
        }
    }
}

/// Where a provider reports the account's remaining balance.
///
/// The request is a `GET` to `url` with the provider's own key, and `url`
/// must be at an address the key was entered for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BalanceSpec {
    pub kind: BalanceKind,
    /// Required for every kind but `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Which header carries the key. Defaults to `bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthSpec>,
    /// The currency code, when the answer does not name one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    /// `json` only: JSON pointer (RFC 6901) to the amount, e.g. `/data/balance`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount: Option<String>,
    /// `json` only: pointer to a figure to subtract from `amount`, for
    /// providers that report credit bought and credit used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minus: Option<String>,
    /// `json` only: pointer to the currency code, in place of `currency`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency_at: Option<String>,
    /// `json` only: multiply the figure by this, e.g. `0.01` for cents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<Decimal>,
}

impl BalanceSpec {
    pub fn of(kind: BalanceKind, url: impl Into<String>) -> Self {
        Self {
            kind,
            url: Some(url.into()),
            auth: None,
            currency: None,
            amount: None,
            minus: None,
            currency_at: None,
            scale: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BalanceKind {
    /// `GET /user/balance`: one entry per currency, amounts as strings.
    Deepseek,
    /// `GET /v1/users/me/balance`: available, voucher and cash balance.
    Moonshot,
    /// `GET /api/v1/credits`: credit bought and credit used.
    Openrouter,
    /// Any JSON answer, read with the pointers in the description.
    Json,
    /// The provider has no balance to run out: a local server, for example.
    None,
}

impl BalanceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BalanceKind::Deepseek => "deepseek",
            BalanceKind::Moonshot => "moonshot",
            BalanceKind::Openrouter => "openrouter",
            BalanceKind::Json => "json",
            BalanceKind::None => "none",
        }
    }
}

/// Prices by the provider's own model names. The entry named `*` applies to
/// every model without one of its own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingSpec {
    /// The currency the prices are in, e.g. `USD`.
    pub currency: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, Price>,
}

impl PricingSpec {
    /// The price that applies to `model`.
    pub fn price_of(&self, model: &str) -> Option<&Price> {
        self.models.get(model).or_else(|| self.models.get("*"))
    }
}

/// What a model costs: tokens and characters by the million, audio by the
/// minute, images each. A missing figure counts as free, as long as the
/// price has a figure for something the request used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
    /// A million input tokens that were not read from a cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Decimal>,
    /// A million output tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Decimal>,
    /// A million input tokens read from a cache. Defaults to the `input` price.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read: Option<Decimal>,
    /// A million input tokens written to a cache. Defaults to the `input` price.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write: Option<Decimal>,
    /// A million characters of text to be spoken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub characters: Option<Decimal>,
    /// A minute of audio to be transcribed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_minute: Option<Decimal>,
    /// One image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<Decimal>,
}

impl Price {
    /// Every figure that is set.
    pub fn figures(&self) -> impl Iterator<Item = Decimal> {
        [
            self.input,
            self.output,
            self.cache_read,
            self.cache_write,
            self.characters,
            self.audio_minute,
            self.image,
        ]
        .into_iter()
        .flatten()
    }

    /// What `usage` costs at this price. `None` when the price has no figure
    /// for anything the usage counts, so that a price for tokens does not
    /// pass speech or images off as free; and on overflow.
    pub fn cost_of(&self, usage: &Usage) -> Option<Decimal> {
        // The price, what it is the price of, and how many were used.
        let parts = [
            (self.input, 1_000_000, usage.input_tokens),
            (self.output, 1_000_000, usage.output_tokens),
            (
                self.cache_read.or(self.input),
                1_000_000,
                usage.cache_read_tokens,
            ),
            (
                self.cache_write.or(self.input),
                1_000_000,
                usage.cache_write_tokens,
            ),
            (self.characters, 1_000_000, usage.characters),
            (self.audio_minute, 60_000, usage.audio_ms),
            (self.image, 1, usage.images),
        ];
        let mut total = Decimal::ZERO;
        let (mut used, mut priced) = (false, false);
        for (price, unit, count) in parts {
            let count = count.unwrap_or(0);
            if count == 0 {
                continue;
            }
            used = true;
            if let Some(price) = price {
                priced = true;
                total = total.checked_add(price.for_each(unit, count)?)?;
            }
        }
        (priced || !used).then_some(total)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuthSpec {
    Named(NamedAuth),
    Custom {
        header: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scheme: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NamedAuth {
    Bearer,
    XApiKey,
    Both,
    None,
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

/// What a client key may do. Each role includes the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Send inference requests through the gateway. Nothing else.
    Inference,
    /// Also read the registry, status, models, events and audit log.
    Read,
    /// Also enable, disable and test providers.
    Operate,
    /// Also add, change and remove providers, provider keys and client keys.
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Inference => "inference",
            Role::Read => "read",
            Role::Operate => "operate",
            Role::Admin => "admin",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "inference" => Ok(Role::Inference),
            "read" => Ok(Role::Read),
            "operate" => Ok(Role::Operate),
            "admin" => Ok(Role::Admin),
            other => Err(format!(
                "unknown role {other:?}; expected inference, read, operate or admin"
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

/// Where a registry entry comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// Declared in the config file; read-only through the API.
    Config,
    /// Stored in the gateway's database; managed through the API.
    Stored,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderView {
    pub name: String,
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    pub enabled: bool,
    pub spec: ProviderSpec,
    /// Whether a provider key is stored. The key itself is never returned.
    pub has_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyView>,
    /// Set for a provider that signs its requests and so has no key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<SigningView>,
    /// Unix seconds; 0 for providers from the config file.
    pub created_at: i64,
    pub updated_at: i64,
}

/// What can be known about a stored key without being able to use it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyView {
    /// The last four characters, or empty for short keys.
    pub hint: String,
    /// A keyed fingerprint: equal keys give equal fingerprints on one gateway.
    pub fingerprint: String,
    pub set_at: i64,
    /// The origins (`scheme://host:port`) this key may be sent to.
    pub origins: Vec<String>,
    /// Surfaces whose base URL is outside `origins`. The gateway refuses to
    /// send the key there until it is entered again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unbound_surfaces: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProvider {
    pub name: String,
    /// Start from a built-in template. `spec`, when also given, replaces the
    /// template's description entirely.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<ProviderSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProvider {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<ProviderSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// The only message that carries a provider key, and only towards the gateway.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetKey {
    pub key: String,
}

impl fmt::Debug for SetKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SetKey { key: [redacted] }")
    }
}

// ---------------------------------------------------------------------------
// MCP servers
// ---------------------------------------------------------------------------

/// In a client key's grants: every MCP server, including ones added later.
/// It is not a valid server name, so it cannot be mistaken for one.
pub const ALL_MCP_SERVERS: &str = "*";

/// True when the grant `grant` of a client key lets it reach the MCP server
/// `server`, for all of its tools or for some. A grant is
/// [`ALL_MCP_SERVERS`], a server's name, or `<server>/<tool pattern>`.
pub fn grant_reaches(grant: &str, server: &str) -> bool {
    grant == ALL_MCP_SERVERS
        || grant
            .strip_prefix(server)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Everything about a proxied MCP server except its credential. The same
/// shape is used in the config file, in the database and over the API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerSpec {
    /// The server's one endpoint, as a harness would be given it.
    pub url: String,
    /// Which header carries the server's key. Default `bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthSpec>,
    /// TCP and TLS connection establishment. Default 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<f64>,
    /// Request sent until response headers arrive. Default 300.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_timeout_secs: Option<f64>,
    /// Longest silence allowed in the answer to a `POST`. Default 300; 0
    /// disables it. A `GET` stream is only listened on and is never cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<f64>,
}

impl McpServerSpec {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            auth: None,
            connect_timeout_secs: None,
            first_byte_timeout_secs: None,
            idle_timeout_secs: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServerView {
    pub name: String,
    pub source: Source,
    pub enabled: bool,
    pub spec: McpServerSpec,
    /// Whether a key for the server is stored. It is never returned.
    pub has_key: bool,
    /// `unbound_surfaces` holds `"url"` when the server has moved to an
    /// address the key was not entered for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyView>,
    /// Unix seconds; 0 for servers from the config file.
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMcpServer {
    pub name: String,
    pub spec: McpServerSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMcpServer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<McpServerSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateView {
    pub id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
    /// Where a user creates an API key for this provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_url: Option<String>,
    pub needs_key: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub spec: ProviderSpec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelsView {
    pub provider: String,
    pub models: Vec<String>,
    /// Unix seconds at which the provider was asked.
    pub fetched_at: i64,
    /// True when this answer came from the gateway's short-lived cache.
    pub cached: bool,
}

/// The outcome of probing a provider. Never contains a response body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestResult {
    pub provider: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What a check of a proxied MCP server found. Like [`TestResult`], it never
/// carries anything the server answered beyond what is named here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpTestResult {
    pub server: String,
    pub ok: bool,
    pub latency_ms: u64,
    /// The protocol version the server and the gateway settled on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// What the server calls itself, with its version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implementation: Option<String>,
    /// How many tools it offers the stored key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Client keys
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientView {
    pub name: String,
    pub role: Role,
    pub source: Source,
    /// The first characters of the key, to tell keys apart. Empty for keys
    /// from the config file.
    pub prefix: String,
    pub created_at: i64,
    /// The MCP servers this key may reach through the gateway: each entry
    /// is a server's name (every tool there) or `<server>/<pattern>`, where
    /// `*` in the pattern stands for any run of characters in a tool's
    /// name; [`ALL_MCP_SERVERS`] stands for every server. Sorted. See
    /// [`grant_reaches`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp: Vec<String>,
    /// The providers and models this key may send inference to: each entry
    /// is `<provider>` (every model there) or `<provider>/<pattern>`, where
    /// `*` in the pattern stands for any run of characters.
    /// [`ALL_PROVIDERS`] alone stands for everything, which is also what a
    /// gateway from before scopes means by leaving the list out. Sorted.
    #[serde(default = "everything", skip_serializing_if = "is_everything")]
    pub allow: Vec<String>,
    /// Switched off: the key is refused everywhere until it is switched on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// Unix seconds after which the key is refused. `None`: it never expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Whose key this is or what it is for, as an administrator wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Unix seconds of the latest request made with the key, to within a
    /// second or two. `None` for a key that was never used, and for keys
    /// from the config file, which are not tracked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    /// The limits on what the key may use. What has been used under each
    /// is read from `GET /clients/{name}/limits`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limits: Vec<LimitSpec>,
    /// Unix seconds of the latest time the key was given a new secret.
    /// `None` for a key that still has the secret it was created with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at: Option<i64>,
    /// The secret the key had before it was last rotated, while that one
    /// still works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_key: Option<OldKey>,
}

/// The secret a client key had before it was rotated, kept working for a
/// while so that clients can be moved to the new one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OldKey {
    /// Its first characters, as [`ClientView::prefix`].
    pub prefix: String,
    /// Unix seconds after which it is refused.
    pub until: i64,
    /// Unix seconds of the latest time it was presented since the
    /// rotation, to within a few seconds. `None`: not since then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

impl ClientView {
    /// True once `expires_at` has passed, at `now` in Unix seconds.
    pub fn expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }
}

fn everything() -> Vec<String> {
    vec![ALL_PROVIDERS.to_owned()]
}

fn is_everything(allow: &[String]) -> bool {
    allow.len() == 1 && allow[0] == ALL_PROVIDERS
}

/// In a client key's `allow` list: every provider and every model, including
/// providers added later. It is not a valid provider name.
pub const ALL_PROVIDERS: &str = "*";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClient {
    pub name: String,
    pub role: Role,
    /// What the key may send inference to, as in [`ClientView::allow`].
    /// Left out, the key reaches every provider and model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<String>>,
    /// Unix seconds after which the key is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Default for CreateClient {
    /// A key that may only send inference requests, with no name yet.
    fn default() -> Self {
        Self {
            name: String::new(),
            role: Role::Inference,
            allow: None,
            expires_at: None,
            note: None,
        }
    }
}

/// What a limit counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitMetric {
    /// Requests let through. Counted when a request is let through, so
    /// this limit is exact.
    Requests,
    /// Input, output and cache tokens, summed. Counted when an answer
    /// ends, so requests under way when the limit is reached still finish.
    Tokens,
    /// What the provider says a request cost, or failing that the
    /// gateway's own prices. Counted when an answer ends, as for tokens.
    Cost,
}

impl LimitMetric {
    pub fn as_str(self) -> &'static str {
        match self {
            LimitMetric::Requests => "requests",
            LimitMetric::Tokens => "tokens",
            LimitMetric::Cost => "cost",
        }
    }
}

impl fmt::Display for LimitMetric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LimitMetric {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "requests" => Ok(LimitMetric::Requests),
            "tokens" => Ok(LimitMetric::Tokens),
            "cost" => Ok(LimitMetric::Cost),
            other => Err(format!(
                "unknown metric {other:?}; expected requests, tokens or cost"
            )),
        }
    }
}

/// How long a limit counts for before it starts again. Periods are fixed
/// and in UTC: the minute, the hour, the day from midnight, the calendar
/// month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitPeriod {
    Minute,
    Hour,
    Day,
    Month,
}

impl LimitPeriod {
    pub fn as_str(self) -> &'static str {
        match self {
            LimitPeriod::Minute => "minute",
            LimitPeriod::Hour => "hour",
            LimitPeriod::Day => "day",
            LimitPeriod::Month => "month",
        }
    }
}

impl fmt::Display for LimitPeriod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LimitPeriod {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "minute" => Ok(LimitPeriod::Minute),
            "hour" => Ok(LimitPeriod::Hour),
            "day" => Ok(LimitPeriod::Day),
            "month" => Ok(LimitPeriod::Month),
            other => Err(format!(
                "unknown period {other:?}; expected minute, hour, day or month"
            )),
        }
    }
}

/// One limit on a client key. A key may have several, and a request has to
/// pass every one that covers it. A key has at most one limit for each
/// combination of `rule`, `metric`, `period` and `currency`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitSpec {
    /// What the limit covers, written as a rule in [`ClientView::allow`] is:
    /// [`ALL_PROVIDERS`] for everything, `<provider>`, or
    /// `<provider>/<pattern>` for the models whose names match.
    #[serde(default = "all_providers")]
    pub rule: String,
    pub metric: LimitMetric,
    /// How much the key may use in one period: a whole number of requests
    /// or tokens, or an amount of money.
    pub amount: Decimal,
    /// The currency of a `cost` limit, such as `USD`. Left out otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    pub period: LimitPeriod,
}

fn all_providers() -> String {
    ALL_PROVIDERS.to_owned()
}

/// A limit and where the key stands against it in the current period.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LimitView {
    pub limit: LimitSpec,
    /// What has been counted since `period_start`.
    pub used: Decimal,
    /// What is left, never below zero.
    pub left: Decimal,
    /// Unix seconds at which the current period began.
    pub period_start: i64,
    /// Unix seconds at which the count starts again.
    pub resets_at: i64,
    /// Requests under this limit, in this period, that were answered but
    /// could not be counted: the answer carried no usage the gateway could
    /// read, or nothing says what it cost in the limit's currency.
    #[serde(default)]
    pub unmetered: u64,
}

/// Replaces every limit on a client key.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetLimits {
    pub limits: Vec<LimitSpec>,
}

/// Changes a client key. Every field is optional, and one left out is left
/// as it is. A list that is given replaces the whole list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateClient {
    /// The MCP servers the key may reach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<Vec<String>>,
    /// What the key may send inference to, as in [`ClientView::allow`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// `null` removes the expiry.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<Option<i64>>,
    /// `null` removes the note.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub note: Option<Option<String>>,
}

/// Reads a field that was present, `null` included, as `Some`: together with
/// `default` this tells "set to nothing" apart from "not mentioned".
fn given<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Gives a client key a new secret. Everything else about the key stays:
/// its name, role, scope, limits and what was counted under them, grants
/// and usage history.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateClient {
    /// How many seconds the secret being replaced goes on working, at most
    /// [`MAX_KEEP_OLD_SECS`]. Left out or zero: it stops at once. Only one
    /// earlier secret is ever kept, so one still working from a rotation
    /// before this one stops now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_old_for: Option<u64>,
}

/// The longest a replaced secret may go on working: 30 days.
pub const MAX_KEEP_OLD_SECS: u64 = 30 * 24 * 60 * 60;

/// Returned once, when a client key is created or rotated. The key cannot
/// be read again.
#[derive(Clone, Serialize, Deserialize)]
pub struct CreatedClient {
    pub client: ClientView,
    pub key: String,
}

impl fmt::Debug for CreatedClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedClient")
            .field("client", &self.client)
            .field("key", &"[redacted]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Status, audit, client configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub api_version: u32,
    pub uptime_secs: u64,
    pub listen: String,
    /// True when inference requests need no client key (loopback only, and
    /// only while no client key exists).
    pub open_access: bool,
    pub providers: usize,
    pub providers_enabled: usize,
    pub clients: usize,
    #[serde(default)]
    pub mcp_servers: usize,
    #[serde(default)]
    pub mcp_servers_enabled: usize,
    /// Where the key that encrypts provider keys comes from.
    pub master_key_source: String,
    /// False when the registry lives in memory and is lost on exit.
    pub persistent: bool,
    /// The last event sequence number issued.
    pub event_seq: u64,
    /// Whether sensitive changes wait for a passkey.
    #[serde(default)]
    pub approvals: Approvals,
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

/// How the gateway treats sensitive changes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Approvals {
    /// True once a passkey is enrolled: sensitive changes then wait until a
    /// person approves them with one. False means they are applied at once.
    pub enforced: bool,
    pub passkeys: usize,
    /// The address the passkeys belong to, where changes are approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Changes waiting to be approved.
    pub pending: usize,
}

/// A change that waits for a person to approve it with a passkey.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingChange {
    pub id: String,
    /// What kind of change, as the audit log names it: `provider.remove`.
    pub action: String,
    /// The provider, client or passkey it changes.
    pub target: String,
    /// The change in one line, for a person.
    pub summary: String,
    /// What is worth checking before approving it.
    #[serde(default)]
    pub details: Vec<Detail>,
    pub requested_by: String,
    pub requested_at: i64,
    pub expires_at: i64,
    pub state: PendingState,
    /// The page where it is approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approve_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    /// The passkey that approved it, or who withdrew it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// Why it failed, when it was approved but could not be applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detail {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingState {
    Pending,
    Approved,
    Denied,
    Expired,
    /// Approved, but no longer possible when it came to be applied.
    Failed,
}

impl PendingState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PendingState::Pending => "pending",
            PendingState::Approved => "approved",
            PendingState::Denied => "denied",
            PendingState::Expired => "expired",
            PendingState::Failed => "failed",
        }
    }
}

impl fmt::Display for PendingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PendingState {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Ok(match text {
            "pending" => PendingState::Pending,
            "approved" => PendingState::Approved,
            "denied" => PendingState::Denied,
            "expired" => PendingState::Expired,
            "failed" => PendingState::Failed,
            other => return Err(format!("unknown state {other:?}")),
        })
    }
}

/// The answer to a change that was not made, because it waits for approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Awaiting {
    pub pending: PendingChange,
}

/// A passkey that may approve changes. The credential itself is never shown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyView {
    /// The start of the credential's id, enough to tell passkeys apart.
    pub id: String,
    pub name: String,
    pub added_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<i64>,
}

/// A request for a link to one of the gateway's pages.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskPage {
    /// The address the gateway is opened at in a browser, when it is not
    /// the one the gateway would choose: where its passkeys belong, else
    /// the address clients are told to use, else this machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// A link to a page that works once, for a short time. Whoever opens it
/// may do what the page is for, so it is not written to logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PageLink {
    pub url: String,
    pub expires_at: i64,
}

impl fmt::Debug for PageLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageLink")
            .field("url", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A request to enrol a passkey.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddPasskey {
    /// What to call it: "MacBook", "phone".
    pub name: String,
    /// The address the gateway is reached at in a browser. Needed for the
    /// first passkey when no public address is set; every passkey belongs
    /// to this address from then on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Where a passkey is enrolled: a page that works once, for a short time.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Enrolment {
    pub url: String,
    pub expires_at: i64,
}

impl fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Enrolment")
            .field("url", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Gateway-wide settings that can be changed while it runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    /// The address clients use to reach the gateway, for example the name
    /// Tailscale Serve gives it. Generated client settings use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// True when `public_url` comes from the config file and cannot be
    /// changed through the API.
    #[serde(default)]
    pub public_url_from_config: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub detail: serde_json::Value,
}

/// Settings for pointing one harness at one provider through the gateway.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientConfig {
    pub provider: String,
    /// The gateway address the snippets use.
    pub gateway_url: String,
    pub snippets: Vec<Snippet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snippet {
    /// `claude-code`, `codex`, `openai` or `curl`.
    pub harness: String,
    pub title: String,
    /// `sh` or `toml`.
    pub language: String,
    pub content: String,
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Strictly increasing while the daemon runs; restarts from 1 with it.
    pub seq: u64,
    pub ts_ms: u64,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
// Nearly every event is a finished request, so boxing the large variant
// would cost an allocation per event and save nothing.
#[allow(clippy::large_enum_variant)]
pub enum EventKind {
    ProviderChanged {
        name: String,
        change: Change,
    },
    ClientChanged {
        name: String,
        change: Change,
    },
    RequestFinished(RequestSummary),
    /// A provider's balance was read again, or its estimate was re-anchored.
    BalanceChanged {
        provider: String,
    },
    /// A change began or stopped waiting for approval, or a passkey was
    /// added or removed.
    ApprovalsChanged,
    /// The subscriber missed events it can no longer be sent. It should
    /// re-read whatever state it displays.
    Reset,
    /// A proxied MCP server was registered, changed or removed. Sent only
    /// to subscribers that asked for it; the others are sent `Reset`.
    McpServerChanged {
        name: String,
        change: Change,
    },
    /// A kind of event this build does not know. Never sent by a gateway of
    /// the same version; a newer one may send it, and it can be ignored.
    #[serde(other)]
    Unknown,
}

impl EventKind {
    pub fn name(&self) -> &'static str {
        match self {
            EventKind::ProviderChanged { .. } => "provider_changed",
            EventKind::ClientChanged { .. } => "client_changed",
            EventKind::RequestFinished(_) => "request_finished",
            EventKind::BalanceChanged { .. } => "balance_changed",
            EventKind::ApprovalsChanged => "approvals_changed",
            EventKind::Reset => "reset",
            EventKind::McpServerChanged { .. } => "mcp_server_changed",
            EventKind::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Created,
    Updated,
    Removed,
    Enabled,
    Disabled,
    KeySet,
    KeyCleared,
}

/// One proxied request, reported when its response stream ends. Carries no
/// headers, query string or body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestSummary {
    pub provider: String,
    pub surface: String,
    pub client: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub bytes: u64,
    pub ms: u64,
    /// False when the client left or the upstream failed mid-stream.
    pub completed: bool,
    /// What the provider said the request used. `None` when the answer
    /// carried no usage the gateway could read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// For a call to a proxied MCP server: the JSON-RPC method, such as
    /// `tools/call`, when the call said one the gateway could read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_method: Option<String>,
    /// The tool a `tools/call` was for. Never its arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_name: Option<String>,
    /// The address the request came from: the other end of the connection,
    /// or, when that is a proxy the gateway was told to believe, the address
    /// the proxy says it forwards for. `None` for a request logged before
    /// this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
}

// ---------------------------------------------------------------------------
// Usage and balances
// ---------------------------------------------------------------------------

/// What one request used. Token counts are as the provider reported them,
/// brought to one meaning across formats: the four counts never overlap, so
/// they can be priced separately. What is not counted in tokens (text to be
/// spoken, audio to be transcribed, images) has a count of its own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    /// The model the provider says answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Input tokens that were neither read from nor written to a cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    /// Output tokens, including any spent on reasoning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    /// The part of `output_tokens` spent on reasoning, where reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    /// Characters of text the request gave to be spoken, counted from the
    /// request because the answer is only audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub characters: Option<u64>,
    /// Milliseconds of audio transcribed: the provider's figure where its
    /// answer gives one, and otherwise the length the uploaded recording
    /// itself declares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_ms: Option<u64>,
    /// Images the request asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<u64>,
    /// What the provider itself says the request cost, in its own currency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<Decimal>,
}

impl Usage {
    /// True when at least one token count was reported.
    pub fn has_tokens(&self) -> bool {
        self.input_tokens.is_some()
            || self.output_tokens.is_some()
            || self.cache_read_tokens.is_some()
            || self.cache_write_tokens.is_some()
    }

    /// True when anything at all was counted.
    pub fn has_counts(&self) -> bool {
        self.has_tokens()
            || self.characters.is_some()
            || self.audio_ms.is_some()
            || self.images.is_some()
    }
}

/// One request from the gateway's log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestRecord {
    pub id: i64,
    /// Unix seconds at which the response ended.
    pub ts: i64,
    #[serde(flatten)]
    pub summary: RequestSummary,
}

/// What a usage report is broken down by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UsageBy {
    Provider,
    Model,
    Client,
    /// Calendar days in UTC.
    Day,
}

impl UsageBy {
    pub fn as_str(self) -> &'static str {
        match self {
            UsageBy::Provider => "provider",
            UsageBy::Model => "model",
            UsageBy::Client => "client",
            UsageBy::Day => "day",
        }
    }
}

impl FromStr for UsageBy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "provider" => Ok(UsageBy::Provider),
            "model" => Ok(UsageBy::Model),
            "client" => Ok(UsageBy::Client),
            "day" => Ok(UsageBy::Day),
            other => Err(format!(
                "unknown breakdown {other:?}; expected provider, model, client or day"
            )),
        }
    }
}

/// An amount of money in one currency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Money {
    pub amount: Decimal,
    /// A currency code such as `USD`, or a unit such as `credits`.
    pub currency: String,
}

/// Counts for one group of requests.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// The provider's name for the model; empty when no answer named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// `YYYY-MM-DD`, in UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day: Option<String>,
    pub requests: u64,
    /// Requests the provider refused (HTTP 400 and above) or that ended early.
    pub failed: u64,
    /// Requests for which something was counted: tokens, characters, audio
    /// or images.
    pub metered: u64,
    /// Successful inference requests for which nothing could be counted, so
    /// nothing is known about what they cost.
    pub unread: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    /// Characters of text given to be spoken.
    #[serde(default)]
    pub characters: u64,
    /// Milliseconds of audio transcribed.
    #[serde(default)]
    pub audio_ms: u64,
    /// Images asked for.
    #[serde(default)]
    pub images: u64,
    /// Response bytes passed back to clients.
    pub bytes: u64,
    /// The cost of the metered requests, per currency: what the provider
    /// reported where it reports cost, and otherwise what was counted times
    /// the provider's configured prices. An estimate, not a bill.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cost: Vec<Money>,
    /// Metered requests left out of `cost` because no price is configured.
    pub unpriced: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageReport {
    /// The period covered, in Unix seconds: from `since` up to `until`.
    pub since: i64,
    pub until: i64,
    pub by: Vec<UsageBy>,
    pub rows: Vec<UsageRow>,
    pub total: UsageRow,
}

/// Where a balance figure comes from. Shown next to every figure, so an
/// estimate is never mistaken for what the provider says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BalanceSource {
    /// Read from the provider's own balance endpoint.
    ProviderApi,
    /// A balance the user entered, minus the cost of what the gateway has
    /// metered since.
    Estimated,
    /// The provider has no balance to run out.
    NotApplicable,
    /// The provider reports no balance and no starting balance was entered.
    Unknown,
}

impl BalanceSource {
    pub fn as_str(self) -> &'static str {
        match self {
            BalanceSource::ProviderApi => "provider_api",
            BalanceSource::Estimated => "estimated",
            BalanceSource::NotApplicable => "not_applicable",
            BalanceSource::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BalanceView {
    pub provider: String,
    pub source: BalanceSource,
    /// The balance, one entry per currency. Empty when it is not known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amounts: Vec<Money>,
    /// How the provider breaks the balance down, where it does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<BalancePart>,
    /// Unix seconds at which `amounts` was read or worked out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<i64>,
    /// True when the figure is old, or the latest attempt to read it failed.
    pub stale: bool,
    /// Why the latest attempt to read the balance failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// What the provider says about whether the account can be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
    /// Present when `source` is `estimated`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimate: Option<EstimateView>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BalancePart {
    /// For example `granted`, `topped up`, `voucher` or `cash`.
    pub label: String,
    #[serde(flatten)]
    pub money: Money,
}

/// How an estimated balance was worked out.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EstimateView {
    pub anchor: Anchor,
    /// The cost of the metered requests since the anchor.
    pub spent: Decimal,
    /// Requests through the gateway since the anchor.
    pub requests: u64,
    /// Requests since the anchor that the estimate could not cost: their
    /// answer carried no usage, or no price is configured for the model.
    pub uncosted: u64,
    /// Set when the prices cannot be applied, e.g. they are in a different
    /// currency from the anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// A balance the user read off the provider's own site, and when.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Anchor {
    pub amount: Decimal,
    pub currency: String,
    /// Unix seconds at which the balance was `amount`.
    pub at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetAnchor {
    pub amount: Decimal,
    pub currency: String,
    /// Defaults to now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<i64>,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// The body of every error the gateway itself produces.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorDetail {
    #[serde(rename = "type")]
    pub kind: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_price_costs_only_what_it_has_a_figure_for() {
        let d = |text: &str| text.parse::<Decimal>().unwrap();
        let tokens = Price {
            input: Some(d("1")),
            output: Some(d("2")),
            ..Price::default()
        };
        let chat = Usage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(500_000),
            cache_read_tokens: Some(2_000_000),
            ..Usage::default()
        };
        // Cached input is charged as input unless it has its own price.
        assert_eq!(tokens.cost_of(&chat), Some(d("4")));
        let speech = Usage {
            characters: Some(2_000_000),
            ..Usage::default()
        };
        // A price for tokens says nothing of what speech costs.
        assert_eq!(tokens.cost_of(&speech), None);
        assert_eq!(Price::default().cost_of(&chat), None);
        let other = Price {
            characters: Some(d("15")),
            audio_minute: Some(d("0.006")),
            image: Some(d("0.04")),
            ..Price::default()
        };
        assert_eq!(other.cost_of(&speech), Some(d("30")));
        assert_eq!(other.cost_of(&chat), None);
        let mixed = Usage {
            input_tokens: Some(1_000_000),
            audio_ms: Some(90_000),
            images: Some(3),
            ..Usage::default()
        };
        // What has no figure is free once something else is priced.
        assert_eq!(other.cost_of(&mixed), Some(d("0.129")));
        assert_eq!(tokens.cost_of(&mixed), Some(d("1")));
        // Nothing used costs nothing, at any price.
        assert_eq!(tokens.cost_of(&Usage::default()), Some(Decimal::ZERO));
        assert_eq!(
            Price::default().cost_of(&Usage::default()),
            Some(Decimal::ZERO)
        );
        assert_eq!(other.figures().count(), 3);
    }

    #[test]
    fn roles_are_ordered_and_round_trip() {
        assert!(Role::Admin > Role::Operate && Role::Operate > Role::Read);
        assert!(Role::Read > Role::Inference);
        for role in [Role::Inference, Role::Read, Role::Operate, Role::Admin] {
            assert_eq!(role.as_str().parse::<Role>().unwrap(), role);
            assert_eq!(serde_json::to_string(&role).unwrap(), format!("\"{role}\""));
        }
        assert!("root".parse::<Role>().is_err());
    }

    #[test]
    fn events_are_tagged_by_type() {
        let event = Event {
            seq: 7,
            ts_ms: 1,
            kind: EventKind::ProviderChanged {
                name: "x".into(),
                change: Change::KeySet,
            },
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "provider_changed");
        assert_eq!(json["change"], "key_set");
        assert_eq!(json["seq"], 7);
        assert_eq!(serde_json::from_value::<Event>(json).unwrap(), event);

        let reset = Event {
            seq: 8,
            ts_ms: 2,
            kind: EventKind::Reset,
        };
        let json = serde_json::to_string(&reset).unwrap();
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), reset);
    }

    #[test]
    fn secrets_do_not_appear_in_debug_output() {
        let set = SetKey {
            key: "sk-very-secret".into(),
        };
        assert!(!format!("{set:?}").contains("very-secret"));
    }

    #[test]
    fn auth_spec_accepts_names_and_custom_headers() {
        let named: AuthSpec = serde_json::from_str("\"x-api-key\"").unwrap();
        assert_eq!(named, AuthSpec::Named(NamedAuth::XApiKey));
        let custom: AuthSpec = serde_json::from_str(r#"{"header":"xi-api-key"}"#).unwrap();
        assert_eq!(
            custom,
            AuthSpec::Custom {
                header: "xi-api-key".into(),
                scheme: None
            }
        );
    }

    #[test]
    fn an_event_of_a_kind_added_later_is_read_as_unknown() {
        let later = r#"{"seq":9,"ts_ms":3,"type":"something_new","name":"x","extra":[1,2]}"#;
        let event: Event = serde_json::from_str(later).unwrap();
        assert_eq!(event.seq, 9);
        assert_eq!(event.kind, EventKind::Unknown);

        let known = Event {
            seq: 10,
            ts_ms: 4,
            kind: EventKind::McpServerChanged {
                name: "notes".into(),
                change: Change::Created,
            },
        };
        let json = serde_json::to_value(&known).unwrap();
        assert_eq!(json["type"], "mcp_server_changed");
        assert_eq!(serde_json::from_value::<Event>(json).unwrap(), known);
    }

    #[test]
    fn answers_from_an_older_gateway_still_parse() {
        // Before MCP servers existed, a client key had no grants and the
        // status no counts of them.
        let client: ClientView = serde_json::from_str(
            r#"{"name":"laptop","role":"inference","source":"stored","prefix":"hb_1","created_at":1}"#,
        )
        .unwrap();
        assert!(client.mcp.is_empty());
        // And a key with no grants is written as it always was.
        assert!(serde_json::to_value(&client).unwrap().get("mcp").is_none());
        // Before scopes existed, every key reached every provider, and
        // none was switched off or had an expiry.
        assert_eq!(client.allow, [ALL_PROVIDERS]);
        assert!(!client.disabled && client.expires_at.is_none());
        let written = serde_json::to_value(&client).unwrap();
        assert!(client.limits.is_empty());
        for field in [
            "allow",
            "disabled",
            "expires_at",
            "note",
            "last_used_at",
            "limits",
        ] {
            assert!(written.get(field).is_none(), "{field}");
        }

        let spec: McpServerSpec =
            serde_json::from_str(r#"{"url":"https://example.com/mcp"}"#).unwrap();
        assert_eq!(spec, McpServerSpec::new("https://example.com/mcp"));
        assert!(
            serde_json::from_str::<McpServerSpec>(r#"{"url":"https://e.com","api_key":"x"}"#)
                .is_err()
        );
    }

    #[test]
    fn a_limit_reads_as_it_is_written() {
        // What a limit covers defaults to everything, and an amount may be
        // a number or a string.
        let budget: LimitSpec = serde_json::from_str(
            r#"{"metric":"cost","amount":"50","currency":"USD","period":"month"}"#,
        )
        .unwrap();
        assert_eq!(budget.rule, ALL_PROVIDERS);
        assert_eq!(budget.amount, Decimal::from_int(50));
        let rate: LimitSpec = serde_json::from_str(
            r#"{"rule":"openai/gpt-5*","metric":"requests","amount":60,"period":"minute"}"#,
        )
        .unwrap();
        assert_eq!(rate.currency, None);
        assert_eq!(
            serde_json::to_string(&rate).unwrap(),
            r#"{"rule":"openai/gpt-5*","metric":"requests","amount":"60","period":"minute"}"#
        );
        assert!(
            serde_json::from_str::<LimitSpec>(
                r#"{"metric":"tokens","amount":1,"period":"day","per":"day"}"#
            )
            .is_err()
        );
        for (text, metric) in [
            ("requests", LimitMetric::Requests),
            ("tokens", LimitMetric::Tokens),
            ("cost", LimitMetric::Cost),
        ] {
            assert_eq!(text.parse::<LimitMetric>().unwrap(), metric);
            assert_eq!(metric.to_string(), text);
        }
        for (text, period) in [
            ("minute", LimitPeriod::Minute),
            ("hour", LimitPeriod::Hour),
            ("day", LimitPeriod::Day),
            ("month", LimitPeriod::Month),
        ] {
            assert_eq!(text.parse::<LimitPeriod>().unwrap(), period);
            assert_eq!(period.to_string(), text);
        }
        assert!("week".parse::<LimitPeriod>().is_err());
    }

    #[test]
    fn a_client_key_change_tells_cleared_from_not_mentioned() {
        let untouched: UpdateClient = serde_json::from_str(r#"{"mcp":["notes"]}"#).unwrap();
        assert_eq!(untouched.mcp.as_deref(), Some(&["notes".to_owned()][..]));
        assert_eq!(untouched.expires_at, None);
        assert_eq!(untouched.note, None);

        let cleared: UpdateClient =
            serde_json::from_str(r#"{"expires_at":null,"note":null}"#).unwrap();
        assert_eq!(cleared.expires_at, Some(None));
        assert_eq!(cleared.note, Some(None));
        assert_eq!(
            serde_json::to_string(&cleared).unwrap(),
            r#"{"expires_at":null,"note":null}"#
        );

        let set: UpdateClient =
            serde_json::from_str(r#"{"expires_at":17,"disabled":true}"#).unwrap();
        assert_eq!(set.expires_at, Some(Some(17)));
        assert_eq!(set.disabled, Some(true));
        // What an older client sends is still a whole request, and what is
        // sent to an older gateway names nothing it does not know.
        let grants = UpdateClient {
            mcp: Some(vec!["notes".into()]),
            ..UpdateClient::default()
        };
        assert_eq!(
            serde_json::to_string(&grants).unwrap(),
            r#"{"mcp":["notes"]}"#
        );
        let plain = CreateClient {
            name: "laptop".into(),
            ..CreateClient::default()
        };
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"name":"laptop","role":"inference"}"#
        );
        assert!(serde_json::from_str::<UpdateClient>(r#"{"role":"admin"}"#).is_err());
    }
}
