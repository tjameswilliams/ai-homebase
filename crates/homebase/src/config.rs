//! Static configuration: who may call the gateway, and which providers it fronts.
//!
//! A provider is described by data only. It has one or more API *surfaces*
//! (OpenAI-compatible, Anthropic-compatible, or raw passthrough), a base URL for
//! each, an optional credential and a few timeouts. Nothing here is specific to
//! any one product.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use homebase_api::{
    ALL_MCP_SERVERS, ALL_PROVIDERS, AuthSpec, BalanceSpec, McpServerSpec, NamedAuth, PricingSpec,
    ProviderSpec, Role, SurfaceSpec,
};
use http::HeaderName;
use http::uri::{Authority, Scheme, Uri};
use serde::Deserialize;

use crate::balance::{self, BalanceProbe};
use crate::remote::Net;
use crate::scope::Scope;
use crate::secret::Secret;

/// Path prefixes the gateway keeps for itself; a provider may not use them.
pub const RESERVED_NAMES: &[&str] = &["api", "healthz", "mcp", "ui", "v1"];

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_REQUEST_LOG_DAYS: u32 = 90;

// ---------------------------------------------------------------------------
// Resolved configuration (what the gateway runs on)
// ---------------------------------------------------------------------------

/// What the config file says. Everything in it is optional: a gateway can run
/// from its database alone.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// Where the database and (by default) the admin socket live.
    pub state_dir: Option<PathBuf>,
    /// Path of the unix socket that serves the admin API.
    pub admin_socket: Option<PathBuf>,
    /// The address clients use to reach the gateway, for generated snippets.
    pub public_url: Option<String>,
    /// How many days of finished requests the log keeps. 0 keeps them all.
    pub request_log_days: u32,
    /// How the daemon writes its log, when neither its command line nor its
    /// environment says.
    pub log_format: Option<LogFormat>,
    /// Reverse proxies whose `X-Forwarded-For` is believed, beside this
    /// machine itself.
    pub trusted_proxies: Vec<Net>,
    /// Client keys declared in the config file.
    pub clients: Vec<ClientKey>,
    /// Providers declared in the config file. They are read-only at runtime.
    pub providers: BTreeMap<String, ConfigProvider>,
    /// MCP servers declared in the config file, read-only in the same way.
    pub mcp_servers: BTreeMap<String, ConfigMcpServer>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            state_dir: None,
            admin_socket: None,
            public_url: None,
            request_log_days: DEFAULT_REQUEST_LOG_DAYS,
            log_format: None,
            trusted_proxies: Vec::new(),
            clients: Vec::new(),
            providers: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientKey {
    pub name: String,
    pub key: Secret,
    pub role: Role,
    /// The MCP servers this key may reach, sorted.
    pub mcp: Vec<String>,
    /// The providers and models this key may send inference to.
    pub allow: Scope,
    /// The limits on what this key may use.
    pub limits: Vec<std::sync::Arc<crate::limits::Limit>>,
}

/// A provider as declared: its description and, separately, its credential.
#[derive(Debug, Clone)]
pub struct ConfigProvider {
    pub spec: ProviderSpec,
    pub api_key: Option<Secret>,
}

impl ConfigProvider {
    pub fn resolve(&self) -> Result<Provider> {
        resolve_provider(&self.spec, self.api_key.clone())
    }
}

/// An MCP server as declared: its description and, separately, its key.
#[derive(Debug, Clone)]
pub struct ConfigMcpServer {
    pub spec: McpServerSpec,
    pub api_key: Option<Secret>,
}

impl ConfigMcpServer {
    pub fn resolve(&self) -> Result<McpServer> {
        resolve_mcp_server(&self.spec, self.api_key.clone())
    }
}

/// An MCP server ready to be proxied to.
#[derive(Debug, Clone)]
pub struct McpServer {
    /// The credential injected upstream. `None` for servers that need none.
    pub api_key: Option<Secret>,
    /// The server's one endpoint, exactly as it was registered.
    pub url: Uri,
    /// `scheme://host:port` of `url`, in the form keys are bound to.
    pub origin: String,
    pub auth: Auth,
    pub timeouts: Timeouts,
}

/// A provider ready to be proxied to.
#[derive(Debug, Clone)]
pub struct Provider {
    /// The credential injected upstream. `None` for providers that need none.
    pub api_key: Option<Secret>,
    pub openai: Option<OpenAiSurface>,
    pub anthropic: Option<Surface>,
    pub raw: Option<Surface>,
    pub timeouts: Timeouts,
    /// How to read the account's balance, when the provider reports one.
    pub balance: Option<BalanceProbe>,
    /// Prices for costing metered tokens.
    pub pricing: Option<PricingSpec>,
    /// Set for a provider whose requests are signed with AWS credentials
    /// in place of a key.
    pub sign: Option<crate::sigv4::AwsSign>,
}

/// One API surface of a provider.
#[derive(Debug, Clone)]
pub struct Surface {
    pub base: BaseUrl,
    pub auth: Auth,
    /// Extra path prefixes (relative to the surface, without a leading `/v1/`)
    /// that an administrator has allowed beyond the surface's own API.
    pub extra_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OpenAiSurface {
    pub surface: Surface,
    /// Providers often serve the Responses format under a different base path
    /// from Chat Completions. When set, `responses` requests go here.
    pub responses_base: Option<BaseUrl>,
}

/// The three clocks of a proxied request. There is deliberately no
/// whole-request timeout: a healthy stream may run for an hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// TCP and TLS connection establishment.
    pub connect: Duration,
    /// From sending the request to receiving response headers. Local providers
    /// that load a model on demand may need many minutes.
    pub first_byte: Duration,
    /// Longest silence allowed between response frames. `None` disables it.
    pub idle: Option<Duration>,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: DEFAULT_CONNECT_TIMEOUT,
            first_byte: DEFAULT_FIRST_BYTE_TIMEOUT,
            idle: Some(DEFAULT_IDLE_TIMEOUT),
        }
    }
}

/// Which headers carry the provider credential upstream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Auth(pub Vec<AuthHeader>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthHeader {
    pub name: HeaderName,
    /// `Some("Bearer")` yields `Bearer <key>`; `None` sends the bare key.
    pub scheme: Option<String>,
}

impl Auth {
    pub fn none() -> Self {
        Self(Vec::new())
    }
    pub fn bearer() -> Self {
        Self(vec![AuthHeader {
            name: http::header::AUTHORIZATION,
            scheme: Some("Bearer".into()),
        }])
    }
    pub fn x_api_key() -> Self {
        Self(vec![AuthHeader {
            name: HeaderName::from_static("x-api-key"),
            scheme: None,
        }])
    }
    pub fn both() -> Self {
        let mut v = Self::bearer().0;
        v.extend(Self::x_api_key().0);
        Self(v)
    }
}

/// A provider base URL: scheme, authority and an optional path prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl {
    scheme: Scheme,
    authority: Authority,
    /// Path prefix without a trailing slash; empty when the base is the root.
    path: String,
}

impl BaseUrl {
    pub fn parse(s: &str) -> Result<Self> {
        let uri: Uri = s
            .trim()
            .parse()
            .with_context(|| format!("invalid base URL {s:?}"))?;
        let scheme = uri
            .scheme()
            .cloned()
            .ok_or_else(|| anyhow!("base URL {s:?} has no scheme"))?;
        if scheme != Scheme::HTTP && scheme != Scheme::HTTPS {
            bail!("base URL {s:?} must use http or https");
        }
        let authority = uri
            .authority()
            .cloned()
            .ok_or_else(|| anyhow!("base URL {s:?} has no host"))?;
        if authority.as_str().contains('@') {
            bail!("base URL {s:?} must not contain credentials");
        }
        if uri.query().is_some() {
            bail!("base URL {s:?} must not contain a query string");
        }
        let path = uri.path().trim_end_matches('/').to_owned();
        Ok(Self {
            scheme,
            authority,
            path,
        })
    }

    /// `base + "/" + tail [+ "?" + query]`.
    pub fn join(&self, tail: &str, query: Option<&str>) -> Result<Uri, http::Error> {
        let mut pq = String::with_capacity(self.path.len() + tail.len() + 2);
        pq.push_str(&self.path);
        pq.push('/');
        pq.push_str(tail);
        if let Some(q) = query {
            pq.push('?');
            pq.push_str(q);
        }
        Uri::builder()
            .scheme(self.scheme.clone())
            .authority(self.authority.clone())
            .path_and_query(pq)
            .build()
    }

    pub fn is_https(&self) -> bool {
        self.scheme == Scheme::HTTPS
    }

    pub fn host(&self) -> &str {
        self.authority.host()
    }

    /// `scheme://host:port`, with the scheme's default port made explicit.
    pub fn origin(&self) -> String {
        origin_of(&self.scheme, &self.authority)
    }
}

fn origin_of(scheme: &Scheme, authority: &Authority) -> String {
    let default_port = if *scheme == Scheme::HTTPS { 443 } else { 80 };
    format!(
        "{}://{}:{}",
        scheme,
        authority.host().to_ascii_lowercase(),
        authority.port_u16().unwrap_or(default_port)
    )
}

/// The origin a request URI will be sent to, in the same form as
/// [`BaseUrl::origin`].
pub fn uri_origin(uri: &Uri) -> Option<String> {
    Some(origin_of(uri.scheme()?, uri.authority()?))
}

// ---------------------------------------------------------------------------
// File format
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    #[serde(default = "default_listen")]
    listen: SocketAddr,
    state_dir: Option<PathBuf>,
    admin_socket: Option<PathBuf>,
    public_url: Option<String>,
    /// Days of finished requests to keep. Default 90; 0 keeps them all.
    request_log_days: Option<u32>,
    /// `text` or `json`.
    log_format: Option<LogFormat>,
    /// Addresses and networks of reverse proxies in front of the gateway.
    #[serde(default)]
    trusted_proxies: Vec<String>,
    #[serde(default)]
    clients: Vec<FileClient>,
    #[serde(default)]
    providers: BTreeMap<String, FileProvider>,
    #[serde(default)]
    mcp_servers: BTreeMap<String, FileMcpServer>,
}

/// How the daemon writes its log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// A line of words for a person to read.
    #[default]
    Text,
    /// One JSON object on each line, for a log collector.
    Json,
}

impl std::str::FromStr for LogFormat {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err(format!("{text:?} is not a log format; use text or json")),
        }
    }
}

fn trusted_proxies(listed: &[String]) -> Result<Vec<Net>> {
    listed
        .iter()
        .map(|text| {
            text.parse::<Net>()
                .map_err(|why| anyhow!("trusted_proxies: {why}"))
        })
        .collect()
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8787))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileClient {
    name: String,
    key_env: Option<String>,
    key_file: Option<PathBuf>,
    role: Option<Role>,
    /// MCP servers this key may reach; `"*"` for all of them.
    #[serde(default)]
    mcp: Vec<String>,
    /// The providers and models this key may send inference to. Left out:
    /// all of them.
    allow: Option<Vec<String>>,
    /// Limits on what this key may use.
    #[serde(default)]
    limits: Vec<homebase_api::LimitSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileMcpServer {
    url: String,
    api_key_env: Option<String>,
    api_key_file: Option<PathBuf>,
    auth: Option<AuthSpec>,
    connect_timeout_secs: Option<f64>,
    first_byte_timeout_secs: Option<f64>,
    /// 0 disables the idle timeout.
    idle_timeout_secs: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileProvider {
    api_key_env: Option<String>,
    api_key_file: Option<PathBuf>,
    openai: Option<SurfaceSpec>,
    anthropic: Option<SurfaceSpec>,
    raw: Option<SurfaceSpec>,
    connect_timeout_secs: Option<f64>,
    first_byte_timeout_secs: Option<f64>,
    /// 0 disables the idle timeout.
    idle_timeout_secs: Option<f64>,
    balance: Option<BalanceSpec>,
    pricing: Option<PricingSpec>,
    sign: Option<homebase_api::SignKind>,
    aws_region: Option<String>,
    aws_service: Option<String>,
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

impl Config {
    /// Read and resolve a TOML config file. Secrets are pulled from the
    /// environment or from files named in the config; the config file itself
    /// never contains a key.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let base_dir = path.parent().unwrap_or(Path::new("."));
        Self::from_toml(&text, base_dir, &|name| std::env::var(name).ok())
            .with_context(|| format!("in config file {}", path.display()))
    }

    /// Read only the daemon's addresses and paths, without resolving any
    /// secret. Enough for a command that just needs to find the daemon.
    pub fn load_settings(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let file: FileConfig = toml::from_str(&text)
            .with_context(|| format!("parsing config file {}", path.display()))?;
        let base_dir = path.parent().unwrap_or(Path::new("."));
        Ok(Config {
            listen: file.listen,
            state_dir: file.state_dir.map(|p| absolute(base_dir, p)),
            admin_socket: file.admin_socket.map(|p| absolute(base_dir, p)),
            public_url: file.public_url,
            request_log_days: file.request_log_days.unwrap_or(DEFAULT_REQUEST_LOG_DAYS),
            log_format: file.log_format,
            trusted_proxies: trusted_proxies(&file.trusted_proxies)?,
            ..Config::default()
        })
    }

    /// Resolve a TOML document. `env` looks up environment variables, and
    /// relative `*_file` paths are resolved against `base_dir`.
    pub fn from_toml(
        text: &str,
        base_dir: &Path,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let file: FileConfig = toml::from_str(text).context("parsing TOML")?;
        let resolver = SecretResolver { base_dir, env };

        let mut clients: Vec<ClientKey> = Vec::with_capacity(file.clients.len());
        for c in file.clients {
            validate_name("client", &c.name)?;
            if clients.iter().any(|other| other.name == c.name) {
                bail!("client {:?} is declared twice", c.name);
            }
            let key = resolver
                .resolve(c.key_env.as_deref(), c.key_file.as_deref())
                .with_context(|| format!("client {:?}", c.name))?
                .ok_or_else(|| anyhow!("client {:?} needs key_env or key_file", c.name))?;
            if key.expose().len() < 16 {
                bail!("client {:?}: key is shorter than 16 characters", c.name);
            }
            // In the file, as on the command line, `all` means every server.
            let named: Vec<String> = c
                .mcp
                .iter()
                .map(|server| match server.as_str() {
                    "all" => ALL_MCP_SERVERS.to_owned(),
                    other => other.to_owned(),
                })
                .collect();
            let mcp = normalize_grants(&named).with_context(|| format!("client {:?}", c.name))?;
            let allow = match &c.allow {
                None => Scope::everything(),
                Some(rules) => {
                    // As for MCP servers, `all` means every provider.
                    let rules: Vec<&str> = rules
                        .iter()
                        .map(|rule| match rule.as_str() {
                            "all" => ALL_PROVIDERS,
                            other => other,
                        })
                        .collect();
                    Scope::parse(&rules).with_context(|| format!("client {:?}: allow", c.name))?
                }
            };
            let mut limits: Vec<std::sync::Arc<crate::limits::Limit>> = Vec::new();
            for spec in &c.limits {
                let mut spec = spec.clone();
                if spec.rule == "all" {
                    spec.rule = ALL_PROVIDERS.to_owned();
                }
                let limit = crate::limits::Limit::new(&c.name, &spec)
                    .with_context(|| format!("client {:?}: limits", c.name))?;
                if limits.iter().any(|other| other.id() == limit.id()) {
                    bail!(
                        "client {:?}: two limits are the same but for their amounts",
                        c.name
                    );
                }
                limits.push(std::sync::Arc::new(limit));
            }
            if limits.len() > crate::limits::LIMITS_LIMIT {
                bail!(
                    "client {:?} has more than {} limits",
                    c.name,
                    crate::limits::LIMITS_LIMIT
                );
            }
            clients.push(ClientKey {
                name: c.name,
                key,
                role: c.role.unwrap_or(Role::Inference),
                mcp,
                allow,
                limits,
            });
        }

        let mut providers = BTreeMap::new();
        for (name, p) in file.providers {
            let provider = (|| -> Result<ConfigProvider> {
                validate_provider_name(&name)?;
                let api_key = resolver.resolve(p.api_key_env.as_deref(), p.api_key_file.as_deref())?;
                let spec = ProviderSpec {
                    openai: p.openai,
                    anthropic: p.anthropic,
                    raw: p.raw,
                    connect_timeout_secs: p.connect_timeout_secs,
                    first_byte_timeout_secs: p.first_byte_timeout_secs,
                    idle_timeout_secs: p.idle_timeout_secs,
                    balance: p.balance,
                    pricing: p.pricing,
                    sign: p.sign,
                    aws_region: p.aws_region,
                    aws_service: p.aws_service,
                };
                // In a config file the key is declared right beside the
                // surface, so an auth setting without one is a mistake.
                if api_key.is_none() {
                    for (kind, surface) in spec.surfaces() {
                        if !matches!(surface.auth, None | Some(AuthSpec::Named(NamedAuth::None))) {
                            bail!(
                                "{kind} surface: auth is set but the provider has no api_key_env or api_key_file"
                            );
                        }
                    }
                }
                let provider = ConfigProvider { spec, api_key };
                provider.resolve()?;
                Ok(provider)
            })()
            .with_context(|| format!("provider {name:?}"))?;
            providers.insert(name, provider);
        }

        let mut mcp_servers = BTreeMap::new();
        for (name, m) in file.mcp_servers {
            let server = (|| -> Result<ConfigMcpServer> {
                validate_mcp_server_name(&name)?;
                let api_key =
                    resolver.resolve(m.api_key_env.as_deref(), m.api_key_file.as_deref())?;
                // As for providers: the key is declared beside the address,
                // so an auth setting without one is a mistake.
                if api_key.is_none()
                    && !matches!(m.auth, None | Some(AuthSpec::Named(NamedAuth::None)))
                {
                    bail!("auth is set but the server has no api_key_env or api_key_file");
                }
                let server = ConfigMcpServer {
                    spec: McpServerSpec {
                        url: m.url,
                        auth: m.auth,
                        connect_timeout_secs: m.connect_timeout_secs,
                        first_byte_timeout_secs: m.first_byte_timeout_secs,
                        idle_timeout_secs: m.idle_timeout_secs,
                    },
                    api_key,
                };
                server.resolve()?;
                Ok(server)
            })()
            .with_context(|| format!("MCP server {name:?}"))?;
            mcp_servers.insert(name, server);
        }

        if let Some(url) = &file.public_url {
            BaseUrl::parse(url).context("public_url")?;
        }

        Ok(Config {
            listen: file.listen,
            state_dir: file.state_dir.map(|p| absolute(base_dir, p)),
            admin_socket: file.admin_socket.map(|p| absolute(base_dir, p)),
            public_url: file.public_url.map(|u| u.trim_end_matches('/').to_owned()),
            request_log_days: file.request_log_days.unwrap_or(DEFAULT_REQUEST_LOG_DAYS),
            log_format: file.log_format,
            trusted_proxies: trusted_proxies(&file.trusted_proxies)?,
            clients,
            providers,
            mcp_servers,
        })
    }
}

fn absolute(base_dir: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        base_dir.join(path)
    }
}

/// Names of providers and clients: short, lowercase and safe in a URL path.
pub fn validate_name(what: &str, name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && name.as_bytes()[0].is_ascii_alphanumeric();
    if !ok {
        bail!(
            "{what} name {name:?} must be lowercase letters, digits, '-' or '_', starting with a letter or digit"
        );
    }
    Ok(())
}

pub fn validate_provider_name(name: &str) -> Result<()> {
    validate_name("provider", name)?;
    if RESERVED_NAMES.contains(&name) {
        bail!("provider name {name:?} is reserved by the gateway");
    }
    Ok(())
}

/// MCP server names share the rules for provider names, but not the names
/// themselves: the two are reached under different paths.
pub fn validate_mcp_server_name(name: &str) -> Result<()> {
    validate_name("MCP server", name)?;
    // `homebase client grant <client> all` means every server.
    if name == "all" {
        bail!("MCP server name {name:?} is reserved by the gateway");
    }
    Ok(())
}

/// Check a list of MCP servers a client key may reach, each whole or for
/// some of its tools, and put it in order and in its shortest form. The
/// servers need not exist: a grant can be written before its server.
pub fn normalize_grants(servers: &[String]) -> Result<Vec<String>> {
    Ok(Scope::parse_grants(servers)?.rules())
}

/// Turn the description of an MCP server and an optional credential into
/// something the proxy can use, checking every field on the way.
pub fn resolve_mcp_server(spec: &McpServerSpec, api_key: Option<Secret>) -> Result<McpServer> {
    // The same rules as a provider's base URL: http or https, a host, and
    // neither credentials nor a query string.
    let base = BaseUrl::parse(&spec.url).context("url")?;
    let url: Uri = spec
        .url
        .trim()
        .parse()
        .with_context(|| format!("invalid url {:?}", spec.url))?;
    Ok(McpServer {
        api_key,
        url,
        origin: base.origin(),
        auth: resolve_auth(spec.auth.as_ref(), Auth::bearer()).context("auth")?,
        timeouts: resolve_timeouts(
            spec.connect_timeout_secs,
            spec.first_byte_timeout_secs,
            spec.idle_timeout_secs,
        )?,
    })
}

fn resolve_timeouts(
    connect: Option<f64>,
    first_byte: Option<f64>,
    idle: Option<f64>,
) -> Result<Timeouts> {
    let defaults = Timeouts::default();
    let timeouts = Timeouts {
        connect: secs(connect, "connect_timeout_secs")?.unwrap_or(defaults.connect),
        first_byte: secs(first_byte, "first_byte_timeout_secs")?.unwrap_or(defaults.first_byte),
        idle: match secs(idle, "idle_timeout_secs")? {
            None => defaults.idle,
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d),
        },
    };
    if timeouts.connect.is_zero() || timeouts.first_byte.is_zero() {
        bail!("connect_timeout_secs and first_byte_timeout_secs must be greater than zero");
    }
    Ok(timeouts)
}

/// Turn a description and an optional credential into something the proxy can
/// use, checking every field on the way.
pub fn resolve_provider(spec: &ProviderSpec, api_key: Option<Secret>) -> Result<Provider> {
    let openai = match &spec.openai {
        Some(s) => {
            let responses_base = s
                .responses_base_url
                .as_deref()
                .map(BaseUrl::parse)
                .transpose()
                .context("openai.responses_base_url")?;
            let surface = resolve_surface(s, Auth::bearer()).context("openai surface")?;
            Some(OpenAiSurface {
                surface,
                responses_base,
            })
        }
        None => None,
    };
    let plain = |s: &Option<SurfaceSpec>, default: Auth, what: &'static str| {
        s.as_ref()
            .map(|s| {
                if s.responses_base_url.is_some() {
                    bail!("responses_base_url only applies to the openai surface");
                }
                resolve_surface(s, default)
            })
            .transpose()
            .context(what)
    };
    let anthropic = plain(&spec.anthropic, Auth::x_api_key(), "anthropic surface")?;
    let raw = plain(&spec.raw, Auth::bearer(), "raw surface")?;

    if openai.is_none() && anthropic.is_none() && raw.is_none() {
        bail!("a provider needs at least one surface: openai, anthropic or raw");
    }

    let timeouts = resolve_timeouts(
        spec.connect_timeout_secs,
        spec.first_byte_timeout_secs,
        spec.idle_timeout_secs,
    )?;

    let balance = spec
        .balance
        .as_ref()
        .map(balance::resolve)
        .transpose()
        .context("balance")?;
    if let Some(pricing) = &spec.pricing {
        balance::check_pricing(pricing).context("pricing")?;
    }

    // Everywhere a request of this provider's can go.
    let mut bases: Vec<&BaseUrl> = Vec::new();
    if let Some(openai) = &openai {
        bases.push(&openai.surface.base);
        bases.extend(&openai.responses_base);
    }
    bases.extend(anthropic.iter().chain(&raw).map(|surface| &surface.base));
    let sign = crate::sigv4::resolve(spec, &bases, api_key.is_some())?;

    Ok(Provider {
        sign,
        api_key,
        openai,
        anthropic,
        raw,
        timeouts,
        balance,
        pricing: spec.pricing.clone(),
    })
}

fn secs(value: Option<f64>, field: &str) -> Result<Option<Duration>> {
    match value {
        None => Ok(None),
        Some(v) if v.is_finite() && (0.0..=86_400.0).contains(&v) => {
            Ok(Some(Duration::from_secs_f64(v)))
        }
        Some(v) => bail!("{field} = {v} is not a valid duration (0 to 86400 seconds)"),
    }
}

/// The credential header is decided here whether or not a key exists yet; the
/// proxy only sends it when one does.
fn resolve_surface(s: &SurfaceSpec, default_auth: Auth) -> Result<Surface> {
    let base = BaseUrl::parse(&s.base_url).context("base_url")?;
    let auth = resolve_auth(s.auth.as_ref(), default_auth)?;
    let mut extra_paths = Vec::with_capacity(s.extra_paths.len());
    for p in &s.extra_paths {
        let p = p.trim_matches('/').to_owned();
        if p.is_empty() || p.split('/').any(|seg| seg == "." || seg == "..") {
            bail!("extra_paths entry {p:?} is not a valid path prefix");
        }
        extra_paths.push(p);
    }
    Ok(Surface {
        base,
        auth,
        extra_paths,
    })
}

/// Which headers an `auth` setting means, or `default` when it is not set.
pub(crate) fn resolve_auth(spec: Option<&AuthSpec>, default: Auth) -> Result<Auth> {
    Ok(match spec {
        None => default,
        Some(AuthSpec::Named(NamedAuth::None)) => Auth::none(),
        Some(AuthSpec::Named(NamedAuth::Bearer)) => Auth::bearer(),
        Some(AuthSpec::Named(NamedAuth::XApiKey)) => Auth::x_api_key(),
        Some(AuthSpec::Named(NamedAuth::Both)) => Auth::both(),
        Some(AuthSpec::Custom { header, scheme }) => {
            let name = HeaderName::try_from(header.to_ascii_lowercase())
                .with_context(|| format!("auth header name {header:?}"))?;
            if let Some(scheme) = scheme
                && !scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                bail!("auth scheme {scheme:?} must be letters, digits or '-'");
            }
            Auth(vec![AuthHeader {
                name,
                scheme: scheme.clone(),
            }])
        }
    })
}

struct SecretResolver<'a> {
    base_dir: &'a Path,
    env: &'a dyn Fn(&str) -> Option<String>,
}

impl SecretResolver<'_> {
    fn resolve(&self, env_name: Option<&str>, file: Option<&Path>) -> Result<Option<Secret>> {
        let value = match (env_name, file) {
            (Some(_), Some(_)) => bail!("set either the _env or the _file option, not both"),
            (None, None) => return Ok(None),
            (Some(name), None) => {
                (self.env)(name).ok_or_else(|| anyhow!("environment variable {name} is not set"))?
            }
            (None, Some(path)) => {
                let path = absolute(self.base_dir, path.to_owned());
                std::fs::read_to_string(&path)
                    .with_context(|| format!("reading secret file {}", path.display()))?
            }
        };
        check_secret(&value).map(Some)
    }
}

/// Trim a secret and refuse values that cannot be sent in a header.
pub fn check_secret(value: &str) -> Result<Secret> {
    let value = value.trim();
    if value.is_empty() {
        bail!("secret is empty");
    }
    if value.len() > 8192 {
        bail!("secret is longer than 8192 characters");
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        bail!("secret contains a space, a line break or a non-ASCII character");
    }
    Ok(Secret::new(value))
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

    const EXAMPLE: &str = r#"
        listen = "127.0.0.1:8787"

        [[clients]]
        name = "laptop"
        key_env = "CLIENT"

        [providers.deepseek]
        api_key_env = "DEEPSEEK"
        [providers.deepseek.openai]
        base_url = "https://api.deepseek.com"
        [providers.deepseek.anthropic]
        base_url = "https://api.deepseek.com/anthropic/"
        auth = "both"

        [providers.zai]
        api_key_env = "ZAI"
        first_byte_timeout_secs = 30
        idle_timeout_secs = 0
        [providers.zai.openai]
        base_url = "https://api.z.ai/api/paas/v4"
        responses_base_url = "https://api.z.ai/api/v1"

        [providers.local]
        first_byte_timeout_secs = 1200
        [providers.local.openai]
        base_url = "http://127.0.0.1:8100/v1"

        [providers.voice]
        api_key_env = "VOICE"
        [providers.voice.raw]
        base_url = "https://api.example.com"
        auth = { header = "xi-api-key" }
    "#;

    fn load(text: &str) -> Result<Config> {
        let e = env(&[
            ("CLIENT", "client-key-0123456789"),
            ("DEEPSEEK", "ds-key"),
            ("ZAI", "zai-key"),
            ("VOICE", "voice-key"),
        ]);
        Config::from_toml(text, Path::new("."), &e)
    }

    #[test]
    fn parses_the_example() {
        let c = load(EXAMPLE).unwrap();
        assert_eq!(c.clients.len(), 1);
        assert_eq!(c.providers.len(), 4);

        let resolved = |name: &str| c.providers[name].resolve().unwrap();
        let ds = &resolved("deepseek");
        assert_eq!(ds.openai.as_ref().unwrap().surface.auth, Auth::bearer());
        assert_eq!(ds.anthropic.as_ref().unwrap().auth, Auth::both());
        // Trailing slash on a base URL is dropped.
        assert_eq!(
            ds.anthropic
                .as_ref()
                .unwrap()
                .base
                .join("v1/messages", Some("beta=true"))
                .unwrap(),
            "https://api.deepseek.com/anthropic/v1/messages?beta=true"
        );

        let zai = &resolved("zai");
        assert_eq!(zai.timeouts.first_byte, Duration::from_secs(30));
        assert_eq!(zai.timeouts.idle, None);
        assert!(zai.openai.as_ref().unwrap().responses_base.is_some());

        // A provider without a key has nothing to send upstream.
        let local = &resolved("local");
        assert!(local.api_key.is_none());
        assert_eq!(local.timeouts.first_byte, Duration::from_secs(1200));

        let voice = &resolved("voice");
        assert_eq!(voice.raw.as_ref().unwrap().auth.0[0].name, "xi-api-key");
        assert_eq!(voice.raw.as_ref().unwrap().auth.0[0].scheme, None);
    }

    #[test]
    fn debug_output_never_contains_a_key() {
        let c = load(EXAMPLE).unwrap();
        let dump = format!("{c:?}");
        for secret in ["client-key-0123456789", "ds-key", "zai-key", "voice-key"] {
            assert!(!dump.contains(secret), "{secret} leaked into Debug output");
        }
    }

    #[test]
    fn origins_make_the_default_port_explicit() {
        let origin = |s: &str| BaseUrl::parse(s).unwrap().origin();
        assert_eq!(
            origin("https://API.example.com/v1"),
            "https://api.example.com:443"
        );
        assert_eq!(origin("http://127.0.0.1:8100/v1"), "http://127.0.0.1:8100");
        assert_eq!(origin("http://mega"), "http://mega:80");
        let uri: Uri = "https://api.example.com/v1/models?x=1".parse().unwrap();
        assert_eq!(uri_origin(&uri).unwrap(), "https://api.example.com:443");
    }

    #[test]
    fn client_roles_default_to_inference() {
        let c = load(
            r#"
            [[clients]]
            name = "a"
            key_env = "CLIENT"
            [[clients]]
            name = "b"
            key_env = "CLIENT"
            role = "admin"
            "#,
        )
        .unwrap();
        assert_eq!(c.clients[0].role, Role::Inference);
        assert_eq!(c.clients[1].role, Role::Admin);
    }

    #[test]
    fn rejects_bad_input() {
        let cases = [
            // unknown field
            "[providers.x.openai]\nbase_url = \"http://a\"\nbogus = 1",
            // reserved name
            "[providers.api.openai]\nbase_url = \"http://a\"",
            // bad name
            "[providers.\"Bad Name\".openai]\nbase_url = \"http://a\"",
            // no surface
            "[providers.x]\napi_key_env = \"ZAI\"",
            // missing env var
            "[providers.x]\napi_key_env = \"NOPE\"\n[providers.x.openai]\nbase_url = \"http://a\"",
            // auth without a key
            "[providers.x.openai]\nbase_url = \"http://a\"\nauth = \"bearer\"",
            // not http(s)
            "[providers.x.openai]\nbase_url = \"ftp://a\"",
            // credentials in URL
            "[providers.x.openai]\nbase_url = \"https://user:pw@a\"",
            // query in URL
            "[providers.x.openai]\nbase_url = \"https://a/v1?key=1\"",
            // short client key
            "[[clients]]\nname = \"c\"\nkey_env = \"ZAI\"",
            // unknown role
            "[[clients]]\nname = \"c\"\nkey_env = \"CLIENT\"\nrole = \"root\"",
            // a timeout that is not a sane duration
            "[providers.x]\nidle_timeout_secs = 1e300\n[providers.x.openai]\nbase_url = \"http://a\"",
        ];
        for case in cases {
            assert!(load(case).is_err(), "should have been rejected:\n{case}");
        }
    }

    #[test]
    fn the_example_file_in_the_repository_loads() {
        let text = include_str!("../../../homebase.example.toml");
        let config = Config::from_toml(text, Path::new("."), &|name| {
            Some(format!("value-of-{name}-0123456789"))
        })
        .unwrap();
        assert_eq!(config.request_log_days, 90);

        let deepseek = config.providers["deepseek"].resolve().unwrap();
        let balance = deepseek.balance.as_ref().unwrap();
        assert_eq!(balance.kind, homebase_api::BalanceKind::Deepseek);
        assert_eq!(
            balance.uri.as_ref().unwrap().to_string(),
            "https://api.deepseek.com/user/balance"
        );
        assert_eq!(balance.auth, Auth::bearer());
        let pricing = deepseek.pricing.as_ref().unwrap();
        assert_eq!(pricing.currency, "USD");
        let price = pricing.price_of("any-model").unwrap();
        assert_eq!(price.input.unwrap().to_string(), "1");
        assert_eq!(price.cache_read.unwrap().to_string(), "0.1");
        assert_eq!(price.cache_write, None);

        let local = config.providers["local"].resolve().unwrap();
        let none = local.balance.as_ref().unwrap();
        assert_eq!(none.kind, homebase_api::BalanceKind::None);
        assert!(none.uri.is_none());
        assert!(
            config.providers["openai"]
                .resolve()
                .unwrap()
                .balance
                .is_none()
        );
    }

    #[test]
    fn a_provider_in_the_file_may_sign_in_place_of_a_key() {
        let bedrock = |more: &str| {
            load(&format!(
                r#"
                [providers.bedrock]
                sign = "aws-sigv4"
                {more}
                [providers.bedrock.openai]
                base_url = "https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1"
                [providers.bedrock.anthropic]
                base_url = "https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic"
                "#
            ))
        };
        let set = bedrock("").unwrap();
        let provider = set.providers["bedrock"].resolve().unwrap();
        assert!(provider.api_key.is_none());
        assert_eq!(
            provider.sign,
            Some(crate::sigv4::AwsSign {
                region: "eu-west-1".into(),
                service: "bedrock".into()
            })
        );
        assert_eq!(
            set.providers["bedrock"].spec.sign.unwrap().as_str(),
            "aws-sigv4"
        );

        // Not together with a key, nor in a way that does not exist.
        let both = bedrock(r#"api_key_env = "DEEPSEEK""#).unwrap_err();
        assert!(format!("{both:#}").contains("sends no key"), "{both:#}");
        let unknown = load(
            r#"
            [providers.x]
            sign = "hmac"
            [providers.x.openai]
            base_url = "https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1"
            "#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn the_log_format_and_the_proxies_to_believe_are_read_and_checked() {
        let plain = load("").unwrap();
        assert_eq!(plain.log_format, None);
        assert!(plain.trusted_proxies.is_empty());

        let set = load(
            r#"
            log_format = "json"
            trusted_proxies = ["10.0.0.0/16", "fd7a:115c:a1e0::/48", "192.168.1.4"]
            "#,
        )
        .unwrap();
        assert_eq!(set.log_format, Some(LogFormat::Json));
        assert_eq!(set.trusted_proxies.len(), 3);
        assert!(set.trusted_proxies[0].contains("10.0.200.1".parse().unwrap()));
        assert!(!set.trusted_proxies[2].contains("192.168.1.5".parse().unwrap()));
        assert_eq!(
            load(r#"log_format = "text""#).unwrap().log_format,
            Some(LogFormat::Text)
        );

        assert!(load(r#"log_format = "xml""#).is_err());
        let wrong = load(r#"trusted_proxies = ["10.0.0.0/40"]"#).unwrap_err();
        assert!(
            format!("{wrong:#}").contains("trusted_proxies")
                && format!("{wrong:#}").contains("0 to 32"),
            "{wrong:#}"
        );
        assert_eq!("JSON".parse::<LogFormat>(), Ok(LogFormat::Json));
        assert!("yaml".parse::<LogFormat>().is_err());
    }

    #[test]
    fn balance_and_price_settings_are_checked() {
        let with = |extra: &str| {
            load(&format!(
                r#"
                request_log_days = 7
                [providers.p]
                api_key_env = "VOICE"
                [providers.p.openai]
                base_url = "https://api.example.com/v1"
                {extra}
                "#
            ))
        };
        let good = with(
            r#"
            [providers.p.balance]
            kind = "json"
            url = "https://api.example.com/credit"
            amount = "/data/left"
            currency = "EUR"
            scale = 0.01
            [providers.p.pricing]
            currency = "EUR"
            [providers.p.pricing.models.m]
            input = 0.28
            output = "1.10"
            "#,
        )
        .unwrap();
        assert_eq!(good.request_log_days, 7);
        let p = good.providers["p"].resolve().unwrap();
        // Numbers written without quotes are still exact.
        let price = p.pricing.as_ref().unwrap().price_of("m").unwrap();
        assert_eq!(price.input.unwrap().to_string(), "0.28");
        assert_eq!(price.output.unwrap().to_string(), "1.1");

        for (bad, why) in [
            ("[providers.p.balance]\nkind = \"deepseek\"", "url"),
            (
                "[providers.p.balance]\nkind = \"json\"\nurl = \"https://api.example.com/c\"",
                "amount",
            ),
            (
                "[providers.p.balance]\nkind = \"json\"\nurl = \"https://api.example.com/c\"\namount = \"data\"\ncurrency = \"USD\"",
                "pointer",
            ),
            ("[providers.p.balance]\nkind = \"psychic\"", "psychic"),
            (
                "[providers.p.balance]\nkind = \"none\"\nurl = \"https://api.example.com/c\"",
                "none",
            ),
            ("[providers.p.pricing]\ncurrency = \"dollars!\"", "currency"),
            (
                "[providers.p.pricing]\ncurrency = \"USD\"\n[providers.p.pricing.models.m]\ninput = -1",
                "negative",
            ),
        ] {
            let err = match with(bad).and_then(|c| c.providers["p"].resolve().map(|_| ())) {
                Ok(()) => panic!("accepted: {bad}"),
                Err(e) => format!("{e:#}"),
            };
            assert!(err.contains(why), "{bad}\n-> {err}");
        }
    }

    #[test]
    fn mcp_servers_and_grants_are_read_from_the_file() {
        let text = r#"
            [[clients]]
            name = "laptop"
            key_env = "CLIENT"
            mcp = ["wiki", "notes", "wiki"]

            [[clients]]
            name = "phone"
            key_env = "CLIENT"
            mcp = ["all"]

            [[clients]]
            name = "agent"
            key_env = "CLIENT"
            mcp = ["notes/search*", "wiki/*", "notes/read_note", "notes/search*"]

            [mcp_servers.notes]
            url = "https://notes.example/mcp"
            api_key_env = "NOTES"
            auth = { header = "x-notes-key" }
            idle_timeout_secs = 0

            [mcp_servers.wiki]
            url = "http://127.0.0.1:9000/mcp"
            auth = "none"
        "#;
        let vars = [("CLIENT", "client-key-0123456789"), ("NOTES", "notes-key")];
        let config = Config::from_toml(text, Path::new("."), &env(&vars)).unwrap();
        assert_eq!(config.clients[0].mcp, ["notes", "wiki"]);
        assert_eq!(config.clients[1].mcp, [ALL_MCP_SERVERS]);
        // Some tools of a server, kept in order and in their shortest form.
        assert_eq!(
            config.clients[2].mcp,
            ["notes/read_note", "notes/search*", "wiki"]
        );

        let notes = config.mcp_servers["notes"].resolve().unwrap();
        assert_eq!(notes.url.to_string(), "https://notes.example/mcp");
        assert_eq!(notes.origin, "https://notes.example:443");
        assert_eq!(notes.api_key.unwrap().expose(), "notes-key");
        assert_eq!(notes.timeouts.idle, None);
        let wiki = config.mcp_servers["wiki"].resolve().unwrap();
        assert!(wiki.api_key.is_none() && wiki.auth.0.is_empty());

        for (bad, why) in [
            ("[mcp_servers.all]\nurl = \"https://a/mcp\"", "reserved"),
            ("[mcp_servers.notes]\nurl = \"ftp://a/mcp\"", "url"),
            ("[mcp_servers.notes]\nurl = \"https://u:p@a/mcp\"", "url"),
            (
                "[mcp_servers.notes]\nurl = \"https://a/mcp\"\napi_key = \"x\"",
                "unknown field",
            ),
            (
                "[mcp_servers.notes]\nurl = \"https://a/mcp\"\napi_key_env = \"MISSING\"",
                "MISSING",
            ),
            (
                "[[clients]]\nname = \"a\"\nkey_env = \"CLIENT\"\nmcp = [\"Bad Name\"]",
                "client",
            ),
            (
                "[[clients]]\nname = \"a\"\nkey_env = \"CLIENT\"\nmcp = [\"notes/\"]",
                "no tool after it",
            ),
            (
                "[[clients]]\nname = \"a\"\nkey_env = \"CLIENT\"\nmcp = [\"*/search\"]",
                "names no MCP server",
            ),
        ] {
            let err = match Config::from_toml(bad, Path::new("."), &env(&vars)) {
                Ok(_) => panic!("accepted: {bad}"),
                Err(e) => format!("{e:#}"),
            };
            assert!(err.contains(why), "{bad}\n-> {err}");
        }
    }
}
