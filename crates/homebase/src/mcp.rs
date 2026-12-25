//! The MCP server: the registry, balances and usage as tools for agents.
//!
//! It is served at `/mcp` beside the admin API and behind the same check of
//! who is calling, so a client key's role decides which tools exist for it.
//! The tools call the same operations as the admin API and add no powers of
//! their own, with two deliberate omissions: no tool takes, returns or
//! describes a provider key, and none creates or removes client keys.
//! Secrets are entered by a person, at a terminal.

use std::sync::{Arc, LazyLock};

use futures_util::future::join_all;
use homebase_api::{
    CreateProvider, Decimal, Price, PricingSpec, ProviderSpec, ProviderView, Role, SetAnchor,
    UpdateProvider, UsageBy,
};
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    Implementation, JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities,
    ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin::Caller;
use crate::gateway::{Gateway, OpError};

/// The path the server is mounted at, on the TCP listener and the admin socket.
pub const PATH: &str = "/mcp";

/// How long a client may reuse the tool list. It only changes with the
/// version of the gateway or the role of the key.
const TOOLS_TTL_MS: u64 = 300_000;

const INSTRUCTIONS: &str = "\
homebase is a gateway that holds the user's inference providers (LLM, speech, image and others) \
and their API keys. These tools read and manage its registry.

Balances: every balance has a `source`. `provider_api` is the provider's own figure. `estimated` \
is a figure the user entered, less the cost the gateway metered since; say so when you report it. \
`unknown` means there is no figure, not that the balance is zero.

Costs are estimates from what the gateway counted (tokens, characters of speech, audio \
transcribed, images) and prices the user configured; requests whose model has no price for what \
they used are left out and counted in `unpriced`.

Provider API keys cannot be read, set or changed through these tools. When a provider needs a \
key, ask the user to run `homebase provider set-key <name>` in their own terminal.";

/// A failure the calling model should read and can act on.
struct ToolError(String);

impl From<OpError> for ToolError {
    fn from(e: OpError) -> Self {
        if let OpError::Internal(cause) = &e {
            tracing::error!(error = format!("{cause:#}"), "MCP tool failed");
        }
        match e {
            // The model is told plainly that nothing changed, and what the
            // person has to do; it has no way to approve.
            OpError::ApprovalNeeded(pending) => ToolError(format!(
                "Not done. This change ({}) waits for the user to approve it with a passkey{}. Tell the user; it cannot be approved from here, and asking again only adds another request. It expires in a day if nobody approves it.",
                pending.summary,
                pending
                    .approve_url
                    .as_ref()
                    .map(|url| format!(", on this page: {url}"))
                    .unwrap_or_default()
            )),
            e => ToolError(e.to_string()),
        }
    }
}

type ToolResult = Result<Value, ToolError>;

fn refuse(message: impl Into<String>) -> ToolError {
    ToolError(message.into())
}

struct Entry {
    role: Role,
    tool: Tool,
}

fn schema(properties: Value, required: &[&str]) -> Arc<JsonObject> {
    let Value::Object(object) = json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    }) else {
        unreachable!("an object literal")
    };
    Arc::new(object)
}

/// What a tool does to the world, for clients that decide from it whether
/// to ask the user first.
#[derive(Clone, Copy)]
enum Effect {
    /// Reads the gateway's own records.
    Look,
    /// Reads, and to do so contacts a provider.
    Reach,
    /// Changes something; repeating the call changes nothing more.
    Change,
    /// Removes something that cannot be brought back by another call.
    Destroy,
}

fn entry(
    role: Role,
    effect: Effect,
    name: &'static str,
    title: &str,
    description: &'static str,
    input: Arc<JsonObject>,
) -> Entry {
    let hints = ToolAnnotations::new();
    let hints = match effect {
        Effect::Look => hints.read_only(true).open_world(false),
        Effect::Reach => hints.read_only(true).open_world(true),
        Effect::Change => hints
            .read_only(false)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
        Effect::Destroy => hints
            .read_only(false)
            .destructive(true)
            .idempotent(true)
            .open_world(false),
    };
    Entry {
        role,
        tool: Tool::new(name, description, input)
            .with_title(title)
            .with_annotations(hints),
    }
}

fn provider_name() -> Value {
    json!({"type": "string", "description": "The provider's name in the gateway, as list_providers gives it."})
}

fn spec_schema() -> Value {
    let surface = |what: &str| {
        json!({
            "type": "object",
            "description": what,
            "properties": {
                "base_url": {"type": "string", "description": "For example https://api.example.com/v1"},
                "responses_base_url": {"type": "string", "description": "OpenAI format only: where the Responses API lives, when it is not under base_url."},
                "auth": {"description": "Which header carries the provider key: \"bearer\", \"x-api-key\", \"both\", \"none\", or {\"header\": \"X-Key\", \"scheme\": \"Token\"}. Defaults by format."},
                "extra_paths": {"type": "array", "items": {"type": "string"}, "description": "Extra path prefixes to forward beyond the format's own API."}
            },
            "required": ["base_url"]
        })
    };
    json!({
        "type": "object",
        "description": "The provider's whole description. At least one of openai, anthropic and raw.",
        "properties": {
            "openai": surface("An OpenAI-compatible API (chat completions, responses, embeddings, audio, images)."),
            "anthropic": surface("An Anthropic-compatible Messages API."),
            "raw": surface("Any other HTTP API: every path under base_url is forwarded."),
            "connect_timeout_secs": {"type": "number"},
            "first_byte_timeout_secs": {"type": "number", "description": "Default 300. Raise it for a local server that loads models on demand."},
            "idle_timeout_secs": {"type": "number"},
            "balance": {
                "type": "object",
                "description": "Where the provider reports its prepaid balance. The address must be one the provider's key is already sent to.",
                "properties": {
                    "kind": {"enum": ["deepseek", "moonshot", "openrouter", "json", "none"], "description": "\"none\" marks a provider with nothing to run out of, such as a local server."},
                    "url": {"type": "string"},
                    "currency": {"type": "string"},
                    "amount": {"type": "string", "description": "json only: JSON pointer to the amount, e.g. /data/balance"},
                    "minus": {"type": "string", "description": "json only: JSON pointer to a figure to subtract"},
                    "currency_at": {"type": "string", "description": "json only: JSON pointer to the currency code"},
                    "scale": {"type": ["number", "string"], "description": "json only: multiply the figure by this, e.g. 0.01 for cents"}
                },
                "required": ["kind"]
            },
            "pricing": {
                "type": "object",
                "description": "Prices by model. Prefer the set_price tool.",
                "properties": {
                    "currency": {"type": "string"},
                    "models": {"type": "object"}
                },
                "required": ["currency"]
            }
        }
    })
}

static TOOLS: LazyLock<Vec<Entry>> = LazyLock::new(|| {
    use Effect::*;
    use Role::*;
    vec![
        entry(
            Read,
            Look,
            "get_status",
            "Gateway status",
            "The gateway's version, uptime, address, how many providers and client keys it has, and the role this connection has.",
            schema(json!({}), &[]),
        ),
        entry(
            Read,
            Look,
            "list_providers",
            "List providers",
            "Every registered provider: whether it is enabled, which API formats it serves and at what address, and whether a key is stored (`key_usable` is false when a stored key is not sent because the provider's address changed). A provider without a key may not need one. Start here.",
            schema(json!({}), &[]),
        ),
        entry(
            Read,
            Look,
            "get_provider",
            "Provider details",
            "One provider in full: its description (addresses, timeouts, balance source, prices), key state and balance. The key itself is never included.",
            schema(json!({"name": provider_name()}), &["name"]),
        ),
        entry(
            Read,
            Reach,
            "list_models",
            "List models",
            "The models a provider offers, as the provider lists them. Without `provider`, the models of every enabled provider. Lists are remembered for five minutes unless `refresh` is true.",
            schema(
                json!({
                    "provider": provider_name(),
                    "refresh": {"type": "boolean", "description": "Ask the provider again instead of using the remembered list."}
                }),
                &[],
            ),
        ),
        entry(
            Read,
            Look,
            "get_balances",
            "Prepaid balances",
            "The prepaid balance of every provider, or of one. Each has a `source`: provider_api (the provider's own figure, with when it was read and whether it is stale), estimated (a figure the user entered, less metered cost since), not_applicable (nothing to run out of) or unknown. Never present an estimate as the provider's figure, or unknown as zero.",
            schema(json!({"provider": provider_name()}), &[]),
        ),
        entry(
            Read,
            Look,
            "get_usage",
            "Usage and cost",
            "Requests, what they used (tokens, characters of speech, milliseconds of audio transcribed, images) and estimated cost that went through the gateway in a period, grouped as asked. Costs cover only models with a configured price; `unpriced` counts the rest.",
            schema(
                json!({
                    "hours": {"type": "number", "description": "How far back to look. Default 24.", "exclusiveMinimum": 0, "maximum": 8784},
                    "provider": provider_name(),
                    "by": {
                        "type": "array",
                        "items": {"enum": ["provider", "model", "client", "day"]},
                        "description": "What to group by. Default [\"provider\", \"model\"]."
                    }
                }),
                &[],
            ),
        ),
        entry(
            Read,
            Look,
            "list_requests",
            "Recent requests",
            "The most recent requests through the gateway, newest first: time, provider, client key name, path, status, size, duration and token counts. Prompts and answers are never recorded.",
            schema(
                json!({
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Default 20."},
                    "provider": provider_name()
                }),
                &[],
            ),
        ),
        entry(
            Read,
            Look,
            "get_client_settings",
            "Settings for a harness",
            "Ready-to-paste settings that point Claude Code, Codex or an OpenAI-compatible client at a provider through the gateway. The gateway client key is shown as a placeholder for the user to fill in.",
            schema(json!({"provider": provider_name()}), &["provider"]),
        ),
        entry(
            Read,
            Look,
            "list_templates",
            "Provider templates",
            "The built-in provider descriptions that register_provider can start from, with where a user creates a key for each.",
            schema(json!({}), &[]),
        ),
        entry(
            Read,
            Look,
            "get_audit_log",
            "Audit log",
            "Who changed what in the gateway, newest first.",
            schema(
                json!({"limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Default 20."}}),
                &[],
            ),
        ),
        entry(
            Operate,
            Reach,
            "test_provider",
            "Test a provider",
            "Check that a provider answers with its stored key, by asking it for its model list. Reports the HTTP status and how long it took.",
            schema(json!({"name": provider_name()}), &["name"]),
        ),
        entry(
            Operate,
            Reach,
            "refresh_balance",
            "Read a balance now",
            "Read a provider's balance from the provider now instead of waiting for the next scheduled read. Only for providers whose balance source is the provider.",
            schema(json!({"name": provider_name()}), &["name"]),
        ),
        entry(
            Operate,
            Change,
            "set_provider_enabled",
            "Enable or disable a provider",
            "Turn a provider on or off. A disabled provider keeps its description and key but refuses requests. Requests already streaming are not interrupted.",
            schema(
                json!({"name": provider_name(), "enabled": {"type": "boolean"}}),
                &["name", "enabled"],
            ),
        ),
        entry(
            Admin,
            Change,
            "register_provider",
            "Register a provider",
            "Add a provider, from a built-in template (see list_templates) or from a description of your own. The provider has no key afterwards: a person must enter it with `homebase provider set-key <name>` in their own terminal. Never ask the user to paste a key into the conversation.",
            schema(
                json!({
                    "name": {"type": "string", "description": "Lower-case letters, digits and hyphens. It becomes the first part of the request path."},
                    "template": {"type": "string", "description": "A template id, e.g. deepseek. Preferred when one exists."},
                    "spec": spec_schema(),
                    "enabled": {"type": "boolean", "description": "Default true."}
                }),
                &["name"],
            ),
        ),
        entry(
            Admin,
            Change,
            "update_provider",
            "Change a provider's description",
            "Replace a provider's whole description. Read it with get_provider first and send back everything you are not changing, or it is lost. If an address moves to a different host, port or scheme, the stored key is not sent there until a person enters it again.",
            schema(
                json!({"name": provider_name(), "spec": spec_schema()}),
                &["name", "spec"],
            ),
        ),
        entry(
            Admin,
            Change,
            "set_price",
            "Set a model's price",
            "Set or remove the price of a model, used to estimate cost: tokens and characters per million, audio per minute, images each. Use the provider's own model name, or \"*\" for every model without its own price. Figures you leave out keep their value. Changing a price re-prices past usage.",
            schema(
                json!({
                    "provider": provider_name(),
                    "model": {"type": "string"},
                    "input": {"type": ["number", "string"], "description": "Per million input tokens not read from a cache."},
                    "output": {"type": ["number", "string"], "description": "Per million output tokens."},
                    "cache_read": {"type": ["number", "string"], "description": "Per million input tokens read from a cache. Defaults to the input price."},
                    "cache_write": {"type": ["number", "string"], "description": "Per million input tokens written to a cache. Defaults to the input price."},
                    "characters": {"type": ["number", "string"], "description": "Per million characters of text to be spoken (text to speech)."},
                    "audio_minute": {"type": ["number", "string"], "description": "Per minute of audio transcribed (speech to text)."},
                    "image": {"type": ["number", "string"], "description": "Per image asked for."},
                    "currency": {"type": "string", "description": "The currency of all this provider's prices, e.g. USD."},
                    "remove": {"type": "boolean", "description": "Remove this model's price instead of setting it."}
                }),
                &["provider", "model"],
            ),
        ),
        entry(
            Admin,
            Change,
            "set_starting_balance",
            "Enter a starting balance",
            "For a provider that does not report its balance: record the balance its website shows, from which the gateway subtracts metered cost to give an estimate. Set `clear` to remove it. Only use a figure the user gave you.",
            schema(
                json!({
                    "provider": provider_name(),
                    "amount": {"type": ["number", "string"]},
                    "currency": {"type": "string", "description": "e.g. USD"},
                    "at": {"type": "integer", "description": "Unix seconds the figure was true at. Default now."},
                    "clear": {"type": "boolean", "description": "Remove the starting balance instead."}
                }),
                &["provider"],
            ),
        ),
        entry(
            Admin,
            Destroy,
            "remove_provider",
            "Remove a provider",
            "Remove a provider and delete its stored key. The key cannot be recovered afterwards. Ask the user before calling this.",
            schema(json!({"name": provider_name()}), &["name"]),
        ),
    ]
});

/// The tools a role may see and call, in a fixed order.
fn tools_for(role: Role) -> Vec<Tool> {
    TOOLS
        .iter()
        .filter(|entry| role >= entry.role)
        .map(|entry| entry.tool.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfProvider {
    provider: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaybeProvider {
    provider: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelsArgs {
    provider: Option<String>,
    #[serde(default)]
    refresh: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsageArgs {
    hours: Option<f64>,
    provider: Option<String>,
    by: Option<Vec<UsageBy>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    limit: Option<u32>,
    provider: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableArgs {
    name: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateArgs {
    name: String,
    spec: ProviderSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PriceArgs {
    provider: String,
    model: String,
    input: Option<Decimal>,
    output: Option<Decimal>,
    cache_read: Option<Decimal>,
    cache_write: Option<Decimal>,
    characters: Option<Decimal>,
    audio_minute: Option<Decimal>,
    image: Option<Decimal>,
    currency: Option<String>,
    #[serde(default)]
    remove: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorArgs {
    provider: String,
    amount: Option<Decimal>,
    currency: Option<String>,
    at: Option<i64>,
    #[serde(default)]
    clear: bool,
}

fn parse<T: serde::de::DeserializeOwned>(args: JsonObject) -> Result<T, ToolError> {
    serde_json::from_value(Value::Object(args))
        .map_err(|e| refuse(format!("the arguments are not valid for this tool: {e}")))
}

fn limit(asked: Option<u32>) -> u32 {
    asked.unwrap_or(20).clamp(1, 200)
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

fn value<T: serde::Serialize>(of: &T) -> ToolResult {
    serde_json::to_value(of).map_err(|e| refuse(format!("could not encode the result: {e}")))
}

/// What a person has to do before the provider's key can be used, if anything.
fn key_step(provider: &ProviderView) -> Option<String> {
    let name = &provider.name;
    match &provider.key {
        None if !provider.has_key => Some(format!(
            "No key is stored. If this provider needs one, a person must enter it: homebase provider set-key {name}"
        )),
        Some(key) if !key.unbound_surfaces.is_empty() => Some(format!(
            "The stored key is not sent to {} because that address is not one the key was entered for. A person must enter the key again: homebase provider set-key {name}",
            key.unbound_surfaces.join(", ")
        )),
        _ => None,
    }
}

/// One provider for a list: enough to choose from, without its full description.
fn summary(provider: &ProviderView) -> Value {
    let mut formats = serde_json::Map::new();
    for (format, surface) in [
        ("openai", &provider.spec.openai),
        ("anthropic", &provider.spec.anthropic),
        ("raw", &provider.spec.raw),
    ] {
        if let Some(surface) = surface {
            formats.insert(format.to_owned(), surface.base_url.clone().into());
        }
    }
    let mut out = json!({
        "name": provider.name,
        "enabled": provider.enabled,
        "template": provider.template,
        "source": provider.source,
        "formats": formats,
        "has_key": provider.has_key,
    });
    // Only said of a provider that has a key: one without may not need any,
    // and "not usable" would read as a fault.
    if let (Some(key), Some(object)) = (&provider.key, out.as_object_mut()) {
        object.insert("key_usable".into(), key.unbound_surfaces.is_empty().into());
    }
    out
}

/// Remove what the admin API shows a person about a key, wherever it sits
/// in a result: its last characters and its fingerprint.
fn without_key_traces(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.remove("hint");
            object.remove("fingerprint");
            object.values_mut().for_each(without_key_traces);
        }
        Value::Array(items) => items.iter_mut().for_each(without_key_traces),
        _ => {}
    }
}

/// One provider in full, with nothing of its key but whether one is stored
/// and where it may be sent.
fn detail(provider: &ProviderView) -> ToolResult {
    let mut out = value(provider)?;
    without_key_traces(&mut out);
    if let (Some(step), Some(object)) = (key_step(provider), out.as_object_mut()) {
        object.insert("next_step".into(), step.into());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct McpServer {
    gateway: Arc<Gateway>,
}

impl McpServer {
    async fn call(&self, caller: &Caller, name: &str, args: JsonObject) -> ToolResult {
        let gw = &self.gateway;
        // Recorded in the audit log, so a change made by an agent can be
        // told from one made at the command line with the same key.
        let actor = format!("{} (mcp)", caller.actor);
        match name {
            "get_status" => {
                let mut out = value(&gw.status())?;
                if let Some(object) = out.as_object_mut() {
                    object.insert("your_role".into(), caller.role.to_string().into());
                    object.insert("public_url".into(), value(&gw.settings()?.public_url)?);
                }
                Ok(out)
            }
            "list_providers" => {
                let providers: Vec<Value> = gw.providers()?.iter().map(summary).collect();
                Ok(json!({"providers": providers}))
            }
            "get_provider" => {
                let Named { name } = parse(args)?;
                let mut out = detail(&gw.provider(&name)?)?;
                if let Some(object) = out.as_object_mut() {
                    object.insert("balance".into(), value(&gw.balance(&name)?)?);
                }
                Ok(out)
            }
            "list_models" => {
                let ModelsArgs { provider, refresh } = parse(args)?;
                if let Some(name) = provider {
                    return value(&gw.models(&name, refresh).await?);
                }
                let enabled: Vec<String> = gw
                    .providers()?
                    .into_iter()
                    .filter(|p| p.enabled)
                    .map(|p| p.name)
                    .collect();
                let listed = join_all(enabled.iter().map(|name| gw.models(name, refresh))).await;
                let providers: Vec<Value> = enabled
                    .iter()
                    .zip(listed)
                    .map(|(name, outcome)| match outcome {
                        Ok(models) => json!({"provider": name, "models": models.models}),
                        Err(e) => json!({"provider": name, "error": e.to_string()}),
                    })
                    .collect();
                Ok(json!({"providers": providers}))
            }
            "get_balances" => {
                let MaybeProvider { provider } = parse(args)?;
                let balances = match provider {
                    Some(name) => vec![gw.balance(&name)?],
                    None => gw.balances()?,
                };
                Ok(json!({"balances": balances}))
            }
            "get_usage" => {
                let UsageArgs {
                    hours,
                    provider,
                    by,
                } = parse(args)?;
                let hours = hours.unwrap_or(24.0);
                if !(hours > 0.0 && hours <= 8784.0) {
                    return Err(refuse("hours must be more than 0 and at most 8784"));
                }
                let until = crate::store::now() + 1;
                let since = until - (hours * 3600.0).ceil() as i64;
                let by = by.unwrap_or_else(|| vec![UsageBy::Provider, UsageBy::Model]);
                value(&gw.usage(since, until, provider.as_deref(), &by)?)
            }
            "list_requests" => {
                let ListArgs {
                    limit: asked,
                    provider,
                } = parse(args)?;
                let requests = gw.requests(limit(asked), provider.as_deref())?;
                Ok(json!({"requests": requests}))
            }
            "get_client_settings" => {
                let OfProvider { provider } = parse(args)?;
                value(&gw.client_config(&provider, None)?)
            }
            "list_templates" => Ok(json!({"templates": gw.templates()})),
            "get_audit_log" => {
                let ListArgs {
                    limit: asked,
                    provider: _,
                } = parse(args)?;
                // The record of a key being entered holds its fingerprint.
                let mut entries = value(&gw.audit_log(limit(asked))?)?;
                without_key_traces(&mut entries);
                Ok(json!({"entries": entries}))
            }
            "test_provider" => {
                let Named { name } = parse(args)?;
                value(&gw.test(&actor, &name).await?)
            }
            "refresh_balance" => {
                let Named { name } = parse(args)?;
                value(&gw.refresh_balance(&actor, &name).await?)
            }
            "set_provider_enabled" => {
                let EnableArgs { name, enabled } = parse(args)?;
                let change = UpdateProvider {
                    spec: None,
                    enabled: Some(enabled),
                };
                Ok(summary(&gw.update_provider(&actor, &name, change)?))
            }
            "register_provider" => {
                let request: CreateProvider = parse(args)?;
                detail(&gw.create_provider(&actor, request)?)
            }
            "update_provider" => {
                let UpdateArgs { name, spec } = parse(args)?;
                let change = UpdateProvider {
                    spec: Some(spec),
                    enabled: None,
                };
                detail(&gw.update_provider(&actor, &name, change)?)
            }
            "set_price" => self.set_price(&actor, parse(args)?),
            "set_starting_balance" => {
                let AnchorArgs {
                    provider,
                    amount,
                    currency,
                    at,
                    clear,
                } = parse(args)?;
                if clear {
                    return value(&gw.clear_anchor(&actor, &provider)?);
                }
                let (Some(amount), Some(currency)) = (amount, currency) else {
                    return Err(refuse("give amount and currency, or clear: true"));
                };
                let anchor = SetAnchor {
                    amount,
                    currency: currency.to_ascii_uppercase(),
                    at,
                };
                value(&gw.set_anchor(&actor, &provider, anchor)?)
            }
            "remove_provider" => {
                let Named { name } = parse(args)?;
                gw.remove_provider(&actor, &name)?;
                Ok(json!({"removed": name}))
            }
            _ => unreachable!("the caller checked that the tool exists"),
        }
    }

    fn set_price(&self, actor: &str, args: PriceArgs) -> ToolResult {
        let PriceArgs {
            provider,
            model,
            input,
            output,
            cache_read,
            cache_write,
            characters,
            audio_minute,
            image,
            currency,
            remove,
        } = args;
        let mut spec = self.gateway.provider(&provider)?.spec;
        let mut pricing = spec.pricing.take().unwrap_or_else(|| PricingSpec {
            currency: "USD".to_owned(),
            ..PricingSpec::default()
        });
        if let Some(currency) = currency {
            pricing.currency = currency.to_ascii_uppercase();
        }
        if remove {
            if pricing.models.remove(&model).is_none() {
                return Err(refuse(format!("{provider} has no price for {model:?}")));
            }
        } else {
            let price = pricing.models.entry(model).or_default();
            *price = Price {
                input: input.or(price.input),
                output: output.or(price.output),
                cache_read: cache_read.or(price.cache_read),
                cache_write: cache_write.or(price.cache_write),
                characters: characters.or(price.characters),
                audio_minute: audio_minute.or(price.audio_minute),
                image: image.or(price.image),
            };
        }
        spec.pricing = (!pricing.models.is_empty()).then_some(pricing);
        let change = UpdateProvider {
            spec: Some(spec),
            enabled: None,
        };
        let updated = self.gateway.update_provider(actor, &provider, change)?;
        Ok(json!({"provider": provider, "pricing": updated.spec.pricing}))
    }
}

/// Who is calling, as the layer in front of this service worked it out.
fn caller(context: &RequestContext<RoleServer>) -> Result<Caller, McpError> {
    context
        .extensions
        .get::<http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<Caller>())
        .cloned()
        .ok_or_else(|| McpError::internal_error("the caller of this request is not known", None))
}

impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("homebase", env!("CARGO_PKG_VERSION"))
                    .with_title("homebase inference gateway"),
            )
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let caller = caller(&context)?;
        Ok(ListToolsResult {
            tools: tools_for(caller.role),
            ttl_ms: Some(TOOLS_TTL_MS),
            // The list depends on the key that asked.
            cache_scope: Some(CacheScope::Private),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let caller = caller(&context)?;
        let Some(entry) = TOOLS.iter().find(|e| e.tool.name == request.name) else {
            return Err(McpError::invalid_params(
                format!("there is no tool named {:?}", request.name),
                None,
            ));
        };
        let outcome = if caller.role < entry.role {
            Err(refuse(format!(
                "this tool needs the {} role; this connection has the {} role",
                entry.role, caller.role
            )))
        } else {
            self.call(
                &caller,
                &request.name,
                request.arguments.unwrap_or_default(),
            )
            .await
        };
        Ok(match outcome {
            Ok(result) => CallToolResult::structured(result),
            Err(ToolError(message)) => CallToolResult::error(vec![ContentBlock::text(message)]),
        }
        .into())
    }
}

/// The service to mount at [`PATH`]. The layer in front of it must have
/// identified the caller.
pub fn service(gateway: Arc<Gateway>) -> StreamableHttpService<McpServer, LocalSessionManager> {
    let server = McpServer { gateway };
    let config = StreamableHttpServerConfig::default()
        // No sessions for clients of any protocol version: a gateway that
        // restarts with the machine has none to lose.
        .with_legacy_session_mode(false)
        // Every tool answers at once, so plain JSON instead of an event stream.
        .with_json_response(true)
        // The SDK's Host and Origin checks protect servers that trust
        // anything arriving on loopback. This one is reached under names the
        // gateway cannot know in advance (a tailnet name, a reverse proxy)
        // and trusts no request over TCP without a client key, which a page
        // in a browser does not have.
        .disable_allowed_hosts()
        .disable_allowed_origins();
    StreamableHttpService::new(move || Ok(server.clone()), Default::default(), config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_role_sees_its_own_tools_and_those_below_it() {
        let names = |role| -> Vec<String> {
            tools_for(role)
                .into_iter()
                .map(|tool| tool.name.into_owned())
                .collect()
        };
        assert!(tools_for(Role::Inference).is_empty());

        let read = names(Role::Read);
        assert!(read.contains(&"get_balances".to_owned()));
        assert!(!read.contains(&"test_provider".to_owned()));
        assert!(!read.contains(&"remove_provider".to_owned()));

        let operate = names(Role::Operate);
        assert!(operate.contains(&"set_provider_enabled".to_owned()));
        assert!(!operate.contains(&"register_provider".to_owned()));
        assert!(operate.starts_with(&read) || read.iter().all(|tool| operate.contains(tool)));

        assert_eq!(names(Role::Admin).len(), TOOLS.len());
    }

    #[test]
    fn tools_are_described_truthfully_and_none_handles_a_secret() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in TOOLS.iter() {
            let tool = &entry.tool;
            assert!(
                seen.insert(tool.name.clone()),
                "{} is listed twice",
                tool.name
            );
            assert!(tool.description.as_ref().is_some_and(|d| d.len() > 20));
            assert_eq!(tool.input_schema["type"], "object");

            // A tool that changes something is never offered below operate,
            // and never claims to be read-only.
            let hints = tool.annotations.as_ref().expect("every tool has hints");
            let read_only = hints.read_only_hint == Some(true);
            if entry.role == Role::Read {
                assert!(read_only, "{} is offered to the read role", tool.name);
            }
            if tool.name.starts_with("get_") || tool.name.starts_with("list_") {
                assert!(read_only, "{} should be read-only", tool.name);
            }

            // No tool takes a key, a token or a password.
            let properties = serde_json::to_string(&tool.input_schema["properties"]).unwrap();
            for secret in ["\"key\"", "api_key", "token\"", "password", "secret"] {
                assert!(
                    !properties.to_lowercase().contains(secret),
                    "{} has a property that looks like a secret: {secret}",
                    tool.name
                );
            }
            assert!(!tool.name.contains("key"), "{} manages keys", tool.name);
        }
    }
}
