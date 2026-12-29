//! The admin API, `/api/v1`. Handlers are thin: they check the caller's role,
//! call the [`Gateway`] service and serialise what it returns.
//!
//! Two kinds of caller exist. A connection on the admin unix socket is trusted
//! as an administrator, because the socket's file permissions decide who can
//! open it. A TCP caller must present a client key with at least the `read`
//! role; the admin API is never open, even when inference is.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, Request, State};
use axum::middleware::Next;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use futures_util::Stream;
use homebase_api::{
    AddPasskey, AskPage, AuditEntry, Awaiting, BalanceView, ClientConfig, ClientView, CreateClient,
    CreateMcpServer, CreateProvider, CreatedClient, Enrolment, Event, EventKind, LimitView,
    McpServerView, McpTestResult, ModelsView, PageLink, PasskeyView, PendingChange, ProviderView,
    RequestRecord, Role, RotateClient, SetAnchor, SetKey, SetLimits, Settings, Status,
    TemplateView, TestResult, UpdateClient, UpdateMcpServer, UpdateProvider, UsageBy, UsageReport,
};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;

use crate::events::Backlog;
use crate::gateway::{Gateway, OpError};
use crate::proxy::{gateway_error, presented_key};

/// Marks a request that arrived on the admin unix socket. Only the socket's
/// listener adds it; nothing a client sends can.
#[derive(Clone, Copy)]
pub struct LocalSocket;

#[derive(Clone)]
pub struct Caller {
    /// Recorded in the audit log.
    pub actor: String,
    pub role: Role,
}

pub struct ApiError {
    status: StatusCode,
    kind: &'static str,
    message: String,
    /// The change was not refused: it waits for approval.
    pending: Option<Box<PendingChange>>,
}

impl ApiError {
    fn new(status: StatusCode, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            message: message.into(),
            pending: None,
        }
    }
}

impl ApiError {
    /// A request body that was not the JSON expected. What was sent is not
    /// echoed back.
    pub(crate) fn unreadable(_: JsonRejection) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the request was not the JSON this address expects",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self.pending {
            // Accepted, and not done: the caller is told where it is approved.
            Some(pending) => {
                (StatusCode::ACCEPTED, Json(Awaiting { pending: *pending })).into_response()
            }
            None => gateway_error(self.status, self.kind, &self.message),
        }
    }
}

impl From<OpError> for ApiError {
    fn from(e: OpError) -> Self {
        let message = e.to_string();
        match e {
            OpError::NotFound(_) => Self::new(StatusCode::NOT_FOUND, "not_found", message),
            OpError::Conflict(_) => Self::new(StatusCode::CONFLICT, "conflict", message),
            OpError::Invalid(_) => Self::new(StatusCode::BAD_REQUEST, "invalid_request", message),
            OpError::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, "upstream_error", message),
            OpError::Forbidden(_) => Self::new(StatusCode::FORBIDDEN, "forbidden", message),
            OpError::ApprovalNeeded(pending) => Self {
                pending: Some(pending),
                ..Self::new(StatusCode::ACCEPTED, "approval_needed", message)
            },
            OpError::Internal(cause) => {
                tracing::error!(error = format!("{cause:#}"), "admin operation failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
            }
        }
    }
}

type Api<T> = Result<Json<T>, ApiError>;

fn require(caller: &Caller, role: Role) -> Result<(), ApiError> {
    if caller.role >= role {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "insufficient_role",
            format!(
                "this needs the {role} role; the key presented has the {} role",
                caller.role
            ),
        ))
    }
}

fn body<T>(parsed: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    parsed.map(|Json(value)| value).map_err(|rejection| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            rejection.body_text(),
        )
    })
}

/// A caller may ask for less than its key or connection allows by naming a
/// lower role in this header. It can never raise a role.
pub const ROLE_HEADER: &str = "x-homebase-role";

/// The role a request asks to be limited to, if it names one.
fn role_limit(headers: &HeaderMap) -> Result<Option<Role>, ApiError> {
    let Some(value) = headers.get(ROLE_HEADER) else {
        return Ok(None);
    };
    match value
        .to_str()
        .ok()
        .and_then(|v| v.trim().parse::<Role>().ok())
    {
        Some(role) if role >= Role::Read => Ok(Some(role)),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("{ROLE_HEADER} must be read, operate or admin"),
        )),
    }
}

/// Work out who is calling, or refuse the request. Shared by the admin API
/// and the MCP server.
pub(crate) async fn identify(
    State(gateway): State<Arc<Gateway>>,
    mut req: Request,
    next: Next,
) -> Response {
    let mut caller = if req.extensions().get::<LocalSocket>().is_some() {
        Caller {
            actor: "local-socket".into(),
            role: Role::Admin,
        }
    } else {
        let snapshot = gateway.snapshot();
        let found = snapshot.find_client(req.headers());
        // A key that is switched off or has expired is no key at all.
        if let Some(why) = found.and_then(|client| client.unusable(crate::store::now())) {
            return ApiError::new(StatusCode::UNAUTHORIZED, why.kind(), why.message())
                .into_response();
        }
        match found {
            Some(client) if client.role >= Role::Read => Caller {
                actor: format!("client:{}", client.name),
                role: client.role,
            },
            Some(_) => {
                return ApiError::new(
                    StatusCode::FORBIDDEN,
                    "insufficient_role",
                    "this client key may only send inference requests",
                )
                .into_response();
            }
            None if presented_key(req.headers()).is_some() => {
                return ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client_key",
                    "the gateway client key was not recognised",
                )
                .into_response();
            }
            None => {
                return ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "missing_client_key",
                    "this needs a client key with the read, operate or admin role, or a connection on the admin socket",
                )
                .into_response();
            }
        }
    };
    match role_limit(req.headers()) {
        Ok(Some(limit)) => caller.role = caller.role.min(limit),
        Ok(None) => {}
        Err(refusal) => return refusal.into_response(),
    }
    req.extensions_mut().insert(caller);
    next.run(req).await
}

pub fn router(gateway: Arc<Gateway>) -> Router<Arc<Gateway>> {
    Router::new()
        .route("/status", get(status))
        .route("/templates", get(templates))
        .route("/providers", get(list_providers).post(create_provider))
        .route(
            "/providers/{name}",
            get(get_provider)
                .patch(update_provider)
                .delete(remove_provider),
        )
        .route("/providers/{name}/key", put(set_key).delete(clear_key))
        .route("/providers/{name}/key/page", post(key_page))
        .route("/web/link", post(web_link))
        .route("/providers/{name}/models", get(models))
        .route("/providers/{name}/test", post(test))
        .route("/providers/{name}/client-config", get(client_config))
        .route("/providers/{name}/balance", get(balance))
        .route("/providers/{name}/balance/refresh", post(refresh_balance))
        .route(
            "/providers/{name}/balance/anchor",
            put(set_anchor).delete(clear_anchor),
        )
        .route("/balances", get(balances))
        .route("/usage", get(usage))
        .route("/requests", get(requests))
        .route("/metrics", get(metrics))
        .route("/clients", get(list_clients).post(create_client))
        .route(
            "/clients/{name}",
            axum::routing::delete(remove_client).patch(update_client),
        )
        .route("/clients/{name}/rotate", post(rotate_client))
        .route(
            "/clients/{name}/old-key",
            axum::routing::delete(end_old_key),
        )
        .route(
            "/clients/{name}/limits",
            get(client_limits).put(set_client_limits),
        )
        .route(
            "/mcp-servers",
            get(list_mcp_servers).post(create_mcp_server),
        )
        .route(
            "/mcp-servers/{name}",
            get(get_mcp_server)
                .patch(update_mcp_server)
                .delete(remove_mcp_server),
        )
        .route(
            "/mcp-servers/{name}/key",
            put(set_mcp_key).delete(clear_mcp_key),
        )
        .route("/mcp-servers/{name}/test", post(test_mcp_server))
        .route("/mcp-servers/{name}/client-config", get(mcp_client_config))
        .route("/settings", get(get_settings).put(put_settings))
        .route("/audit", get(audit))
        .route("/pending", get(pending_changes))
        .route(
            "/pending/{id}",
            get(pending_change).delete(withdraw_pending),
        )
        .route("/passkeys", get(passkeys).post(add_passkey))
        .route("/passkeys/{which}", axum::routing::delete(remove_passkey))
        .route("/events", get(events))
        .fallback(|| async {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "no such admin API endpoint",
            )
        })
        .layer(axum::middleware::from_fn_with_state(gateway, identify))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn status(State(gw): State<Arc<Gateway>>) -> Json<Status> {
    Json(gw.status())
}

async fn templates(State(gw): State<Arc<Gateway>>) -> Json<Vec<TemplateView>> {
    Json(gw.templates().to_vec())
}

async fn list_providers(State(gw): State<Arc<Gateway>>) -> Api<Vec<ProviderView>> {
    Ok(Json(gw.providers()?))
}

async fn get_provider(
    State(gw): State<Arc<Gateway>>,
    Path(name): Path<String>,
) -> Api<ProviderView> {
    Ok(Json(gw.provider(&name)?))
}

async fn create_provider(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    req: Result<Json<CreateProvider>, JsonRejection>,
) -> Result<(StatusCode, Json<ProviderView>), ApiError> {
    require(&caller, Role::Admin)?;
    let view = gw.create_provider(&caller.actor, body(req)?)?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_provider(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<UpdateProvider>, JsonRejection>,
) -> Api<ProviderView> {
    let req = body(req)?;
    // Switching a provider on or off is an operator's job; changing where it
    // points is an administrator's.
    require(
        &caller,
        if req.spec.is_some() {
            Role::Admin
        } else {
            Role::Operate
        },
    )?;
    Ok(Json(gw.update_provider(&caller.actor, &name, req)?))
}

async fn remove_provider(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    require(&caller, Role::Admin)?;
    gw.remove_provider(&caller.actor, &name)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_key(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<SetKey>, JsonRejection>,
) -> Api<ProviderView> {
    require(&caller, Role::Admin)?;
    // The rejection text is not echoed here: it could quote the request body.
    let Json(req) = req.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expected a JSON body of the form {\"key\": \"...\"}",
        )
    })?;
    Ok(Json(gw.set_key(&caller.actor, &name, &req.key)?))
}

async fn clear_key(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Api<ProviderView> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.clear_key(&caller.actor, &name)?))
}

#[derive(Deserialize)]
struct ModelsQuery {
    #[serde(default)]
    refresh: bool,
}

async fn models(
    State(gw): State<Arc<Gateway>>,
    Path(name): Path<String>,
    Query(query): Query<ModelsQuery>,
) -> Api<ModelsView> {
    Ok(Json(gw.models(&name, query.refresh).await?))
}

async fn test(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Api<TestResult> {
    require(&caller, Role::Operate)?;
    Ok(Json(gw.test(&caller.actor, &name).await?))
}

#[derive(Deserialize)]
struct ClientConfigQuery {
    gateway_url: Option<String>,
}

async fn client_config(
    State(gw): State<Arc<Gateway>>,
    Path(name): Path<String>,
    Query(query): Query<ClientConfigQuery>,
) -> Api<ClientConfig> {
    Ok(Json(gw.client_config(&name, query.gateway_url.as_deref())?))
}

async fn list_clients(State(gw): State<Arc<Gateway>>) -> Api<Vec<ClientView>> {
    Ok(Json(gw.clients()?))
}

async fn create_client(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    req: Result<Json<CreateClient>, JsonRejection>,
) -> Result<(StatusCode, Json<CreatedClient>), ApiError> {
    require(&caller, Role::Admin)?;
    let created = gw.create_client(&caller.actor, body(req)?)?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn remove_client(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    require(&caller, Role::Admin)?;
    gw.remove_client(&caller.actor, &name)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Change a client key: what it may reach, whether it is switched off, when
/// it expires, its note.
async fn update_client(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<UpdateClient>, JsonRejection>,
) -> Api<ClientView> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.update_client(&caller.actor, &name, body(req)?)?))
}

/// Give a client key a new secret, which is in the answer and nowhere
/// else afterwards. The body may be left out.
async fn rotate_client(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    sent: axum::body::Bytes,
) -> Api<CreatedClient> {
    require(&caller, Role::Admin)?;
    let req: RotateClient = if sent.is_empty() {
        RotateClient::default()
    } else {
        serde_json::from_slice(&sent)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string()))?
    };
    Ok(Json(gw.rotate_client(&caller.actor, &name, req)?))
}

/// Stop the secret a client key had before it was rotated.
async fn end_old_key(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Api<ClientView> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.end_old_key(&caller.actor, &name)?))
}

/// A client key's limits, each with what has been used under it.
async fn client_limits(
    State(gw): State<Arc<Gateway>>,
    Path(name): Path<String>,
) -> Api<Vec<LimitView>> {
    Ok(Json(gw.client_limits(&name)?))
}

/// Replace a client key's limits.
async fn set_client_limits(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<SetLimits>, JsonRejection>,
) -> Api<Vec<LimitView>> {
    require(&caller, Role::Admin)?;
    let SetLimits { limits } = body(req)?;
    Ok(Json(gw.set_client_limits(&caller.actor, &name, limits)?))
}

// ---------------------------------------------------------------------------
// MCP servers
// ---------------------------------------------------------------------------

async fn list_mcp_servers(State(gw): State<Arc<Gateway>>) -> Api<Vec<McpServerView>> {
    Ok(Json(gw.mcp_servers()?))
}

async fn get_mcp_server(
    State(gw): State<Arc<Gateway>>,
    Path(name): Path<String>,
) -> Api<McpServerView> {
    Ok(Json(gw.mcp_server(&name)?))
}

async fn create_mcp_server(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    req: Result<Json<CreateMcpServer>, JsonRejection>,
) -> Result<(StatusCode, Json<McpServerView>), ApiError> {
    require(&caller, Role::Admin)?;
    let view = gw.create_mcp_server(&caller.actor, body(req)?)?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_mcp_server(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<UpdateMcpServer>, JsonRejection>,
) -> Api<McpServerView> {
    let req = body(req)?;
    // As for a provider: on and off is an operator's job, the address an
    // administrator's.
    require(
        &caller,
        if req.spec.is_some() {
            Role::Admin
        } else {
            Role::Operate
        },
    )?;
    Ok(Json(gw.update_mcp_server(&caller.actor, &name, req)?))
}

async fn remove_mcp_server(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    require(&caller, Role::Admin)?;
    gw.remove_mcp_server(&caller.actor, &name)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_mcp_key(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<SetKey>, JsonRejection>,
) -> Api<McpServerView> {
    require(&caller, Role::Admin)?;
    // The rejection text is not echoed here: it could quote the request body.
    let Json(req) = req.map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "expected a JSON body of the form {\"key\": \"...\"}",
        )
    })?;
    Ok(Json(gw.set_mcp_key(&caller.actor, &name, &req.key)?))
}

async fn clear_mcp_key(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Api<McpServerView> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.clear_mcp_key(&caller.actor, &name)?))
}

async fn test_mcp_server(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Api<McpTestResult> {
    require(&caller, Role::Operate)?;
    Ok(Json(gw.test_mcp_server(&caller.actor, &name).await?))
}

async fn mcp_client_config(
    State(gw): State<Arc<Gateway>>,
    Path(name): Path<String>,
    Query(query): Query<ClientConfigQuery>,
) -> Api<ClientConfig> {
    Ok(Json(
        gw.mcp_client_config(&name, query.gateway_url.as_deref())?,
    ))
}

async fn get_settings(State(gw): State<Arc<Gateway>>) -> Api<Settings> {
    Ok(Json(gw.settings()?))
}

async fn put_settings(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Json(body): Json<Settings>,
) -> Api<Settings> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.set_public_url(
        &caller.actor,
        body.public_url.as_deref(),
    )?))
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PendingQuery {
    /// Also the changes that are no longer waiting.
    #[serde(default)]
    all: bool,
}

async fn pending_changes(
    State(gw): State<Arc<Gateway>>,
    Query(query): Query<PendingQuery>,
) -> Api<Vec<PendingChange>> {
    Ok(Json(gw.pending_changes(query.all)?))
}

async fn pending_change(
    State(gw): State<Arc<Gateway>>,
    Path(id): Path<String>,
) -> Api<PendingChange> {
    Ok(Json(gw.pending_change(&id)?))
}

/// Take back a change that is waiting. Approving one is not here: that
/// takes a passkey, on the page the change names.
async fn withdraw_pending(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> Api<PendingChange> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.withdraw_pending(&caller.actor, &id)?))
}

async fn passkeys(State(gw): State<Arc<Gateway>>) -> Api<Vec<PasskeyView>> {
    Ok(Json(gw.passkeys()?))
}

/// A link that signs one browser in to the status page. The page shows
/// what the read role may read, so that role may ask for it.
async fn web_link(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    req: Result<Json<AskPage>, JsonRejection>,
) -> Result<(StatusCode, Json<PageLink>), ApiError> {
    require(&caller, Role::Read)?;
    let link = gw.signin_link(&caller.actor, body(req)?.url.as_deref())?;
    Ok((StatusCode::CREATED, Json(link)))
}

/// A link to the page where a provider's key is entered: for whoever may
/// store that key, without the key passing through them.
async fn key_page(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<AskPage>, JsonRejection>,
) -> Result<(StatusCode, Json<PageLink>), ApiError> {
    require(&caller, Role::Admin)?;
    let link = gw.key_page(&caller.actor, &name, body(req)?.url.as_deref())?;
    Ok((StatusCode::CREATED, Json(link)))
}

async fn add_passkey(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    local: Option<Extension<LocalSocket>>,
    req: Result<Json<AddPasskey>, JsonRejection>,
) -> Result<(StatusCode, Json<Enrolment>), ApiError> {
    require(&caller, Role::Admin)?;
    let enrolment = gw.add_passkey(&caller.actor, local.is_some(), body(req)?)?;
    Ok((StatusCode::CREATED, Json(enrolment)))
}

async fn remove_passkey(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(which): Path<String>,
) -> Result<StatusCode, ApiError> {
    require(&caller, Role::Admin)?;
    gw.remove_passkey(&caller.actor, &which)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Usage and balances
// ---------------------------------------------------------------------------

async fn balances(State(gw): State<Arc<Gateway>>) -> Api<Vec<BalanceView>> {
    Ok(Json(gw.balances()?))
}

async fn balance(State(gw): State<Arc<Gateway>>, Path(name): Path<String>) -> Api<BalanceView> {
    Ok(Json(gw.balance(&name)?))
}

async fn refresh_balance(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Api<BalanceView> {
    require(&caller, Role::Operate)?;
    Ok(Json(gw.refresh_balance(&caller.actor, &name).await?))
}

async fn set_anchor(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    req: Result<Json<SetAnchor>, JsonRejection>,
) -> Api<BalanceView> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.set_anchor(&caller.actor, &name, body(req)?)?))
}

async fn clear_anchor(
    State(gw): State<Arc<Gateway>>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Api<BalanceView> {
    require(&caller, Role::Admin)?;
    Ok(Json(gw.clear_anchor(&caller.actor, &name)?))
}

#[derive(Deserialize)]
struct UsageQuery {
    /// Unix seconds. Defaults to 24 hours before `until`.
    since: Option<i64>,
    /// Unix seconds, exclusive. Defaults to now.
    until: Option<i64>,
    provider: Option<String>,
    /// Only the requests made with this client key.
    client: Option<String>,
    /// Comma-separated: provider, model, client, day.
    by: Option<String>,
}

async fn usage(
    State(gw): State<Arc<Gateway>>,
    Query(query): Query<UsageQuery>,
) -> Api<UsageReport> {
    let until = query.until.unwrap_or_else(|| crate::store::now() + 1);
    let since = query.since.unwrap_or(until - 86_400);
    let by = query
        .by
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::parse::<UsageBy>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e))?;
    Ok(Json(gw.usage_of(
        since,
        until,
        query.provider.as_deref(),
        query.client.as_deref(),
        &by,
    )?))
}

#[derive(Deserialize)]
struct RequestsQuery {
    limit: Option<u32>,
    provider: Option<String>,
    /// Only the requests made with this client key.
    client: Option<String>,
}

async fn requests(
    State(gw): State<Arc<Gateway>>,
    Query(query): Query<RequestsQuery>,
) -> Api<Vec<RequestRecord>> {
    Ok(Json(gw.requests_of(
        query.limit.unwrap_or(100),
        query.provider.as_deref(),
        query.client.as_deref(),
    )?))
}

/// What the gateway counts, for a monitoring system: text, not JSON, in the
/// format such systems collect.
async fn metrics(State(gw): State<Arc<Gateway>>) -> Response {
    (
        [(http::header::CONTENT_TYPE, crate::metrics::CONTENT_TYPE)],
        gw.metrics_text(),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<u32>,
}

async fn audit(
    State(gw): State<Arc<Gateway>>,
    Query(query): Query<AuditQuery>,
) -> Api<Vec<AuditEntry>> {
    Ok(Json(gw.audit_log(query.limit.unwrap_or(100))?))
}

// ---------------------------------------------------------------------------
// Event feed
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EventsQuery {
    last_event_id: Option<u64>,
    /// Set (to anything but 0) by a subscriber that knows the events about
    /// MCP servers. One that does not would fail to read them, so it is
    /// sent `reset` in their place and reads everything again.
    mcp: Option<u8>,
}

/// `event` as this subscriber can read it.
fn for_subscriber(event: Event, knows_mcp: bool) -> Event {
    match event.kind {
        EventKind::McpServerChanged { .. } if !knows_mcp => Event {
            kind: EventKind::Reset,
            ..event
        },
        _ => event,
    }
}

fn sse(event: &Event) -> SseEvent {
    SseEvent::default()
        .id(event.seq.to_string())
        .event(event.kind.name())
        .data(serde_json::to_string(event).unwrap_or_else(|_| "{}".into()))
}

/// Server-Sent Events. A client that reconnects with `Last-Event-ID` (or
/// `?last_event_id=`) is sent what it missed, or a `reset` event when that is
/// no longer available.
async fn events(
    State(gw): State<Arc<Gateway>>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let last_seen = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .or(query.last_event_id);

    let (backlog, rx) = gw.events.subscribe(last_seen);
    let reset = |gw: &Gateway| Event {
        seq: gw.events.last_seq(),
        ts_ms: 0,
        kind: EventKind::Reset,
    };
    let pending: VecDeque<Event> = match backlog {
        Backlog::Events(events) => events.into(),
        Backlog::Reset => VecDeque::from([reset(&gw)]),
    };
    let closing = gw.closing();
    let knows_mcp = query.mcp.is_some_and(|flag| flag != 0);

    let stream = futures_util::stream::unfold(
        (pending, rx, closing, gw),
        move |(mut pending, mut rx, mut closing, gw)| async move {
            if let Some(event) = pending.pop_front() {
                let event = for_subscriber(event, knows_mcp);
                return Some((Ok(sse(&event)), (pending, rx, closing, gw)));
            }
            if *closing.borrow() {
                return None;
            }
            let event = tokio::select! {
                _ = closing.changed() => return None,
                received = rx.recv() => match received {
                    Ok(event) => event,
                    // This subscriber fell behind the live channel.
                    Err(RecvError::Lagged(_)) => reset(&gw),
                    Err(RecvError::Closed) => return None,
                },
            };
            let event = for_subscriber(event, knows_mcp);
            Some((Ok(sse(&event)), (pending, rx, closing, gw)))
        },
    );
    Sse::new(stream).keep_alive(KeepAlive::default())
}
