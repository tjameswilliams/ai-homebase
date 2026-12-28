//! The data plane: authenticate the caller, pick the upstream, swap the
//! credential, and forward bytes in both directions without touching them.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use homebase_api::RequestSummary;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, SEC_WEBSOCKET_EXTENSIONS,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;

use crate::admit;
use crate::asked::{self, Endpoint, Watched};
use crate::body::{ObservedBody, StreamInfo, Tap};
use crate::config::{Auth, uri_origin};
use crate::gate::{self, Gate};
use crate::gateway::{Gateway, ProviderEntry, Snapshot};
use crate::limits::{self, Charge, Limit};
use crate::mcp;
use crate::metrics::Open;
use crate::remote::{OwnAnswer, Remote};
use crate::route::{self, Route, RouteError, SurfaceKind};
use crate::rpc;
use crate::scope::Access;
use crate::secret::Secret;
use crate::session::{self, Tapped};
use crate::tools;
use crate::unified;
use crate::usage;

/// Headers that describe one hop and must not be forwarded (RFC 9110 §7.6.1).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Request headers the gateway removes before forwarding: the caller's own
/// credential, and anything that would tell a provider about the caller's
/// network.
const STRIPPED_REQUEST: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "expect",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
];

pub(crate) fn presented_key(headers: &HeaderMap) -> Option<&str> {
    if let Some(value) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let mut parts = value.splitn(2, ' ');
        if let (Some(scheme), Some(key)) = (parts.next(), parts.next())
            && scheme.eq_ignore_ascii_case("bearer")
        {
            return Some(key.trim());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}

/// A response the gateway itself produced, as opposed to one passed through
/// from a provider. The `x-homebase-error` header lets clients tell them apart.
pub(crate) fn gateway_error(
    status: StatusCode,
    kind: &'static str,
    message: &str,
) -> Response<Body> {
    let body = serde_json::json!({ "error": { "type": kind, "message": message } }).to_string();
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut()
        .insert("x-homebase-error", HeaderValue::from_static(kind));
    // Only this marks the answer as the gateway's own: the header can
    // equally have come from a provider that is itself a homebase.
    resp.extensions_mut().insert(OwnAnswer(kind));
    resp
}

pub(crate) fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(UPGRADE)
        && headers
            .get_all(CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

/// Header names listed in `Connection`, which are hop-by-hop for this message.
fn connection_listed(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|token| HeaderName::try_from(token.trim().to_ascii_lowercase()).ok())
        .collect()
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    for name in connection_listed(headers) {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
}

/// Why the provider key was not attached to a request.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error(
        "the stored key was entered for a different address than this provider now points to; enter the key again to use it there"
    )]
    OriginNotBound,
    #[error("the stored provider key cannot be sent as an HTTP header")]
    NotAHeaderValue,
}

/// Set the provider's credential headers for a request to `route`, replacing
/// anything already there. The key is only ever sent to an origin it was
/// entered for.
pub(crate) fn attach_credential(
    headers: &mut HeaderMap,
    entry: &ProviderEntry,
    route: &Route<'_>,
) -> Result<(), CredentialError> {
    attach_key(headers, entry, &route.uri, route.auth)
}

/// Set the provider's credential on a request to `uri`, in the headers `auth`
/// names, if a key is stored and `uri` is at an origin it was entered for.
pub(crate) fn attach_key(
    headers: &mut HeaderMap,
    entry: &ProviderEntry,
    uri: &http::Uri,
    auth: &Auth,
) -> Result<(), CredentialError> {
    attach(
        headers,
        entry.provider.api_key.as_ref(),
        entry.key_origins.as_ref(),
        uri,
        auth,
    )
}

/// Set a stored credential on a request to `uri`, in the headers `auth`
/// names, if there is one and `uri` is at an origin it was entered for
/// (`bound`; `None` when the key was declared beside the address).
pub(crate) fn attach(
    headers: &mut HeaderMap,
    key: Option<&Secret>,
    bound: Option<&BTreeSet<String>>,
    uri: &http::Uri,
    auth: &Auth,
) -> Result<(), CredentialError> {
    let Some(key) = key else {
        return Ok(());
    };
    if auth.0.is_empty() {
        return Ok(());
    }
    if let Some(bound) = bound {
        let allowed = uri_origin(uri).is_some_and(|origin| bound.contains(&origin));
        if !allowed {
            return Err(CredentialError::OriginNotBound);
        }
    }
    let mut values = Vec::with_capacity(auth.0.len());
    for header in &auth.0 {
        let mut value = match &header.scheme {
            Some(scheme) => HeaderValue::try_from(format!("{scheme} {}", key.expose())),
            None => HeaderValue::try_from(key.expose()),
        }
        .map_err(|_| CredentialError::NotAHeaderValue)?;
        value.set_sensitive(true);
        values.push((header.name.clone(), value));
    }
    for (name, value) in values {
        headers.insert(name, value);
    }
    Ok(())
}

/// True when a reverse proxy (Tailscale Serve, nginx, ...) delivered the
/// request. Such a request reaches a loopback listener from loopback, but its
/// sender is somewhere else, so the keyless loopback allowance must not cover
/// it. A local process can leave these headers out; it is local either way.
pub(crate) fn came_through_a_proxy(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        let name = name.as_str();
        name == "forwarded"
            || name == "x-real-ip"
            || name.starts_with("x-forwarded-")
            || name.starts_with("tailscale-")
    })
}

/// The caller's headers, minus hop-by-hop and identifying headers and minus
/// the caller's own credential.
fn upstream_headers(mut headers: HeaderMap, upgrade: Option<HeaderValue>) -> HeaderMap {
    strip_hop_by_hop(&mut headers);
    headers.remove(HOST);
    for name in STRIPPED_REQUEST {
        headers.remove(*name);
    }
    let tailscale: Vec<HeaderName> = headers
        .keys()
        .filter(|n| n.as_str().starts_with("tailscale-"))
        .cloned()
        .collect();
    for name in tailscale {
        headers.remove(name);
    }
    if let Some(protocol) = upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(UPGRADE, protocol);
    }
    headers
}

/// The limits one model's part of a session is counted under.
fn session_charge(
    limits: &[Arc<Limit>],
    provider: &str,
    model: Option<&str>,
) -> Option<Arc<Charge>> {
    Charge::of(limits, provider, model).map(Arc::new)
}

/// The part of `path` after `/v1/`, if it is under the all-providers address.
fn unified_tail(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?.strip_prefix(unified::PREFIX)?;
    rest.strip_prefix('/')
}

/// The part of `path` after `/mcp/`, if it names a proxied MCP server. `/mcp`
/// alone is the gateway's own server and never reaches the proxy.
fn mcp_tail(path: &str) -> Option<&str> {
    path.strip_prefix(mcp::PATH)?.strip_prefix('/')
}

/// A request sent upstream, and what is known about it so far.
/// The far end of a request, as a failed one is reported and counted.
#[derive(Clone, Copy)]
enum Far<'a> {
    /// A provider, with the limits the request counts under.
    Provider(Option<&'a Charge>),
    /// A proxied MCP server, with the reader of the call, whose findings a
    /// failed call is logged with.
    McpServer(Option<&'a rpc::Shared>),
}

struct Sent {
    response: Response<Incoming>,
    summary: RequestSummary,
    started: Instant,
    /// Counts the request as open until it is dropped.
    open: Open,
}

/// Send `request` upstream and wait for the response headers, for at most
/// `first_byte`. A failure is logged and reported, and comes back as the
/// answer to give the caller.
async fn send(
    gateway: &Arc<Gateway>,
    client: &crate::upstream::UpstreamClient,
    request: Request<Body>,
    first_byte: Duration,
    mut summary: RequestSummary,
    far: Far<'_>,
) -> Result<Sent, Response<Body>> {
    let started = Instant::now();
    let open = gateway.metrics.open();
    let (upstream, charge) = match far {
        Far::Provider(charge) => ("the provider", charge),
        Far::McpServer(_) => ("the MCP server", None),
    };
    let failed = |mut summary: RequestSummary, status: StatusCode| {
        if let Far::McpServer(Some(called)) = far {
            rpc::read(called).note(&mut summary);
        }
        summary.status = status.as_u16();
        summary.ms = started.elapsed().as_millis() as u64;
        gateway.finished(summary, charge);
    };
    let response = match tokio::time::timeout(first_byte, client.request(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => {
            tracing::warn!(provider = %summary.provider, surface = %summary.surface, method = %summary.method, path = %summary.path, error = %e, connect = e.is_connect(), "upstream request failed");
            let message = if e.is_connect() {
                format!("could not connect to {upstream}")
            } else {
                format!("the connection to {upstream} failed before a response arrived")
            };
            failed(summary, StatusCode::BAD_GATEWAY);
            return Err(gateway_error(
                StatusCode::BAD_GATEWAY,
                "upstream_unreachable",
                &message,
            ));
        }
        Err(_) => {
            tracing::warn!(provider = %summary.provider, surface = %summary.surface, method = %summary.method, path = %summary.path, timeout = ?first_byte, "upstream sent no response headers in time");
            failed(summary, StatusCode::GATEWAY_TIMEOUT);
            return Err(gateway_error(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                &format!("{upstream} did not start responding within first_byte_timeout_secs"),
            ));
        }
    };
    summary.status = response.status().as_u16();
    tracing::info!(
        provider = %summary.provider,
        surface = %summary.surface,
        client = %summary.client,
        remote = summary.remote.as_deref().unwrap_or("-"),
        method = %summary.method,
        path = %summary.path,
        status = summary.status,
        ttfb_ms = started.elapsed().as_millis() as u64,
        "upstream responded"
    );
    Ok(Sent {
        response,
        summary,
        started,
        open,
    })
}

/// A call to a proxied MCP server, `/mcp/<name>`. Unlike a provider, a
/// server is reached only with a client key that was granted it: its stored
/// key lets the caller act as the key's owner in someone else's service.
async fn handle_mcp(
    gateway: Arc<Gateway>,
    snapshot: Arc<Snapshot>,
    req: Request<Body>,
    rest: &str,
) -> Response<Body> {
    let remote = Remote::of(&req);
    // The keyless loopback allowance is for inference only.
    let Some(client) = snapshot.find_client(req.headers()) else {
        return if presented_key(req.headers()).is_some() {
            gateway_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client_key",
                "the gateway client key was not recognised",
            )
        } else {
            gateway_error(
                StatusCode::UNAUTHORIZED,
                "missing_client_key",
                "an MCP server is reached with a gateway client key that was granted it; send the key as 'Authorization: Bearer <key>' or 'x-api-key'",
            )
        };
    };
    if let Some(why) = client.unusable(crate::store::now()) {
        return gateway_error(StatusCode::UNAUTHORIZED, why.kind(), why.message());
    }
    let (name, below) = rest.split_once('/').unwrap_or((rest, ""));
    // The grant is checked before the name, so a key learns nothing about
    // servers it was not given.
    if !client.may_reach(name) {
        if snapshot.mcp_servers.contains_key(name) {
            gateway.note_refused_mcp_call(&client.name, name);
        }
        return gateway_error(
            StatusCode::FORBIDDEN,
            "mcp_server_not_granted",
            "this client key was not granted that MCP server; an administrator grants it with: homebase client grant <client> <server>",
        );
    }
    let Some(entry) = snapshot.mcp_servers.get(name).cloned() else {
        return gateway_error(
            StatusCode::NOT_FOUND,
            "unknown_mcp_server",
            "no MCP server is registered under that name",
        );
    };
    if !entry.enabled {
        return gateway_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "mcp_server_disabled",
            "this MCP server is disabled on the gateway",
        );
    }
    // A server has one endpoint, and it is the registered address itself
    // (with or without a slash at the end of the gateway's).
    if !below.is_empty() {
        return gateway_error(
            StatusCode::NOT_FOUND,
            "path_not_allowed",
            "an MCP server is reached at /mcp/<name> and has no paths below it",
        );
    }

    let server = &entry.server;
    let uri = match with_query(&server.url, req.uri().query()) {
        Ok(uri) => uri,
        Err(e) => {
            return gateway_error(
                StatusCode::BAD_REQUEST,
                "invalid_path",
                &format!("could not build the upstream URL: {e}"),
            );
        }
    };
    let (mut parts, body) = req.into_parts();
    // A key granted the whole server is sent on unread. One granted some
    // of its tools has each message it posts held and read first, and what
    // goes on is the bytes that came.
    let body = match client.mcp.access(name) {
        Access::Matching(granted) if parts.method == Method::POST => {
            let refuse = |refusal: tools::Refusal| {
                if let Some(reason) = refusal.noted() {
                    gateway.note_refused_mcp_tool(&client.name, name, reason);
                }
                refusal.answer()
            };
            let Ok(held) = axum::body::to_bytes(body, tools::BODY_LIMIT).await else {
                return refuse(tools::Refusal::too_large());
            };
            if let Err(refusal) = tools::check(&parts.headers, &held, granted) {
                return refuse(refusal);
            }
            // The message is whole now, whatever framing it arrived in.
            parts.headers.remove(TRANSFER_ENCODING);
            parts
                .headers
                .insert(CONTENT_LENGTH, HeaderValue::from(held.len()));
            Body::from(held)
        }
        // Listening for what the server sends, and ending a session, make
        // no call. Nothing else is a way MCP is spoken.
        Access::Matching(_) if !matches!(parts.method, Method::GET | Method::DELETE) => {
            return tools::Refusal::method_not_allowed().answer();
        }
        _ => body,
    };
    // What the call is for goes in the log: from its headers when they say,
    // else from a copy of the message as it is sent on.
    let stated = rpc::stated(&parts.headers);
    let called = match (&stated, &parts.method) {
        (None, &Method::POST) => rpc::reader(&parts.headers),
        _ => None,
    };
    let mut headers = upstream_headers(parts.headers, None);
    if let Err(e) = attach(
        &mut headers,
        server.api_key.as_ref(),
        entry.key_origins.as_ref(),
        &uri,
        &server.auth,
    ) {
        let (kind, message) = match e {
            CredentialError::OriginNotBound => (
                "key_not_bound_to_origin",
                "the stored key was entered for a different address than this MCP server now points to; enter the key again to use it there",
            ),
            CredentialError::NotAHeaderValue => (
                "invalid_mcp_server_key",
                "the stored MCP server key cannot be sent as an HTTP header",
            ),
        };
        tracing::warn!(server = %name, kind, "refusing to send the MCP server key");
        return gateway_error(StatusCode::BAD_GATEWAY, kind, message);
    }

    let method = parts.method;
    let mut summary = RequestSummary {
        provider: name.to_owned(),
        surface: SurfaceKind::Mcp.as_str().to_owned(),
        client: client.name.clone(),
        method: method.to_string(),
        path: "/".to_owned(),
        status: 0,
        bytes: 0,
        ms: 0,
        completed: false,
        usage: None,
        rpc_method: None,
        rpc_name: None,
        remote,
    };
    // A stream opened with GET only listens for what the server may send,
    // and silence on it is normal; an answer to a call that stalls is not.
    let idle = if method == Method::GET {
        None
    } else {
        server.timeouts.idle
    };
    if let Some(stated) = stated {
        stated.note(&mut summary);
    }
    let body = match &called {
        Some(reader) => Body::new(Watched::new(body, reader.clone())),
        None => body,
    };
    let mut upstream_req = Request::new(body);
    *upstream_req.method_mut() = method;
    *upstream_req.uri_mut() = uri;
    *upstream_req.headers_mut() = headers;

    let Sent {
        response,
        summary,
        started,
        open,
    } = match send(
        &gateway,
        &entry.clients.main,
        upstream_req,
        server.timeouts.first_byte,
        summary,
        Far::McpServer(called.as_ref()),
    )
    .await
    {
        Ok(sent) => sent,
        Err(answer) => return answer,
    };

    let (mut parts, incoming) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    parts.version = Version::HTTP_11;
    let info = StreamInfo {
        summary,
        started,
        gateway,
        asked: None,
        called,
        charge: None,
        _open: open,
    };
    Response::from_parts(
        parts,
        Body::new(ObservedBody::new(incoming, idle, info, None)),
    )
}

/// `uri` with the caller's query string in place of its own (a registered
/// address has none).
fn with_query(uri: &http::Uri, query: Option<&str>) -> Result<http::Uri, http::Error> {
    let Some(query) = query else {
        return Ok(uri.clone());
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(format!("{}?{query}", uri.path()).parse()?);
    Ok(http::Uri::from_parts(parts)?)
}

pub async fn handle(State(gateway): State<Arc<Gateway>>, mut req: Request<Body>) -> Response<Body> {
    let snapshot = gateway.snapshot();
    let remote = Remote::of(&req);

    if let Some(rest) = mcp_tail(req.uri().path()) {
        let rest = rest.to_owned();
        return handle_mcp(gateway, snapshot, req, &rest).await;
    }

    // Keyless access, where it exists, has no key to limit: `None`.
    let client = match snapshot.find_client(req.headers()) {
        Some(client) => match client.unusable(crate::store::now()) {
            Some(why) => return gateway_error(StatusCode::UNAUTHORIZED, why.kind(), why.message()),
            None => Some(client),
        },
        None if snapshot.open_access && !came_through_a_proxy(req.headers()) => None,
        None if presented_key(req.headers()).is_some() => {
            return gateway_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client_key",
                "the gateway client key was not recognised",
            );
        }
        None => {
            return gateway_error(
                StatusCode::UNAUTHORIZED,
                "missing_client_key",
                "send the gateway client key as 'Authorization: Bearer <key>' or 'x-api-key'",
            );
        }
    };
    let client_name = client.map_or_else(|| "-".to_owned(), |client| client.name.clone());
    let scope = client.map(|client| &client.scope);

    // The address for all providers: find the one this request means, and
    // carry on as if it had been sent there.
    if let Some(tail) = unified_tail(req.uri().path()) {
        let tail = tail.to_owned();
        req = match unified::prepare(&gateway, &snapshot, scope, req, &tail).await {
            Ok(req) => req,
            Err(answer) => return answer,
        };
    }

    let path = req.uri().path();
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let (name, tail) = trimmed.split_once('/').unwrap_or((trimmed, ""));
    // What the key may reach is asked before whether the provider exists,
    // so a key learns nothing here about providers it was not given.
    let access = scope.map_or(Access::Every, |scope| scope.access(name));
    if access == Access::Refused {
        if snapshot.providers.contains_key(name) {
            gateway.note_refused_request(
                &client_name,
                name,
                "the client key may not reach this provider",
            );
        }
        return gateway_error(
            StatusCode::FORBIDDEN,
            "provider_not_granted",
            "this client key may not send requests to that provider; an administrator allows it with: homebase client scope <client> --add <provider>",
        );
    }
    let Some(entry) = snapshot.providers.get(name).cloned() else {
        return gateway_error(
            StatusCode::NOT_FOUND,
            "unknown_provider",
            "no provider is registered under that path prefix",
        );
    };
    if !entry.enabled {
        return gateway_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "provider_disabled",
            "this provider is disabled on the gateway",
        );
    }
    let provider_name = name.to_owned();

    let route = match route::resolve(&entry.provider, tail, req.uri().query()) {
        Ok(route) => route,
        Err(e @ RouteError::NotAllowed) => {
            return gateway_error(StatusCode::NOT_FOUND, "path_not_allowed", &e.to_string());
        }
        Err(e @ (RouteError::DotSegment | RouteError::Uri(_))) => {
            return gateway_error(StatusCode::BAD_REQUEST, "invalid_path", &e.to_string());
        }
    };
    let surface_kind = route.kind;
    let surface = surface_kind.as_str();
    let log_path = format!("/{tail}");
    let method = req.method().clone();
    // Some requests are the only place that says what was asked for.
    let endpoint = asked::endpoint(surface_kind, &method, tail);

    // A key that may use only some of this provider's models, or has a
    // limit that turns on the model or on what an answer used: look at the
    // request first, reading its body where that is where the answer is,
    // and forward it only if it passes. Every other request goes on unread.
    let limits = client.map_or(&[][..], |client| &client.limits[..]);
    let asks = limits::asks(limits, &provider_name);
    let check = admit::Check {
        models: match access {
            Access::Matching(patterns) => admit::Models::Allowed(patterns),
            _ if asks.model => admit::Models::Named,
            _ => admit::Models::Any,
        },
        usage: asks.usage,
    };
    let mut named = Vec::new();
    let mut session = None;
    if check.applies() {
        match admit::admit(&check, surface_kind, &log_path[1..], req).await {
            Ok(admitted) => {
                req = admitted.req;
                named = admitted.models;
                session = admitted.session;
            }
            Err(refusal) => {
                if let admit::Refusal::NotGranted(model) = &refusal {
                    gateway.note_refused_request(
                        &client_name,
                        &provider_name,
                        &format!("the client key may not use the model {model:?}"),
                    );
                }
                return refusal.answer(&check);
            }
        }
    }
    // Then the limits themselves. A request that is let through is counted
    // under those on requests now, and under the others when it has ended.
    let now = crate::store::now();
    let let_through = match session {
        // A Responses session asks for a response in each message, and each
        // is counted as it is read: opening the session is not one more.
        Some(gate::Mode::Responses) => gateway
            .limits
            .check(limits, &provider_name, &named, now)
            .map(|()| None),
        _ => gateway.limits.admit(limits, &provider_name, &named, now),
    };
    let charge = match let_through {
        Ok(charge) => charge,
        Err(over) => {
            gateway.note_limit_reached(&client_name, &over);
            return over.answer();
        }
    };
    // What the client sends in a session that was opened on those terms is
    // read as it passes, and held to them.
    let read = session.map(|mode| {
        let models = match check.models {
            admit::Models::Allowed(patterns) => gate::Held::Allowed(patterns.to_vec()),
            admit::Models::Named | admit::Models::Any => gate::Held::Named,
        };
        let limits = limits.to_vec();
        let count = {
            let (gateway, limits) = (gateway.clone(), limits.clone());
            let (provider, client) = (provider_name.clone(), client_name.clone());
            move |model: &str| {
                let model = [model.to_owned()];
                gateway
                    .limits
                    .admit(&limits, &provider, &model, crate::store::now())
                    .map(drop)
                    .map_err(|over| {
                        gateway.note_limit_reached(&client, &over);
                        gate::Stop {
                            kind: over.kind(),
                            status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                            message: over.message(),
                            model: None,
                        }
                    })
            }
        };
        let rules = gate::Rules {
            mode,
            models,
            usage: check.usage,
            count: Box::new(count),
        };
        (rules, limits, named.first().cloned())
    });

    let upgrade = is_upgrade(req.headers())
        .then(|| req.headers().get(UPGRADE).cloned())
        .flatten();
    let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));

    let (parts, body) = req.into_parts();
    let asked = endpoint
        .and_then(|endpoint| asked::reader(endpoint, &parts.headers))
        .map(|reader| Arc::new(Mutex::new(reader)));
    let mut headers = upstream_headers(parts.headers, upgrade.clone());
    // Messages that are read have to arrive as they were written, so the
    // client's offer to compress them is not passed on.
    if read.is_some() {
        headers.remove(SEC_WEBSOCKET_EXTENSIONS);
    }
    if let Err(e) = attach_credential(&mut headers, &entry, &route) {
        let kind = match e {
            CredentialError::OriginNotBound => "key_not_bound_to_origin",
            CredentialError::NotAHeaderValue => "invalid_provider_key",
        };
        tracing::warn!(provider = %provider_name, surface, kind, "refusing to send the provider key");
        return gateway_error(StatusCode::BAD_GATEWAY, kind, &e.to_string());
    }

    let timeouts = entry.provider.timeouts;
    let summary = RequestSummary {
        provider: provider_name.clone(),
        surface: surface.to_owned(),
        client: client_name.clone(),
        method: method.to_string(),
        path: log_path.clone(),
        status: 0,
        bytes: 0,
        ms: 0,
        completed: false,
        usage: None,
        rpc_method: None,
        rpc_name: None,
        remote,
    };
    // A provider that signs its requests in place of a key: the signature
    // covers a hash of the body, so the body is held to its end, and what
    // is about to be sent is signed. The same bytes then go on.
    let body = match &entry.provider.sign {
        None => body,
        Some(sign) => {
            // The gateway's own answer, recorded as a request that got
            // no further.
            let refuse = |status: StatusCode, kind: &'static str, message: &str| {
                let mut summary = summary.clone();
                summary.status = status.as_u16();
                gateway.finished(summary, charge.as_deref());
                gateway_error(status, kind, message)
            };
            let held = if upgrade.is_some() {
                bytes::Bytes::new()
            } else {
                match axum::body::to_bytes(body, unified::BODY_LIMIT).await {
                    Ok(held) => held,
                    Err(_) => {
                        return refuse(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "body_too_large",
                            "the request body could not be read, or is larger than the gateway holds to sign a request for this provider",
                        );
                    }
                }
            };
            let credentials = match gateway.aws.credentials(&sign.region).await {
                Ok(credentials) => credentials,
                Err(why) => {
                    // Why is for the administrator, not for the sender.
                    tracing::warn!(provider = %provider_name, region = %sign.region, error = %why, "no AWS credentials to sign a request with");
                    return refuse(
                        StatusCode::BAD_GATEWAY,
                        "provider_credentials_unavailable",
                        "the gateway has no AWS credentials to sign a request to this provider with; its log says why",
                    );
                }
            };
            if let Err(e) = crate::sigv4::sign(
                &parts.method,
                &route.uri,
                &mut headers,
                &held,
                &credentials,
                sign,
                std::time::SystemTime::now(),
            ) {
                tracing::warn!(provider = %provider_name, surface, error = %e, "could not sign a request");
                return match e {
                    crate::sigv4::SignError::NotText(_) => refuse(
                        StatusCode::BAD_REQUEST,
                        "header_not_signable",
                        &e.to_string(),
                    ),
                    _ => refuse(
                        StatusCode::BAD_GATEWAY,
                        "request_not_signable",
                        &e.to_string(),
                    ),
                };
            }
            Body::from(held)
        }
    };
    // An upgrade request carries no body, and must go over HTTP/1.1.
    let (client, body) = match (&upgrade, &asked) {
        (Some(_), _) => (&entry.clients.h1, Body::empty()),
        (None, Some(reader)) => (
            &entry.clients.main,
            Body::new(Watched::new(body, reader.clone())),
        ),
        (None, None) => (&entry.clients.main, body),
    };
    let mut upstream_req = Request::new(body);
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = route.uri;
    *upstream_req.headers_mut() = headers;

    let Sent {
        response: mut upstream_resp,
        mut summary,
        started,
        open,
    } = match send(
        &gateway,
        client,
        upstream_req,
        timeouts.first_byte,
        summary,
        Far::Provider(charge.as_deref()),
    )
    .await
    {
        Ok(sent) => sent,
        Err(answer) => return answer,
    };
    let status = upstream_resp.status();

    // Protocol upgrade accepted: hand both sockets to a byte-for-byte relay.
    if let (Some(client_upgrade), StatusCode::SWITCHING_PROTOCOLS) = (client_upgrade, status) {
        if read.is_some()
            && upstream_resp
                .headers()
                .contains_key(SEC_WEBSOCKET_EXTENSIONS)
        {
            tracing::warn!(provider = %provider_name, "the provider turned on a WebSocket extension nobody offered");
            summary.ms = started.elapsed().as_millis() as u64;
            gateway.finished(summary, charge.as_deref());
            return gateway_error(
                StatusCode::BAD_GATEWAY,
                "scope_not_enforceable",
                "the provider turned on a WebSocket extension the gateway did not offer, so it cannot read which model each message of the session is for",
            );
        }
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
        let relay_gateway = gateway.clone();
        let (rules, session_limits, session_model) = match read {
            Some((rules, limits, model)) => (Some(rules), Some(limits), model),
            None => (None, None, None),
        };
        let relay_client = client_name.clone();
        // Read what the session used from what the provider sends, when it
        // is of a kind that says.
        let reader = upgrade.as_ref().and_then(|protocol| {
            session::plan(
                surface_kind,
                protocol,
                parts.uri.query(),
                upstream_resp.headers(),
            )
        });
        tokio::spawn(async move {
            // Open for as long as the session is.
            let _open = open;
            let (client_io, upstream_io) = match tokio::try_join!(client_upgrade, upstream_upgrade)
            {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(provider = %summary.provider, error = %e, "upgrade failed");
                    return;
                }
            };
            let mut client_io = Gate::new(TokioIo::new(client_io), rules);
            let mut upstream_io = Tapped::new(TokioIo::new(upstream_io), reader);
            let outcome = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
            summary.ms = started.elapsed().as_millis() as u64;
            // A session the gateway ended: say why, where it can be said.
            if let Some(stop) = client_io.stopped().cloned() {
                tracing::info!(provider = %summary.provider, kind = stop.kind, "ended a WebSocket session");
                if let Some(model) = &stop.model {
                    relay_gateway.note_refused_request(
                        &relay_client,
                        &summary.provider,
                        &format!("the client key may not use the model {model:?}"),
                    );
                }
                client_io.tell().await;
            }
            match outcome {
                Ok((up, down)) => {
                    tracing::info!(provider = %summary.provider, bytes_up = up, bytes_down = down, ms = summary.ms, "upgraded connection closed");
                    summary.bytes = up + down;
                    summary.completed = true;
                }
                Err(e) => {
                    tracing::info!(provider = %summary.provider, error = %e, "upgraded connection ended");
                }
            }
            // A session is recorded once for each model it used: the first
            // record is the session itself, and the others carry only what
            // another model used in it.
            let mut used = upstream_io.finish().into_iter();
            summary.usage = used.next();
            // A session whose messages were read is counted model by model,
            // each part under the limits that cover its own model; any
            // other under the limits it was opened under.
            let counted_under = |summary: &RequestSummary| match &session_limits {
                Some(limits) => {
                    let model = summary
                        .usage
                        .as_ref()
                        .and_then(|usage| usage.model.as_deref());
                    session_charge(
                        limits,
                        &summary.provider,
                        model.or(session_model.as_deref()),
                    )
                }
                None => charge.clone(),
            };
            let under = counted_under(&summary);
            relay_gateway.finished(summary.clone(), under.as_deref());
            for usage in used {
                let part = RequestSummary {
                    bytes: 0,
                    usage: Some(usage),
                    ..summary.clone()
                };
                let under = counted_under(&part);
                relay_gateway.finished_part(part, under.as_deref());
            }
        });

        // Pass the handshake response through, including its upgrade headers.
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *resp.headers_mut() = std::mem::take(upstream_resp.headers_mut());
        return resp;
    }

    let (mut parts, incoming) = upstream_resp.into_parts();
    // Read usage from a copy of the answer, when it is of a kind that has any.
    let tap = usage::plan(surface_kind, &method, status, &parts.headers)
        .map(|plan| plan.transcript(endpoint == Some(Endpoint::Transcription)))
        .map(|plan| Tap::start(plan, gateway.clone(), charge.clone()));
    strip_hop_by_hop(&mut parts.headers);
    parts.version = Version::HTTP_11;
    let info = StreamInfo {
        summary,
        started,
        gateway,
        // What was asked for was used only if the provider went on to do it.
        asked: asked.filter(|_| status.is_success()),
        called: None,
        charge,
        _open: open,
    };
    Response::from_parts(
        parts,
        Body::new(ObservedBody::new(incoming, timeouts.idle, info, tap)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::try_from(*k).unwrap(),
                HeaderValue::try_from(*v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn reads_the_client_key_from_either_header() {
        assert_eq!(
            presented_key(&headers(&[("authorization", "Bearer abc")])),
            Some("abc")
        );
        assert_eq!(
            presented_key(&headers(&[("authorization", "bearer abc")])),
            Some("abc")
        );
        assert_eq!(
            presented_key(&headers(&[("x-api-key", "abc")])),
            Some("abc")
        );
        assert_eq!(
            presented_key(&headers(&[("authorization", "Basic abc")])),
            None
        );
        assert_eq!(presented_key(&headers(&[])), None);
    }

    #[test]
    fn strips_the_callers_credential_and_identifying_headers() {
        let incoming = headers(&[
            ("authorization", "Bearer client-key"),
            ("x-api-key", "client-key"),
            ("host", "gateway.example"),
            ("connection", "keep-alive, x-private"),
            ("x-private", "1"),
            ("tailscale-user-login", "someone@example.com"),
            ("x-forwarded-for", "100.64.0.1"),
            ("expect", "100-continue"),
            ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "a,b"),
            ("accept-encoding", "gzip, br"),
            ("content-length", "12"),
        ]);
        let out = upstream_headers(incoming, None);
        for gone in [
            "authorization",
            "x-api-key",
            "host",
            "connection",
            "x-private",
            "tailscale-user-login",
            "x-forwarded-for",
            "expect",
        ] {
            assert!(!out.contains_key(gone), "{gone} should have been removed");
        }
        // Everything the provider needs passes through verbatim.
        assert_eq!(out["anthropic-version"], "2023-06-01");
        assert_eq!(out["anthropic-beta"], "a,b");
        assert_eq!(out["accept-encoding"], "gzip, br");
        assert_eq!(out["content-length"], "12");

        let ws = upstream_headers(
            HeaderMap::new(),
            Some(HeaderValue::from_static("websocket")),
        );
        assert_eq!(ws["connection"], "upgrade");
        assert_eq!(ws["upgrade"], "websocket");
    }

    #[test]
    fn detects_upgrade_requests() {
        assert!(is_upgrade(&headers(&[
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "websocket")
        ])));
        assert!(!is_upgrade(&headers(&[("upgrade", "websocket")])));
        assert!(!is_upgrade(&headers(&[("connection", "upgrade")])));
    }
}
