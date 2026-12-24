//! The data plane: authenticate the caller, pick the upstream, swap the
//! credential, and forward bytes in both directions without touching them.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Body;
use axum::extract::State;
use homebase_api::RequestSummary;
use http::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Version};
use hyper_util::rt::TokioIo;

use crate::asked::{self, Endpoint, Watched};
use crate::body::{ObservedBody, StreamInfo, Tap};
use crate::config::{Auth, uri_origin};
use crate::gateway::{Gateway, ProviderEntry};
use crate::route::{self, Route, RouteError};
use crate::session::{self, Tapped};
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
    resp
}

fn is_upgrade(headers: &HeaderMap) -> bool {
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
    let Some(key) = &entry.provider.api_key else {
        return Ok(());
    };
    if auth.0.is_empty() {
        return Ok(());
    }
    if let Some(bound) = &entry.key_origins {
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

/// The part of `path` after `/v1/`, if it is under the all-providers address.
fn unified_tail(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?.strip_prefix(unified::PREFIX)?;
    rest.strip_prefix('/')
}

pub async fn handle(State(gateway): State<Arc<Gateway>>, mut req: Request<Body>) -> Response<Body> {
    let snapshot = gateway.snapshot();

    let client_name = match snapshot.find_client(req.headers()) {
        Some(client) => client.name.clone(),
        None if snapshot.open_access && !came_through_a_proxy(req.headers()) => "-".to_owned(),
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

    // The address for all providers: find the one this request means, and
    // carry on as if it had been sent there.
    if let Some(tail) = unified_tail(req.uri().path()) {
        let tail = tail.to_owned();
        req = match unified::prepare(&gateway, &snapshot, req, &tail).await {
            Ok(req) => req,
            Err(answer) => return answer,
        };
    }

    let path = req.uri().path();
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let (name, tail) = trimmed.split_once('/').unwrap_or((trimmed, ""));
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

    let upgrade = is_upgrade(req.headers())
        .then(|| req.headers().get(UPGRADE).cloned())
        .flatten();
    let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));

    let (parts, body) = req.into_parts();
    let asked = endpoint
        .and_then(|endpoint| asked::reader(endpoint, &parts.headers))
        .map(|reader| Arc::new(Mutex::new(reader)));
    let mut headers = upstream_headers(parts.headers, upgrade.clone());
    if let Err(e) = attach_credential(&mut headers, &entry, &route) {
        let kind = match e {
            CredentialError::OriginNotBound => "key_not_bound_to_origin",
            CredentialError::NotAHeaderValue => "invalid_provider_key",
        };
        tracing::warn!(provider = %provider_name, surface, kind, "refusing to send the provider key");
        return gateway_error(StatusCode::BAD_GATEWAY, kind, &e.to_string());
    }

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

    let started = Instant::now();
    let timeouts = entry.provider.timeouts;
    let mut summary = RequestSummary {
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
    };
    let failed = |mut summary: RequestSummary, status: StatusCode| {
        summary.status = status.as_u16();
        summary.ms = started.elapsed().as_millis() as u64;
        gateway.finished(summary);
    };

    let mut upstream_resp = match tokio::time::timeout(
        timeouts.first_byte,
        client.request(upstream_req),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => {
            tracing::warn!(provider = %provider_name, surface, %method, path = %log_path, error = %e, connect = e.is_connect(), "upstream request failed");
            let message = if e.is_connect() {
                "could not connect to the provider"
            } else {
                "the provider connection failed before a response arrived"
            };
            failed(summary, StatusCode::BAD_GATEWAY);
            return gateway_error(StatusCode::BAD_GATEWAY, "upstream_unreachable", message);
        }
        Err(_) => {
            tracing::warn!(provider = %provider_name, surface, %method, path = %log_path, timeout = ?timeouts.first_byte, "upstream sent no response headers in time");
            failed(summary, StatusCode::GATEWAY_TIMEOUT);
            return gateway_error(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                "the provider did not start responding within first_byte_timeout_secs",
            );
        }
    };

    let status = upstream_resp.status();
    summary.status = status.as_u16();
    tracing::info!(
        provider = %provider_name,
        surface,
        client = %client_name,
        %method,
        path = %log_path,
        status = status.as_u16(),
        ttfb_ms = started.elapsed().as_millis() as u64,
        "upstream responded"
    );

    // Protocol upgrade accepted: hand both sockets to a byte-for-byte relay.
    if let (Some(client_upgrade), StatusCode::SWITCHING_PROTOCOLS) = (client_upgrade, status) {
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
        let relay_gateway = gateway.clone();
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
            let (client_io, upstream_io) = match tokio::try_join!(client_upgrade, upstream_upgrade)
            {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!(provider = %summary.provider, error = %e, "upgrade failed");
                    return;
                }
            };
            let mut client_io = TokioIo::new(client_io);
            let mut upstream_io = Tapped::new(TokioIo::new(upstream_io), reader);
            let outcome = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
            summary.ms = started.elapsed().as_millis() as u64;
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
            relay_gateway.finished(summary.clone());
            for usage in used {
                relay_gateway.finished(RequestSummary {
                    bytes: 0,
                    usage: Some(usage),
                    ..summary.clone()
                });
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
        .map(|plan| Tap::start(plan, gateway.clone()));
    strip_hop_by_hop(&mut parts.headers);
    parts.version = Version::HTTP_11;
    let info = StreamInfo {
        summary,
        started,
        gateway,
        // What was asked for was used only if the provider went on to do it.
        asked: asked.filter(|_| status.is_success()),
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
