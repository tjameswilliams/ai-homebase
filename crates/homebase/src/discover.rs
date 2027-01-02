//! Telling opencode which MCP servers it may reach, so that it is pointed
//! at the gateway once and not at each server.
//!
//! opencode asks an address it is signed in to for settings of its own, in
//! two steps. `/.well-known/opencode` is open to anyone, and says how to
//! sign in and where the settings are; it is the same for every caller and
//! names no server. The settings themselves are given only for a client
//! key, and hold the MCP servers that key was granted. They carry no key:
//! opencode puts its own in place of `{env:HOMEBASE_CLIENT_KEY}`.
//!
//! opencode reads the settings again every ten minutes, so a server that is
//! registered, granted, switched off or removed here reaches every opencode
//! without a change on the machine it runs on.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use axum::{Router, http};
use http::header::{CACHE_CONTROL, HOST};
use http::uri::Authority;
use http::{HeaderValue, StatusCode};
use serde_json::{Map, Value, json};

use crate::gateway::Gateway;
use crate::mcp;
use crate::proxy::{gateway_error, presented_key};

/// Where opencode looks, on any address it is told to sign in to.
const MANIFEST: &str = "/.well-known/opencode";
const SETTINGS: &str = "/.well-known/opencode/config";

/// The name opencode keeps the client key under while it reads the settings.
const KEY_ENV: &str = "HOMEBASE_CLIENT_KEY";

/// Where the sign-in looks for the client key, under the home directory.
pub const KEY_FILE: &str = ".config/homebase/client.key";

/// What opencode runs, on the machine it is on, to be told the client key.
/// It may run in a background service with no terminal to ask at, so the key
/// is read from the environment or a file. This is a fixed text: nothing
/// from a request or the registry may ever become part of it.
const SIGN_IN: &str = r#"if [ -n "$HOMEBASE_CLIENT_KEY" ]; then printf %s "$HOMEBASE_CLIENT_KEY"; else cat "$HOME/.config/homebase/client.key"; fi"#;

pub fn router() -> Router<Arc<Gateway>> {
    Router::new()
        .route(MANIFEST, get(manifest))
        .route(SETTINGS, get(settings))
}

/// The gateway's address as the caller wrote it, which is one that works
/// from where the caller is. A proxy in front, such as Tailscale Serve, says
/// whether that was HTTPS.
fn own_address(req: &Request) -> Option<String> {
    let named = match req.headers().get(HOST) {
        Some(host) => host.to_str().ok()?.parse().ok()?,
        None => req.uri().authority()?.clone(),
    };
    let named: Authority = named;
    if named.as_str().contains('@') {
        return None;
    }
    let https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|proto| proto.to_str().ok())
        .is_some_and(|proto| proto.eq_ignore_ascii_case("https"));
    let scheme = if https { "https" } else { "http" };
    Some(format!("{scheme}://{named}"))
}

fn no_address() -> Response<Body> {
    gateway_error(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "the request does not say which address it was sent to",
    )
}

/// An answer that depends on who asks and where, so nothing may keep it.
fn answer(value: Value) -> Response {
    let mut response = Json(value).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn manifest(req: Request) -> Response {
    let Some(base) = own_address(&req) else {
        return no_address();
    };
    answer(json!({
        "auth": { "command": ["sh", "-c", SIGN_IN], "env": KEY_ENV },
        "remote_config": {
            "url": format!("{base}{SETTINGS}"),
            "headers": { "Authorization": format!("Bearer {{env:{KEY_ENV}}}") },
        },
    }))
}

async fn settings(State(gateway): State<Arc<Gateway>>, req: Request) -> Response {
    let snapshot = gateway.snapshot();
    let client = match snapshot.find_client(req.headers()) {
        Some(client) => client,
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
    if let Some(why) = client.unusable(crate::store::now()) {
        return gateway_error(StatusCode::UNAUTHORIZED, why.kind(), why.message());
    }
    let Some(base) = own_address(&req) else {
        return no_address();
    };
    let servers: Map<String, Value> = snapshot
        .mcp_servers
        .iter()
        .filter(|(name, entry)| entry.enabled && client.may_reach(name))
        .map(|(name, _)| {
            let server = json!({
                "type": "remote",
                "url": format!("{base}{}/{name}", mcp::PATH),
                // The client key is the credential; without this opencode
                // would try to sign in with OAuth when it is refused.
                "oauth": false,
                "headers": { "Authorization": format!("Bearer {{env:{KEY_ENV}}}") },
            });
            (name.clone(), server)
        })
        .collect();
    answer(json!({ "mcp": { "servers": servers } }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(headers: &[(&str, &str)]) -> Option<String> {
        let mut req = Request::builder().uri(MANIFEST);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        own_address(&req.body(Body::empty()).unwrap())
    }

    #[test]
    fn the_address_is_the_one_the_caller_used() {
        assert_eq!(
            asked(&[("host", "127.0.0.1:8787")]).as_deref(),
            Some("http://127.0.0.1:8787")
        );
        assert_eq!(
            asked(&[
                ("host", "box.example.ts.net:8787"),
                ("x-forwarded-proto", "https")
            ])
            .as_deref(),
            Some("https://box.example.ts.net:8787")
        );
        assert_eq!(asked(&[]), None);
        assert_eq!(asked(&[("host", "someone@elsewhere.example")]), None);
        assert_eq!(asked(&[("host", "a b")]), None);
    }

    #[test]
    fn the_sign_in_reads_the_places_the_documentation_names() {
        assert!(SIGN_IN.contains(KEY_ENV));
        assert!(SIGN_IN.contains(KEY_FILE));
    }
}
