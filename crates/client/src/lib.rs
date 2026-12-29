//! A typed client for the homebase admin API.
//!
//! It reaches the daemon over its admin unix socket (no key needed; file
//! permissions decide who may connect) or over HTTP(S) with a client key.

pub mod locate;

use std::path::PathBuf;

use bytes::{Bytes, BytesMut};
use homebase_api::{
    AddPasskey, AskPage, AuditEntry, Awaiting, BalanceView, ClientConfig, ClientView, CreateClient,
    CreateMcpServer, CreateProvider, CreatedClient, Enrolment, ErrorBody, Event, LimitSpec,
    LimitView, McpServerView, McpTestResult, ModelsView, PageLink, PasskeyView, PendingChange,
    ProviderView, RequestRecord, RotateClient, SetAnchor, SetKey, SetLimits, Settings, Status,
    TemplateView, TestResult, UpdateClient, UpdateMcpServer, UpdateProvider, UsageBy, UsageReport,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_rustls::{ConfigBuilderExt, HttpsConnector};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::Serialize;
use serde::de::DeserializeOwned;

type HttpClient = hyper_util::client::legacy::Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The gateway answered with an error of its own.
    #[error("{message}")]
    Api {
        status: StatusCode,
        kind: String,
        message: String,
    },
    /// The gateway took the change and did not make it: it waits for a
    /// person to approve it with a passkey.
    #[error("this change waits for approval with a passkey{}", .0.approve_url.as_ref().map(|url| format!(": {url}")).unwrap_or_default())]
    ApprovalNeeded(Box<PendingChange>),
    #[error("could not reach the gateway at {endpoint}: {reason}")]
    Connect { endpoint: String, reason: String },
    #[error("the connection to the gateway failed: {0}")]
    Transport(String),
    #[error("the gateway sent something unexpected: {0}")]
    Protocol(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub enum Endpoint {
    /// The daemon's admin socket.
    Unix(PathBuf),
    /// `http://host:port` or `https://host`, with a client key.
    Http { base: String, token: Option<String> },
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Unix(path) => write!(f, "{}", path.display()),
            Endpoint::Http { base, .. } => f.write_str(base),
        }
    }
}

pub struct Client {
    endpoint: Endpoint,
    http: Option<HttpClient>,
}

impl Client {
    pub fn new(endpoint: Endpoint) -> Result<Self> {
        let http = match &endpoint {
            Endpoint::Unix(_) => None,
            Endpoint::Http { .. } => {
                let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| Error::Transport(e.to_string()))?
                .with_native_roots()
                .map_err(|e| Error::Transport(e.to_string()))?
                .with_no_client_auth();
                let connector = hyper_rustls::HttpsConnectorBuilder::new()
                    .with_tls_config(tls)
                    .https_or_http()
                    .enable_http1()
                    .build();
                Some(
                    hyper_util::client::legacy::Client::builder(TokioExecutor::new())
                        .build(connector),
                )
            }
        };
        Ok(Self { endpoint, http })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        accept: &'static str,
        last_event_id: Option<u64>,
    ) -> Result<Response<Incoming>> {
        self.send_raw(
            method,
            &format!("/api/v1{path}"),
            body,
            accept,
            last_event_id,
            &[],
        )
        .await
    }

    /// Send a request to a path given in full.
    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        accept: &'static str,
        last_event_id: Option<u64>,
        headers: &[(&str, &str)],
    ) -> Result<Response<Incoming>> {
        let mut builder = Request::builder().method(method).header("accept", accept);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        if let Some(id) = last_event_id {
            builder = builder.header("last-event-id", id);
        }
        let body = Full::new(Bytes::from(body.unwrap_or_default()));
        let connect_error = |reason: String| Error::Connect {
            endpoint: self.endpoint.to_string(),
            reason,
        };

        match &self.endpoint {
            Endpoint::Unix(socket) => {
                let stream = tokio::net::UnixStream::connect(socket)
                    .await
                    .map_err(|e| connect_error(e.to_string()))?;
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .map_err(|e| connect_error(e.to_string()))?;
                tokio::spawn(connection);
                let request = builder
                    .uri(path)
                    .header("host", "localhost")
                    .body(body)
                    .map_err(|e| Error::Protocol(e.to_string()))?;
                sender
                    .send_request(request)
                    .await
                    .map_err(|e| Error::Transport(e.to_string()))
            }
            Endpoint::Http { base, token } => {
                if let Some(token) = token {
                    builder = builder.header("authorization", format!("Bearer {token}"));
                }
                let request = builder
                    .uri(format!("{}{path}", base.trim_end_matches('/')))
                    .body(body)
                    .map_err(|e| Error::Protocol(format!("invalid gateway URL: {e}")))?;
                let http = self.http.as_ref().expect("built with the endpoint");
                http.request(request).await.map_err(|e| {
                    if e.is_connect() {
                        connect_error(e.to_string())
                    } else {
                        Error::Transport(e.to_string())
                    }
                })
            }
        }
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Option<T>> {
        let response = self
            .send(method, path, body, "application/json", None)
            .await?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| Error::Transport(e.to_string()))?
            .to_bytes();
        if !status.is_success() {
            return Err(api_error(status, &bytes));
        }
        if status == StatusCode::ACCEPTED {
            return Err(serde_json::from_slice::<Awaiting>(&bytes)
                .map(|awaiting| Error::ApprovalNeeded(Box::new(awaiting.pending)))
                .unwrap_or_else(|e| Error::Protocol(e.to_string())));
        }
        if status == StatusCode::NO_CONTENT || bytes.is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| Error::Protocol(e.to_string()))
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.call(Method::GET, path, None).await?.ok_or_else(empty)
    }

    async fn with_body<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let body = serde_json::to_vec(body).map_err(|e| Error::Protocol(e.to_string()))?;
        self.call(method, path, Some(body)).await?.ok_or_else(empty)
    }

    // -- the API ------------------------------------------------------------

    pub async fn status(&self) -> Result<Status> {
        self.get("/status").await
    }

    pub async fn templates(&self) -> Result<Vec<TemplateView>> {
        self.get("/templates").await
    }

    pub async fn providers(&self) -> Result<Vec<ProviderView>> {
        self.get("/providers").await
    }

    pub async fn provider(&self, name: &str) -> Result<ProviderView> {
        self.get(&format!("/providers/{name}")).await
    }

    pub async fn create_provider(&self, req: &CreateProvider) -> Result<ProviderView> {
        self.with_body(Method::POST, "/providers", req).await
    }

    pub async fn update_provider(&self, name: &str, req: &UpdateProvider) -> Result<ProviderView> {
        self.with_body(Method::PATCH, &format!("/providers/{name}"), req)
            .await
    }

    pub async fn remove_provider(&self, name: &str) -> Result<()> {
        self.call::<serde_json::Value>(Method::DELETE, &format!("/providers/{name}"), None)
            .await
            .map(|_| ())
    }

    /// Store a provider key. This is the only call that sends one.
    pub async fn set_key(&self, name: &str, key: &str) -> Result<ProviderView> {
        let req = SetKey {
            key: key.to_owned(),
        };
        self.with_body(Method::PUT, &format!("/providers/{name}/key"), &req)
            .await
    }

    pub async fn clear_key(&self, name: &str) -> Result<ProviderView> {
        self.call(Method::DELETE, &format!("/providers/{name}/key"), None)
            .await?
            .ok_or_else(empty)
    }

    pub async fn models(&self, name: &str, refresh: bool) -> Result<ModelsView> {
        self.get(&format!("/providers/{name}/models?refresh={refresh}"))
            .await
    }

    /// The balance of every provider, each labelled with where it came from.
    pub async fn balances(&self) -> Result<Vec<BalanceView>> {
        self.get("/balances").await
    }

    pub async fn balance(&self, name: &str) -> Result<BalanceView> {
        self.get(&format!("/providers/{name}/balance")).await
    }

    /// Ask the provider for its balance now.
    pub async fn refresh_balance(&self, name: &str) -> Result<BalanceView> {
        self.call(
            Method::POST,
            &format!("/providers/{name}/balance/refresh"),
            None,
        )
        .await?
        .ok_or_else(empty)
    }

    /// Record a balance read off the provider's own site, to estimate from.
    pub async fn set_anchor(&self, name: &str, anchor: &SetAnchor) -> Result<BalanceView> {
        self.with_body(
            Method::PUT,
            &format!("/providers/{name}/balance/anchor"),
            anchor,
        )
        .await
    }

    pub async fn clear_anchor(&self, name: &str) -> Result<BalanceView> {
        self.call(
            Method::DELETE,
            &format!("/providers/{name}/balance/anchor"),
            None,
        )
        .await?
        .ok_or_else(empty)
    }

    /// Totals for the requests from `since` up to `until` (Unix seconds).
    pub async fn usage(
        &self,
        since: i64,
        until: i64,
        provider: Option<&str>,
        by: &[UsageBy],
    ) -> Result<UsageReport> {
        self.usage_of(since, until, provider, None, by).await
    }

    /// As [`Client::usage`], for every client key or for the one named.
    pub async fn usage_of(
        &self,
        since: i64,
        until: i64,
        provider: Option<&str>,
        client: Option<&str>,
        by: &[UsageBy],
    ) -> Result<UsageReport> {
        let by: Vec<&str> = by.iter().map(|b| b.as_str()).collect();
        let mut path = format!("/usage?since={since}&until={until}&by={}", by.join(","));
        if let Some(provider) = provider {
            path.push_str("&provider=");
            path.push_str(provider);
        }
        if let Some(client) = client {
            path.push_str("&client=");
            path.push_str(client);
        }
        self.get(&path).await
    }

    /// The most recent requests in the gateway's log, newest first.
    pub async fn requests(&self, limit: u32, provider: Option<&str>) -> Result<Vec<RequestRecord>> {
        self.requests_of(limit, provider, None).await
    }

    /// As [`Client::requests`], for every client key or for the one named.
    pub async fn requests_of(
        &self,
        limit: u32,
        provider: Option<&str>,
        client: Option<&str>,
    ) -> Result<Vec<RequestRecord>> {
        let mut path = format!("/requests?limit={limit}");
        if let Some(provider) = provider {
            path.push_str("&provider=");
            path.push_str(provider);
        }
        if let Some(client) = client {
            path.push_str("&client=");
            path.push_str(client);
        }
        self.get(&path).await
    }

    pub async fn test(&self, name: &str) -> Result<TestResult> {
        self.call(Method::POST, &format!("/providers/{name}/test"), None)
            .await?
            .ok_or_else(empty)
    }

    pub async fn client_config(
        &self,
        name: &str,
        gateway_url: Option<&str>,
    ) -> Result<ClientConfig> {
        let query = gateway_url
            .map(|url| format!("?gateway_url={}", encode_query(url)))
            .unwrap_or_default();
        self.get(&format!("/providers/{name}/client-config{query}"))
            .await
    }

    pub async fn clients(&self) -> Result<Vec<ClientView>> {
        self.get("/clients").await
    }

    pub async fn create_client(&self, req: &CreateClient) -> Result<CreatedClient> {
        self.with_body(Method::POST, "/clients", req).await
    }

    pub async fn remove_client(&self, name: &str) -> Result<()> {
        self.call::<serde_json::Value>(Method::DELETE, &format!("/clients/{name}"), None)
            .await
            .map(|_| ())
    }

    /// Give a client key a new secret, which is in the answer and cannot
    /// be read again.
    pub async fn rotate_client(&self, name: &str, req: &RotateClient) -> Result<CreatedClient> {
        self.with_body(Method::POST, &format!("/clients/{name}/rotate"), req)
            .await
    }

    /// Stop the secret a client key had before it was rotated.
    pub async fn end_old_key(&self, name: &str) -> Result<ClientView> {
        self.call(Method::DELETE, &format!("/clients/{name}/old-key"), None)
            .await?
            .ok_or_else(empty)
    }

    /// Replace the MCP servers a client key may reach.
    pub async fn set_client_grants(&self, name: &str, mcp: &[String]) -> Result<ClientView> {
        let req = UpdateClient {
            mcp: Some(mcp.to_vec()),
            ..UpdateClient::default()
        };
        self.update_client(name, &req).await
    }

    /// Change a client key: what it may reach, whether it is switched off,
    /// when it expires, its note. What `req` leaves out stays as it is.
    pub async fn update_client(&self, name: &str, req: &UpdateClient) -> Result<ClientView> {
        self.with_body(Method::PATCH, &format!("/clients/{name}"), req)
            .await
    }

    /// A client key's limits, each with what has been used under it in its
    /// current period.
    pub async fn client_limits(&self, name: &str) -> Result<Vec<LimitView>> {
        self.get(&format!("/clients/{name}/limits")).await
    }

    /// Replace a client key's limits. A limit that stays, whatever its new
    /// amount, keeps what was counted under it.
    pub async fn set_client_limits(
        &self,
        name: &str,
        limits: &[LimitSpec],
    ) -> Result<Vec<LimitView>> {
        let req = SetLimits {
            limits: limits.to_vec(),
        };
        self.with_body(Method::PUT, &format!("/clients/{name}/limits"), &req)
            .await
    }

    // -- MCP servers --------------------------------------------------------

    pub async fn mcp_servers(&self) -> Result<Vec<McpServerView>> {
        self.get("/mcp-servers").await
    }

    pub async fn mcp_server(&self, name: &str) -> Result<McpServerView> {
        self.get(&format!("/mcp-servers/{name}")).await
    }

    pub async fn create_mcp_server(&self, req: &CreateMcpServer) -> Result<McpServerView> {
        self.with_body(Method::POST, "/mcp-servers", req).await
    }

    pub async fn update_mcp_server(
        &self,
        name: &str,
        req: &UpdateMcpServer,
    ) -> Result<McpServerView> {
        self.with_body(Method::PATCH, &format!("/mcp-servers/{name}"), req)
            .await
    }

    pub async fn remove_mcp_server(&self, name: &str) -> Result<()> {
        self.call::<serde_json::Value>(Method::DELETE, &format!("/mcp-servers/{name}"), None)
            .await
            .map(|_| ())
    }

    /// Store the key of an MCP server. Like [`Client::set_key`], it sends one.
    pub async fn set_mcp_key(&self, name: &str, key: &str) -> Result<McpServerView> {
        let req = SetKey {
            key: key.to_owned(),
        };
        self.with_body(Method::PUT, &format!("/mcp-servers/{name}/key"), &req)
            .await
    }

    pub async fn clear_mcp_key(&self, name: &str) -> Result<McpServerView> {
        self.call(Method::DELETE, &format!("/mcp-servers/{name}/key"), None)
            .await?
            .ok_or_else(empty)
    }

    /// Check that a proxied MCP server answers and accepts its key.
    pub async fn test_mcp_server(&self, name: &str) -> Result<McpTestResult> {
        self.call(Method::POST, &format!("/mcp-servers/{name}/test"), None)
            .await?
            .ok_or_else(empty)
    }

    /// Settings that point a harness at a proxied MCP server.
    pub async fn mcp_client_config(
        &self,
        name: &str,
        gateway_url: Option<&str>,
    ) -> Result<ClientConfig> {
        let query = gateway_url
            .map(|url| format!("?gateway_url={}", encode_query(url)))
            .unwrap_or_default();
        self.get(&format!("/mcp-servers/{name}/client-config{query}"))
            .await
    }

    /// Post one JSON message to the gateway's MCP server and return the
    /// answer as it came: status, content type and body. The answer is
    /// complete when this returns; the server does not hold streams open.
    pub async fn post_mcp(
        &self,
        message: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> Result<(StatusCode, Option<String>, Bytes)> {
        let response = self
            .send_raw(
                Method::POST,
                "/mcp",
                Some(message),
                "application/json, text/event-stream",
                None,
                headers,
            )
            .await?;
        let status = response.status();
        let content_type = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| Error::Transport(e.to_string()))?
            .to_bytes();
        Ok((status, content_type, body))
    }

    /// The changes waiting for approval; with `all`, the decided ones too.
    pub async fn pending(&self, all: bool) -> Result<Vec<PendingChange>> {
        self.get(&format!("/pending?all={all}")).await
    }

    pub async fn pending_change(&self, id: &str) -> Result<PendingChange> {
        self.get(&format!("/pending/{}", encode_query(id))).await
    }

    /// Take back a change that is waiting. There is no call that approves
    /// one: that takes a passkey, in a browser.
    pub async fn withdraw_pending(&self, id: &str) -> Result<PendingChange> {
        self.call(
            Method::DELETE,
            &format!("/pending/{}", encode_query(id)),
            None,
        )
        .await?
        .ok_or_else(empty)
    }

    pub async fn passkeys(&self) -> Result<Vec<PasskeyView>> {
        self.get("/passkeys").await
    }

    /// A link that signs one browser in to the gateway's status page.
    pub async fn web_link(&self, req: &AskPage) -> Result<PageLink> {
        self.with_body(Method::POST, "/web/link", req).await
    }

    /// A link to the page where a provider's key is entered. The key is
    /// typed there and never passes through this client.
    pub async fn key_page(&self, name: &str, req: &AskPage) -> Result<PageLink> {
        self.with_body(Method::POST, &format!("/providers/{name}/key/page"), req)
            .await
    }

    /// Ask to enrol a passkey. The first is allowed at once, on the admin
    /// socket only; later ones wait for approval like any sensitive change.
    pub async fn add_passkey(&self, req: &AddPasskey) -> Result<Enrolment> {
        self.with_body(Method::POST, "/passkeys", req).await
    }

    pub async fn remove_passkey(&self, which: &str) -> Result<()> {
        self.call::<serde_json::Value>(
            Method::DELETE,
            &format!("/passkeys/{}", encode_query(which)),
            None,
        )
        .await
        .map(|_| ())
    }

    pub async fn settings(&self) -> Result<Settings> {
        self.get("/settings").await
    }

    /// Set (or with `None`, clear) the address clients use to reach the gateway.
    pub async fn set_public_url(&self, url: Option<&str>) -> Result<Settings> {
        let body = Settings {
            public_url: url.map(str::to_owned),
            public_url_from_config: false,
        };
        self.with_body(Method::PUT, "/settings", &body).await
    }

    /// True when the gateway answers its health check. Needs no key.
    pub async fn healthy(&self) -> bool {
        match self
            .send_raw(Method::GET, "/healthz", None, "*/*", None, &[])
            .await
        {
            Ok(response) => response.status().is_success(),
            Err(_) => false,
        }
    }

    /// What the gateway counts, as text in the format monitoring systems
    /// collect.
    pub async fn metrics(&self) -> Result<String> {
        let response = self
            .send(Method::GET, "/metrics", None, "text/plain", None)
            .await?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| Error::Transport(e.to_string()))?
            .to_bytes();
        if !status.is_success() {
            return Err(api_error(status, &bytes));
        }
        String::from_utf8(bytes.to_vec()).map_err(|e| Error::Protocol(e.to_string()))
    }

    pub async fn audit(&self, limit: u32) -> Result<Vec<AuditEntry>> {
        self.get(&format!("/audit?limit={limit}")).await
    }

    /// Subscribe to the event feed. Pass the sequence number of the last event
    /// seen to be sent what was missed since.
    pub async fn events(&self, last_seen: Option<u64>) -> Result<EventStream> {
        let response = self
            // `mcp=1`: this build can read the events about MCP servers.
            .send(
                Method::GET,
                "/events?mcp=1",
                None,
                "text/event-stream",
                last_seen,
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|e| Error::Transport(e.to_string()))?
                .to_bytes();
            return Err(api_error(status, &bytes));
        }
        Ok(EventStream {
            body: response.into_body(),
            buffer: BytesMut::new(),
        })
    }
}

fn empty() -> Error {
    Error::Protocol("an empty response where a body was expected".into())
}

fn api_error(status: StatusCode, body: &[u8]) -> Error {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(parsed) => Error::Api {
            status,
            kind: parsed.error.kind,
            message: parsed.error.message,
        },
        Err(_) => Error::Api {
            status,
            kind: "unknown".into(),
            message: format!("the gateway answered HTTP {}", status.as_u16()),
        },
    }
}

/// Percent-encode a query-string value.
fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// The live event feed, decoded from Server-Sent Events.
pub struct EventStream {
    body: Incoming,
    buffer: BytesMut,
}

impl EventStream {
    /// The next event, or `None` when the gateway closes the feed.
    pub async fn next(&mut self) -> Option<Result<Event>> {
        loop {
            while let Some(end) = find_blank_line(&self.buffer) {
                let block = self.buffer.split_to(end);
                if let Some(event) = parse_block(&block) {
                    return Some(event);
                }
            }
            match self.body.frame().await {
                None => return None,
                Some(Err(e)) => return Some(Err(Error::Transport(e.to_string()))),
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        self.buffer.extend_from_slice(data);
                    }
                }
            }
        }
    }
}

/// The index just past the first blank line (`\n\n`) in `buffer`.
fn find_blank_line(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|w| w == b"\n\n").map(|i| i + 2)
}

/// One SSE block: the `data:` lines joined, parsed as an [`Event`]. Comment
/// blocks (keep-alives) yield nothing.
fn parse_block(block: &[u8]) -> Option<Result<Event>> {
    let text = std::str::from_utf8(block).ok()?;
    let data: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(|rest| rest.strip_prefix(' ').unwrap_or(rest))
        .collect();
    if data.is_empty() {
        return None;
    }
    Some(serde_json::from_str(&data.join("\n")).map_err(|e| Error::Protocol(e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebase_api::EventKind;

    #[test]
    fn decodes_sse_blocks_and_skips_keep_alives() {
        assert!(parse_block(b":\n\n").is_none());
        let block = b"id: 3\nevent: reset\ndata: {\"seq\":3,\"ts_ms\":0,\"type\":\"reset\"}\n\n";
        let event = parse_block(block).unwrap().unwrap();
        assert_eq!(event.seq, 3);
        assert_eq!(event.kind, EventKind::Reset);
        assert!(parse_block(b"data: not json\n\n").unwrap().is_err());

        assert_eq!(find_blank_line(b"a\n\nb"), Some(3));
        assert_eq!(find_blank_line(b"a\nb"), None);
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(
            encode_query("https://gw.example:8443/a b"),
            "https%3A%2F%2Fgw.example%3A8443%2Fa%20b"
        );
    }

    #[test]
    fn gateway_errors_keep_their_type_and_message() {
        let body = br#"{"error":{"type":"conflict","message":"already exists"}}"#;
        let Error::Api {
            status,
            kind,
            message,
        } = api_error(StatusCode::CONFLICT, body)
        else {
            panic!("expected an API error")
        };
        assert_eq!(
            (status, kind.as_str(), message.as_str()),
            (StatusCode::CONFLICT, "conflict", "already exists")
        );
        assert!(matches!(
            api_error(StatusCode::BAD_GATEWAY, b"<html>"),
            Error::Api { .. }
        ));
    }
}
