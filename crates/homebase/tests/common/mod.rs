//! A mock provider and helpers that start the gateway in front of it.
#![allow(dead_code)]

pub mod passkey;

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use bytes::Bytes;
use futures_util::StreamExt;
use homebase::gateway::{Gateway, StateLocation};
use homebase::{Config, server};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};

pub const CLIENT_KEY: &str = "client-key-0123456789abcdef";
pub const UPSTREAM_KEY: &str = "upstream-key-do-not-leak";

pub struct Mock {
    pub addr: SocketAddr,
    /// Receives a message each time a streaming response is dropped by the
    /// mock's server, which happens when its client (the gateway) goes away.
    pub cancelled: mpsc::UnboundedReceiver<()>,
    /// Notified when the first bytes of an upload reach the mock.
    pub upload_seen: Arc<Notify>,
    /// How many times the model listing under `/m` was requested.
    pub model_listings: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct MockState {
    cancel_tx: mpsc::UnboundedSender<()>,
    upload_seen: Arc<Notify>,
    model_listings: Arc<AtomicUsize>,
}

pub fn now_micros() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros()
}

pub async fn spawn_mock() -> Mock {
    let (cancel_tx, cancelled) = mpsc::unbounded_channel();
    let upload_seen = Arc::new(Notify::new());
    let model_listings = Arc::new(AtomicUsize::new(0));
    let state = MockState {
        cancel_tx,
        upload_seen: upload_seen.clone(),
        model_listings: model_listings.clone(),
    };

    let app = Router::new()
        .route("/o/completions", post(timed_sse))
        .route("/o/audio/speech", post(endless_stream))
        .route("/o/embeddings", post(count_upload))
        .route("/o/moderations", post(rate_limited))
        .route("/o/images/generations", post(slow_headers))
        .route("/o/rerank", post(stalls_mid_body))
        .route("/o/realtime", get(ws_echo))
        .route("/rt/realtime", get(realtime))
        .route("/rt/realtime/other", get(other_session))
        .route("/rt/responses", get(responses_session))
        .route("/quiet", any(quiet_then_speaks))
        .route("/m/models", get(model_listing))
        .route("/m/balance", get(balance))
        .route("/claude/v1/models", get(anthropic_listing))
        .route("/metered/chat/completions", post(metered_chat))
        .route("/n/models", get(other_listing))
        .fallback(any(echo))
        .layer(DefaultBodyLimit::disable())
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Mock {
        addr,
        cancelled,
        upload_seen,
        model_listings,
    }
}

/// A gateway running in this process.
pub struct Running {
    pub addr: SocketAddr,
    pub gateway: Arc<Gateway>,
    /// The admin socket, when one was requested.
    pub socket: Option<PathBuf>,
    _dir: Option<tempfile::TempDir>,
}

impl Running {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

/// Start a gateway with an in-memory registry and no admin socket.
pub async fn spawn_gateway(config: Config) -> SocketAddr {
    spawn(config, false).await.addr
}

/// Start a gateway with an in-memory registry and an admin socket.
pub async fn spawn_with_socket(config: Config) -> Running {
    spawn(config, true).await
}

/// Start a gateway that keeps its registry in `state`, with an admin socket.
pub async fn spawn_in(config: Config, state: &std::path::Path) -> Running {
    spawn_at(config, StateLocation::Dir(state.to_owned()), true).await
}

async fn spawn(config: Config, with_socket: bool) -> Running {
    spawn_at(config, StateLocation::Memory, with_socket).await
}

async fn spawn_at(config: Config, state: StateLocation, with_socket: bool) -> Running {
    let gateway = Gateway::open(config, state).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (dir, socket, admin) = if with_socket {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let admin = server::bind_admin_socket(&path).unwrap();
        (Some(dir), Some(path), Some(admin))
    } else {
        (None, None, None)
    };
    let served = gateway.clone();
    tokio::spawn(async move {
        server::serve(listener, admin, served, std::future::pending())
            .await
            .unwrap();
    });
    Running {
        addr,
        gateway,
        socket,
        _dir: dir,
    }
}

/// Four providers declared in a config file, all pointing at the mock:
/// - `mock`: OpenAI surface (chat under `/o`, Responses under `/r`) and an
///   Anthropic surface under `/a`, with a provider key.
/// - `slow`: the same OpenAI surface with very short timeouts and no key.
/// - `voice`: a raw surface with a custom credential header.
/// - `dead`: an address nothing listens on.
pub fn config_for(mock: SocketAddr) -> Config {
    let text = format!(
        r#"
        [[clients]]
        name = "laptop"
        key_env = "CLIENT"

        [providers.mock]
        api_key_env = "UPSTREAM"
        [providers.mock.openai]
        base_url = "http://{mock}/o"
        responses_base_url = "http://{mock}/r"
        [providers.mock.anthropic]
        base_url = "http://{mock}/a"
        auth = "both"

        [providers.slow]
        connect_timeout_secs = 2
        first_byte_timeout_secs = 0.3
        idle_timeout_secs = 0.3
        [providers.slow.openai]
        base_url = "http://{mock}/o"

        [providers.voice]
        api_key_env = "UPSTREAM"
        [providers.voice.raw]
        base_url = "http://{mock}/raw"
        auth = {{ header = "xi-api-key" }}

        [providers.dead]
        connect_timeout_secs = 2
        [providers.dead.openai]
        base_url = "http://127.0.0.1:1"
        "#
    );
    Config::from_toml(&text, std::path::Path::new("."), &|name| match name {
        "CLIENT" => Some(CLIENT_KEY.to_owned()),
        "UPSTREAM" => Some(UPSTREAM_KEY.to_owned()),
        _ => None,
    })
    .unwrap()
}

// ---------------------------------------------------------------------------
// Mock handlers
// ---------------------------------------------------------------------------

/// A model listing that, like a real provider, insists on the right key.
async fn model_listing(State(state): State<MockState>, headers: HeaderMap) -> Response {
    state.model_listings.fetch_add(1, Ordering::SeqCst);
    let authorised = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {UPSTREAM_KEY}"));
    if !authorised {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({"error": {"message": "bad key"}})),
        )
            .into_response();
    }
    axum::Json(serde_json::json!({
        "object": "list",
        "data": [{"id": "model-b", "object": "model"}, {"id": "model-a", "object": "model"}],
    }))
    .into_response()
}

/// A prepaid balance in DeepSeek's shape, for the right key only.
async fn balance(headers: HeaderMap) -> Response {
    let authorised = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {UPSTREAM_KEY}"));
    if !authorised {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    axum::Json(serde_json::json!({
        "is_available": true,
        "balance_infos": [{"currency": "USD", "total_balance": "7.50"}],
    }))
    .into_response()
}

/// A chat answer that reports what it used: 1200 prompt tokens, 1000 of
/// them read from a cache, and 340 completion tokens.
async fn metered_chat() -> Response {
    axum::Json(serde_json::json!({
        "id": "c1",
        "model": "model-a",
        "choices": [{"message": {"role": "assistant", "content": "hi"}}],
        "usage": {
            "prompt_tokens": 1200,
            "completion_tokens": 340,
            "prompt_tokens_details": {"cached_tokens": 1000},
        },
    }))
    .into_response()
}

/// A model listing that behaves like Anthropic's: it refuses a request
/// without a version header, wants the key in `x-api-key`, and hands out 20
/// of its 25 models unless asked for more.
async fn anthropic_listing(
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if header("anthropic-version").is_none() {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"type": "error", "error": {
                "type": "invalid_request_error",
                "message": "anthropic-version: header is required",
            }})),
        )
            .into_response();
    }
    if header("x-api-key") != Some(UPSTREAM_KEY) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let limit: usize = query
        .get("limit")
        .and_then(|l| l.parse().ok())
        .unwrap_or(20);
    let data: Vec<_> = (1..=25usize)
        .take(limit)
        .map(|n| serde_json::json!({"type": "model", "id": format!("claude-test-{n:02}")}))
        .collect();
    axum::Json(serde_json::json!({"data": data, "has_more": limit < 25})).into_response()
}

/// A second provider's models: no key needed, and an id with a slash in it.
async fn other_listing() -> Response {
    axum::Json(serde_json::json!({
        "object": "list",
        "data": [{"id": "org/model-x", "object": "model"}],
    }))
    .into_response()
}

/// Reports exactly what the mock received, so tests can check what the gateway
/// sent upstream.
async fn echo(req: Request) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in req.headers() {
        let value = value.to_str().unwrap_or("<binary>").to_owned();
        headers
            .entry(name.as_str().to_owned())
            .and_modify(|v| {
                v.push_str(", ");
                v.push_str(&value);
            })
            .or_insert(value);
    }
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
        .await
        .unwrap();
    // A body that is not text is reported exactly when asked for: `?bytes=1`.
    let body_hex = query
        .as_deref()
        .is_some_and(|q| q.split('&').any(|pair| pair == "bytes=1"))
        .then(|| body.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let body = String::from_utf8_lossy(&body).into_owned();
    axum::Json(serde_json::json!({
        "method": method, "path": path, "query": query, "headers": headers, "body": body,
        "body_hex": body_hex,
    }))
    .into_response()
}

/// `n` SSE events, `gap_ms` apart, each carrying the time it was sent.
async fn timed_sse(Query(q): Query<HashMap<String, String>>) -> Response {
    let n: u32 = q.get("n").and_then(|v| v.parse().ok()).unwrap_or(10);
    let gap = Duration::from_millis(q.get("gap_ms").and_then(|v| v.parse().ok()).unwrap_or(100));
    let stream = futures_util::stream::unfold(0u32, move |i| async move {
        if i >= n {
            return None;
        }
        if i > 0 {
            tokio::time::sleep(gap).await;
        }
        let event = format!("event: tick\ndata: {}\n\n", now_micros());
        Some((Ok::<_, Infallible>(Bytes::from(event)), i + 1))
    });
    Response::builder()
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(Body::from_stream(stream))
        .unwrap()
}

struct DropGuard(mpsc::UnboundedSender<()>);
impl Drop for DropGuard {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// Sends a chunk every 50 ms for ever. Signals `cancelled` when dropped.
async fn endless_stream(State(state): State<MockState>) -> Response {
    let guard = DropGuard(state.cancel_tx.clone());
    let stream = futures_util::stream::unfold(guard, |guard| async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        Some((Ok::<_, Infallible>(Bytes::from(vec![0x61u8; 1024])), guard))
    });
    Response::builder()
        .header("content-type", "audio/mpeg")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// Reads an upload of any size without storing it, and returns its length.
async fn count_upload(State(state): State<MockState>, body: Body) -> String {
    let mut stream = body.into_data_stream();
    let mut total = 0u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        if total == 0 && !chunk.is_empty() {
            state.upload_seen.notify_one();
        }
        total += chunk.len() as u64;
    }
    total.to_string()
}

async fn rate_limited() -> Response {
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header("content-type", "application/json")
        .header("retry-after", "7")
        .header("x-ratelimit-remaining-requests", "0")
        .body(Body::from(
            r#"{"error":{"type":"rate_limit_error","message":"slow down"}}"#,
        ))
        .unwrap()
}

async fn slow_headers() -> &'static str {
    tokio::time::sleep(Duration::from_secs(5)).await;
    "too late"
}

/// One chunk, then silence for ever.
async fn stalls_mid_body() -> Response {
    let stream = futures_util::stream::unfold(0u8, |i| async move {
        if i > 0 {
            std::future::pending::<()>().await;
        }
        Some((Ok::<_, Infallible>(Bytes::from_static(b"first chunk\n")), 1))
    });
    Response::builder()
        .header("content-type", "application/octet-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// Sends a chunk, says nothing for `gap_ms`, sends another and ends: what a
/// stream that only listens for news looks like.
async fn quiet_then_speaks(Query(q): Query<HashMap<String, String>>) -> Response {
    let gap = Duration::from_millis(q.get("gap_ms").and_then(|v| v.parse().ok()).unwrap_or(800));
    let stream = futures_util::stream::unfold(0u8, move |i| async move {
        match i {
            0 => Some((Ok::<_, Infallible>(Bytes::from_static(b"first\n")), 1)),
            1 => {
                tokio::time::sleep(gap).await;
                Some((Ok(Bytes::from_static(b"second\n")), 2))
            }
            _ => None,
        }
    });
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// What a Realtime session says first, and what it says it used: 253
/// tokens for each response, 64 of them input read from a cache, and 26
/// for a transcription, by another model.
pub const RT_CREATED: &str = r#"{"type":"session.created","event_id":"e1","session":{"type":"realtime","id":"sess_1","model":"rt-1","audio":{"input":{"transcription":{"model":"stt-1"}}}}}"#;
pub const RT_DONE: &str = r#"{"type":"response.done","event_id":"e9","response":{"object":"realtime.response","id":"resp_1","status":"completed","usage":{"total_tokens":253,"input_tokens":132,"output_tokens":121,"input_token_details":{"text_tokens":119,"audio_tokens":13,"cached_tokens":64},"output_token_details":{"text_tokens":30,"audio_tokens":91}}}}"#;
pub const RT_HEARD: &str = r#"{"type":"conversation.item.input_audio_transcription.completed","item_id":"i1","transcript":"hello","usage":{"type":"tokens","total_tokens":26,"input_tokens":17,"input_token_details":{"audio_tokens":17},"output_tokens":9}}"#;

pub fn rt_audio() -> String {
    format!(
        r#"{{"type":"response.output_audio.delta","delta":"{}"}}"#,
        "QUJD".repeat(20_000)
    )
}

/// A session in the shape of the Realtime API: it answers `respond` with
/// audio and the response's usage, and `listen` with a transcription. The
/// API's own words for the two, `response.create` and
/// `input_audio_buffer.commit`, do the same.
pub async fn realtime(ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(|mut socket| async move {
        let text = |text: &str| Message::Text(text.into());
        let mut waiting = vec![text(RT_CREATED)];
        loop {
            for message in waiting.drain(..) {
                if socket.send(message).await.is_err() {
                    return;
                }
            }
            let asked = match socket.recv().await {
                Some(Ok(Message::Text(asked))) => asked,
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => continue,
            };
            let event = serde_json::from_str::<serde_json::Value>(asked.as_str()).ok();
            let event = event.as_ref().and_then(|event| event["type"].as_str());
            match event.unwrap_or(asked.as_str()) {
                "respond" | "response.create" => {
                    waiting = vec![
                        text(&rt_audio()),
                        Message::Binary(vec![0x7b; 3000].into()),
                        text(RT_DONE),
                    ];
                }
                "listen" | "input_audio_buffer.commit" => waiting = vec![text(RT_HEARD)],
                _ => {}
            }
        }
    })
}

/// A session in the shape of the Responses API's WebSocket mode. It says
/// first which extensions it was offered, and answers every message: one
/// that names a model with a response by that model that used 15 tokens,
/// any other with a word that it was heard. `heard` counts the messages
/// that reached it.
pub async fn responses_session(headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let offered = headers
        .get("sec-websocket-extensions")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    ws.on_upgrade(move |mut socket| async move {
        let opened = serde_json::json!({"type": "mock.opened", "extensions": offered});
        if socket
            .send(Message::Text(opened.to_string().into()))
            .await
            .is_err()
        {
            return;
        }
        let mut heard = 0;
        while let Some(Ok(message)) = socket.recv().await {
            let asked = match message {
                Message::Text(asked) => asked,
                Message::Close(_) => break,
                _ => continue,
            };
            heard += 1;
            let asked = serde_json::from_str::<serde_json::Value>(asked.as_str()).ok();
            let said = match asked.as_ref().and_then(|asked| asked["model"].as_str()) {
                Some(model) => serde_json::json!({
                    "type": "response.completed",
                    "heard": heard,
                    "response": {
                        "id": format!("resp_{heard}"),
                        "model": model,
                        "status": "completed",
                        "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                    },
                }),
                None => serde_json::json!({"type": "mock.heard", "heard": heard}),
            };
            if socket
                .send(Message::Text(said.to_string().into()))
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

/// A session in a shape of its own, usage and all.
pub async fn other_session(ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(|mut socket| async move {
        let hello = r#"{"event":"ready","model":"own-1","usage":{"input_tokens":5}}"#;
        let _ = socket.send(Message::Text(hello.into())).await;
        while let Some(Ok(message)) = socket.recv().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    })
}

/// Tells the client which credential it received, then echoes every frame.
async fn ws_echo(headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    ws.on_upgrade(move |mut socket| async move {
        if socket
            .send(Message::Text(format!("auth={auth}").into()))
            .await
            .is_err()
        {
            return;
        }
        while let Some(Ok(msg)) = socket.recv().await {
            match msg {
                Message::Text(_) | Message::Binary(_) => {
                    if socket.send(msg).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    })
}
