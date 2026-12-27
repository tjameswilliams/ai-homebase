//! Metering and balances: usage is read from each kind of answer without the
//! answer changing, logged, and totalled; and every balance says whether the
//! provider reported it or the gateway estimated it.

mod common;

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use common::{UPSTREAM_KEY, spawn_with_socket};
use futures_util::{SinkExt, StreamExt};
use homebase::Config;
use homebase_api::{
    BalanceKind, BalanceSource, BalanceSpec, CreateClient, CreateProvider, Decimal, EventKind,
    Price, PricingSpec, ProviderSpec, RequestRecord, Role, SetAnchor, SurfaceSpec, UpdateProvider,
    UsageBy,
};
use homebase_client::{Client, Endpoint, Error};
use serde_json::{Value, json};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// A provider that answers in every dialect and reports balances
// ---------------------------------------------------------------------------

const CHAT_JSON: &str = r#"{"id":"c1","model":"plain-1","choices":[{"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":1200,"completion_tokens":340,"total_tokens":1540,"prompt_tokens_details":{"cached_tokens":1000}}}"#;
const COST_JSON: &str = r#"{"id":"c2","model":"vendor/priced","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":20,"cost":0.00042}}"#;
const CHAT_STREAM: &[&str] = &[
    "data: {\"id\":\"c3\",\"model\":\"stream-1\",\"choices\":[{\"delta\":{\"content\":\"one \"}}],\"usage\":null}\n\n",
    "data: {\"id\":\"c3\",\"model\":\"stream-1\",\"choices\":[{\"delta\":{\"content\":\"two\"}}],\"usage\":null}\n\n",
    "data: {\"id\":\"c3\",\"model\":\"stream-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":7,\"total_tokens\":57}}\n\n",
    "data: [DONE]\n\n",
];
const SILENT_STREAM: &[&str] = &[
    "data: {\"id\":\"c4\",\"model\":\"silent-1\",\"choices\":[{\"delta\":{\"content\":\"no usage here\"}}]}\n\n",
    "data: [DONE]\n\n",
];
const RESPONSES_STREAM: &[&str] = &[
    "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\",\"model\":\"resp-1\",\"usage\":null}}\n\n",
    "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n",
    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"model\":\"resp-1\",\"usage\":{\"input_tokens\":500,\"input_tokens_details\":{\"cached_tokens\":400},\"output_tokens\":60,\"output_tokens_details\":{\"reasoning_tokens\":20}}}}\n\n",
];
const MESSAGES_STREAM: &[&str] = &[
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"model\":\"claude-like\",\"usage\":{\"input_tokens\":25,\"cache_creation_input_tokens\":300,\"cache_read_input_tokens\":2000,\"output_tokens\":1}}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":88}}\n\n",
    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
];
const MESSAGES_JSON: &str = r#"{"id":"m2","type":"message","model":"claude-like","content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":10,"output_tokens":5}}"#;

#[derive(Clone, Default)]
struct Upstream {
    /// What `/u/user/balance` answers with.
    balance: Arc<Mutex<String>>,
    /// Balance requests that carried the provider key.
    balance_reads: Arc<AtomicUsize>,
    /// Every request to a balance address, with or without the key.
    balance_hits: Arc<AtomicUsize>,
    /// Request bodies of the chat endpoint, as they arrived.
    chat_bodies: Arc<Mutex<Vec<Value>>>,
}

fn sse(parts: &'static [&'static str]) -> Response {
    // One frame per part, with a pause, so the answer really streams.
    let stream = futures_util::stream::unfold(0, move |i| async move {
        let part = parts.get(i)?;
        tokio::time::sleep(Duration::from_millis(15)).await;
        Some((
            Ok::<_, std::convert::Infallible>(Bytes::from_static(part.as_bytes())),
            i + 1,
        ))
    });
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

fn json_answer(text: &'static str) -> Response {
    ([("content-type", "application/json")], text).into_response()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

async fn chat(State(up): State<Upstream>, body: Bytes) -> Response {
    let request: Value = serde_json::from_slice(&body).unwrap();
    let model = request["model"].as_str().unwrap().to_owned();
    up.chat_bodies.lock().unwrap().push(request);
    match model.as_str() {
        "plain" => json_answer(CHAT_JSON),
        "cost" => json_answer(COST_JSON),
        "stream" => sse(CHAT_STREAM),
        "silent" => sse(SILENT_STREAM),
        "gzip" => (
            [("content-type", "application/json"), ("content-encoding", "gzip")],
            gzip(CHAT_JSON.as_bytes()),
        )
            .into_response(),
        "refused" => (
            StatusCode::TOO_MANY_REQUESTS,
            [("content-type", "application/json")],
            r#"{"error":{"message":"slow down"},"usage":{"prompt_tokens":999,"completion_tokens":999}}"#,
        )
            .into_response(),
        other => panic!("the mock has no model {other:?}"),
    }
}

async fn messages(body: Bytes) -> Response {
    let request: Value = serde_json::from_slice(&body).unwrap();
    if request["stream"] == true {
        sse(MESSAGES_STREAM)
    } else {
        json_answer(MESSAGES_JSON)
    }
}

fn has_key(headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {UPSTREAM_KEY}"))
}

async fn balance(State(up): State<Upstream>, headers: HeaderMap) -> Response {
    up.balance_hits.fetch_add(1, Ordering::SeqCst);
    if !has_key(&headers) {
        return (StatusCode::UNAUTHORIZED, "who are you").into_response();
    }
    up.balance_reads.fetch_add(1, Ordering::SeqCst);
    let text = up.balance.lock().unwrap().clone();
    ([("content-type", "application/json")], text).into_response()
}

async fn credits(State(up): State<Upstream>, headers: HeaderMap) -> Response {
    up.balance_hits.fetch_add(1, Ordering::SeqCst);
    if !has_key(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    json_answer(r#"{"data":{"total_credits":25.5,"total_usage":12.340000000000002}}"#)
}

async fn wallet(State(up): State<Upstream>) -> Response {
    up.balance_hits.fetch_add(1, Ordering::SeqCst);
    json_answer(r#"{"wallet":{"cents":"123456","unit":"EUR"}}"#)
}

/// Speech is answered with audio, which says nothing of what it cost.
async fn speech() -> Response {
    ([("content-type", "audio/mpeg")], vec![0x61u8; 5000]).into_response()
}

/// A transcription, in the answer format the query string asks for. Like a
/// real one, it answers once it has the whole upload.
async fn transcription(uri: axum::http::Uri, _upload: Bytes) -> Response {
    match uri.query() {
        Some("as=length") => {
            json_answer(r#"{"text":"hi","usage":{"type":"duration","seconds":90}}"#)
        }
        Some("as=verbose") => json_answer(
            r#"{"task":"transcribe","language":"en","duration":12.345,"text":"hi","segments":[]}"#,
        ),
        Some("as=tokens") => json_answer(
            r#"{"text":"hi","usage":{"type":"tokens","input_tokens":30,"input_token_details":{"text_tokens":4,"audio_tokens":26},"output_tokens":12,"total_tokens":42}}"#,
        ),
        Some("as=text") => ([("content-type", "text/plain")], "hi").into_response(),
        _ => json_answer(r#"{"text":"hi"}"#),
    }
}

/// Images, unless more than four are asked for at once.
async fn images(body: Bytes) -> Response {
    let asked = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|request| request["n"].as_u64());
    if asked.is_some_and(|n| n > 4) {
        return (
            StatusCode::BAD_REQUEST,
            [("content-type", "application/json")],
            r#"{"error":{"message":"too many"}}"#,
        )
            .into_response();
    }
    json_answer(r#"{"created":1,"data":[{"b64_json":"AAAA"}]}"#)
}

const RT_CREATED: &str = r#"{"type":"session.created","event_id":"e1","session":{"type":"realtime","id":"sess_1","model":"rt-1","audio":{"input":{"transcription":{"model":"stt-1"}}}}}"#;
const RT_DONE: &str = r#"{"type":"response.done","event_id":"e9","response":{"object":"realtime.response","id":"resp_1","status":"completed","usage":{"total_tokens":253,"input_tokens":132,"output_tokens":121,"input_token_details":{"text_tokens":119,"audio_tokens":13,"cached_tokens":64},"output_token_details":{"text_tokens":30,"audio_tokens":91}}}}"#;
const RT_HEARD: &str = r#"{"type":"conversation.item.input_audio_transcription.completed","item_id":"i1","transcript":"hello","usage":{"type":"tokens","total_tokens":26,"input_tokens":17,"input_token_details":{"audio_tokens":17},"output_tokens":9}}"#;

fn rt_audio() -> String {
    format!(
        r#"{{"type":"response.output_audio.delta","delta":"{}"}}"#,
        "QUJD".repeat(20_000)
    )
}

/// A session in the shape of the Realtime API: it answers `respond` with
/// audio and the response's usage, and `listen` with a transcription.
async fn realtime(ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(|mut socket| async move {
        let text = |text: &str| Message::Text(text.into());
        let mut waiting = vec![text(RT_CREATED)];
        loop {
            for message in waiting.drain(..) {
                if socket.send(message).await.is_err() {
                    return;
                }
            }
            match socket.recv().await {
                Some(Ok(Message::Text(asked))) if asked.as_str() == "respond" => {
                    waiting = vec![
                        text(&rt_audio()),
                        Message::Binary(vec![0x7b; 3000].into()),
                        text(RT_DONE),
                    ];
                }
                Some(Ok(Message::Text(asked))) if asked.as_str() == "listen" => {
                    waiting = vec![text(RT_HEARD)];
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            }
        }
    })
}

/// A session in a shape of its own, usage and all.
async fn other_session(ws: WebSocketUpgrade) -> Response {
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

async fn spawn_upstream() -> (std::net::SocketAddr, Upstream) {
    let up = Upstream::default();
    *up.balance.lock().unwrap() = r#"{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"12.34","granted_balance":"2.00","topped_up_balance":"10.34"}]}"#.to_owned();
    let app = Router::new()
        .route("/u/chat/completions", post(chat))
        .route("/u/responses", post(|| async { sse(RESPONSES_STREAM) }))
        .route("/u/audio/speech", post(speech))
        .route("/u/audio/transcriptions", post(transcription))
        .route("/u/images/generations", post(images))
        .route("/u/images/edits", post(images))
        .route("/u/realtime", get(realtime))
        .route("/u/realtime/other", get(other_session))
        .route("/a/v1/messages", post(messages))
        .route("/u/user/balance", get(balance))
        .route("/u/credits", get(credits))
        .route("/u/wallet", get(wallet))
        .with_state(up.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, up)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn d(text: &str) -> Decimal {
    text.parse().unwrap()
}

fn spec(up: std::net::SocketAddr) -> ProviderSpec {
    ProviderSpec {
        openai: Some(SurfaceSpec::new(format!("http://{up}/u"))),
        anthropic: Some(SurfaceSpec::new(format!("http://{up}/a"))),
        ..ProviderSpec::default()
    }
}

async fn add(admin: &Client, name: &str, spec: ProviderSpec, key: bool) {
    admin
        .create_provider(&CreateProvider {
            name: name.into(),
            spec: Some(spec),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    if key {
        admin.set_key(name, UPSTREAM_KEY).await.unwrap();
    }
}

async fn set_spec(admin: &Client, name: &str, spec: ProviderSpec) {
    admin
        .update_provider(
            name,
            &UpdateProvider {
                spec: Some(spec),
                enabled: None,
            },
        )
        .await
        .unwrap();
}

/// The log once it holds `count` requests, newest first. A request is logged
/// just after its answer ends, so this waits for it.
async fn logged(admin: &Client, count: usize) -> Vec<RequestRecord> {
    for _ in 0..200 {
        let requests = admin.requests(500, None).await.unwrap();
        assert!(
            requests.len() <= count,
            "more requests were logged than were sent"
        );
        if requests.len() == count {
            return requests;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the log never reached {count} requests");
}

fn counts(record: &RequestRecord) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let usage = record.summary.usage.clone().unwrap_or_default();
    (
        usage.input_tokens,
        usage.output_tokens,
        usage.cache_read_tokens,
        usage.cache_write_tokens,
    )
}

fn refused(result: Result<impl std::fmt::Debug, Error>) -> (u16, String) {
    match result {
        Err(Error::Api {
            status,
            kind,
            message,
        }) => (status.as_u16(), format!("{kind}: {message}")),
        other => panic!("expected the gateway to refuse, got {other:?}"),
    }
}

fn shown(amounts: &[homebase_api::Money]) -> Vec<String> {
    amounts
        .iter()
        .map(|m| format!("{} {}", m.amount, m.currency))
        .collect()
}

// ---------------------------------------------------------------------------
// Metering
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_is_read_from_every_kind_of_answer_and_the_answer_is_untouched() {
    let (up, upstream) = spawn_upstream().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    add(&admin, "p", spec(up), true).await;
    let laptop = admin
        .create_client(&CreateClient {
            name: "laptop".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap()
        .key;
    let started = now();

    let http = reqwest::Client::new();
    let post = |path: &str, body: Value| {
        http.post(format!("{}{path}", running.url()))
            .bearer_auth(&laptop)
            .json(&body)
            .send()
    };
    let joined = |parts: &[&str]| parts.concat().into_bytes();

    // 1. A whole JSON answer. 1200 prompt tokens, 1000 of them cached.
    let resp = post("/p/v1/chat/completions", json!({"model": "plain"}))
        .await
        .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), CHAT_JSON.as_bytes());
    let log = logged(&admin, 1).await;
    assert_eq!(counts(&log[0]), (Some(200), Some(340), Some(1000), None));
    let usage = log[0].summary.usage.clone().unwrap();
    assert_eq!(usage.model.as_deref(), Some("plain-1"));
    assert_eq!(log[0].summary.client, "laptop");
    assert_eq!(log[0].summary.path, "/v1/chat/completions");
    assert!(log[0].ts >= started && log[0].ts <= now());

    // 2. A stream, with usage in its last chunk. The request body is not
    // changed to ask for it.
    let resp = post(
        "/p/v1/chat/completions",
        json!({"model": "stream", "stream": true}),
    )
    .await
    .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), joined(CHAT_STREAM));
    let log = logged(&admin, 2).await;
    assert_eq!(counts(&log[0]), (Some(50), Some(7), None, None));
    assert_eq!(
        upstream.chat_bodies.lock().unwrap().last().unwrap(),
        &json!({"model": "stream", "stream": true})
    );

    // 3. A stream that says nothing about usage: logged, with the model only.
    let resp = post(
        "/p/v1/chat/completions",
        json!({"model": "silent", "stream": true}),
    )
    .await
    .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), joined(SILENT_STREAM));
    let log = logged(&admin, 3).await;
    let usage = log[0].summary.usage.clone().unwrap();
    assert_eq!(usage.model.as_deref(), Some("silent-1"));
    assert!(!usage.has_counts());

    // 4. A compressed answer reaches the client still compressed, byte for
    // byte, and is read from a copy.
    let resp = post("/p/v1/chat/completions", json!({"model": "gzip"}))
        .await
        .unwrap();
    assert_eq!(resp.headers()["content-encoding"], "gzip");
    assert_eq!(resp.bytes().await.unwrap(), gzip(CHAT_JSON.as_bytes()));
    let log = logged(&admin, 4).await;
    assert_eq!(counts(&log[0]), (Some(200), Some(340), Some(1000), None));

    // 5. The Responses format.
    let resp = post("/p/v1/responses", json!({"model": "resp", "stream": true}))
        .await
        .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), joined(RESPONSES_STREAM));
    let log = logged(&admin, 5).await;
    assert_eq!(counts(&log[0]), (Some(100), Some(60), Some(400), None));
    assert_eq!(
        log[0].summary.usage.as_ref().unwrap().reasoning_tokens,
        Some(20)
    );

    // 6 and 7. The Anthropic format, streamed and whole. Input excludes the
    // cache there, and the closing total replaces the opening output count.
    let resp = post("/p/v1/messages", json!({"model": "c", "stream": true}))
        .await
        .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), joined(MESSAGES_STREAM));
    let log = logged(&admin, 6).await;
    assert_eq!(counts(&log[0]), (Some(25), Some(88), Some(2000), Some(300)));
    assert_eq!(log[0].summary.surface, "anthropic");
    let resp = post("/p/v1/messages", json!({"model": "c"})).await.unwrap();
    assert_eq!(resp.bytes().await.unwrap(), MESSAGES_JSON.as_bytes());
    let log = logged(&admin, 7).await;
    assert_eq!(counts(&log[0]), (Some(10), Some(5), None, None));

    // 8. A refusal is logged as one, and nothing in its body counts as usage.
    let resp = post("/p/v1/chat/completions", json!({"model": "refused"}))
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    let log = logged(&admin, 8).await;
    assert_eq!(log[0].summary.status, 429);
    assert_eq!(log[0].summary.usage, None);

    // 9. A provider that reports what the request cost.
    post("/p/v1/chat/completions", json!({"model": "cost"}))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let log = logged(&admin, 9).await;
    let usage = log[0].summary.usage.clone().unwrap();
    assert_eq!(usage.cost, Some(d("0.00042")));
    assert_eq!(usage.model.as_deref(), Some("vendor/priced"));

    // 10. Through the address for every provider, it is still this provider's.
    let resp = post("/v1/chat/completions", json!({"model": "p/plain"}))
        .await
        .unwrap();
    assert_eq!(resp.bytes().await.unwrap(), CHAT_JSON.as_bytes());
    let log = logged(&admin, 10).await;
    assert_eq!(log[0].summary.provider, "p");
    assert_eq!(counts(&log[0]), (Some(200), Some(340), Some(1000), None));

    // The same requests were announced as they finished, usage included.
    let mut events = admin.events(Some(0)).await.unwrap();
    let mut announced = Vec::new();
    while announced.len() < 10 {
        let event = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let EventKind::RequestFinished(summary) = event.kind {
            announced.push(summary);
        }
    }
    let mut from_log: Vec<_> = log.iter().map(|r| r.summary.clone()).collect();
    from_log.reverse();
    assert_eq!(announced, from_log);

    // ---- totals ----------------------------------------------------------
    let until = now() + 1;
    let report = admin
        .usage(started, until, None, &[UsageBy::Provider, UsageBy::Model])
        .await
        .unwrap();
    let total = &report.total;
    assert_eq!((total.requests, total.failed), (10, 1));
    // Seven carried token counts; the cost-reporting one makes eight.
    assert_eq!(total.metered, 8);
    // One succeeded without usage: the silent stream.
    assert_eq!(total.unread, 1);
    assert_eq!(total.input_tokens, 200 * 3 + 50 + 100 + 25 + 10 + 100);
    assert_eq!(total.output_tokens, 340 * 3 + 7 + 60 + 88 + 5 + 20);
    assert_eq!(total.cache_read_tokens, 1000 * 3 + 400 + 2000);
    assert_eq!(total.cache_write_tokens, 300);
    assert_eq!(total.reasoning_tokens, 20);
    // No prices yet: only the provider-reported cost is known.
    assert_eq!(shown(&total.cost), ["0.00042 USD"]);
    assert_eq!(total.unpriced, 7);
    let models: Vec<_> = report
        .rows
        .iter()
        .map(|r| (r.model.clone().unwrap(), r.requests))
        .collect();
    assert_eq!(
        models,
        [
            ("".to_owned(), 1), // the refusal named no model
            ("claude-like".to_owned(), 2),
            ("plain-1".to_owned(), 3),
            ("resp-1".to_owned(), 1),
            ("silent-1".to_owned(), 1),
            ("stream-1".to_owned(), 1),
            ("vendor/priced".to_owned(), 1),
        ]
    );
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.provider.as_deref() == Some("p"))
    );

    // With prices, the metered requests are costed exactly.
    let mut priced = spec(up);
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        ..PricingSpec::default()
    };
    pricing.models.insert(
        "plain-1".into(),
        Price {
            input: Some(d("1")),
            output: Some(d("2")),
            cache_read: Some(d("0.1")),
            cache_write: None,
            ..Price::default()
        },
    );
    pricing.models.insert(
        "*".into(),
        Price {
            input: Some(d("10")),
            output: Some(d("10")),
            ..Price::default()
        },
    );
    priced.pricing = Some(pricing);
    set_spec(&admin, "p", priced).await;
    let report = admin
        .usage(started, until, None, &[UsageBy::Model])
        .await
        .unwrap();
    let cost = |model: &str| {
        let row = report
            .rows
            .iter()
            .find(|r| r.model.as_deref() == Some(model))
            .unwrap();
        shown(&row.cost)
    };
    // Three requests of 200 in, 340 out and 1000 cached:
    // 3 x (200 x 1 + 340 x 2 + 1000 x 0.1) / 1,000,000.
    assert_eq!(cost("plain-1"), ["0.00294 USD"]);
    // The fallback price; cached and cache-writing input default to the
    // input price: (25 + 10 + 2000 + 300 + 88 + 5) x 10 / 1,000,000.
    assert_eq!(cost("claude-like"), ["0.02428 USD"]);
    // What the provider reported is used as it is, not re-priced.
    assert_eq!(cost("vendor/priced"), ["0.00042 USD"]);
    assert!(cost("silent-1").is_empty());
    assert_eq!(report.total.unpriced, 0);
    // The stream and the Responses answer at the fallback price:
    // (50 + 7) x 10 and (100 + 400 + 60) x 10 per million.
    assert_eq!(cost("stream-1"), ["0.00057 USD"]);
    assert_eq!(cost("resp-1"), ["0.0056 USD"]);
    // 0.00294 + 0.02428 + 0.00042 + 0.00057 + 0.0056.
    assert_eq!(shown(&report.total.cost), ["0.03381 USD"]);

    // Other breakdowns, and a period with nothing in it.
    let by_client = admin
        .usage(started, until, None, &[UsageBy::Client])
        .await
        .unwrap();
    assert_eq!(by_client.rows.len(), 1);
    assert_eq!(by_client.rows[0].client.as_deref(), Some("laptop"));
    assert_eq!(by_client.rows[0].requests, 10);
    let by_day = admin
        .usage(started, until, Some("p"), &[UsageBy::Day])
        .await
        .unwrap();
    assert_eq!(by_day.rows.iter().map(|r| r.requests).sum::<u64>(), 10);
    assert!(
        by_day
            .rows
            .iter()
            .all(|r| r.day.as_ref().unwrap().len() == 10)
    );
    let nobody = admin
        .usage(started, until, Some("nobody"), &[])
        .await
        .unwrap();
    assert_eq!(nobody.total.requests, 0);
    assert!(nobody.rows.is_empty());
    let before = admin
        .usage(0, started - 10, None, &[UsageBy::Provider])
        .await
        .unwrap();
    assert_eq!(before.total.requests, 0);
    assert_eq!(refused(admin.usage(until, started, None, &[]).await).0, 400);

    // The log can be read for one provider, newest first, and is capped.
    let two = admin.requests(2, Some("p")).await.unwrap();
    assert_eq!(two.len(), 2);
    assert!(two[0].id > two[1].id);
    assert!(admin.requests(5, Some("nobody")).await.unwrap().is_empty());

    // Usage is for readers: an inference-only key is refused, and so is no key.
    let over_tcp = |token: Option<&str>| {
        Client::new(Endpoint::Http {
            base: running.url(),
            token: token.map(str::to_owned),
        })
        .unwrap()
    };
    assert_eq!(
        refused(
            over_tcp(Some(&laptop))
                .usage(started, until, None, &[])
                .await
        )
        .0,
        403
    );
    assert_eq!(
        refused(over_tcp(Some(&laptop)).requests(5, None).await).0,
        403
    );
    assert_eq!(refused(over_tcp(None).balances().await).0, 401);
}

/// What a logged request used that is not tokens: its model, characters,
/// milliseconds of audio and images.
fn other_counts(record: &RequestRecord) -> (Option<String>, Option<u64>, Option<u64>, Option<u64>) {
    let usage = record.summary.usage.clone().unwrap_or_default();
    (usage.model, usage.characters, usage.audio_ms, usage.images)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn speech_audio_and_images_are_counted_from_the_request_or_the_answer() {
    let (up, _upstream) = spawn_upstream().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    add(&admin, "p", spec(up), true).await;
    let started = now();
    let http = reqwest::Client::new();
    let url = |path: &str| format!("{}{path}", running.url());
    let named = |model: &str| Some(model.to_owned());
    // Each request is waited for in the log, so the log's order is theirs.
    let mut sent = 0;
    let latest = async |sent: &mut usize| {
        *sent += 1;
        logged(&admin, *sent).await.remove(0)
    };

    // Speech: the answer is audio, so the text is counted from the request.
    // Thirteen characters, two of them more than one byte long.
    let answer = http
        .post(url("/p/v1/audio/speech"))
        .json(&json!({"model": "tts-1", "voice": "v", "input": "Héllo, wörld!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.bytes().await.unwrap(), vec![0x61u8; 5000]);
    let record = latest(&mut sent).await;
    assert_eq!(
        other_counts(&record),
        (named("tts-1"), Some(13), None, None)
    );
    assert_eq!(counts(&record), (None, None, None, None));

    // The same through the address for every provider, which shortens the
    // model's name before the request is read.
    let answer = http
        .post(url("/v1/audio/speech"))
        .json(&json!({"model": "p/tts-1", "input": "abc"}))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.bytes().await.unwrap().len(), 5000);
    assert_eq!(
        other_counts(&latest(&mut sent).await),
        (named("tts-1"), Some(3), None, None)
    );

    // Transcription: the model is in the form, on either side of a file far
    // larger than anything the gateway keeps; the length is in the answer.
    let audio = vec![0x52u8; 1024 * 1024];
    let field = |name: &str, value: &str| {
        format!("--b0und\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
            .into_bytes()
    };
    let file = [
        b"--b0und\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\n"
            .as_slice(),
        &audio,
        b"\r\n",
    ]
    .concat();
    let upload = |path: &str, parts: Vec<Vec<u8>>| {
        http.post(url(path))
            .header("content-type", "multipart/form-data; boundary=b0und")
            .body([parts.concat(), b"--b0und--\r\n".to_vec()].concat())
            .send()
    };
    for (path, model, expected) in [
        (
            "/v1/audio/transcriptions?as=length",
            "p/whisper",
            (named("whisper"), None, Some(90_000), None),
        ),
        (
            "/p/v1/audio/transcriptions?as=verbose",
            "whisper",
            (named("whisper"), None, Some(12_345), None),
        ),
        // Nothing says how long the audio was: only the model is known.
        (
            "/p/v1/audio/transcriptions",
            "whisper",
            (named("whisper"), None, None, None),
        ),
        (
            "/p/v1/audio/transcriptions?as=text",
            "whisper",
            (named("whisper"), None, None, None),
        ),
        (
            "/p/v1/audio/transcriptions?as=tokens",
            "by-token",
            (named("by-token"), None, None, None),
        ),
    ] {
        let answer = upload(path, vec![file.clone(), field("model", model)])
            .await
            .unwrap();
        assert_eq!(answer.status(), 200, "{path}");
        answer.bytes().await.unwrap();
        assert_eq!(other_counts(&latest(&mut sent).await), expected, "{path}");
    }
    assert_eq!(
        counts(&logged(&admin, sent).await[0]),
        (Some(30), Some(12), None, None)
    );

    // Images: as many as were asked for, one when the request does not say,
    // and none when the provider refused.
    for (body, status, expected) in [
        (
            json!({"model": "img-1", "prompt": "a cat", "n": 3}),
            200,
            (named("img-1"), None, None, Some(3)),
        ),
        (
            json!({"model": "img-1", "prompt": "a cat"}),
            200,
            (named("img-1"), None, None, Some(1)),
        ),
        (
            json!({"model": "img-1", "prompt": "cats", "n": 9}),
            400,
            (None, None, None, None),
        ),
    ] {
        let answer = http
            .post(url("/p/v1/images/generations"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), status);
        answer.bytes().await.unwrap();
        assert_eq!(other_counts(&latest(&mut sent).await), expected, "{body}");
    }
    let answer = upload(
        "/v1/images/edits",
        vec![field("n", "2"), file.clone(), field("model", "p/img-1")],
    )
    .await
    .unwrap();
    assert_eq!(answer.status(), 200);
    answer.bytes().await.unwrap();
    assert_eq!(
        other_counts(&latest(&mut sent).await),
        (named("img-1"), None, None, Some(2))
    );
    assert_eq!(sent, 11);

    // Totals. Without prices nothing is costed, and the two transcriptions
    // of unknown length are owned up to.
    let until = now() + 1;
    let report = admin
        .usage(started, until, None, &[UsageBy::Model])
        .await
        .unwrap();
    let total = &report.total;
    assert_eq!((total.requests, total.failed), (11, 1));
    assert_eq!(
        (total.characters, total.audio_ms, total.images),
        (16, 102_345, 6)
    );
    assert_eq!((total.input_tokens, total.output_tokens), (30, 12));
    assert_eq!((total.metered, total.unread, total.unpriced), (8, 2, 8));
    assert!(total.cost.is_empty());

    let mut priced = spec(up);
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        ..PricingSpec::default()
    };
    for (model, price) in [
        (
            "tts-1",
            Price {
                characters: Some(d("15")),
                ..Price::default()
            },
        ),
        (
            "whisper",
            Price {
                audio_minute: Some(d("0.006")),
                ..Price::default()
            },
        ),
        (
            "img-1",
            Price {
                image: Some(d("0.04")),
                ..Price::default()
            },
        ),
        (
            "*",
            Price {
                input: Some(d("1")),
                output: Some(d("2")),
                ..Price::default()
            },
        ),
    ] {
        pricing.models.insert(model.into(), price);
    }
    priced.pricing = Some(pricing.clone());
    set_spec(&admin, "p", priced.clone()).await;
    let report = admin
        .usage(started, until, None, &[UsageBy::Model])
        .await
        .unwrap();
    let cost = |model: &str| {
        let row = report
            .rows
            .iter()
            .find(|r| r.model.as_deref() == Some(model))
            .unwrap();
        shown(&row.cost)
    };
    // 16 characters at 15 a million; 102.345 seconds at 0.006 a minute;
    // 6 images at 0.04; 30 and 12 tokens at 1 and 2 a million.
    assert_eq!(cost("tts-1"), ["0.00024 USD"]);
    assert_eq!(cost("whisper"), ["0.0102345 USD"]);
    assert_eq!(cost("img-1"), ["0.24 USD"]);
    assert_eq!(cost("by-token"), ["0.000054 USD"]);
    assert_eq!(shown(&report.total.cost), ["0.2505285 USD"]);
    assert_eq!(report.total.unpriced, 0);

    // A price for tokens alone does not pass audio off as free.
    pricing.models.remove("whisper");
    priced.pricing = Some(pricing);
    set_spec(&admin, "p", priced).await;
    let report = admin
        .usage(started, until, None, &[UsageBy::Model])
        .await
        .unwrap();
    assert_eq!(report.total.unpriced, 2);
    assert_eq!(shown(&report.total.cost), ["0.240294 USD"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recording_is_measured_when_the_answer_does_not_give_its_length() {
    let (up, _upstream) = spawn_upstream().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    add(&admin, "p", spec(up), true).await;
    let started = now();
    let http = reqwest::Client::new();

    // Twenty seconds of 16-bit mono at 16 kHz, as a WAV file.
    let seconds = 20;
    let mut recording = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
    recording.extend(16_000u32.to_le_bytes());
    recording.extend(32_000u32.to_le_bytes());
    recording.extend(b"\x02\0\x10\0data");
    recording.extend((32_000u32 * seconds).to_le_bytes());
    recording.extend(vec![0x11u8; 32_000 * seconds as usize]);
    let other = vec![0x49u8; 50_000];
    // Three seconds of FLAC, by what its first block says: 48 kHz, stereo,
    // 16 bits, 144 000 samples.
    let mut flac = b"fLaC\0\0\0\x22\x10\0\x10\0\0\0\0\0\0\0".to_vec();
    flac.extend((48_000u64 << 44 | 1 << 41 | 15 << 36 | 144_000).to_be_bytes());
    flac.extend(vec![0x22u8; 30_000]);

    let upload = |path: &str, file: &[u8], model: &str| {
        let body = [
            b"--b0und\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\n".as_slice(),
            file,
            format!("\r\n--b0und\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n--b0und--\r\n").as_bytes(),
        ]
        .concat();
        http.post(format!("{}{path}", running.url()))
            .header("content-type", "multipart/form-data; boundary=b0und")
            .body(body)
            .send()
    };
    let mut sent = 0;
    for (path, file, model, expected) in [
        // The answer is the text alone: the recording's own length is used,
        // by either address and whatever kind the answer is.
        (
            "/p/v1/audio/transcriptions",
            &recording,
            "whisper",
            Some(20_000),
        ),
        (
            "/v1/audio/transcriptions",
            &recording,
            "p/whisper",
            Some(20_000),
        ),
        (
            "/p/v1/audio/transcriptions?as=text",
            &recording,
            "whisper",
            Some(20_000),
        ),
        // The provider's own figure is believed over the header's.
        (
            "/p/v1/audio/transcriptions?as=length",
            &recording,
            "whisper",
            Some(90_000),
        ),
        (
            "/p/v1/audio/transcriptions?as=verbose",
            &recording,
            "whisper",
            Some(12_345),
        ),
        // Other formats are measured too, whatever the file is called.
        ("/p/v1/audio/transcriptions", &flac, "whisper", Some(3_000)),
        // A recording in a format that is not read is not guessed at.
        ("/p/v1/audio/transcriptions", &other, "whisper", None),
        // Nor is it when the answer counts tokens instead.
        (
            "/p/v1/audio/transcriptions?as=tokens",
            &other,
            "whisper",
            None,
        ),
    ] {
        let answer = upload(path, file, model).await.unwrap();
        assert_eq!(answer.status(), 200, "{path}");
        answer.bytes().await.unwrap();
        sent += 1;
        let record = logged(&admin, sent).await.remove(0);
        assert_eq!(
            other_counts(&record),
            (Some("whisper".to_owned()), None, expected, None),
            "{path}"
        );
    }

    let mut priced = spec(up);
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        ..PricingSpec::default()
    };
    pricing.models.insert(
        "whisper".into(),
        Price {
            audio_minute: Some(d("0.006")),
            ..Price::default()
        },
    );
    priced.pricing = Some(pricing);
    set_spec(&admin, "p", priced).await;
    let report = admin.usage(started, now() + 1, None, &[]).await.unwrap();
    let total = &report.total;
    assert_eq!(total.audio_ms, 3 * 20_000 + 90_000 + 12_345 + 3_000);
    assert_eq!((total.requests, total.metered, total.unread), (8, 7, 1));
    // The price is for audio, so the request that counted only tokens has
    // none: it is reported as unpriced, not passed off as free beside the
    // others of its model.
    assert_eq!((total.input_tokens, total.unpriced), (30, 1));
    // 165.345 seconds at 0.006 a minute.
    assert_eq!(shown(&total.cost), ["0.0165345 USD"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_session_is_metered_by_what_the_provider_says_it_used() {
    use tokio_tungstenite::tungstenite::Message as Sent;

    let (up, _upstream) = spawn_upstream().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    add(&admin, "p", spec(up), true).await;
    let started = now();
    let named = |model: &str| Some(model.to_owned());
    type Session = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;
    let connect = async |path: &str| -> Session {
        let (session, handshake) =
            tokio_tungstenite::connect_async(format!("ws://{}{path}", running.addr))
                .await
                .unwrap();
        assert_eq!(handshake.status(), 101);
        session
    };
    let next = async |session: &mut Session| -> Sent {
        tokio::time::timeout(Duration::from_secs(5), session.next())
            .await
            .expect("the provider's message did not arrive")
            .unwrap()
            .unwrap()
    };

    // A session with two responses and one transcription of what it heard.
    // Everything the provider sends arrives as it was sent.
    let mut session = connect("/p/v1/realtime?model=asked-for").await;
    assert_eq!(next(&mut session).await, Sent::Text(RT_CREATED.into()));
    for _ in 0..2 {
        session.send(Sent::Text("respond".into())).await.unwrap();
        assert_eq!(next(&mut session).await, Sent::Text(rt_audio().into()));
        assert_eq!(
            next(&mut session).await,
            Sent::Binary(vec![0x7b; 3000].into())
        );
        assert_eq!(next(&mut session).await, Sent::Text(RT_DONE.into()));
    }
    session.send(Sent::Text("listen".into())).await.unwrap();
    assert_eq!(next(&mut session).await, Sent::Text(RT_HEARD.into()));
    // Nothing is in the log while the session is open.
    assert!(admin.requests(10, None).await.unwrap().is_empty());
    session.close(None).await.unwrap();
    drop(session);

    // Once it ends it is in the log once for each model it used: the
    // session itself under its own model, with cached input told apart,
    // then what the transcribing model used.
    let mut records = logged(&admin, 2).await;
    let (heard, own) = (records.remove(0), records.remove(0));
    let summary = &own.summary;
    assert_eq!(
        (
            summary.method.as_str(),
            summary.path.as_str(),
            summary.status
        ),
        ("GET", "/v1/realtime", 101)
    );
    assert!(summary.completed && summary.bytes > 160_000);
    assert_eq!(summary.usage.as_ref().unwrap().model, named("rt-1"));
    assert_eq!(counts(&own), (Some(136), Some(242), Some(128), None));
    assert_eq!(heard.summary.usage.as_ref().unwrap().model, named("stt-1"));
    assert_eq!(counts(&heard), (Some(17), Some(9), None, None));
    assert_eq!((heard.summary.status, heard.summary.bytes), (101, 0));

    // A session that asks for nothing used nothing, and is named by the
    // provider, not by what the request asked for.
    let mut session = connect("/p/v1/realtime?model=asked-for").await;
    assert_eq!(next(&mut session).await, Sent::Text(RT_CREATED.into()));
    session.close(None).await.unwrap();
    drop(session);
    let idle = logged(&admin, 3).await.remove(0);
    assert_eq!(idle.summary.usage.as_ref().unwrap().model, named("rt-1"));
    assert_eq!(counts(&idle), (Some(0), Some(0), None, None));

    // A session in a shape the gateway does not know is relayed all the
    // same, and logged without usage.
    let mut session = connect("/p/v1/realtime/other").await;
    let hello = next(&mut session).await;
    assert!(matches!(&hello, Sent::Text(text) if text.contains("own-1")));
    session.close(None).await.unwrap();
    drop(session);
    let unknown = logged(&admin, 4).await.remove(0);
    assert_eq!(unknown.summary.status, 101);
    assert_eq!(unknown.summary.usage, None);

    // Totals: the unknown session is owned up to, and with a price for the
    // session's model alone, what the other model used is unpriced.
    let mut priced = spec(up);
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        ..PricingSpec::default()
    };
    pricing.models.insert(
        "rt-1".into(),
        Price {
            input: Some(d("4")),
            output: Some(d("16")),
            cache_read: Some(d("0.4")),
            ..Price::default()
        },
    );
    priced.pricing = Some(pricing);
    set_spec(&admin, "p", priced).await;
    let report = admin.usage(started, now() + 1, None, &[]).await.unwrap();
    let total = &report.total;
    assert_eq!((total.requests, total.failed), (4, 0));
    assert_eq!((total.metered, total.unread, total.unpriced), (3, 1, 1));
    assert_eq!(
        (
            total.input_tokens,
            total.output_tokens,
            total.cache_read_tokens
        ),
        (153, 251, 128)
    );
    // 136 in at 4, 242 out at 16 and 128 cached at 0.4, a million.
    assert_eq!(shown(&total.cost), ["0.0044672 USD"]);
}

// ---------------------------------------------------------------------------
// Balances
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_balance_is_the_providers_own_figure_or_is_labelled_an_estimate() {
    let (up, upstream) = spawn_upstream().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let balance_at = |path: &str, kind| BalanceSpec::of(kind, format!("http://{up}{path}"));
    let with_balance = |balance: BalanceSpec| ProviderSpec {
        balance: Some(balance),
        ..spec(up)
    };

    // ---- read from the provider ------------------------------------------
    // Without a key the provider is not asked at all.
    add(
        &admin,
        "ds",
        with_balance(balance_at("/u/user/balance", BalanceKind::Deepseek)),
        false,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let view = admin.balance("ds").await.unwrap();
    assert_eq!(view.source, BalanceSource::ProviderApi);
    assert!(view.amounts.is_empty() && view.stale);
    assert!(view.error.as_deref().unwrap().contains("no key is stored"));
    let view = admin.refresh_balance("ds").await.unwrap();
    assert!(view.error.as_deref().unwrap().contains("no key is stored"));
    assert_eq!(upstream.balance_hits.load(Ordering::SeqCst), 0);

    // Once a key is entered the balance is read without anyone asking.
    let mut events = admin.events(None).await.unwrap();
    admin.set_key("ds", UPSTREAM_KEY).await.unwrap();
    let mut view = admin.balance("ds").await.unwrap();
    for _ in 0..200 {
        if !view.amounts.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        view = admin.balance("ds").await.unwrap();
    }
    assert_eq!(shown(&view.amounts), ["12.34 USD"]);
    assert_eq!(view.source, BalanceSource::ProviderApi);
    assert!(!view.stale && view.error.is_none());
    assert_eq!(view.available, Some(true));
    assert!(view.as_of.unwrap() >= now() - 5);
    let parts: Vec<_> = view
        .parts
        .iter()
        .map(|p| format!("{} {}", p.label, p.money.amount))
        .collect();
    assert_eq!(parts, ["granted 2", "topped up 10.34"]);
    assert_eq!(upstream.balance_reads.load(Ordering::SeqCst), 1);
    // ...and announced.
    loop {
        let event = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let EventKind::BalanceChanged { provider } = event.kind {
            assert_eq!(provider, "ds");
            break;
        }
    }

    // Asking again picks up a change.
    *upstream.balance.lock().unwrap() =
        r#"{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"9.99"},{"currency":"CNY","total_balance":"110.00"}]}"#.into();
    let view = admin.refresh_balance("ds").await.unwrap();
    assert_eq!(shown(&view.amounts), ["9.99 USD", "110 CNY"]);
    assert_eq!(upstream.balance_reads.load(Ordering::SeqCst), 2);

    // A failure reported with HTTP 200 is not taken for a balance. The last
    // good figure stays, marked as old, with the reason.
    *upstream.balance.lock().unwrap() = r#"{"code":1001,"success":false}"#.into();
    let view = admin.refresh_balance("ds").await.unwrap();
    assert_eq!(shown(&view.amounts), ["9.99 USD", "110 CNY"]);
    assert!(view.stale);
    assert!(
        view.error
            .as_deref()
            .unwrap()
            .contains("not in the expected shape")
    );

    // The key goes only where it was entered for. Point the balance at
    // another address and nothing is sent there, key or no key.
    let (elsewhere, other) = spawn_upstream().await;
    let mut moved = with_balance(balance_at("/u/user/balance", BalanceKind::Deepseek));
    moved.balance.as_mut().unwrap().url = Some(format!("http://{elsewhere}/u/user/balance"));
    set_spec(&admin, "ds", moved).await;
    let view = admin.refresh_balance("ds").await.unwrap();
    assert!(
        view.error.as_deref().unwrap().contains("different address"),
        "{:?}",
        view.error
    );
    assert!(
        view.amounts.is_empty(),
        "a figure from the old address must not be shown for the new one"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(other.balance_hits.load(Ordering::SeqCst), 0);
    let provider = admin.provider("ds").await.unwrap();
    assert_eq!(provider.key.unwrap().unbound_surfaces, ["balance"]);

    // Bought minus used, without float artefacts.
    add(
        &admin,
        "or",
        with_balance(balance_at("/u/credits", BalanceKind::Openrouter)),
        true,
    )
    .await;
    let view = admin.refresh_balance("or").await.unwrap();
    assert_eq!(shown(&view.amounts), ["13.16 USD"]);

    // Any JSON shape, by pointer. This address needs no key and gets none.
    let wallet = BalanceSpec {
        amount: Some("/wallet/cents".into()),
        currency_at: Some("/wallet/unit".into()),
        scale: Some(d("0.01")),
        auth: Some(homebase_api::AuthSpec::Named(homebase_api::NamedAuth::None)),
        ..balance_at("/u/wallet", BalanceKind::Json)
    };
    add(&admin, "js", with_balance(wallet), false).await;
    let view = admin.refresh_balance("js").await.unwrap();
    assert_eq!(shown(&view.amounts), ["1234.56 EUR"]);
    assert!(view.error.is_none());

    // A rejected key says so.
    let mut bad_key = with_balance(balance_at("/u/user/balance", BalanceKind::Deepseek));
    bad_key.anthropic = None;
    add(&admin, "bad", bad_key, false).await;
    admin
        .set_key("bad", "not-the-right-key-0123456789")
        .await
        .unwrap();
    let view = admin.refresh_balance("bad").await.unwrap();
    assert!(view.error.as_deref().unwrap().contains("rejected the key"));
    assert!(view.amounts.is_empty());

    // ---- nothing to run out of -------------------------------------------
    let mut local = spec(up);
    local.balance = Some(BalanceSpec {
        url: None,
        ..BalanceSpec::of(BalanceKind::None, "")
    });
    add(&admin, "local", local, false).await;
    let view = admin.balance("local").await.unwrap();
    assert_eq!(view.source, BalanceSource::NotApplicable);
    assert!(view.amounts.is_empty() && !view.stale);
    assert_eq!(refused(admin.refresh_balance("local").await).0, 400);

    // ---- estimated ---------------------------------------------------------
    add(&admin, "est", spec(up), true).await;
    let view = admin.balance("est").await.unwrap();
    assert_eq!(view.source, BalanceSource::Unknown);
    assert!(view.amounts.is_empty());
    assert_eq!(refused(admin.refresh_balance("est").await).0, 400);

    let anchor = |amount: &str, currency: &str, at: Option<i64>| SetAnchor {
        amount: d(amount),
        currency: currency.into(),
        at,
    };
    let view = admin
        .set_anchor("est", &anchor("25", "USD", None))
        .await
        .unwrap();
    assert_eq!(view.source, BalanceSource::Estimated);
    assert_eq!(shown(&view.amounts), ["25 USD"]);
    let estimate = view.estimate.unwrap();
    assert_eq!((estimate.requests, estimate.uncosted), (0, 0));

    // Traffic: two priced requests, one with no price, one with no usage,
    // one costed by the provider, one refused.
    let mut priced = spec(up);
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        ..PricingSpec::default()
    };
    pricing.models.insert(
        "plain-1".into(),
        Price {
            input: Some(d("1000")),
            output: Some(d("2000")),
            cache_read: Some(d("100")),
            cache_write: None,
            ..Price::default()
        },
    );
    priced.pricing = Some(pricing.clone());
    set_spec(&admin, "est", priced.clone()).await;
    let http = reqwest::Client::new();
    for model in ["plain", "plain", "stream", "silent", "cost", "refused"] {
        http.post(format!("{}/est/v1/chat/completions", running.url()))
            .json(&json!({"model": model, "stream": model == "stream" || model == "silent"}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
    }
    // Wait until all six are in the log.
    for _ in 0..200 {
        if admin.requests(50, Some("est")).await.unwrap().len() == 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let view = admin.balance("est").await.unwrap();
    assert_eq!(view.source, BalanceSource::Estimated);
    // Each plain request: (200 x 1000 + 340 x 2000 + 1000 x 100) / 1e6 = 0.98.
    // Plus 0.00042 the provider reported: 25 - 1.96042.
    assert_eq!(shown(&view.amounts), ["23.03958 USD"]);
    let estimate = view.estimate.clone().unwrap();
    assert_eq!(estimate.spent, d("1.96042"));
    assert_eq!(estimate.requests, 6);
    // The unpriced stream and the silent one are owned up to.
    assert_eq!(estimate.uncosted, 2);
    assert_eq!(estimate.problem, None);
    assert!(!view.stale && view.error.is_none());

    // Only traffic after the anchor's date is subtracted from it.
    let view = admin
        .set_anchor("est", &anchor("10", "USD", Some(now() + 5)))
        .await
        .unwrap();
    assert_eq!(shown(&view.amounts), ["10 USD"]);
    assert_eq!(view.estimate.unwrap().requests, 0);
    let view = admin
        .set_anchor("est", &anchor("10", "usd", Some(now() - 3600)))
        .await
        .unwrap();
    assert_eq!(shown(&view.amounts), ["8.03958 USD"]);

    // Prices in another currency cannot be subtracted, and the estimate
    // says so instead of mixing currencies.
    let mut yuan = priced.clone();
    yuan.pricing.as_mut().unwrap().currency = "CNY".into();
    set_spec(&admin, "est", yuan).await;
    let view = admin.balance("est").await.unwrap();
    assert_eq!(shown(&view.amounts), ["10 USD"]);
    let estimate = view.estimate.unwrap();
    assert_eq!(estimate.spent, Decimal::ZERO);
    assert!(estimate.problem.unwrap().contains("CNY"));
    assert_eq!(estimate.uncosted, 5);
    set_spec(&admin, "est", priced.clone()).await;

    // What cannot be an anchor.
    assert_eq!(
        refused(admin.set_anchor("ds", &anchor("5", "USD", None)).await).0,
        400
    );
    assert_eq!(
        refused(admin.set_anchor("local", &anchor("5", "USD", None)).await).0,
        400
    );
    assert_eq!(
        refused(
            admin
                .set_anchor("est", &anchor("5", "USD", Some(now() + 3600)))
                .await
        )
        .0,
        400
    );
    assert_eq!(
        refused(
            admin
                .set_anchor("est", &anchor("5", "US dollars", None))
                .await
        )
        .0,
        400
    );
    assert_eq!(
        refused(admin.set_anchor("nobody", &anchor("5", "USD", None)).await).0,
        404
    );
    assert_eq!(refused(admin.balance("nobody").await).0, 404);

    // ---- everything at once, and who may do what ----------------------------
    let all = admin.balances().await.unwrap();
    let sources: Vec<_> = all
        .iter()
        .map(|b| (b.provider.as_str(), b.source))
        .collect();
    assert_eq!(
        sources,
        [
            ("bad", BalanceSource::ProviderApi),
            ("ds", BalanceSource::ProviderApi),
            ("est", BalanceSource::Estimated),
            ("js", BalanceSource::ProviderApi),
            ("local", BalanceSource::NotApplicable),
            ("or", BalanceSource::ProviderApi),
        ]
    );
    let base = running.url();
    let key_for = |name: &'static str, role| {
        let admin = &admin;
        let base = base.clone();
        async move {
            let key = admin
                .create_client(&CreateClient {
                    name: name.into(),
                    role,
                    ..CreateClient::default()
                })
                .await
                .unwrap()
                .key;
            Client::new(Endpoint::Http {
                base,
                token: Some(key),
            })
            .unwrap()
        }
    };
    let reader = key_for("reader", Role::Read).await;
    let operator = key_for("operator", Role::Operate).await;
    assert_eq!(reader.balances().await.unwrap().len(), 6);
    assert_eq!(
        reader.balance("or").await.unwrap().source,
        BalanceSource::ProviderApi
    );
    assert_eq!(refused(reader.refresh_balance("or").await).0, 403);
    assert_eq!(
        refused(reader.set_anchor("est", &anchor("1", "USD", None)).await).0,
        403
    );
    assert_eq!(
        shown(&operator.refresh_balance("or").await.unwrap().amounts),
        ["13.16 USD"]
    );
    assert_eq!(
        refused(operator.set_anchor("est", &anchor("1", "USD", None)).await).0,
        403
    );
    assert_eq!(refused(operator.clear_anchor("est").await).0, 403);

    // ---- taking an anchor away ---------------------------------------------
    let view = admin.clear_anchor("est").await.unwrap();
    assert_eq!(view.source, BalanceSource::Unknown);
    assert_eq!(refused(admin.clear_anchor("est").await).0, 404);
    // An anchor does not outlive its provider.
    admin
        .set_anchor("est", &anchor("7", "USD", None))
        .await
        .unwrap();
    admin.remove_provider("est").await.unwrap();
    add(&admin, "est", spec(up), false).await;
    assert_eq!(
        admin.balance("est").await.unwrap().source,
        BalanceSource::Unknown
    );

    // Everything above was audited, and the provider key is in none of it.
    let audit = admin.audit(500).await.unwrap();
    for action in [
        "balance.refresh",
        "balance.set_anchor",
        "balance.clear_anchor",
    ] {
        assert!(
            audit.iter().any(|entry| entry.action == action),
            "{action} is not in the audit log"
        );
    }
    let everything = serde_json::to_string(&audit).unwrap() + &serde_json::to_string(&all).unwrap();
    assert!(!everything.contains(UPSTREAM_KEY));
}

// ---------------------------------------------------------------------------
// Across a restart
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_log_the_readings_and_the_anchors_survive_a_restart() {
    use homebase::gateway::{Gateway, StateLocation};

    let (up, upstream) = spawn_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let state = || StateLocation::Dir(dir.path().join("state"));
    let started = now();
    let create = |name: &str, spec: ProviderSpec| CreateProvider {
        name: name.into(),
        spec: Some(spec),
        ..CreateProvider::default()
    };

    {
        let gateway = Gateway::open(Config::default(), state()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let socket = dir.path().join("admin.sock");
        let admin_socket = homebase::server::bind_admin_socket(&socket).unwrap();
        let admin = Client::new(Endpoint::Unix(socket)).unwrap();
        let served = tokio::spawn(homebase::server::serve(
            listener,
            Some(admin_socket),
            gateway.clone(),
            async {
                let _ = stopped.await;
            },
        ));

        let mut reported = spec(up);
        reported.balance = Some(BalanceSpec::of(
            BalanceKind::Deepseek,
            format!("http://{up}/u/user/balance"),
        ));
        gateway
            .create_provider("test", create("ds", reported))
            .unwrap();
        gateway.set_key("test", "ds", UPSTREAM_KEY).unwrap();
        gateway
            .create_provider("test", create("est", spec(up)))
            .unwrap();
        gateway
            .set_anchor(
                "test",
                "est",
                SetAnchor {
                    amount: d("5"),
                    currency: "EUR".into(),
                    at: None,
                },
            )
            .unwrap();
        assert_eq!(
            shown(&gateway.refresh_balance("test", "ds").await.unwrap().amounts),
            ["12.34 USD"]
        );

        let mut events = admin.events(None).await.unwrap();
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/ds/v1/chat/completions"))
            .json(&json!({"model": "plain"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.bytes().await.unwrap(), CHAT_JSON.as_bytes());
        // Stop as soon as the request is known to have finished, without
        // reading the log first: reading it would write it out, and it is
        // the writing-out on the way down that is being checked.
        loop {
            let event = tokio::time::timeout(Duration::from_secs(5), events.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if matches!(event.kind, EventKind::RequestFinished(_)) {
                break;
            }
        }
        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
    let reads_before = upstream.balance_reads.load(Ordering::SeqCst);

    // The same state directory, a new process' worth of memory.
    let gateway = Gateway::open(Config::default(), state()).unwrap();
    let report = gateway
        .usage(started, now() + 1, None, &[UsageBy::Provider])
        .unwrap();
    assert_eq!(report.total.requests, 1);
    assert_eq!(report.total.input_tokens, 200);
    assert_eq!(report.rows[0].provider.as_deref(), Some("ds"));
    let log = gateway.requests(10, None).unwrap();
    assert_eq!(
        log[0].summary.usage.as_ref().unwrap().model.as_deref(),
        Some("plain-1")
    );

    // The last reading is shown, with its own date, before anything is asked.
    let view = gateway.balance("ds").unwrap();
    assert_eq!(shown(&view.amounts), ["12.34 USD"]);
    assert!(view.as_of.unwrap() >= started && !view.stale);
    assert_eq!(upstream.balance_reads.load(Ordering::SeqCst), reads_before);
    let view = gateway.balance("est").unwrap();
    assert_eq!(view.source, BalanceSource::Estimated);
    assert_eq!(shown(&view.amounts), ["5 EUR"]);
}
