//! End-to-end tests: a real client, the gateway, and a mock provider, all
//! talking over loopback TCP.

mod common;

use std::time::{Duration, Instant};

use common::{CLIENT_KEY, UPSTREAM_KEY, config_for, now_micros, spawn_gateway, spawn_mock};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

fn bearer() -> String {
    format!("Bearer {CLIENT_KEY}")
}

async fn json(resp: reqwest::Response) -> Value {
    serde_json::from_str(&resp.text().await.unwrap()).unwrap()
}

#[tokio::test]
async fn swaps_credentials_and_maps_each_format_to_its_base() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;
    let http = reqwest::Client::new();

    // Chat Completions: client key in, provider key out, body untouched.
    let body =
        r#"{"model":"m","messages":[{"role":"user","content":"héllo  \u2603"}],"stream":false}"#;
    let got = json(
        http.post(format!("http://{gw}/mock/v1/chat/completions"))
            .header("authorization", bearer())
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["path"], "/o/chat/completions");
    assert_eq!(
        got["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );
    assert_eq!(got["headers"]["content-type"], "application/json");
    assert_eq!(
        got["body"], body,
        "the request body must arrive byte-identical"
    );
    assert!(got["headers"].get("x-api-key").is_none());
    assert!(
        !got.to_string().contains(CLIENT_KEY),
        "the client key must never reach a provider"
    );

    // Responses goes to its own base path.
    let got = json(
        http.post(format!("http://{gw}/mock/v1/responses"))
            .header("authorization", bearer())
            .body("{}")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["path"], "/r/responses");

    // Anthropic Messages: key presented as x-api-key, query string preserved,
    // version and beta headers forwarded verbatim, both credential headers set.
    let got = json(
        http.post(format!("http://{gw}/mock/v1/messages?beta=true"))
            .header("x-api-key", CLIENT_KEY)
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", "one-2026-01-01,two-2026-02-02")
            .body("{}")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["path"], "/a/v1/messages");
    assert_eq!(got["query"], "beta=true");
    assert_eq!(got["headers"]["x-api-key"], UPSTREAM_KEY);
    assert_eq!(
        got["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );
    assert_eq!(got["headers"]["anthropic-version"], "2023-06-01");
    assert_eq!(
        got["headers"]["anthropic-beta"],
        "one-2026-01-01,two-2026-02-02"
    );
    assert!(!got.to_string().contains(CLIENT_KEY));

    // Model listing is the upstream's own answer; `/v1` is optional.
    for url in [
        format!("http://{gw}/mock/v1/models"),
        format!("http://{gw}/mock/models"),
    ] {
        let got = json(
            http.get(url)
                .header("authorization", bearer())
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(got["path"], "/o/models");
        assert_eq!(got["method"], "GET");
    }

    // A raw surface forwards any path and uses its own credential header.
    let got = json(
        http.post(format!(
            "http://{gw}/voice/v1/text-to-speech/abc/stream?format=mp3"
        ))
        .header("authorization", bearer())
        .body("{}")
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(got["path"], "/raw/v1/text-to-speech/abc/stream");
    assert_eq!(got["query"], "format=mp3");
    assert_eq!(got["headers"]["xi-api-key"], UPSTREAM_KEY);
    assert!(got["headers"].get("authorization").is_none());
}

#[tokio::test]
async fn refuses_unknown_callers_and_paths_outside_the_api() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;
    let http = reqwest::Client::new();

    let check = |resp: reqwest::Response, status: u16, kind: &'static str| {
        assert_eq!(resp.status().as_u16(), status);
        assert_eq!(resp.headers()["x-homebase-error"], kind);
    };

    let url = format!("http://{gw}/mock/v1/models");
    check(
        http.get(&url).send().await.unwrap(),
        401,
        "missing_client_key",
    );
    check(
        http.get(&url)
            .header("authorization", "Bearer wrong-key-0123456789")
            .send()
            .await
            .unwrap(),
        401,
        "invalid_client_key",
    );
    // The provider key is not a client key.
    check(
        http.get(&url)
            .header("authorization", format!("Bearer {UPSTREAM_KEY}"))
            .send()
            .await
            .unwrap(),
        401,
        "invalid_client_key",
    );

    let get = |path: &str| {
        http.get(format!("http://{gw}{path}"))
            .header("authorization", bearer())
            .send()
    };
    check(
        get("/nope/v1/models").await.unwrap(),
        404,
        "unknown_provider",
    );
    // A provider's own management endpoints are not reachable.
    check(
        get("/mock/api/load/some-model").await.unwrap(),
        404,
        "path_not_allowed",
    );
    check(
        get("/mock/v1/files").await.unwrap(),
        404,
        "path_not_allowed",
    );

    check(
        http.get(&url)
            .header("authorization", bearer())
            .header("tailscale-funnel-request", "?1")
            .send()
            .await
            .unwrap(),
        403,
        "funnel_refused",
    );

    // The health check needs no key and reveals nothing.
    let health = http
        .get(format!("http://{gw}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    assert_eq!(health.text().await.unwrap(), "ok\n");
}

#[tokio::test]
async fn passes_provider_errors_through_unmodified() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{gw}/mock/v1/moderations"))
        .header("authorization", bearer())
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert_eq!(resp.headers()["retry-after"], "7");
    assert_eq!(resp.headers()["x-ratelimit-remaining-requests"], "0");
    assert!(resp.headers().get("x-homebase-error").is_none());
    assert_eq!(
        resp.text().await.unwrap(),
        r#"{"error":{"type":"rate_limit_error","message":"slow down"}}"#
    );
}

/// Reads an SSE response and returns, for every event, how long it took to
/// travel from the mock to the client, plus the time between first and last.
async fn measure_sse(mut resp: reqwest::Response, expected: usize) -> (Vec<Duration>, Duration) {
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let mut delays = Vec::new();
    let mut first = None;
    let mut last = Instant::now();
    let mut buf = String::new();
    while let Some(chunk) = resp.chunk().await.unwrap() {
        let arrived = now_micros();
        first.get_or_insert_with(Instant::now);
        last = Instant::now();
        buf.push_str(std::str::from_utf8(&chunk).unwrap());
        while let Some(end) = buf.find("\n\n") {
            let event: String = buf.drain(..end + 2).collect();
            let sent: u128 = event
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .expect("event has a data line")
                .parse()
                .unwrap();
            delays.push(Duration::from_micros(arrived.saturating_sub(sent) as u64));
        }
    }
    assert_eq!(delays.len(), expected);
    (delays, last - first.unwrap())
}

#[tokio::test]
async fn sse_events_arrive_as_they_are_sent() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    let resp = reqwest::Client::new()
        .post(format!("http://{gw}/mock/v1/completions?n=15&gap_ms=100"))
        .header("authorization", bearer())
        .body("{}")
        .send()
        .await
        .unwrap();
    let (delays, span) = measure_sse(resp, 15).await;

    let worst = delays.iter().max().unwrap();
    assert!(
        *worst < Duration::from_millis(60),
        "an event was held for {worst:?}: {delays:?}"
    );
    // 14 gaps of 100 ms: if the gateway had buffered, everything would have
    // arrived together and the span would be near zero.
    assert!(
        span > Duration::from_millis(1200),
        "events arrived bunched together ({span:?})"
    );
}

/// The phase 1 exit test at full length. Run with:
/// `cargo test --test passthrough -- --ignored five_minute`
#[tokio::test]
#[ignore = "takes five minutes"]
async fn five_minute_stream_is_not_delayed_or_cut() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    // 61 events, 5 s apart: 300 s of stream with long quiet gaps.
    let resp = reqwest::Client::new()
        .post(format!("http://{gw}/mock/v1/completions?n=61&gap_ms=5000"))
        .header("authorization", bearer())
        .body("{}")
        .send()
        .await
        .unwrap();
    let (delays, span) = measure_sse(resp, 61).await;

    let worst = delays.iter().max().unwrap();
    println!("five-minute stream: 61 events over {span:?}, worst per-event delay {worst:?}");
    assert!(
        *worst < Duration::from_millis(60),
        "an event was held for {worst:?}"
    );
    assert!(span > Duration::from_secs(299));
}

#[tokio::test]
async fn client_disconnect_cancels_the_upstream_request() {
    let mut mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    let send = reqwest::Client::new()
        .post(format!("http://{gw}/mock/v1/audio/speech"))
        .header("authorization", bearer())
        .body("{}")
        .send();
    let mut resp = tokio::time::timeout(Duration::from_secs(5), send)
        .await
        .expect("no response headers: the gateway is buffering an endless stream")
        .unwrap();
    assert_eq!(resp.status(), 200);
    // Take a little of the stream, then walk away mid-response.
    let mut received = 0;
    while received < 3 * 1024 {
        received += resp
            .chunk()
            .await
            .unwrap()
            .expect("stream ended early")
            .len();
    }
    let dropped_at = Instant::now();
    drop(resp);

    tokio::time::timeout(Duration::from_secs(1), mock.cancelled.recv())
        .await
        .expect("the provider was still generating one second after the client left")
        .unwrap();
    println!("upstream saw the cancel after {:?}", dropped_at.elapsed());
}

#[tokio::test]
async fn websocket_frames_are_relayed_in_both_directions() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    let mut request = format!("ws://{gw}/mock/v1/realtime?model=x")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("authorization", bearer().parse().unwrap());
    let (mut ws, handshake) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(handshake.status(), 101);

    // The upstream saw the provider key, not the client key.
    let hello = ws.next().await.unwrap().unwrap();
    assert_eq!(
        hello,
        Message::Text(format!("auth=Bearer {UPSTREAM_KEY}").into())
    );

    ws.send(Message::Text("héllo".into())).await.unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text("héllo".into())
    );

    let audio: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
    ws.send(Message::Binary(audio.clone().into()))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Binary(audio.into())
    );

    ws.close(None).await.unwrap();
}

#[tokio::test]
async fn websocket_upgrade_requires_a_client_key() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;
    let request = format!("ws://{gw}/mock/v1/realtime")
        .into_client_request()
        .unwrap();
    let err = tokio_tungstenite::connect_async(request).await.unwrap_err();
    assert!(err.to_string().contains("401"), "{err}");
}

#[tokio::test]
async fn a_provider_that_never_answers_gets_a_504() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    let started = Instant::now();
    let resp = reqwest::Client::new()
        .post(format!("http://{gw}/slow/v1/images/generations"))
        .header("authorization", bearer())
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 504);
    assert_eq!(resp.headers()["x-homebase-error"], "upstream_timeout");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_stream_that_goes_silent_is_closed() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    let send = reqwest::Client::new()
        .post(format!("http://{gw}/slow/v1/rerank"))
        .header("authorization", bearer())
        .body("{}")
        .send();
    let mut resp = tokio::time::timeout(Duration::from_secs(5), send)
        .await
        .expect("no response headers: the gateway is buffering a stalled stream")
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.chunk().await.unwrap().unwrap().as_ref(),
        b"first chunk\n"
    );

    // The idle timeout is 300 ms; the client must see the stream break, not
    // end cleanly, so it cannot mistake a cut-off answer for a complete one.
    let started = Instant::now();
    let next = tokio::time::timeout(Duration::from_secs(3), resp.chunk())
        .await
        .expect("the stalled stream was never closed");
    assert!(
        next.is_err(),
        "a stalled stream must end with an error, got {next:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(250));
}

#[tokio::test]
async fn an_unreachable_provider_gets_a_502() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    let resp = reqwest::Client::new()
        .get(format!("http://{gw}/dead/v1/models"))
        .header("authorization", bearer())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert_eq!(resp.headers()["x-homebase-error"], "upstream_unreachable");
}
