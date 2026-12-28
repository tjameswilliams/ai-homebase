//! WebSocket sessions of a client key whose model matters: one that may
//! use only some models, or has a limit on some. What the client sends in
//! such a session is read before the provider gets it.

mod common;

use std::time::Duration;

use common::{RT_CREATED, RT_DONE, Running, UPSTREAM_KEY, spawn_mock, spawn_with_socket};
use futures_util::{SinkExt, StreamExt};
use homebase::Config;
use homebase_api::{
    CreateClient, CreateProvider, Decimal, LimitMetric, LimitPeriod, LimitSpec, LimitView,
    ProviderSpec, Role, SurfaceSpec,
};
use homebase_client::{Client, Endpoint};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as Failed, Message as Sent};

type Session =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A gateway with one provider, `voice`, whose sessions are the mock's.
async fn gateway() -> (Running, Client) {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    admin
        .create_provider(&CreateProvider {
            name: "voice".into(),
            spec: Some(ProviderSpec {
                openai: Some(SurfaceSpec::new(format!("http://{}/rt", mock.addr))),
                ..ProviderSpec::default()
            }),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    admin.set_key("voice", UPSTREAM_KEY).await.unwrap();
    (running, admin)
}

/// Create a key that may use `allow`, or everything, and return it.
async fn key(admin: &Client, name: &str, allow: Option<&[&str]>) -> String {
    admin
        .create_client(&CreateClient {
            name: name.into(),
            role: Role::Inference,
            allow: allow.map(|rules| rules.iter().map(|rule| (*rule).to_owned()).collect()),
            ..CreateClient::default()
        })
        .await
        .unwrap()
        .key
}

fn limit(rule: &str, metric: LimitMetric, amount: &str, period: LimitPeriod) -> LimitSpec {
    LimitSpec {
        rule: rule.into(),
        metric,
        amount: amount.parse().unwrap(),
        currency: None,
        period,
    }
}

/// Wait until what is counted under the key's limits is `expected`, one
/// figure for each limit in the order they are listed.
async fn used(admin: &Client, name: &str, expected: &[i64]) {
    let expected: Vec<Decimal> = expected.iter().map(|n| Decimal::from_int(*n)).collect();
    let mut views: Vec<LimitView> = Vec::new();
    for _ in 0..60 {
        views = admin.client_limits(name).await.unwrap();
        if views.iter().map(|view| view.used).collect::<Vec<_>>() == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("expected {expected:?} to be counted, found {views:?}");
}

/// Open a session at `path` and give it with the provider's first words in
/// it; or the status and the name of the gateway's refusal.
async fn open(running: &Running, key: &str, path: &str) -> Result<(Session, Value), (u16, String)> {
    let mut request = format!("ws://{}/voice/v1/{path}", running.addr)
        .into_client_request()
        .unwrap();
    let headers = request.headers_mut();
    headers.insert("authorization", format!("Bearer {key}").parse().unwrap());
    // What a client that can compress its messages offers.
    headers.insert(
        "sec-websocket-extensions",
        "permessage-deflate; client_max_window_bits"
            .parse()
            .unwrap(),
    );
    match tokio_tungstenite::connect_async(request).await {
        Ok((mut session, handshake)) => {
            assert_eq!(handshake.status(), 101);
            assert!(
                handshake
                    .headers()
                    .get("sec-websocket-extensions")
                    .is_none()
            );
            let first = event(&mut session).await;
            Ok((session, first))
        }
        Err(Failed::Http(answer)) => {
            let kind = answer
                .headers()
                .get("x-homebase-error")
                .map(|value| value.to_str().unwrap().to_owned())
                .unwrap_or_default();
            Err((answer.status().as_u16(), kind))
        }
        Err(other) => panic!("the session failed to open: {other}"),
    }
}

async fn opened(running: &Running, key: &str, path: &str) -> (Session, Value) {
    open(running, key, path)
        .await
        .unwrap_or_else(|refusal| panic!("the session was refused: {refusal:?}"))
}

fn refused(status: u16, kind: &str) -> Option<(u16, String)> {
    Some((status, kind.to_owned()))
}

async fn next(session: &mut Session) -> Sent {
    tokio::time::timeout(Duration::from_secs(5), session.next())
        .await
        .expect("no message arrived")
        .expect("the session ended without a word")
        .unwrap()
}

/// The next message, which is an event.
async fn event(session: &mut Session) -> Value {
    match next(session).await {
        Sent::Text(text) => serde_json::from_str(text.as_str()).unwrap(),
        other => panic!("expected an event, got {other:?}"),
    }
}

async fn say(session: &mut Session, event: Value) {
    session
        .send(Sent::Text(event.to_string().into()))
        .await
        .unwrap();
}

/// The gateway ended the session: an error event that says why, in the
/// API's own shape, and then the close.
async fn ended(session: &mut Session, status: u16, kind: &str) -> Value {
    let error = event(session).await;
    assert_eq!(error["type"], "error", "{error}");
    assert_eq!(error["error"]["code"], kind, "{error}");
    assert_eq!(error["error"]["type"], "invalid_request_error");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty())
    );
    match next(session).await {
        Sent::Close(Some(close)) => {
            let code = match status {
                413 => CloseCode::Size,
                _ => CloseCode::Policy,
            };
            assert_eq!(close.code, code);
            assert_eq!(close.reason.as_str(), kind);
        }
        other => panic!("expected the session to be closed, got {other:?}"),
    }
    error
}

/// End a session from the client's side, and hang up.
async fn close(mut session: Session) {
    session.close(None).await.unwrap();
}

fn create(model: &str) -> Value {
    json!({"type": "response.create", "model": model, "input": "hello", "store": false})
}

#[tokio::test]
async fn a_realtime_session_is_held_to_the_models_of_its_key() {
    let (running, admin) = gateway().await;
    let secret = key(&admin, "caller", Some(&["voice/rt-*"])).await;
    let at = |path: &'static str| open(&running, &secret, path);

    // The address names the session's model, and it has to be one the key
    // may use.
    assert_eq!(at("realtime").await.err(), refused(403, "model_not_named"));
    assert_eq!(
        at("realtime?model=other-1").await.err(),
        refused(403, "model_not_granted")
    );
    assert_eq!(
        at("realtime?model=rt-1&model=other-1").await.err(),
        refused(403, "model_not_named")
    );
    // A session at an address the gateway does not know is not opened.
    assert_eq!(
        at("realtime/other").await.err(),
        refused(403, "scope_not_enforceable")
    );

    let (mut session, first) = opened(&running, &secret, "realtime?model=rt-1").await;
    assert_eq!(first, serde_json::from_str::<Value>(RT_CREATED).unwrap());
    // What names no model goes on as it was sent, and the session answers.
    say(
        &mut session,
        json!({"type": "input_audio_buffer.append", "audio": "QUJD".repeat(50_000)}),
    )
    .await;
    say(
        &mut session,
        json!({"type": "session.update", "session": {"model": "rt-1", "instructions": "be brief"}}),
    )
    .await;
    say(&mut session, json!({"type": "response.create"})).await;
    next(&mut session).await;
    assert!(matches!(next(&mut session).await, Sent::Binary(_)));
    assert_eq!(next(&mut session).await, Sent::Text(RT_DONE.into()));

    // A message that names a model the key may not use ends the session.
    say(
        &mut session,
        json!({"type": "session.update", "session": {"audio": {"input": {"transcription": {"model": "stt-1"}}}}}),
    )
    .await;
    let error = ended(&mut session, 403, "model_not_granted").await;
    assert_eq!(error["event_id"], "event_homebase");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("stt-1")
    );

    // That is written down, as a refused request is.
    let audit = admin.audit(20).await.unwrap();
    let noted = audit
        .iter()
        .find(|entry| entry.action == "provider.refused" && entry.actor == "caller")
        .expect("the refusal is in the audit log");
    assert_eq!(noted.target, "voice");

    // So does a message the gateway cannot read.
    let (mut session, _) = opened(&running, &secret, "realtime?model=rt-1").await;
    session.send(Sent::Text("respond".into())).await.unwrap();
    ended(&mut session, 400, "invalid_request").await;
    let (mut session, _) = opened(&running, &secret, "realtime?model=rt-1").await;
    session
        .send(Sent::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    ended(&mut session, 403, "scope_not_enforceable").await;

    // A key that may use every model is not read at all, and what its
    // client offers is passed on.
    let free = key(&admin, "free", None).await;
    let (mut session, first) = opened(&running, &free, "responses").await;
    assert_eq!(
        first["extensions"],
        "permessage-deflate; client_max_window_bits"
    );
    session.send(Sent::Text("not json".into())).await.unwrap();
    assert_eq!(
        event(&mut session).await,
        json!({"type": "mock.heard", "heard": 1})
    );
    session
        .send(Sent::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    say(&mut session, create("anything")).await;
    assert_eq!(event(&mut session).await["heard"], 2);
    close(session).await;
}

#[tokio::test]
async fn each_message_of_a_responses_session_is_a_request_for_its_model() {
    let (running, admin) = gateway().await;
    let secret = key(&admin, "caller", Some(&["voice/gpt-5*"])).await;
    // The limits are listed in the order of what they are on.
    admin
        .set_client_limits(
            "caller",
            &[
                limit(
                    "voice/gpt-5-mini",
                    LimitMetric::Requests,
                    "3",
                    LimitPeriod::Hour,
                ),
                limit("voice", LimitMetric::Requests, "100", LimitPeriod::Hour),
                limit("voice/gpt-5", LimitMetric::Tokens, "1000", LimitPeriod::Day),
                limit(
                    "voice/gpt-5-mini",
                    LimitMetric::Tokens,
                    "1000",
                    LimitPeriod::Day,
                ),
            ],
        )
        .await
        .unwrap();

    // The session opens without naming a model, and opening it is not a
    // request. The offer to compress its messages is not passed on.
    let (mut session, first) = opened(&running, &secret, "responses").await;
    assert_eq!(first, json!({"type": "mock.opened", "extensions": ""}));
    used(&admin, "caller", &[0, 0, 0, 0]).await;

    // Each message is a request for a response, counted under the limits
    // on its own model as it is read.
    say(&mut session, create("gpt-5")).await;
    let done = event(&mut session).await;
    assert_eq!(done["heard"], 1);
    assert_eq!(done["response"]["model"], "gpt-5");
    used(&admin, "caller", &[1, 0, 0, 0]).await;
    for heard in 2..=4 {
        say(&mut session, create("gpt-5-mini")).await;
        assert_eq!(event(&mut session).await["heard"], heard);
    }
    used(&admin, "caller", &[4, 0, 3, 0]).await;

    // The one that would go past a limit ends the session instead.
    say(&mut session, create("gpt-5-mini")).await;
    let error = ended(&mut session, 429, "rate_limited").await;
    assert_eq!(error["status"], 429);
    // What the session used is counted when it ends, model by model.
    used(&admin, "caller", &[4, 15, 3, 45]).await;

    // The other model is still to be had.
    let (mut session, _) = opened(&running, &secret, "responses").await;
    say(&mut session, create("gpt-5")).await;
    assert_eq!(event(&mut session).await["heard"], 1);
    // A model the key may not use is not, and nothing of the message that
    // asks for it reaches the provider.
    say(&mut session, create("gpt-4o")).await;
    let error = ended(&mut session, 403, "model_not_granted").await;
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("gpt-4o")
    );
    used(&admin, "caller", &[5, 30, 3, 45]).await;

    // A message that does not say which model it is for is not sent on:
    // one that leaves it to an earlier response, says it twice, or is not
    // a request for a response at all.
    for unnamed in [
        json!({"type": "response.create", "previous_response_id": "resp_1"}),
        json!({"type": "response.create", "model": ["gpt-5"]}),
        json!({"type": "response.cancel"}),
    ] {
        let (mut session, _) = opened(&running, &secret, "responses").await;
        say(&mut session, unnamed).await;
        ended(&mut session, 403, "model_not_named").await;
    }
    let (mut session, _) = opened(&running, &secret, "responses").await;
    let twice = r#"{"type":"response.create","model":"gpt-5","model":"gpt-4o"}"#;
    session.send(Sent::Text(twice.into())).await.unwrap();
    ended(&mut session, 403, "model_not_named").await;
    used(&admin, "caller", &[5, 30, 3, 45]).await;
}

#[tokio::test]
async fn a_limit_on_one_model_is_kept_in_a_session_of_a_key_that_may_use_any() {
    let (running, admin) = gateway().await;
    let secret = key(&admin, "caller", None).await;
    admin
        .set_client_limits(
            "caller",
            &[limit(
                "voice/gpt-5",
                LimitMetric::Tokens,
                "20",
                LimitPeriod::Day,
            )],
        )
        .await
        .unwrap();

    // Two sessions that each use 15 tokens of the model take the key past
    // its limit: the second was opened, and asked, while there was room.
    for counted in [15, 30] {
        let (mut session, _) = opened(&running, &secret, "responses").await;
        say(&mut session, create("gpt-5")).await;
        assert_eq!(event(&mut session).await["heard"], 1);
        // Another model is not counted under it.
        say(&mut session, create("anything-else")).await;
        assert_eq!(event(&mut session).await["heard"], 2);
        close(session).await;
        used(&admin, "caller", &[counted]).await;
    }

    // Now a session still opens, and may ask any other model, but not
    // that one.
    let (mut session, _) = opened(&running, &secret, "responses").await;
    say(&mut session, create("anything-else")).await;
    assert_eq!(event(&mut session).await["heard"], 1);
    say(&mut session, create("gpt-5")).await;
    ended(&mut session, 429, "limit_reached").await;

    // Which model a message is for still has to be said.
    let (mut session, _) = opened(&running, &secret, "responses").await;
    say(
        &mut session,
        json!({"type": "response.create", "input": "hello"}),
    )
    .await;
    ended(&mut session, 403, "model_not_named").await;

    // A Realtime session names its model where it opens, and is counted
    // under the limits on that model: here none, and then the one.
    let (mut session, _) = opened(&running, &secret, "realtime?model=rt-1").await;
    say(&mut session, json!({"type": "response.create"})).await;
    next(&mut session).await;
    next(&mut session).await;
    assert_eq!(next(&mut session).await, Sent::Text(RT_DONE.into()));
    close(session).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    used(&admin, "caller", &[30]).await;
    assert_eq!(
        open(&running, &secret, "realtime?model=gpt-5").await.err(),
        Some((429, "limit_reached".to_owned()))
    );
}
