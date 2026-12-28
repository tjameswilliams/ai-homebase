//! Limits on what a client key may use: requests, tokens and money, in a
//! minute, an hour, a day or a month.

mod common;

use std::time::Duration;

use common::{RT_DONE, RT_HEARD, Running, UPSTREAM_KEY, spawn_in, spawn_mock, spawn_with_socket};
use futures_util::{SinkExt, StreamExt};
use homebase::Config;
use homebase_api::{
    CreateClient, CreateProvider, Decimal, LimitMetric, LimitPeriod, LimitSpec, LimitView, Price,
    PricingSpec, ProviderSpec, Role, SurfaceSpec, UpdateProvider,
};
use homebase_client::{Client, Endpoint};
use serde_json::{Value, json};

fn openai(base: String) -> ProviderSpec {
    ProviderSpec {
        openai: Some(SurfaceSpec::new(base)),
        ..ProviderSpec::default()
    }
}

async fn add(admin: &Client, name: &str, spec: ProviderSpec) {
    admin
        .create_provider(&CreateProvider {
            name: name.into(),
            spec: Some(spec),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    admin.set_key(name, UPSTREAM_KEY).await.unwrap();
}

fn admin_of(running: &Running) -> Client {
    Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap()
}

async fn key(admin: &Client, name: &str) -> String {
    admin
        .create_client(&CreateClient {
            name: name.into(),
            role: Role::Inference,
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
        currency: (metric == LimitMetric::Cost).then(|| "USD".to_owned()),
        period,
    }
}

fn whole(count: i64) -> Decimal {
    Decimal::from_int(count)
}

/// The status of an answer and, when the gateway refused, why.
async fn outcome(resp: reqwest::Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let kind = resp
        .headers()
        .get("x-homebase-error")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    resp.bytes().await.unwrap();
    (status, kind)
}

fn refused(status: u16, kind: &str) -> (u16, String) {
    (status, kind.to_owned())
}

fn ok() -> (u16, String) {
    (200, String::new())
}

/// Wait until what is counted under the key's limits is `expected`, one
/// figure for each limit in the order they are listed.
async fn used(admin: &Client, name: &str, expected: &[Decimal]) -> Vec<LimitView> {
    let mut views = Vec::new();
    for _ in 0..60 {
        views = admin.client_limits(name).await.unwrap();
        if views.iter().map(|view| view.used).collect::<Vec<_>>() == expected {
            return views;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("expected {expected:?} to be counted, found {views:?}");
}

/// Wait until the answers that could not be counted under the key's limits
/// number `expected`, one figure for each limit in the order they are listed.
async fn uncounted(admin: &Client, name: &str, expected: &[u64]) -> Vec<LimitView> {
    let mut views = Vec::new();
    for _ in 0..60 {
        views = admin.client_limits(name).await.unwrap();
        if views.iter().map(|view| view.unmetered).collect::<Vec<_>>() == expected {
            return views;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("expected {expected:?} not to be counted, found {views:?}");
}

/// Four providers at the mock. `m` and `n` echo what they are sent, and
/// their answers report no usage. Every chat answer of `metered` reports
/// 200 input tokens, 1000 read from a cache and 340 output tokens.
async fn providers() -> (Running, Client) {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin_of(&running);
    add(&admin, "m", openai(format!("http://{}/m", mock.addr))).await;
    add(&admin, "n", openai(format!("http://{}/n", mock.addr))).await;
    // Its moderations address answers 429, as a provider that is busy does.
    add(&admin, "o", openai(format!("http://{}/o", mock.addr))).await;
    add(
        &admin,
        "metered",
        openai(format!("http://{}/metered", mock.addr)),
    )
    .await;
    (running, admin)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_limit_on_requests_stops_the_request_past_it() {
    let (running, admin) = providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let secret = key(&admin, "ci").await;
    let free = key(&admin, "free").await;
    let chat = |provider: &str, key: &str| {
        http.post(format!("{url}/{provider}/chat/completions"))
            .bearer_auth(key)
            .json(&json!({"model": "model-a"}))
            .send()
    };

    // A key has no limits until it is given some.
    assert!(admin.client_limits("ci").await.unwrap().is_empty());
    let set = admin
        .set_client_limits(
            "ci",
            &[
                limit("m", LimitMetric::Requests, "2", LimitPeriod::Day),
                limit("*", LimitMetric::Requests, "4", LimitPeriod::Hour),
            ],
        )
        .await
        .unwrap();
    // They are listed in a fixed order, widest first, with nothing used.
    assert_eq!(set.len(), 2);
    assert_eq!(
        (set[0].limit.rule.as_str(), set[1].limit.rule.as_str()),
        ("*", "m")
    );
    assert_eq!(set[1].used, whole(0));
    assert_eq!(set[1].left, whole(2));
    assert!(set[1].resets_at > set[1].period_start);
    let listed = admin.clients().await.unwrap();
    let ci = listed.iter().find(|c| c.name == "ci").unwrap();
    assert_eq!(ci.limits.len(), 2);
    assert!(
        listed
            .iter()
            .find(|c| c.name == "free")
            .unwrap()
            .limits
            .is_empty()
    );

    assert_eq!(outcome(chat("m", &secret).await.unwrap()).await, ok());
    assert_eq!(outcome(chat("m", &secret).await.unwrap()).await, ok());
    let third = chat("m", &secret).await.unwrap();
    let wait: i64 = third.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=86_400).contains(&wait), "{wait}");
    let body: Value = {
        assert_eq!(third.status(), 429);
        assert_eq!(third.headers()["x-homebase-error"], "limit_reached");
        third.json().await.unwrap()
    };
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("2 requests per day at m"),
        "{body}"
    );
    // A refused request is not counted, and another key is not held back.
    used(&admin, "ci", &[whole(2), whole(2)]).await;
    assert_eq!(outcome(chat("m", &free).await.unwrap()).await, ok());

    // Elsewhere only the limit on everything applies, and it is a rate.
    assert_eq!(outcome(chat("n", &secret).await.unwrap()).await, ok());
    assert_eq!(outcome(chat("n", &secret).await.unwrap()).await, ok());
    assert_eq!(
        outcome(chat("n", &secret).await.unwrap()).await,
        refused(429, "rate_limited")
    );
    let views = used(&admin, "ci", &[whole(4), whole(2)]).await;
    assert_eq!(views[0].left, whole(0));

    // Raising a limit keeps what was counted under it. A limit that is
    // taken away and set again starts from nothing.
    let raised = admin
        .set_client_limits(
            "ci",
            &[limit("m", LimitMetric::Requests, "3", LimitPeriod::Day)],
        )
        .await
        .unwrap();
    assert_eq!((raised[0].used, raised[0].left), (whole(2), whole(1)));
    assert_eq!(outcome(chat("m", &secret).await.unwrap()).await, ok());
    assert_eq!(
        outcome(chat("m", &secret).await.unwrap()).await,
        refused(429, "limit_reached")
    );
    admin.set_client_limits("ci", &[]).await.unwrap();
    let again = admin
        .set_client_limits(
            "ci",
            &[limit("m", LimitMetric::Requests, "3", LimitPeriod::Day)],
        )
        .await
        .unwrap();
    assert_eq!(again[0].used, whole(0));
    assert_eq!(outcome(chat("m", &secret).await.unwrap()).await, ok());

    // Each change is in the audit log, and reaching a limit once for each.
    let audit = admin.audit(50).await.unwrap();
    let count = |action: &str| audit.iter().filter(|entry| entry.action == action).count();
    assert_eq!(count("client.set_limits"), 4);
    assert_eq!(count("client.limit_reached"), 2);
    let reached = audit
        .iter()
        .find(|entry| entry.action == "client.limit_reached")
        .unwrap();
    assert_eq!(
        (reached.actor.as_str(), reached.target.as_str()),
        ("ci", "ci")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tokens_and_money_are_counted_when_an_answer_ends() {
    let (running, admin) = providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let secret = key(&admin, "ci").await;
    let chat = |provider: &str| {
        http.post(format!("{url}/{provider}/chat/completions"))
            .bearer_auth(&secret)
            .json(&json!({"model": "model-a"}))
            .send()
    };

    // One answer: 1540 tokens, and at these prices 2 USD.
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        models: Default::default(),
    };
    pricing.models.insert(
        "model-a".into(),
        Price {
            input: Some("1000".parse().unwrap()),
            cache_read: Some("100".parse().unwrap()),
            output: Some("5000".parse().unwrap()),
            ..Price::default()
        },
    );
    let mut priced = admin.provider("metered").await.unwrap().spec;
    priced.pricing = Some(pricing);
    admin
        .update_provider(
            "metered",
            &UpdateProvider {
                spec: Some(priced),
                enabled: None,
            },
        )
        .await
        .unwrap();

    admin
        .set_client_limits(
            "ci",
            &[
                limit("*", LimitMetric::Cost, "3.5", LimitPeriod::Month),
                limit("*", LimitMetric::Tokens, "4000", LimitPeriod::Day),
                limit("metered", LimitMetric::Requests, "100", LimitPeriod::Day),
            ],
        )
        .await
        .unwrap();

    assert_eq!(outcome(chat("metered").await.unwrap()).await, ok());
    let views = used(&admin, "ci", &["2".parse().unwrap(), whole(1540), whole(1)]).await;
    assert_eq!(views[0].left, "1.5".parse().unwrap());
    assert_eq!(views[1].left, whole(2460));
    assert_eq!(views.iter().map(|v| v.unmetered).sum::<u64>(), 0);

    // The second answer takes the money past its limit. It was let through
    // because nothing was over when it was asked for.
    assert_eq!(outcome(chat("metered").await.unwrap()).await, ok());
    let views = used(&admin, "ci", &["4".parse().unwrap(), whole(3080), whole(2)]).await;
    assert_eq!(views[0].left, whole(0));
    assert_eq!(
        outcome(chat("metered").await.unwrap()).await,
        refused(429, "limit_reached")
    );
    // The budget is on everything, so it holds at another provider too.
    assert_eq!(
        outcome(chat("m").await.unwrap()).await,
        refused(429, "limit_reached")
    );

    // With more money, an answer that reports no usage is let through, and
    // noted as one the limits could not count.
    admin
        .set_client_limits(
            "ci",
            &[
                limit("*", LimitMetric::Cost, "100", LimitPeriod::Month),
                limit("*", LimitMetric::Tokens, "4000", LimitPeriod::Day),
            ],
        )
        .await
        .unwrap();
    assert_eq!(outcome(chat("m").await.unwrap()).await, ok());
    let views = uncounted(&admin, "ci", &[1, 1]).await;
    assert_eq!(views[0].used, "4".parse().unwrap());
    assert_eq!(views[1].used, whole(3080));

    // A request the provider refuses used nothing, and is not noted.
    let refused_upstream = http
        .post(format!("{url}/o/moderations"))
        .bearer_auth(&secret)
        .json(&json!({"model": "model-a"}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused_upstream.status(), 429);
    assert!(refused_upstream.headers().get("x-homebase-error").is_none());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let views = admin.client_limits("ci").await.unwrap();
    assert_eq!((views[0].unmetered, views[1].unmetered), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streamed_chat_request_has_to_ask_for_its_usage() {
    let (running, admin) = providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let counted = key(&admin, "counted").await;
    let rated = key(&admin, "rated").await;
    admin
        .set_client_limits(
            "counted",
            &[limit("*", LimitMetric::Tokens, "100000", LimitPeriod::Day)],
        )
        .await
        .unwrap();
    admin
        .set_client_limits(
            "rated",
            &[limit(
                "*",
                LimitMetric::Requests,
                "100",
                LimitPeriod::Minute,
            )],
        )
        .await
        .unwrap();
    let post = |key: &str, path: &str, body: &str| {
        http.post(format!("{url}/{path}"))
            .bearer_auth(key)
            .header("content-type", "application/json")
            .body(body.to_owned())
            .send()
    };

    // Without the option a streamed answer says nothing of what it used,
    // so a limit on tokens could never count it.
    for body in [
        r#"{"model":"model-a","stream":true}"#,
        r#"{"model":"model-a","stream":true,"stream_options":{}}"#,
        r#"{"model":"model-a","stream":true,"stream_options":{"include_usage":false}}"#,
        r#"{"model":"model-a","stream":true,"stream_options":null}"#,
    ] {
        assert_eq!(
            outcome(post(&counted, "m/chat/completions", body).await.unwrap()).await,
            refused(400, "usage_not_requested"),
            "{body}"
        );
    }
    let refusal: Value = post(
        &counted,
        "m/chat/completions",
        r#"{"model":"model-a","stream":true}"#,
    )
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert!(
        refusal["error"]["message"]
            .as_str()
            .unwrap()
            .contains("include_usage"),
        "{refusal}"
    );

    // With it, or without streaming, the request goes on as it was sent.
    let asked = "{ \"stream\": true, \"model\": \"model-a\",\n \"stream_options\": {\"include_usage\": true} }";
    let seen: Value = post(&counted, "m/chat/completions", asked)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["body"], asked);
    assert_eq!(
        outcome(
            post(&counted, "m/chat/completions", r#"{"model":"model-a"}"#)
                .await
                .unwrap()
        )
        .await,
        ok()
    );
    assert_eq!(
        outcome(
            post(&counted, "m/chat/completions", "not json")
                .await
                .unwrap()
        )
        .await,
        refused(400, "invalid_request")
    );
    // The address for all providers is held to the same.
    assert_eq!(
        outcome(
            post(
                &counted,
                "v1/chat/completions",
                r#"{"model":"m/model-a","stream":true}"#
            )
            .await
            .unwrap()
        )
        .await,
        refused(400, "usage_not_requested")
    );

    // Only the two addresses that need asking are read. Any other request
    // of the key passes unread, whatever its body.
    let unread: Value = post(&counted, "m/responses", "not json")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unread["body"], "not json");
    // And a key whose only limit is on requests is never read.
    let unread: Value = post(
        &rated,
        "m/chat/completions",
        r#"{"model":"model-a","stream":true}"#,
    )
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(unread["body"], r#"{"model":"model-a","stream":true}"#);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_limit_on_some_models_reads_which_model_a_request_is_for() {
    let (running, admin) = providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let secret = key(&admin, "ci").await;
    admin
        .set_client_limits(
            "ci",
            &[limit(
                "m/model-a*",
                LimitMetric::Requests,
                "1",
                LimitPeriod::Day,
            )],
        )
        .await
        .unwrap();
    let post = |path: &str, body: &str| {
        http.post(format!("{url}/{path}"))
            .bearer_auth(&secret)
            .header("content-type", "application/json")
            .body(body.to_owned())
            .send()
    };
    let chat = |model: &str| post("m/chat/completions", &json!({ "model": model }).to_string());

    // Another model of the provider is under no limit, and any model may
    // be asked for: the key's rules still allow everything.
    for _ in 0..3 {
        assert_eq!(outcome(chat("model-b").await.unwrap()).await, ok());
    }
    assert_eq!(outcome(chat("model-a-mini").await.unwrap()).await, ok());
    assert_eq!(
        outcome(chat("model-a").await.unwrap()).await,
        refused(429, "limit_reached")
    );
    assert_eq!(outcome(chat("model-b").await.unwrap()).await, ok());
    // A request that may fall back on a limited model is under its limit.
    assert_eq!(
        outcome(
            post(
                "m/chat/completions",
                r#"{"model":"model-b","models":["model-a"]}"#
            )
            .await
            .unwrap()
        )
        .await,
        refused(429, "limit_reached")
    );
    // So is one sent to the address for all providers.
    assert_eq!(
        outcome(
            post("v1/chat/completions", r#"{"model":"m/model-a"}"#)
                .await
                .unwrap()
        )
        .await,
        refused(429, "limit_reached")
    );

    // What cannot be judged is refused at that provider, as for a key that
    // may use only some models.
    assert_eq!(
        outcome(
            post("m/chat/completions", r#"{"messages":[]}"#)
                .await
                .unwrap()
        )
        .await,
        refused(403, "model_not_named")
    );
    // A WebSocket session where the gateway cannot read the model, too.
    let socket = http
        .get(format!("{url}/m/realtime/calls?model=model-b"))
        .bearer_auth(&secret)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .send()
        .await
        .unwrap();
    assert_eq!(outcome(socket).await, refused(403, "scope_not_enforceable"));
    let listing = http
        .get(format!("{url}/m/models"))
        .bearer_auth(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(listing.status(), 200);

    // The limit names one provider: requests to another are never read.
    let unread: Value = post("n/chat/completions", "not json")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unread["body"], "not json");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_s_own_api_can_be_limited_by_requests_only() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin_of(&running);
    add(
        &admin,
        "voice",
        ProviderSpec {
            raw: Some(SurfaceSpec::new(format!("http://{}/raw", mock.addr))),
            ..ProviderSpec::default()
        },
    )
    .await;
    let http = reqwest::Client::new();
    let speak = |key: &str| {
        http.post(format!("{}/voice/raw/v1/speak", running.url()))
            .bearer_auth(key)
            .json(&json!({"text": "hello"}))
            .send()
    };
    let rated = key(&admin, "rated").await;
    let counted = key(&admin, "counted").await;
    admin
        .set_client_limits(
            "rated",
            &[limit(
                "voice",
                LimitMetric::Requests,
                "1",
                LimitPeriod::Hour,
            )],
        )
        .await
        .unwrap();
    admin
        .set_client_limits(
            "counted",
            &[limit("*", LimitMetric::Tokens, "1000", LimitPeriod::Day)],
        )
        .await
        .unwrap();

    assert_eq!(outcome(speak(&rated).await.unwrap()).await, ok());
    assert_eq!(
        outcome(speak(&rated).await.unwrap()).await,
        refused(429, "rate_limited")
    );
    // The gateway cannot read what such a request used, so a limit that
    // needs to know cannot be kept there.
    assert_eq!(
        outcome(speak(&counted).await.unwrap()).await,
        refused(403, "limit_not_enforceable")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_session_is_checked_when_it_opens_and_counted_when_it_closes() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::{Error as Failed, Message as Sent};

    // A provider whose sessions say what they used: 253 tokens for each
    // response, and 26 by another model for a transcription.
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin_of(&running);
    add(&admin, "voice", openai(format!("http://{}/rt", mock.addr))).await;

    type Session = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;
    let next = async |session: &mut Session| -> Sent {
        tokio::time::timeout(Duration::from_secs(5), session.next())
            .await
            .expect("the provider's message did not arrive")
            .unwrap()
            .unwrap()
    };
    // A session, once the provider has said its first words in it; or the
    // status and the name of the gateway's refusal, and how long to wait.
    let open = async |key: &str, path: &str| -> Result<Session, (u16, String, i64)> {
        let mut request = format!("ws://{}/voice/v1/{path}", running.addr)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {key}").parse().unwrap());
        match tokio_tungstenite::connect_async(request).await {
            Ok((mut session, handshake)) => {
                assert_eq!(handshake.status(), 101);
                next(&mut session).await;
                Ok(session)
            }
            Err(Failed::Http(answer)) => {
                let header = |name: &str| {
                    answer
                        .headers()
                        .get(name)
                        .map(|value| value.to_str().unwrap().to_owned())
                        .unwrap_or_default()
                };
                Err((
                    answer.status().as_u16(),
                    header("x-homebase-error"),
                    header("retry-after").parse().unwrap_or(0),
                ))
            }
            Err(other) => panic!("the session failed to open: {other}"),
        }
    };
    let opened = async |key: &str, path: &str| -> Session {
        open(key, path)
            .await
            .unwrap_or_else(|refusal| panic!("the session was refused: {refusal:?}"))
    };
    let respond = async |session: &mut Session| {
        session.send(Sent::Text("respond".into())).await.unwrap();
        next(session).await;
        next(session).await;
        assert_eq!(next(session).await, Sent::Text(RT_DONE.into()));
    };
    let close = async |mut session: Session| session.close(None).await.unwrap();

    let secret = key(&admin, "caller").await;
    admin
        .set_client_limits(
            "caller",
            &[
                limit("*", LimitMetric::Requests, "5", LimitPeriod::Hour),
                limit("voice", LimitMetric::Tokens, "500", LimitPeriod::Day),
            ],
        )
        .await
        .unwrap();

    // Opening a session is a request, counted at once. What the session
    // uses is not known to the limit until it ends.
    let mut first = opened(&secret, "realtime").await;
    used(&admin, "caller", &[whole(1), whole(0)]).await;
    respond(&mut first).await;
    first.send(Sent::Text("listen".into())).await.unwrap();
    assert_eq!(next(&mut first).await, Sent::Text(RT_HEARD.into()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    used(&admin, "caller", &[whole(1), whole(0)]).await;
    // When it ends, what both of its models used is counted, and it is
    // still one request.
    close(first).await;
    used(&admin, "caller", &[whole(1), whole(279)]).await;
    uncounted(&admin, "caller", &[0, 0]).await;

    // Two sessions open under the limit. The first to end takes the key
    // past it, by all that it used.
    let mut second = opened(&secret, "realtime").await;
    let mut third = opened(&secret, "realtime").await;
    respond(&mut second).await;
    close(second).await;
    used(&admin, "caller", &[whole(3), whole(532)]).await;

    // From then on a session is refused when it asks to open, and the
    // refusal is not counted as a request.
    let (status, kind, wait) = open(&secret, "realtime").await.err().unwrap();
    assert_eq!((status, kind.as_str()), (429, "limit_reached"));
    assert!((1..=86_400).contains(&wait), "{wait}");
    // The session that was open already is not cut off: it goes on being
    // answered, and what it uses is counted when it ends.
    respond(&mut third).await;
    close(third).await;
    used(&admin, "caller", &[whole(3), whole(785)]).await;

    // With a higher limit the key may open sessions again. One in a shape
    // the gateway cannot read is relayed, and noted as not counted.
    admin
        .set_client_limits(
            "caller",
            &[
                limit("*", LimitMetric::Requests, "5", LimitPeriod::Hour),
                limit("voice", LimitMetric::Tokens, "5000", LimitPeriod::Day),
            ],
        )
        .await
        .unwrap();
    close(opened(&secret, "realtime/other").await).await;
    let views = uncounted(&admin, "caller", &[0, 1]).await;
    assert_eq!((views[0].used, views[1].used), (whole(4), whole(785)));

    // The limit on requests holds sessions to a number, open or not.
    let fifth = opened(&secret, "realtime").await;
    let (status, kind, _) = open(&secret, "realtime").await.err().unwrap();
    assert_eq!((status, kind.as_str()), (429, "rate_limited"));
    close(fifth).await;

    // A limit on cost counts a session the same way, by the prices. Only
    // the session's own model has one here, so what the transcribing
    // model used is noted as not counted.
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        models: Default::default(),
    };
    pricing.models.insert(
        "rt-1".into(),
        Price {
            input: Some("4".parse().unwrap()),
            output: Some("16".parse().unwrap()),
            cache_read: Some("0.4".parse().unwrap()),
            ..Price::default()
        },
    );
    let mut priced = admin.provider("voice").await.unwrap().spec;
    priced.pricing = Some(pricing);
    admin
        .update_provider(
            "voice",
            &UpdateProvider {
                spec: Some(priced),
                enabled: None,
            },
        )
        .await
        .unwrap();
    let paid = key(&admin, "paid").await;
    admin
        .set_client_limits(
            "paid",
            &[limit(
                "voice",
                LimitMetric::Cost,
                "0.002",
                LimitPeriod::Month,
            )],
        )
        .await
        .unwrap();
    let mut session = opened(&paid, "realtime").await;
    respond(&mut session).await;
    session.send(Sent::Text("listen".into())).await.unwrap();
    assert_eq!(next(&mut session).await, Sent::Text(RT_HEARD.into()));
    close(session).await;
    // 68 in at 4, 121 out at 16 and 64 cached at 0.4, a million. The
    // session's two models are counted one after the other.
    used(&admin, "paid", &["0.0022336".parse().unwrap()]).await;
    let views = uncounted(&admin, "paid", &[1]).await;
    assert_eq!(views[0].used, "0.0022336".parse().unwrap());
    assert_eq!(views[0].left, whole(0));
    let (status, kind, _) = open(&paid, "realtime").await.err().unwrap();
    assert_eq!((status, kind.as_str()), (429, "limit_reached"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_are_checked_when_they_are_set() {
    let (_running, admin) = providers().await;
    key(&admin, "ci").await;
    use LimitMetric::*;
    use LimitPeriod::*;

    let bad: Vec<Vec<LimitSpec>> = vec![
        vec![limit("nowhere", Requests, "5", Day)],
        vec![limit("m", Requests, "0", Day)],
        vec![limit("m", Tokens, "1.5", Day)],
        vec![limit("m/", Tokens, "5", Day)],
        vec![LimitSpec {
            currency: None,
            ..limit("m", Cost, "5", Month)
        }],
        vec![LimitSpec {
            currency: Some("USD".into()),
            ..limit("m", Tokens, "5", Day)
        }],
        // The same limit twice, written two ways.
        vec![limit("m", Tokens, "5", Day), limit("m/*", Tokens, "9", Day)],
        (0..51)
            .map(|i| limit(&format!("m/model-{i}"), Requests, "5", Day))
            .collect(),
    ];
    for limits in &bad {
        assert!(
            admin.set_client_limits("ci", limits).await.is_err(),
            "{limits:?}"
        );
    }
    assert!(admin.client_limits("ci").await.unwrap().is_empty());
    assert!(admin.client_limits("nobody").await.is_err());
    assert!(
        admin
            .set_client_limits("nobody", &[limit("m", Requests, "5", Day)])
            .await
            .is_err()
    );

    // A rule and a currency are kept in their shortest and usual form, and
    // limits that differ in anything but the amount stand side by side.
    let set = admin
        .set_client_limits(
            "ci",
            &[
                LimitSpec {
                    currency: Some("usd".into()),
                    ..limit("n/*", Cost, "5", Month)
                },
                LimitSpec {
                    currency: Some("EUR".into()),
                    ..limit("n", Cost, "5", Month)
                },
                limit("m/model-a*", Tokens, "5", Day),
                limit("m/model-a*", Tokens, "5", Hour),
                limit("m", Requests, "5", Day),
            ],
        )
        .await
        .unwrap();
    let rules: Vec<(&str, Option<&str>)> = set
        .iter()
        .map(|view| (view.limit.rule.as_str(), view.limit.currency.as_deref()))
        .collect();
    assert_eq!(
        rules,
        [
            ("m", None),
            ("m/model-a*", None),
            ("m/model-a*", None),
            ("n", Some("EUR")),
            ("n", Some("USD")),
        ]
    );

    // A provider that is removed takes the limits that name it.
    admin.remove_provider("m").await.unwrap();
    let left = admin.client_limits("ci").await.unwrap();
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|view| view.limit.rule == "n"));
    // A key that is removed takes all of its limits, so a key made later
    // under its name has none.
    admin.remove_client("ci").await.unwrap();
    key(&admin, "ci").await;
    assert!(admin.client_limits("ci").await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_counted_outlasts_a_restart() {
    let mock = spawn_mock().await;
    let dir = tempfile::tempdir().unwrap();
    let secret;
    {
        let running = spawn_in(Config::default(), dir.path()).await;
        let admin = admin_of(&running);
        add(&admin, "m", openai(format!("http://{}/m", mock.addr))).await;
        secret = key(&admin, "ci").await;
        admin
            .set_client_limits(
                "ci",
                &[
                    limit("m", LimitMetric::Requests, "2", LimitPeriod::Day),
                    limit("*", LimitMetric::Requests, "9", LimitPeriod::Month),
                ],
            )
            .await
            .unwrap();
        let sent = reqwest::Client::new()
            .post(format!("{}/m/chat/completions", running.url()))
            .bearer_auth(&secret)
            .json(&json!({"model": "model-a"}))
            .send()
            .await
            .unwrap();
        assert_eq!(outcome(sent).await, ok());
        // What the timer does every second, and a stopping gateway once.
        running.gateway.flush_limits();
    }

    let running = spawn_in(Config::default(), dir.path()).await;
    let admin = admin_of(&running);
    let views = admin.client_limits("ci").await.unwrap();
    assert_eq!(
        views.iter().map(|v| (v.used, v.left)).collect::<Vec<_>>(),
        [(whole(1), whole(8)), (whole(1), whole(1))]
    );
    let http = reqwest::Client::new();
    let chat = || {
        http.post(format!("{}/m/chat/completions", running.url()))
            .bearer_auth(&secret)
            .json(&json!({"model": "model-a"}))
            .send()
    };
    assert_eq!(outcome(chat().await.unwrap()).await, ok());
    assert_eq!(
        outcome(chat().await.unwrap()).await,
        refused(429, "limit_reached")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_in_the_config_file_carries_its_limits() {
    let mock = spawn_mock().await;
    let text = format!(
        r#"
        [[clients]]
        name = "ci"
        key_env = "CI"

        [[clients.limits]]
        rule = "m"
        metric = "requests"
        amount = 1
        period = "day"

        [[clients.limits]]
        metric = "cost"
        amount = "12.50"
        currency = "USD"
        period = "month"

        [providers.m]
        api_key_env = "UPSTREAM"
        [providers.m.openai]
        base_url = "http://{}/m"
        "#,
        mock.addr
    );
    let read = |text: &str| {
        Config::from_toml(text, std::path::Path::new("."), &|name| match name {
            "CI" => Some("ci-key-0123456789abcdef".to_owned()),
            "UPSTREAM" => Some(UPSTREAM_KEY.to_owned()),
            _ => None,
        })
    };
    // A limit that cannot be kept is refused when the file is read.
    assert!(read(&text.replace("amount = 1\n", "amount = 0\n")).is_err());
    assert!(read(&text.replace("currency = \"USD\"\n", "")).is_err());
    assert!(read(&text.replace("period = \"day\"", "period = \"week\"")).is_err());

    let running = spawn_with_socket(read(&text).unwrap()).await;
    let admin = admin_of(&running);
    let views = admin.client_limits("ci").await.unwrap();
    assert_eq!(views.len(), 2);
    assert_eq!(views[1].limit.amount, "12.5".parse().unwrap());
    let http = reqwest::Client::new();
    let chat = || {
        http.post(format!("{}/m/chat/completions", running.url()))
            .bearer_auth("ci-key-0123456789abcdef")
            .json(&json!({"model": "model-a"}))
            .send()
    };
    assert_eq!(outcome(chat().await.unwrap()).await, ok());
    assert_eq!(
        outcome(chat().await.unwrap()).await,
        refused(429, "limit_reached")
    );
    // What the file declares is changed in the file.
    assert!(admin.set_client_limits("ci", &[]).await.is_err());
}
