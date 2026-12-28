//! Client keys that reach only some providers and models, and keys that are
//! switched off or have expired.

mod common;

use std::time::Duration;

use common::{Running, UPSTREAM_KEY, spawn_in, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    ClientView, CreateClient, CreateProvider, ProviderSpec, Role, SurfaceSpec, UpdateClient,
    UsageBy,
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

/// Create a key that may use `allow`, and return the key itself.
async fn key(admin: &Client, name: &str, allow: &[&str]) -> String {
    admin
        .create_client(&CreateClient {
            name: name.into(),
            role: Role::Inference,
            allow: Some(allow.iter().map(|rule| (*rule).to_owned()).collect()),
            ..CreateClient::default()
        })
        .await
        .unwrap()
        .key
}

async fn change(admin: &Client, name: &str, change: UpdateClient) -> ClientView {
    admin.update_client(name, &change).await.unwrap()
}

/// The status of an answer and, when the gateway refused, why.
async fn outcome(resp: reqwest::Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let kind = resp
        .headers()
        .get("x-homebase-error")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (status, kind)
}

fn refused(status: u16, kind: &str) -> (u16, String) {
    (status, kind.to_owned())
}

fn ids(listing: &Value) -> Vec<&str> {
    listing["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect()
}

/// Two providers at the mock: `m` lists model-a and model-b, `n` lists
/// org/model-x. Both echo what they are sent.
async fn two_providers() -> (Running, Client) {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin_of(&running);
    add(&admin, "m", openai(format!("http://{}/m", mock.addr))).await;
    add(&admin, "n", openai(format!("http://{}/n", mock.addr))).await;
    (running, admin)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_reaches_only_the_providers_it_was_given() {
    let (running, admin) = two_providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let chat = |provider: &str, key: &str| {
        http.post(format!("{url}/{provider}/chat/completions"))
            .bearer_auth(key)
            .json(&json!({"model": "model-b"}))
            .send()
    };

    let only_m = key(&admin, "only-m", &["m"]).await;
    let everything = key(&admin, "everything", &["*"]).await;

    assert_eq!(outcome(chat("m", &only_m).await.unwrap()).await.0, 200);
    assert_eq!(
        outcome(chat("n", &only_m).await.unwrap()).await,
        refused(403, "provider_not_granted")
    );
    // A provider that does not exist is refused the same way: the key is
    // told nothing about what else is registered.
    assert_eq!(
        outcome(chat("nowhere", &only_m).await.unwrap()).await,
        refused(403, "provider_not_granted")
    );
    assert_eq!(outcome(chat("n", &everything).await.unwrap()).await.0, 200);
    assert_eq!(
        outcome(chat("nowhere", &everything).await.unwrap()).await,
        refused(404, "unknown_provider")
    );

    // On the address for all providers too, and its list shows only `m`.
    let unified = |model: &str| {
        http.post(format!("{url}/v1/chat/completions"))
            .bearer_auth(&only_m)
            .json(&json!({ "model": model }))
            .send()
    };
    assert_eq!(outcome(unified("m/model-a").await.unwrap()).await.0, 200);
    assert_eq!(
        outcome(unified("n/org/model-x").await.unwrap()).await,
        refused(403, "provider_not_granted")
    );
    let listing: Value = http
        .get(format!("{url}/v1/models"))
        .bearer_auth(&only_m)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ids(&listing), ["m/model-a", "m/model-b"]);

    // The refusal is in the audit log once, however often it is repeated.
    chat("n", &only_m).await.unwrap();
    let audit = admin.audit(50).await.unwrap();
    let noted: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "provider.refused")
        .collect();
    assert_eq!(noted.len(), 1);
    assert_eq!(noted[0].actor, "only-m");
    assert_eq!(noted[0].target, "n");

    // An administrator widens the key, and it takes effect at once.
    let view = change(
        &admin,
        "only-m",
        UpdateClient {
            allow: Some(vec!["m".into(), "n".into()]),
            ..UpdateClient::default()
        },
    )
    .await;
    assert_eq!(view.allow, ["m", "n"]);
    assert_eq!(outcome(chat("n", &only_m).await.unwrap()).await.0, 200);

    // A provider that is removed takes the rules that name it with it.
    admin.remove_provider("n").await.unwrap();
    let after: Vec<ClientView> = admin.clients().await.unwrap();
    let only = after.iter().find(|c| c.name == "only-m").unwrap();
    assert_eq!(only.allow, ["m"]);
    let all = after.iter().find(|c| c.name == "everything").unwrap();
    assert_eq!(all.allow, ["*"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_limited_to_some_models_has_its_requests_read_first() {
    let (running, admin) = two_providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let limited = key(&admin, "limited", &["m/model-a*", "n"]).await;
    let post = |path: &str, body: &str| {
        http.post(format!("{url}/{path}"))
            .bearer_auth(&limited)
            .header("content-type", "application/json")
            .body(body.to_owned())
            .send()
    };

    // An allowed model goes through, and the provider gets the bytes the
    // client sent: spacing, order and escapes as they were.
    let sent = "{ \"messages\": [ {\"role\":\"user\",\"content\":\"h\\u00e9\"} ],\n  \"model\" : \"model-a-mini\" }";
    let seen: Value = post("m/chat/completions?bytes=1", sent)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/m/chat/completions");
    assert_eq!(seen["body"], sent);
    assert_eq!(seen["headers"]["content-length"], sent.len().to_string());
    assert_eq!(
        seen["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );

    for (body, why) in [
        (r#"{"model":"model-b"}"#, "model_not_granted"),
        (r#"{"messages":[]}"#, "model_not_named"),
        // Two models: which one a provider would use is not ours to guess.
        (
            r#"{"model":"model-a","model":"model-b"}"#,
            "model_not_named",
        ),
        (
            r#"{"model":"model-a","mod\u0065l":"model-b"}"#,
            "model_not_named",
        ),
        (
            r#"{"model":"model-a","models":["model-b"]}"#,
            "model_not_granted",
        ),
    ] {
        assert_eq!(
            outcome(post("m/chat/completions", body).await.unwrap()).await,
            refused(403, why),
            "{body}"
        );
    }
    assert_eq!(
        outcome(post("m/chat/completions", "not json").await.unwrap()).await,
        refused(400, "invalid_request")
    );
    // A body the gateway cannot read is not forwarded on trust.
    let plain = http
        .post(format!("{url}/m/chat/completions"))
        .bearer_auth(&limited)
        .header("content-type", "text/plain")
        .body(r#"{"model":"model-a"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(outcome(plain).await, refused(403, "model_not_named"));
    let packed = http
        .post(format!("{url}/m/chat/completions"))
        .bearer_auth(&limited)
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(r#"{"model":"model-a"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(outcome(packed).await, refused(403, "scope_not_enforceable"));
    // Nor is a WebSocket session at an address where the gateway cannot
    // read which model it is for. (`tests/sessions.rs` has the ones it can.)
    let socket = http
        .get(format!("{url}/m/realtime/calls?model=model-a"))
        .bearer_auth(&limited)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .send()
        .await
        .unwrap();
    assert_eq!(outcome(socket).await, refused(403, "scope_not_enforceable"));

    // The provider's own list is its answer; one model in it is checked.
    let get = |path: &str| {
        http.get(format!("{url}/{path}"))
            .bearer_auth(&limited)
            .send()
    };
    assert_eq!(outcome(get("m/models").await.unwrap()).await.0, 200);
    assert_eq!(outcome(get("m/models/model-a").await.unwrap()).await.0, 200);
    assert_eq!(
        outcome(get("m/models/model-b").await.unwrap()).await,
        refused(403, "model_not_granted")
    );
    assert_eq!(
        outcome(get("m/audio/voices").await.unwrap()).await,
        refused(403, "model_not_named")
    );

    // The other provider is given whole, so its requests are not read: a
    // body that names no model passes as it always has.
    let unread: Value = post("n/chat/completions", "not even json")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unread["body"], "not even json");

    // The address for all providers shows and reaches the same models.
    let listing: Value = get("v1/models").await.unwrap().json().await.unwrap();
    assert_eq!(ids(&listing), ["m/model-a", "n/org/model-x"]);
    let through: Value = post("v1/chat/completions", r#"{"model":"m/model-a"}"#)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(through["body"], r#"{"model":"model-a"}"#);
    assert_eq!(
        outcome(
            post("v1/chat/completions", r#"{"model":"m/model-b"}"#)
                .await
                .unwrap()
        )
        .await,
        refused(403, "model_not_granted")
    );
    assert_eq!(
        outcome(get("v1/models/m/model-b").await.unwrap()).await,
        refused(403, "model_not_granted")
    );

    // A refused model is in the audit log, by key and provider.
    let audit = admin.audit(50).await.unwrap();
    let noted: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "provider.refused")
        .collect();
    assert_eq!(noted.len(), 1);
    assert_eq!(
        (noted[0].actor.as_str(), noted[0].target.as_str()),
        ("limited", "m")
    );

    // A form names its model in a field.
    let form = |model: &'static str| {
        let body = format!(
            "--xyz\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n--xyz\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\nRIFF\r\n--xyz--\r\n"
        );
        http.post(format!("{url}/m/audio/transcriptions"))
            .bearer_auth(&limited)
            .header("content-type", "multipart/form-data; boundary=xyz")
            .body(body)
            .send()
    };
    assert_eq!(outcome(form("model-a-voice").await.unwrap()).await.0, 200);
    assert_eq!(
        outcome(form("model-b").await.unwrap()).await,
        refused(403, "model_not_granted")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_s_own_api_is_all_or_nothing() {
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
            .json(&json!({"model": "one"}))
            .send()
    };
    let whole = key(&admin, "whole", &["voice"]).await;
    let part = key(&admin, "part", &["voice/one"]).await;
    assert_eq!(outcome(speak(&whole).await.unwrap()).await.0, 200);
    assert_eq!(
        outcome(speak(&part).await.unwrap()).await,
        refused(403, "scope_not_enforceable")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_can_be_switched_off_and_can_expire() {
    let (running, admin) = two_providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let created = admin
        .create_client(&CreateClient {
            name: "ops".into(),
            role: Role::Read,
            note: Some("  the on-call laptop ".into()),
            ..CreateClient::default()
        })
        .await
        .unwrap();
    assert_eq!(created.client.allow, ["*"]);
    assert_eq!(created.client.note.as_deref(), Some("the on-call laptop"));
    assert_eq!(created.client.last_used_at, None);
    let secret = created.key;

    let chat = || {
        http.post(format!("{url}/m/chat/completions"))
            .bearer_auth(&secret)
            .json(&json!({"model": "model-a"}))
            .send()
    };
    let status = || {
        http.get(format!("{url}/api/v1/status"))
            .bearer_auth(&secret)
            .send()
    };
    assert_eq!(outcome(chat().await.unwrap()).await.0, 200);
    assert_eq!(outcome(status().await.unwrap()).await.0, 200);

    // Using a key is what dates it.
    let mut used = None;
    for _ in 0..50 {
        let clients = admin.clients().await.unwrap();
        used = clients
            .iter()
            .find(|c| c.name == "ops")
            .unwrap()
            .last_used_at;
        if used.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(used.is_some(), "the key's last use was never recorded");

    // Off: refused everywhere, on the admin API as well.
    let off = change(
        &admin,
        "ops",
        UpdateClient {
            disabled: Some(true),
            ..UpdateClient::default()
        },
    )
    .await;
    assert!(off.disabled);
    assert_eq!(
        outcome(chat().await.unwrap()).await,
        refused(401, "client_key_disabled")
    );
    assert_eq!(
        outcome(status().await.unwrap()).await,
        refused(401, "client_key_disabled")
    );
    let listing = http
        .get(format!("{url}/v1/models"))
        .bearer_auth(&secret)
        .send()
        .await
        .unwrap();
    assert_eq!(outcome(listing).await, refused(401, "client_key_disabled"));

    // On again, with nothing else about it changed.
    let on = change(
        &admin,
        "ops",
        UpdateClient {
            disabled: Some(false),
            ..UpdateClient::default()
        },
    )
    .await;
    assert!(!on.disabled);
    assert_eq!(on.note.as_deref(), Some("the on-call laptop"));
    assert_eq!(on.role, Role::Read);
    assert_eq!(outcome(chat().await.unwrap()).await.0, 200);

    // An expiry has to lie ahead; once it passes the key stops.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let past = admin
        .update_client(
            "ops",
            &UpdateClient {
                expires_at: Some(Some(now - 60)),
                ..UpdateClient::default()
            },
        )
        .await;
    assert!(past.is_err());
    let soon = change(
        &admin,
        "ops",
        UpdateClient {
            expires_at: Some(Some(now + 2)),
            ..UpdateClient::default()
        },
    )
    .await;
    assert_eq!(soon.expires_at, Some(now + 2));
    assert_eq!(outcome(chat().await.unwrap()).await.0, 200);
    tokio::time::sleep(Duration::from_millis(2600)).await;
    assert_eq!(
        outcome(chat().await.unwrap()).await,
        refused(401, "client_key_expired")
    );
    assert_eq!(
        outcome(status().await.unwrap()).await,
        refused(401, "client_key_expired")
    );

    // Clearing the expiry and the note brings it back, plain.
    let cleared = change(
        &admin,
        "ops",
        UpdateClient {
            expires_at: Some(None),
            note: Some(None),
            ..UpdateClient::default()
        },
    )
    .await;
    assert_eq!((cleared.expires_at, cleared.note), (None, None));
    assert_eq!(outcome(chat().await.unwrap()).await.0, 200);

    // Every change is in the audit log; the words of a note are not.
    let audit = admin.audit(50).await.unwrap();
    let changes: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "client.update" && entry.target == "ops")
        .collect();
    assert_eq!(changes.len(), 4);
    assert!(
        !audit
            .iter()
            .any(|entry| entry.detail.to_string().contains("on-call"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_are_checked_when_they_are_set() {
    let (_running, admin) = two_providers().await;
    let create = |allow: &[&str]| {
        let allow = allow.iter().map(|rule| (*rule).to_owned()).collect();
        let admin = &admin;
        async move {
            admin
                .create_client(&CreateClient {
                    name: "k".into(),
                    role: Role::Inference,
                    allow: Some(allow),
                    ..CreateClient::default()
                })
                .await
        }
    };
    // A provider that is not registered, and rules that mean nothing.
    for bad in [
        &["nowhere"][..],
        &["m/"],
        &["/model-a"],
        &["*/model-a"],
        &["m*"],
        &[""],
    ] {
        assert!(create(bad).await.is_err(), "{bad:?}");
    }
    assert!(admin.clients().await.unwrap().is_empty());

    // Rules are stored in their shortest form: a provider given whole
    // covers its models, and everything covers every provider.
    let made = create(&["m/model-a", "n", "m/model-b*", "n/org/*"])
        .await
        .unwrap();
    assert_eq!(made.client.allow, ["m/model-a", "m/model-b*", "n"]);
    let all = change(
        &admin,
        "k",
        UpdateClient {
            allow: Some(vec!["m".into(), "*".into()]),
            ..UpdateClient::default()
        },
    )
    .await;
    assert_eq!(all.allow, ["*"]);
    // No rules at all: the key reaches nothing.
    let none = change(
        &admin,
        "k",
        UpdateClient {
            allow: Some(Vec::new()),
            ..UpdateClient::default()
        },
    )
    .await;
    assert!(none.allow.is_empty());
    let unknown = admin
        .update_client(
            "nobody",
            &UpdateClient {
                disabled: Some(true),
                ..UpdateClient::default()
            },
        )
        .await;
    assert!(unknown.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_can_be_read_for_one_key() {
    let (running, admin) = two_providers().await;
    let http = reqwest::Client::new();
    let one = key(&admin, "one", &["*"]).await;
    let two = key(&admin, "two", &["*"]).await;
    for (secret, times) in [(&one, 2), (&two, 1)] {
        for _ in 0..times {
            let sent = http
                .post(format!("{}/m/chat/completions", running.url()))
                .bearer_auth(secret)
                .json(&json!({"model": "model-a"}))
                .send()
                .await
                .unwrap();
            assert_eq!(sent.status(), 200);
            sent.bytes().await.unwrap();
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut seen = 0;
    for _ in 0..50 {
        seen = admin.requests(10, None).await.unwrap().len();
        if seen == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen, 3);

    let of_one = admin.requests_of(10, None, Some("one")).await.unwrap();
    assert_eq!(of_one.len(), 2);
    assert!(of_one.iter().all(|request| request.summary.client == "one"));
    assert_eq!(
        admin
            .requests_of(10, Some("n"), Some("one"))
            .await
            .unwrap()
            .len(),
        0
    );
    let report = admin
        .usage_of(now - 60, now + 60, None, Some("two"), &[UsageBy::Client])
        .await
        .unwrap();
    assert_eq!(report.total.requests, 1);
    assert_eq!(report.rows.len(), 1);
    let whole = admin
        .usage(now - 60, now + 60, None, &[UsageBy::Client])
        .await
        .unwrap();
    assert_eq!(whole.total.requests, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_and_state_outlast_a_restart() {
    let mock = spawn_mock().await;
    let dir = tempfile::tempdir().unwrap();
    let secret;
    {
        let running = spawn_in(Config::default(), dir.path()).await;
        let admin = admin_of(&running);
        add(&admin, "m", openai(format!("http://{}/m", mock.addr))).await;
        secret = key(&admin, "kept", &["m/model-a"]).await;
        change(
            &admin,
            "kept",
            UpdateClient {
                note: Some(Some("for the build machine".into())),
                ..UpdateClient::default()
            },
        )
        .await;
    }
    let running = spawn_in(Config::default(), dir.path()).await;
    let admin = admin_of(&running);
    let clients = admin.clients().await.unwrap();
    assert_eq!(clients[0].allow, ["m/model-a"]);
    assert_eq!(clients[0].note.as_deref(), Some("for the build machine"));
    let http = reqwest::Client::new();
    let refused_model = http
        .post(format!("{}/m/chat/completions", running.url()))
        .bearer_auth(&secret)
        .json(&json!({"model": "model-b"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        outcome(refused_model).await,
        refused(403, "model_not_granted")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_in_the_config_file_carries_its_rules() {
    let mock = spawn_mock().await;
    let text = format!(
        r#"
        [[clients]]
        name = "narrow"
        key_env = "NARROW"
        allow = ["m/model-a*"]

        [[clients]]
        name = "wide"
        key_env = "WIDE"

        [providers.m]
        api_key_env = "UPSTREAM"
        [providers.m.openai]
        base_url = "http://{}/m"
        "#,
        mock.addr
    );
    let config = Config::from_toml(&text, std::path::Path::new("."), &|name| match name {
        "NARROW" => Some("narrow-key-0123456789abcdef".to_owned()),
        "WIDE" => Some("wide-key-0123456789abcdef00".to_owned()),
        "UPSTREAM" => Some(UPSTREAM_KEY.to_owned()),
        _ => None,
    })
    .unwrap();
    let running = spawn_with_socket(config).await;
    let admin = admin_of(&running);
    let clients = admin.clients().await.unwrap();
    let allow_of = |name: &str| {
        clients
            .iter()
            .find(|c| c.name == name)
            .unwrap()
            .allow
            .clone()
    };
    assert_eq!(allow_of("narrow"), ["m/model-a*"]);
    assert_eq!(allow_of("wide"), ["*"]);

    let http = reqwest::Client::new();
    let chat = |key: &'static str, model: &'static str| {
        http.post(format!("{}/m/chat/completions", running.url()))
            .bearer_auth(key)
            .json(&json!({ "model": model }))
            .send()
    };
    let narrow = "narrow-key-0123456789abcdef";
    assert_eq!(outcome(chat(narrow, "model-a").await.unwrap()).await.0, 200);
    assert_eq!(
        outcome(chat(narrow, "model-b").await.unwrap()).await,
        refused(403, "model_not_granted")
    );
    assert_eq!(
        outcome(
            chat("wide-key-0123456789abcdef00", "model-b")
                .await
                .unwrap()
        )
        .await
        .0,
        200
    );
    // What the file declares is changed in the file.
    let changed = admin
        .update_client(
            "narrow",
            &UpdateClient {
                allow: Some(vec!["*".into()]),
                ..UpdateClient::default()
            },
        )
        .await;
    assert!(changed.is_err());
}
