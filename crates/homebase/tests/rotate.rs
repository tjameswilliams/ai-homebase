//! Giving a client key a new secret: the key stays what it was, and the
//! secret it had stops, at once or after the time it was given.

mod common;

use std::time::Duration;

use common::{Running, UPSTREAM_KEY, spawn_in, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    CreateClient, CreateProvider, LimitMetric, LimitPeriod, LimitSpec, ProviderSpec, Role,
    RotateClient, SurfaceSpec, UpdateClient, UsageBy,
};
use homebase_client::{Client, Endpoint, Error};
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

async fn two_providers() -> (Running, Client) {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin_of(&running);
    add(&admin, "m", openai(format!("http://{}/m", mock.addr))).await;
    add(&admin, "n", openai(format!("http://{}/n", mock.addr))).await;
    (running, admin)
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

fn ok() -> (u16, String) {
    (200, String::new())
}

fn keep(secs: u64) -> RotateClient {
    RotateClient {
        keep_old_for: Some(secs),
    }
}

fn status_of<T: std::fmt::Debug>(result: Result<T, Error>) -> u16 {
    match result {
        Err(Error::Api { status, .. }) => status.as_u16(),
        other => panic!("expected the gateway to refuse, got {other:?}"),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_key_is_the_same_key_with_a_new_secret() {
    let (running, admin) = two_providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let chat = |provider: &str, key: &str| {
        http.post(format!("{url}/{provider}/chat/completions"))
            .bearer_auth(key)
            .json(&json!({"model": "model-a"}))
            .send()
    };

    // A key with everything a key can carry: a scope, a note, a limit.
    let created = admin
        .create_client(&CreateClient {
            name: "ci".into(),
            role: Role::Inference,
            allow: Some(vec!["m".into()]),
            note: Some("the build machine".into()),
            ..CreateClient::default()
        })
        .await
        .unwrap();
    assert_eq!(
        (created.client.rotated_at, &created.client.old_key),
        (None, &None)
    );
    let first = created.key;
    admin
        .set_client_limits(
            "ci",
            &[LimitSpec {
                rule: "m".into(),
                metric: LimitMetric::Requests,
                amount: "3".parse().unwrap(),
                currency: None,
                period: LimitPeriod::Day,
            }],
        )
        .await
        .unwrap();
    assert_eq!(outcome(chat("m", &first).await.unwrap()).await, ok());
    assert_eq!(outcome(chat("m", &first).await.unwrap()).await, ok());

    let before = unix_now();
    let rotated = admin
        .rotate_client("ci", &RotateClient::default())
        .await
        .unwrap();
    let second = rotated.key.clone();
    assert!(second.starts_with("hb_") && second.len() == 51 && second != first);
    assert_eq!(rotated.client.prefix, &second[..7]);
    assert!(rotated.client.rotated_at.unwrap() >= before);
    // Nothing was asked to be kept, so nothing is.
    assert_eq!(rotated.client.old_key, None);
    assert_eq!(rotated.client.allow, ["m"]);
    assert_eq!(rotated.client.note.as_deref(), Some("the build machine"));
    assert_eq!(rotated.client.limits.len(), 1);
    assert_eq!(rotated.client.created_at, created.client.created_at);

    // The secret it had is no key at all now. The new one is the same key:
    // the same scope, and the same count under its limit.
    assert_eq!(
        outcome(chat("m", &first).await.unwrap()).await,
        refused(401, "invalid_client_key")
    );
    assert_eq!(
        outcome(chat("n", &second).await.unwrap()).await,
        refused(403, "provider_not_granted")
    );
    assert_eq!(outcome(chat("m", &second).await.unwrap()).await, ok());
    assert_eq!(
        outcome(chat("m", &second).await.unwrap()).await,
        refused(429, "limit_reached")
    );
    let standing = admin.client_limits("ci").await.unwrap();
    assert_eq!(standing[0].used, "3".parse().unwrap());

    // Its usage is one history, under one name.
    let mut counted = 0;
    for _ in 0..50 {
        let report = admin
            .usage_of(0, unix_now() + 60, None, Some("ci"), &[UsageBy::Client])
            .await
            .unwrap();
        counted = report.rows.first().map(|row| row.requests).unwrap_or(0);
        if counted == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(counted, 3);

    // The rotation is in the audit log, and no secret is in it or in any
    // listing.
    let audit = admin.audit(50).await.unwrap();
    let entry = audit
        .iter()
        .find(|entry| entry.action == "client.rotate")
        .expect("the rotation is recorded");
    assert_eq!(entry.target, "ci");
    assert_eq!(entry.detail["old_key_until"], Value::Null);
    let told = format!(
        "{} {}",
        serde_json::to_string(&audit).unwrap(),
        serde_json::to_string(&admin.clients().await.unwrap()).unwrap()
    );
    assert!(!told.contains(&first) && !told.contains(&second));
    assert!(!format!("{rotated:?}").contains(&second));

    // A key can be rotated while it is switched off, and stays off.
    admin
        .update_client(
            "ci",
            &UpdateClient {
                disabled: Some(true),
                ..UpdateClient::default()
            },
        )
        .await
        .unwrap();
    let third = admin
        .rotate_client("ci", &RotateClient::default())
        .await
        .unwrap();
    assert!(third.client.disabled);
    assert_eq!(
        outcome(chat("m", &third.key).await.unwrap()).await,
        refused(401, "client_key_disabled")
    );
    assert_eq!(
        outcome(chat("m", &second).await.unwrap()).await,
        refused(401, "invalid_client_key")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_secret_it_had_goes_on_working_for_as_long_as_it_was_given() {
    let (running, admin) = two_providers().await;
    let http = reqwest::Client::new();
    let url = running.url();
    let chat = |key: &str| {
        http.post(format!("{url}/m/chat/completions"))
            .bearer_auth(key)
            .json(&json!({"model": "model-a"}))
            .send()
    };
    let created = admin
        .create_client(&CreateClient {
            name: "team".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap();
    let first = created.key;

    let before = unix_now();
    let rotated = admin.rotate_client("team", &keep(3600)).await.unwrap();
    let second = rotated.key;
    let old = rotated.client.old_key.expect("the earlier secret is kept");
    assert_eq!(old.prefix, &first[..7]);
    assert!((before + 3600..=before + 3605).contains(&old.until));
    assert_eq!(old.last_used_at, None);
    assert_eq!(
        admin.audit(5).await.unwrap()[0].detail["old_key_until"],
        json!(old.until)
    );

    // Both are the key. Using the new one says nothing about the old one;
    // using the old one is what tells an administrator it is still needed.
    assert_eq!(outcome(chat(&second).await.unwrap()).await, ok());
    let team = || async { admin.clients().await.unwrap().remove(0) };
    assert_eq!(team().await.old_key.unwrap().last_used_at, None);
    assert_eq!(outcome(chat(&first).await.unwrap()).await, ok());
    assert!(team().await.old_key.unwrap().last_used_at.unwrap() >= before);

    // Only one earlier secret is kept: rotating again stops the first.
    let again = admin.rotate_client("team", &keep(3600)).await.unwrap();
    let third = again.key;
    let old = again.client.old_key.unwrap();
    assert_eq!(old.prefix, &second[..7]);
    assert_eq!(old.last_used_at, None);
    assert_eq!(
        outcome(chat(&first).await.unwrap()).await,
        refused(401, "invalid_client_key")
    );
    assert_eq!(outcome(chat(&second).await.unwrap()).await, ok());
    assert_eq!(outcome(chat(&third).await.unwrap()).await, ok());

    // It can be stopped before its time, and then there is none to stop.
    let ended = admin.end_old_key("team").await.unwrap();
    assert_eq!(ended.old_key, None);
    assert_eq!(ended.prefix, &third[..7]);
    assert_eq!(
        outcome(chat(&second).await.unwrap()).await,
        refused(401, "invalid_client_key")
    );
    assert_eq!(outcome(chat(&third).await.unwrap()).await, ok());
    assert_eq!(status_of(admin.end_old_key("team").await), 409);
    assert_eq!(
        admin.audit(5).await.unwrap()[0].action,
        "client.end_old_key"
    );

    // And it stops by itself when its time is up, with nothing done.
    let last = admin.rotate_client("team", &keep(1)).await.unwrap();
    assert_eq!(outcome(chat(&third).await.unwrap()).await, ok());
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        outcome(chat(&third).await.unwrap()).await,
        refused(401, "invalid_client_key")
    );
    assert_eq!(outcome(chat(&last.key).await.unwrap()).await, ok());
    assert_eq!(team().await.old_key, None);
    assert_eq!(status_of(admin.end_old_key("team").await), 409);

    // Zero is no time at all.
    let none = admin.rotate_client("team", &keep(0)).await.unwrap();
    assert_eq!(none.client.old_key, None);
    assert_eq!(
        outcome(chat(&last.key).await.unwrap()).await,
        refused(401, "invalid_client_key")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_outlasts_a_restart() {
    let mock = spawn_mock().await;
    let dir = tempfile::tempdir().unwrap();
    let (first, second, used);
    {
        let running = spawn_in(Config::default(), dir.path()).await;
        let admin = admin_of(&running);
        add(&admin, "m", openai(format!("http://{}/m", mock.addr))).await;
        first = admin
            .create_client(&CreateClient {
                name: "kept".into(),
                role: Role::Inference,
                ..CreateClient::default()
            })
            .await
            .unwrap()
            .key;
        second = admin.rotate_client("kept", &keep(3600)).await.unwrap().key;
        let resp = reqwest::Client::new()
            .post(format!("{}/m/chat/completions", running.url()))
            .bearer_auth(&first)
            .json(&json!({"model": "model-a"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        used = admin.clients().await.unwrap()[0]
            .old_key
            .as_ref()
            .unwrap()
            .last_used_at
            .expect("the earlier secret was just used");
        // What the timer does once a second.
        running.gateway.flush_old_key_use();
    }
    let running = spawn_in(Config::default(), dir.path()).await;
    let admin = admin_of(&running);
    let kept = admin.clients().await.unwrap().remove(0);
    assert_eq!(kept.prefix, &second[..7]);
    assert!(kept.rotated_at.is_some());
    let old = kept.old_key.unwrap();
    assert_eq!(old.prefix, &first[..7]);
    assert_eq!(old.last_used_at, Some(used));
    let http = reqwest::Client::new();
    for secret in [&first, &second] {
        let resp = http
            .post(format!("{}/m/chat/completions", running.url()))
            .bearer_auth(secret)
            .json(&json!({"model": "model-a"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    // Neither secret is on disk.
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            for secret in [&first, &second] {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "{} contains a client key in plain text",
                    path.display()
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_is_refused_where_it_cannot_be_right() {
    let mock = spawn_mock().await;
    let text = r#"
        [[clients]]
        name = "declared"
        key_env = "DECLARED"
        "#;
    let config = Config::from_toml(text, std::path::Path::new("."), &|name| {
        (name == "DECLARED").then(|| "declared-key-0123456789abcdef".to_owned())
    })
    .unwrap();
    let running = spawn_with_socket(config).await;
    let admin = admin_of(&running);
    add(&admin, "m", openai(format!("http://{}/m", mock.addr))).await;
    let made = |name: &'static str, role: Role| {
        let admin = &admin;
        async move {
            admin
                .create_client(&CreateClient {
                    name: name.into(),
                    role,
                    ..CreateClient::default()
                })
                .await
                .unwrap()
                .key
        }
    };
    let plain = made("plain", Role::Inference).await;
    let operator = made("operator", Role::Operate).await;
    let boss = made("boss", Role::Admin).await;

    // A key written in the config file has its secret there.
    assert_eq!(
        status_of(
            admin
                .rotate_client("declared", &RotateClient::default())
                .await
        ),
        409
    );
    assert_eq!(status_of(admin.end_old_key("declared").await), 409);
    // There is no such key.
    assert_eq!(
        status_of(
            admin
                .rotate_client("nobody", &RotateClient::default())
                .await
        ),
        404
    );
    assert_eq!(status_of(admin.end_old_key("nobody").await), 404);
    // A rotation that leaves the secret it replaces working for ever is not one.
    let too_long = admin
        .rotate_client("plain", &keep(30 * 86_400 + 1))
        .await
        .unwrap_err();
    assert!(
        too_long.to_string().contains("at most 30 days"),
        "{too_long}"
    );
    assert_eq!(status_of(Err::<(), _>(too_long)), 400);
    assert!(
        admin
            .rotate_client("plain", &keep(30 * 86_400))
            .await
            .is_ok()
    );

    // Only an administrator rotates, over the network as on the socket.
    let over_http = |token: &str| {
        Client::new(Endpoint::Http {
            base: running.url(),
            token: Some(token.to_owned()),
        })
        .unwrap()
    };
    assert_eq!(
        status_of(
            over_http(&operator)
                .rotate_client("plain", &RotateClient::default())
                .await
        ),
        403
    );
    assert_eq!(
        status_of(over_http(&operator).end_old_key("plain").await),
        403
    );
    // The request needs no body, and an unknown field is not ignored.
    let http = reqwest::Client::new();
    let post = |body: Option<Value>| {
        let request = http
            .post(format!("{}/api/v1/clients/plain/rotate", running.url()))
            .bearer_auth(&boss);
        match body {
            Some(body) => request.json(&body).send(),
            None => request.send(),
        }
    };
    let bare = post(None).await.unwrap();
    assert_eq!(bare.status(), 200);
    let answer: Value = bare.json().await.unwrap();
    let newest = answer["key"].as_str().unwrap();
    assert_eq!(answer["client"]["prefix"], newest[..7]);
    assert!(answer["client"].get("old_key").is_none());
    assert_eq!(
        post(Some(json!({"keep_old": 60}))).await.unwrap().status(),
        400
    );
    assert_ne!(plain, newest);

    // An administrator who rotates their own key is answered with the new
    // secret, and the one that asked is then no key.
    let own = over_http(&boss)
        .rotate_client("boss", &RotateClient::default())
        .await
        .unwrap();
    assert_eq!(status_of(over_http(&boss).clients().await), 401);
    assert_eq!(over_http(&own.key).clients().await.unwrap().len(), 4);
}
