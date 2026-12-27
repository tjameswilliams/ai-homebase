//! The registry and admin API, end to end: a gateway with an in-memory
//! registry, the typed client over the admin socket and over TCP, and a mock
//! provider that checks the key it is sent.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{UPSTREAM_KEY, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    Change, CreateClient, CreateProvider, EventKind, ProviderSpec, Role, Source, SurfaceSpec,
    UpdateProvider,
};
use homebase_client::{Client, Endpoint, Error};
use http::StatusCode;
use serde_json::Value;

fn socket_client(running: &common::Running) -> Client {
    Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap()
}

fn tcp_client(running: &common::Running, token: Option<&str>) -> Client {
    Client::new(Endpoint::Http {
        base: running.url(),
        token: token.map(str::to_owned),
    })
    .unwrap()
}

fn openai(base: String) -> ProviderSpec {
    ProviderSpec {
        openai: Some(SurfaceSpec::new(base)),
        ..ProviderSpec::default()
    }
}

fn create(name: &str, spec: ProviderSpec) -> CreateProvider {
    CreateProvider {
        name: name.into(),
        spec: Some(spec),
        ..CreateProvider::default()
    }
}

fn respec(spec: ProviderSpec) -> UpdateProvider {
    UpdateProvider {
        spec: Some(spec),
        enabled: None,
    }
}

fn enabled(value: bool) -> UpdateProvider {
    UpdateProvider {
        spec: None,
        enabled: Some(value),
    }
}

async fn error_kind(resp: reqwest::Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let kind = resp
        .headers()
        .get("x-homebase-error")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (status, kind)
}

fn api_error<T: std::fmt::Debug>(result: Result<T, Error>) -> (StatusCode, String) {
    match result {
        Err(Error::Api { status, kind, .. }) => (status, kind),
        other => panic!("expected an API error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_provider_is_registered_keyed_moved_and_removed_without_a_restart() {
    let mock = spawn_mock().await;
    let elsewhere = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    let http = reqwest::Client::new();
    let models_url = format!("{}/m/v1/models", running.url());

    let status = admin.status().await.unwrap();
    assert!(status.open_access && !status.persistent);
    assert_eq!(status.providers, 0);

    // Before registration the prefix does not exist.
    assert_eq!(
        error_kind(http.get(&models_url).send().await.unwrap()).await,
        (404, "unknown_provider".into())
    );

    // Register: the next request is routed, with no restart.
    let view = admin
        .create_provider(&create("m", openai(format!("http://{}/m", mock.addr))))
        .await
        .unwrap();
    assert_eq!(view.source, Source::Stored);
    assert!(view.enabled && !view.has_key);
    // No key yet, so the provider rejects the gateway's request; its answer
    // passes through unchanged.
    let resp = http.get(&models_url).send().await.unwrap();
    assert_eq!(resp.status(), 401);
    assert!(resp.headers().get("x-homebase-error").is_none());

    // Store the key: the same URL now works.
    let view = admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    let key = view.key.unwrap();
    assert_eq!(key.hint, &UPSTREAM_KEY[UPSTREAM_KEY.len() - 4..]);
    assert_eq!(key.origins, [format!("http://{}", mock.addr)]);
    let listing: Value = http
        .get(&models_url)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        listing["data"][0]["id"], "model-b",
        "the provider's own answer, untouched"
    );

    // Model discovery is cached until refreshed.
    let before = mock.model_listings.load(Ordering::SeqCst);
    let models = admin.models("m", false).await.unwrap();
    assert_eq!(models.models, ["model-a", "model-b"]);
    assert!(!models.cached);
    assert!(admin.models("m", false).await.unwrap().cached);
    assert_eq!(mock.model_listings.load(Ordering::SeqCst), before + 1);
    assert!(!admin.models("m", true).await.unwrap().cached);
    assert_eq!(mock.model_listings.load(Ordering::SeqCst), before + 2);

    let test = admin.test("m").await.unwrap();
    assert!(test.ok);
    assert_eq!((test.status, test.models), (Some(200), Some(2)));

    // Disable and enable.
    assert!(
        !admin
            .update_provider("m", &enabled(false))
            .await
            .unwrap()
            .enabled
    );
    assert_eq!(
        error_kind(http.get(&models_url).send().await.unwrap()).await,
        (503, "provider_disabled".into())
    );
    admin.update_provider("m", &enabled(true)).await.unwrap();
    assert_eq!(http.get(&models_url).send().await.unwrap().status(), 200);

    // Point the provider at another server. The key must not follow it.
    let seen_elsewhere = elsewhere.model_listings.load(Ordering::SeqCst);
    let view = admin
        .update_provider("m", &respec(openai(format!("http://{}/m", elsewhere.addr))))
        .await
        .unwrap();
    assert_eq!(view.key.unwrap().unbound_surfaces, ["openai"]);
    assert_eq!(
        error_kind(http.get(&models_url).send().await.unwrap()).await,
        (502, "key_not_bound_to_origin".into())
    );
    let test = admin.test("m").await.unwrap();
    assert!(!test.ok && test.status.is_none());
    assert_eq!(
        elsewhere.model_listings.load(Ordering::SeqCst),
        seen_elsewhere,
        "the new server must not have been contacted with the key"
    );
    // Entering the key again is the deliberate act that allows the new address.
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    assert_eq!(http.get(&models_url).send().await.unwrap().status(), 200);
    assert_eq!(
        elsewhere.model_listings.load(Ordering::SeqCst),
        seen_elsewhere + 1
    );

    // Clear the key, then remove the provider.
    assert!(!admin.clear_key("m").await.unwrap().has_key);
    assert_eq!(http.get(&models_url).send().await.unwrap().status(), 401);
    admin.remove_provider("m").await.unwrap();
    assert_eq!(
        error_kind(http.get(&models_url).send().await.unwrap()).await,
        (404, "unknown_provider".into())
    );
    assert_eq!(
        api_error(admin.provider("m").await).0,
        StatusCode::NOT_FOUND
    );

    // Every change is in the audit log, with who made it, and no key.
    let audit = admin.audit(100).await.unwrap();
    let actions: Vec<&str> = audit.iter().rev().map(|e| e.action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "provider.create",
            "provider.set_key",
            "provider.test",
            "provider.update",
            "provider.update",
            "provider.update",
            "provider.test",
            "provider.set_key",
            "provider.clear_key",
            "provider.remove",
        ]
    );
    assert!(audit.iter().all(|e| e.actor == "local-socket"));
    assert!(
        !serde_json::to_string(&audit)
            .unwrap()
            .contains(UPSTREAM_KEY)
    );
}

#[tokio::test]
async fn invalid_requests_are_refused_with_a_reason() {
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);

    let bad = |name: &str, url: &str| create(name, openai(url.to_owned()));
    for request in [
        bad("api", "https://x/v1"),
        bad("Bad Name", "https://x/v1"),
        bad("ok", "ftp://x"),
        bad("ok", "https://user:pw@x/v1"),
        bad("ok", "https://x/v1?key=1"),
        create("ok", ProviderSpec::default()),
        CreateProvider {
            name: "ok".into(),
            template: Some("no-such-template".into()),
            ..CreateProvider::default()
        },
    ] {
        let (status, kind) = api_error(admin.create_provider(&request).await);
        assert_eq!(
            (status, kind.as_str()),
            (StatusCode::BAD_REQUEST, "invalid_request"),
            "{request:?}"
        );
    }

    let from_template = CreateProvider {
        name: "ds".into(),
        template: Some("deepseek".into()),
        ..CreateProvider::default()
    };
    let view = admin.create_provider(&from_template).await.unwrap();
    assert_eq!(view.template.as_deref(), Some("deepseek"));
    assert_eq!(
        api_error(admin.create_provider(&from_template).await).0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        api_error(admin.set_key("ds", "two words").await).0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        api_error(admin.set_key("nope", "sk-0123456789abcdef").await).0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        api_error(admin.remove_client("nope").await).0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(admin.templates().await.unwrap().len(), 6);
    assert_eq!(admin.providers().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_admin_api_over_tcp_requires_a_key_with_the_right_role() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    let spec = openai(format!("http://{}/m", mock.addr));
    admin
        .create_provider(&create("m", spec.clone()))
        .await
        .unwrap();
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();

    // Inference is open on loopback while no client key exists; the admin API
    // never is.
    let http = reqwest::Client::new();
    let models_url = format!("{}/m/v1/models", running.url());
    assert_eq!(http.get(&models_url).send().await.unwrap().status(), 200);
    let anonymous = tcp_client(&running, None);
    assert_eq!(
        api_error(anonymous.status().await),
        (StatusCode::UNAUTHORIZED, "missing_client_key".into())
    );

    let mut keys = std::collections::BTreeMap::new();
    for role in [Role::Inference, Role::Read, Role::Operate, Role::Admin] {
        let created = admin
            .create_client(&CreateClient {
                name: role.to_string(),
                role,
                ..CreateClient::default()
            })
            .await
            .unwrap();
        assert!(created.key.starts_with("hb_"));
        keys.insert(role, created.key);
    }
    // The first key ended open access.
    assert_eq!(
        error_kind(http.get(&models_url).send().await.unwrap()).await,
        (401, "missing_client_key".into())
    );
    assert_eq!(
        http.get(&models_url)
            .bearer_auth(&keys[&Role::Inference])
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        api_error(
            tcp_client(&running, Some("hb_not-a-real-key"))
                .status()
                .await
        ),
        (StatusCode::UNAUTHORIZED, "invalid_client_key".into())
    );

    let forbidden = (StatusCode::FORBIDDEN, "insufficient_role".to_owned());

    // inference: no admin API at all.
    let inference = tcp_client(&running, Some(&keys[&Role::Inference]));
    assert_eq!(api_error(inference.status().await), forbidden);
    assert_eq!(api_error(inference.providers().await), forbidden);

    // read: can look, cannot touch.
    let read = tcp_client(&running, Some(&keys[&Role::Read]));
    assert_eq!(read.providers().await.unwrap().len(), 1);
    assert_eq!(read.models("m", false).await.unwrap().models.len(), 2);
    assert!(!read.audit(10).await.unwrap().is_empty());
    assert_eq!(api_error(read.test("m").await), forbidden);
    assert_eq!(
        api_error(read.update_provider("m", &enabled(false)).await),
        forbidden
    );
    assert_eq!(
        api_error(read.set_key("m", "sk-0123456789abcdef").await),
        forbidden
    );
    assert_eq!(
        api_error(read.create_provider(&create("x", spec.clone())).await),
        forbidden
    );

    // operate: can test and switch providers, cannot change where they point
    // or manage keys.
    let operate = tcp_client(&running, Some(&keys[&Role::Operate]));
    assert!(operate.test("m").await.unwrap().ok);
    operate.update_provider("m", &enabled(false)).await.unwrap();
    operate.update_provider("m", &enabled(true)).await.unwrap();
    assert_eq!(
        api_error(operate.update_provider("m", &respec(spec.clone())).await),
        forbidden
    );
    assert_eq!(api_error(operate.clear_key("m").await), forbidden);
    assert_eq!(api_error(operate.remove_provider("m").await), forbidden);
    let another = CreateClient {
        name: "sneaky".into(),
        role: Role::Admin,
        ..CreateClient::default()
    };
    assert_eq!(api_error(operate.create_client(&another).await), forbidden);

    // admin: everything, and the audit log names the key that did it.
    let boss = tcp_client(&running, Some(&keys[&Role::Admin]));
    boss.create_provider(&create("x", spec)).await.unwrap();
    boss.remove_client("read").await.unwrap();
    assert_eq!(
        api_error(read.providers().await),
        (StatusCode::UNAUTHORIZED, "invalid_client_key".into()),
        "a removed key stops working at once"
    );
    let audit = boss.audit(2).await.unwrap();
    assert_eq!(audit[0].action, "client.remove");
    assert_eq!(audit[0].actor, "client:admin");

    // Nothing the API returns contains a provider key or a client key.
    let mut everything = String::new();
    for path in [
        "providers",
        "providers/m",
        "clients",
        "audit?limit=1000",
        "status",
        "templates",
    ] {
        everything += &http
            .get(format!("{}/api/v1/{path}", running.url()))
            .bearer_auth(&keys[&Role::Admin])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
    }
    assert!(everything.contains("\"fingerprint\""));
    assert!(!everything.contains(UPSTREAM_KEY));
    for key in keys.values() {
        assert!(!everything.contains(key.as_str()));
    }

    // A Funnel request is refused before anything else.
    let funnel = http
        .get(format!("{}/api/v1/status", running.url()))
        .bearer_auth(&keys[&Role::Admin])
        .header("tailscale-funnel-request", "?1")
        .send()
        .await
        .unwrap();
    assert_eq!(error_kind(funnel).await, (403, "funnel_refused".into()));
}

#[tokio::test]
async fn the_admin_socket_serves_the_admin_api_and_nothing_else() {
    use tower::ServiceExt;

    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    socket_client(&running)
        .create_provider(&create("m", openai(format!("http://{}/m", mock.addr))))
        .await
        .unwrap();

    let socket = homebase::server::socket_router(running.gateway.clone());
    let get = |path: &str| {
        http::Request::builder()
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap()
    };
    assert_eq!(
        socket
            .clone()
            .oneshot(get("/api/v1/status"))
            .await
            .unwrap()
            .status(),
        200
    );
    // Socket callers are administrators, so inference must not be reachable
    // there: a proxy pointed at the socket would otherwise carry that trust.
    let proxied = socket.clone().oneshot(get("/m/v1/models")).await.unwrap();
    assert_eq!(proxied.status(), 404);
    assert_eq!(proxied.headers()["x-homebase-error"], "not_found");
    assert_eq!(
        socket.oneshot(get("/api/v1/nope")).await.unwrap().status(),
        404
    );

    // The socket file itself is closed to other users.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(running.socket.as_ref().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o007,
            0,
            "the admin socket must not be world-accessible"
        );
    }
}

#[tokio::test]
async fn the_event_feed_reports_changes_and_resumes_after_a_reconnect() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    async fn next(events: &mut homebase_client::EventStream) -> homebase_api::Event {
        tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .expect("no event arrived")
            .unwrap()
            .unwrap()
    }

    let mut events = admin.events(None).await.unwrap();
    admin
        .create_provider(&create("m", openai(format!("http://{}/m", mock.addr))))
        .await
        .unwrap();
    let first = next(&mut events).await;
    assert_eq!(first.seq, 1);
    assert_eq!(
        first.kind,
        EventKind::ProviderChanged {
            name: "m".into(),
            change: Change::Created
        }
    );

    // A proxied request shows up when its response stream ends.
    reqwest::get(format!("{}/m/v1/chat/completions", running.url()))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let finished = next(&mut events).await;
    let EventKind::RequestFinished(request) = &finished.kind else {
        panic!("expected a finished request, got {finished:?}")
    };
    assert_eq!(
        (request.provider.as_str(), request.surface.as_str()),
        ("m", "openai")
    );
    assert_eq!(
        (request.method.as_str(), request.path.as_str()),
        ("GET", "/v1/chat/completions")
    );
    assert_eq!(request.status, 200);
    assert!(request.completed && request.bytes > 0);
    let last_seen = finished.seq;

    // Disconnect, miss two changes, reconnect: exactly those two arrive.
    drop(events);
    admin.update_provider("m", &enabled(false)).await.unwrap();
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    let mut events = admin.events(Some(last_seen)).await.unwrap();
    let missed = [next(&mut events).await, next(&mut events).await];
    assert_eq!(
        [missed[0].seq, missed[1].seq],
        [last_seen + 1, last_seen + 2]
    );
    assert!(matches!(
        &missed[0].kind,
        EventKind::ProviderChanged {
            change: Change::Disabled,
            ..
        }
    ));
    assert!(matches!(
        &missed[1].kind,
        EventKind::ProviderChanged {
            change: Change::KeySet,
            ..
        }
    ));
    // And live events continue after the replay.
    admin.remove_provider("m").await.unwrap();
    assert!(matches!(
        next(&mut events).await.kind,
        EventKind::ProviderChanged {
            change: Change::Removed,
            ..
        }
    ));

    // A position the gateway has never issued (for example from before a
    // restart) gets a reset instead of silence.
    let mut stale = admin.events(Some(9_999)).await.unwrap();
    assert_eq!(next(&mut stale).await.kind, EventKind::Reset);

    // The feed ends when the gateway begins shutting down.
    running.gateway.begin_shutdown();
    let end = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("the feed stayed open during shutdown");
    assert!(end.is_none());
}

// More than one thread: the printed curl command is run with a blocking call
// while the gateway it talks to runs on this same runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn generated_client_settings_work_as_printed() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    let spec = ProviderSpec {
        openai: Some(SurfaceSpec {
            responses_base_url: Some(format!("http://{}/r", mock.addr)),
            ..SurfaceSpec::new(format!("http://{}/m", mock.addr))
        }),
        anthropic: Some(SurfaceSpec::new(format!("http://{}/a", mock.addr))),
        ..ProviderSpec::default()
    };
    admin.create_provider(&create("m", spec)).await.unwrap();
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    let client_key = admin
        .create_client(&CreateClient {
            name: "laptop".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap()
        .key;
    admin.models("m", false).await.unwrap();

    let config = admin
        .client_config("m", Some(&running.url()))
        .await
        .unwrap();
    let snippet = |harness: &str| {
        config
            .snippets
            .iter()
            .find(|s| s.harness == harness)
            .unwrap_or_else(|| panic!("no {harness} snippet"))
            .content
            .clone()
    };
    let all: String = config.snippets.iter().map(|s| s.content.as_str()).collect();
    assert!(!all.contains(&client_key) && !all.contains(UPSTREAM_KEY));

    // curl: run the snippet exactly as printed.
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(snippet("curl"))
        .env("HOMEBASE_CLIENT_KEY", &client_key)
        .output()
        .unwrap();
    assert!(output.status.success());
    let listing: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(listing["data"][1]["id"], "model-a");

    // Shell snippets: evaluate them, then make the request each harness makes.
    let exported = |snippet: String, var: &str| {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{snippet}\nprintf %s \"${var}\""))
            .env("HOMEBASE_CLIENT_KEY", &client_key)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let http = reqwest::Client::new();

    // Claude Code posts to <ANTHROPIC_BASE_URL>/v1/messages?beta=true.
    let claude = snippet("claude-code");
    assert_eq!(exported(claude.clone(), "ANTHROPIC_MODEL"), "model-a");
    let seen: Value = http
        .post(format!(
            "{}/v1/messages?beta=true",
            exported(claude.clone(), "ANTHROPIC_BASE_URL")
        ))
        .bearer_auth(exported(claude, "ANTHROPIC_AUTH_TOKEN"))
        .body("{}")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/a/v1/messages");
    assert_eq!(seen["headers"]["x-api-key"], UPSTREAM_KEY);

    // OpenAI-compatible clients post to <OPENAI_BASE_URL>/chat/completions.
    let openai_env = snippet("openai");
    let seen: Value = http
        .post(format!(
            "{}/chat/completions",
            exported(openai_env.clone(), "OPENAI_BASE_URL")
        ))
        .bearer_auth(exported(openai_env, "OPENAI_API_KEY"))
        .body("{}")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/m/chat/completions");
    assert_eq!(
        seen["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );

    // Codex posts to <base_url>/responses with the key named by env_key.
    let codex: toml::Table = toml::from_str(&snippet("codex")).unwrap();
    let provider = &codex["model_providers"][codex["model_provider"].as_str().unwrap()];
    assert_eq!(provider["env_key"].as_str(), Some("HOMEBASE_CLIENT_KEY"));
    assert_eq!(codex["model"].as_str(), Some("model-a"));
    let seen: Value = http
        .post(format!(
            "{}/responses",
            provider["base_url"].as_str().unwrap()
        ))
        .bearer_auth(&client_key)
        .body("{}")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/r/responses");
}

#[tokio::test]
async fn a_request_delivered_by_a_reverse_proxy_is_never_treated_as_local() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    admin
        .create_provider(&create("m", openai(format!("http://{}/m", mock.addr))))
        .await
        .unwrap();
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    assert!(admin.status().await.unwrap().open_access);

    let http = reqwest::Client::new();
    let url = format!("{}/m/v1/models", running.url());
    // A local caller needs no key while none exists.
    assert_eq!(http.get(&url).send().await.unwrap().status(), 200);
    // The same request arriving through Tailscale Serve or another reverse
    // proxy comes from loopback too, but its sender is elsewhere.
    for (name, value) in [
        ("x-forwarded-for", "100.64.0.9"),
        ("x-forwarded-proto", "https"),
        ("forwarded", "for=100.64.0.9"),
        ("x-real-ip", "100.64.0.9"),
        ("tailscale-user-login", "someone@example.com"),
        (
            "tailscale-headers-info",
            "https://tailscale.com/s/serve-headers",
        ),
    ] {
        let resp = http.get(&url).header(name, value).send().await.unwrap();
        assert_eq!(
            error_kind(resp).await,
            (401, "missing_client_key".into()),
            "{name} did not stop keyless access"
        );
    }
    // With a key it works whatever delivered it.
    let key = admin
        .create_client(&CreateClient {
            name: "remote".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap()
        .key;
    let resp = http
        .get(&url)
        .header("x-forwarded-for", "100.64.0.9")
        .bearer_auth(&key)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn the_public_address_is_a_setting_that_client_settings_follow() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    admin
        .create_provider(&create("m", openai(format!("http://{}/m", mock.addr))))
        .await
        .unwrap();
    let base_url = |config: &homebase_api::ClientConfig| {
        config
            .snippets
            .iter()
            .find(|s| s.harness == "openai")
            .unwrap()
            .content
            .clone()
    };

    assert_eq!(
        admin.settings().await.unwrap(),
        homebase_api::Settings::default()
    );
    // With nothing set, clients are pointed at the gateway's own listener.
    assert!(base_url(&admin.client_config("m", None).await.unwrap()).contains("http://127.0.0.1:"));

    let set = admin
        .set_public_url(Some("https://box.example.ts.net:8787/"))
        .await
        .unwrap();
    assert_eq!(
        set.public_url.as_deref(),
        Some("https://box.example.ts.net:8787")
    );
    assert!(
        base_url(&admin.client_config("m", None).await.unwrap())
            .contains("https://box.example.ts.net:8787/m/v1")
    );
    assert_eq!(
        api_error(admin.set_public_url(Some("not a url")).await).0,
        StatusCode::BAD_REQUEST
    );

    // Reading needs the read role, changing it the admin role.
    let mut keys = std::collections::BTreeMap::new();
    for role in [Role::Read, Role::Operate] {
        let created = admin
            .create_client(&CreateClient {
                name: role.to_string(),
                role,
                ..CreateClient::default()
            })
            .await
            .unwrap();
        keys.insert(role, created.key);
    }
    let read = tcp_client(&running, Some(&keys[&Role::Read]));
    assert!(read.settings().await.unwrap().public_url.is_some());
    let operate = tcp_client(&running, Some(&keys[&Role::Operate]));
    assert_eq!(
        api_error(operate.set_public_url(None).await),
        (StatusCode::FORBIDDEN, "insufficient_role".into())
    );

    assert_eq!(admin.set_public_url(None).await.unwrap().public_url, None);
    let audit = admin.audit(10).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|e| e.action == "settings.public_url")
            .count(),
        2
    );
    // The health check needs no key.
    assert!(tcp_client(&running, None).healthy().await);
}

#[tokio::test]
async fn a_provider_with_only_the_anthropic_format_lists_all_its_models() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    let spec = ProviderSpec {
        anthropic: Some(homebase_api::SurfaceSpec::new(format!(
            "http://{}/claude",
            mock.addr
        ))),
        ..ProviderSpec::default()
    };
    admin
        .create_provider(&create("claude", spec))
        .await
        .unwrap();
    admin.set_key("claude", UPSTREAM_KEY).await.unwrap();

    // The gateway's own listing request carries the version header such a
    // provider insists on, and asks for the whole list, not its first page.
    let listed = admin.models("claude", true).await.unwrap();
    assert_eq!(listed.models.len(), 25);
    assert_eq!(listed.models[0], "claude-test-01");
    assert_eq!(listed.models[24], "claude-test-25");
    let test = admin.test("claude").await.unwrap();
    assert!(test.ok, "{test:?}");
    assert_eq!(test.models, Some(25));

    // So its models are in the list for every provider.
    let combined: Value = reqwest::get(format!("{}/v1/models", running.url()))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = combined["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 25);
    assert!(ids.contains(&"claude/claude-test-25"), "{ids:?}");

    // A client's own listing request is passed through as the client sent
    // it: nothing is added, so without the header the provider's refusal
    // reaches the client unchanged.
    let http = reqwest::Client::new();
    let url = format!("{}/claude/v1/models", running.url());
    let bare = http.get(&url).send().await.unwrap();
    assert_eq!(bare.status(), 400);
    assert!(bare.headers().get("x-homebase-error").is_none());
    let own: Value = http
        .get(&url)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(own["data"].as_array().unwrap().len(), 20);
}
