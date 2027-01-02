//! Proxied MCP servers, end to end: a caller with a gateway client key, the
//! gateway, and a server behind it that is given the stored key instead.
//!
//! Most cases use the mock provider's echo route as the far end, since the
//! gateway forwards bytes and does not read the protocol. The last ones put
//! a real MCP server behind it and drive it with the official SDK's client.

mod common;

use std::time::{Duration, Instant};

use common::{CLIENT_KEY, UPSTREAM_KEY, spawn_gateway, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    ALL_MCP_SERVERS, AuthSpec, Change, CreateClient, CreateMcpServer, EventKind, McpServerSpec,
    Role, Source, UpdateClient, UpdateMcpServer, UsageBy,
};
use homebase_client::{Client, Endpoint, Error};
use http::StatusCode;
use rmcp::model::{ClientConfig, ProtocolVersion};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ClientLifecycleMode, ClientServiceExt};
use serde_json::Value;

const OTHER_KEY: &str = "other-key-0123456789abcdef";
const EVERY_KEY: &str = "every-key-0123456789abcdef";

/// Servers declared in a config file, all pointing at the mock:
/// - `tools`: the echo route, with a key sent as a bearer token.
/// - `custom`: the same, with the key in a header of its own.
/// - `open`: the same, with no key.
/// - `quiet`: a route that pauses mid-answer, with a short idle timeout.
/// - `dead`: an address nothing listens on.
///
/// `laptop` was granted `tools`, `custom`, `open`, `quiet` and `dead`;
/// `other` nothing; `every` all of them.
fn config_for(mock: std::net::SocketAddr) -> Config {
    let text = format!(
        r#"
        [[clients]]
        name = "laptop"
        key_env = "CLIENT"
        mcp = ["tools", "custom", "open", "quiet", "dead"]

        [[clients]]
        name = "other"
        key_env = "OTHER"

        [[clients]]
        name = "every"
        key_env = "EVERY"
        mcp = ["all"]

        [mcp_servers.tools]
        url = "http://{mock}/tools/mcp"
        api_key_env = "UPSTREAM"

        [mcp_servers.custom]
        url = "http://{mock}/custom"
        api_key_env = "UPSTREAM"
        auth = {{ header = "x-tool-key" }}

        [mcp_servers.open]
        url = "http://{mock}/open"
        auth = "none"

        [mcp_servers.quiet]
        url = "http://{mock}/quiet"
        idle_timeout_secs = 0.3

        [mcp_servers.dead]
        url = "http://127.0.0.1:1/mcp"
        connect_timeout_secs = 2
        "#
    );
    Config::from_toml(&text, std::path::Path::new("."), &|name| match name {
        "CLIENT" => Some(CLIENT_KEY.to_owned()),
        "OTHER" => Some(OTHER_KEY.to_owned()),
        "EVERY" => Some(EVERY_KEY.to_owned()),
        "UPSTREAM" => Some(UPSTREAM_KEY.to_owned()),
        _ => None,
    })
    .unwrap()
}

async fn json(resp: reqwest::Response) -> Value {
    serde_json::from_str(&resp.text().await.unwrap()).unwrap()
}

fn refusal(resp: &reqwest::Response) -> (u16, String) {
    let kind = resp
        .headers()
        .get("x-homebase-error")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (resp.status().as_u16(), kind)
}

fn socket_client(running: &common::Running) -> Client {
    Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap()
}

fn tcp_client(running: &common::Running, token: &str) -> Client {
    Client::new(Endpoint::Http {
        base: running.url(),
        token: Some(token.to_owned()),
    })
    .unwrap()
}

fn api_error<T: std::fmt::Debug>(result: Result<T, Error>) -> (StatusCode, String) {
    match result {
        Err(Error::Api { status, kind, .. }) => (status, kind),
        other => panic!("expected an API error, got {other:?}"),
    }
}

fn server(name: &str, url: String) -> CreateMcpServer {
    CreateMcpServer {
        name: name.into(),
        spec: McpServerSpec::new(url),
        enabled: None,
    }
}

async fn new_key(admin: &Client, name: &str, role: Role) -> String {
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

fn grant(servers: &[&str]) -> Vec<String> {
    servers.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test]
async fn the_gateway_key_is_swapped_for_the_servers_key() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;
    let http = reqwest::Client::new();

    // A call: the client key in, the server's key out, everything else as
    // it was sent, and the registered address reached exactly.
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sn\u2603w"}}"#;
    let got = json(
        http.post(format!("http://{gw}/mcp/tools?cursor=a%20b"))
            .header("authorization", format!("Bearer {CLIENT_KEY}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-session-id", "s-1")
            .body(body)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["method"], "POST");
    assert_eq!(got["path"], "/tools/mcp");
    assert_eq!(got["query"], "cursor=a%20b");
    assert_eq!(got["body"], body, "the message must arrive byte-identical");
    assert_eq!(
        got["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );
    assert_eq!(got["headers"]["mcp-protocol-version"], "2026-07-28");
    assert_eq!(got["headers"]["mcp-session-id"], "s-1");
    assert_eq!(
        got["headers"]["accept"],
        "application/json, text/event-stream"
    );
    assert!(got["headers"].get("x-api-key").is_none());
    assert!(
        !got.to_string().contains(CLIENT_KEY),
        "the client key must never reach an MCP server"
    );

    // The gateway key may come in `x-api-key` instead; neither header is
    // passed on, and the server's key goes where its `auth` says.
    let got = json(
        http.post(format!("http://{gw}/mcp/custom"))
            .header("x-api-key", CLIENT_KEY)
            .body("{}")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["path"], "/custom");
    assert_eq!(got["headers"]["x-tool-key"], UPSTREAM_KEY);
    assert!(got["headers"].get("x-api-key").is_none());
    assert!(got["headers"].get("authorization").is_none());
    assert!(!got.to_string().contains(CLIENT_KEY));

    // A server that takes no key is sent none, and not the caller's either.
    let got = json(
        http.delete(format!("http://{gw}/mcp/open"))
            .header("authorization", format!("Bearer {CLIENT_KEY}"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["method"], "DELETE");
    assert_eq!(got["path"], "/open");
    assert!(got["headers"].get("authorization").is_none());
    assert!(!got.to_string().contains(CLIENT_KEY));
}

#[tokio::test]
async fn a_server_is_reached_only_with_a_key_that_was_granted_it() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(config_for(mock.addr)).await;
    let gw = running.addr;
    let http = reqwest::Client::new();
    let call = |path: &str, key: Option<&str>| {
        let mut request = http.post(format!("http://{gw}{path}")).body("{}");
        if let Some(key) = key {
            request = request.header("authorization", format!("Bearer {key}"));
        }
        request.send()
    };

    for (path, key, expected) in [
        ("/mcp/tools", None, (401, "missing_client_key")),
        ("/mcp/tools", Some("not-a-key"), (401, "invalid_client_key")),
        (
            "/mcp/tools",
            Some(OTHER_KEY),
            (403, "mcp_server_not_granted"),
        ),
        // A key that was not granted a server is not told whether it exists.
        (
            "/mcp/nothing",
            Some(OTHER_KEY),
            (403, "mcp_server_not_granted"),
        ),
        (
            "/mcp/nothing",
            Some(CLIENT_KEY),
            (403, "mcp_server_not_granted"),
        ),
        ("/mcp/nothing", Some(EVERY_KEY), (404, "unknown_mcp_server")),
        // One endpoint each: nothing lives below it.
        (
            "/mcp/tools/v1/x",
            Some(CLIENT_KEY),
            (404, "path_not_allowed"),
        ),
        ("/mcp/tools//", Some(CLIENT_KEY), (404, "path_not_allowed")),
        ("/mcp/", Some(EVERY_KEY), (404, "unknown_mcp_server")),
        ("/mcp/dead", Some(CLIENT_KEY), (502, "upstream_unreachable")),
    ] {
        let resp = call(path, key).await.unwrap();
        let (status, kind) = refusal(&resp);
        assert_eq!((status, kind.as_str()), expected, "{path} with {key:?}");
        let text = resp.text().await.unwrap();
        assert!(!text.contains(UPSTREAM_KEY), "{path}: {text}");
    }
    // `all` reaches every server.
    assert_eq!(
        call("/mcp/tools", Some(EVERY_KEY)).await.unwrap().status(),
        200
    );
    // A slash at the end is the same address, as some clients write it.
    let slashed = call("/mcp/tools/", Some(CLIENT_KEY)).await.unwrap();
    assert_eq!(json(slashed).await["path"], "/tools/mcp");
    // A provider's prefix is another namespace: `tools` is no provider.
    let resp = call("/tools/v1/models", Some(CLIENT_KEY)).await.unwrap();
    assert_eq!(refusal(&resp), (404, "unknown_provider".into()));

    // A refused call is written to the audit log, once however often it is
    // tried, and only for a server that exists.
    call("/mcp/tools", Some(OTHER_KEY)).await.unwrap();
    let audit = socket_client(&running).audit(50).await.unwrap();
    let refused: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "mcp_server.refused")
        .map(|entry| (entry.actor.as_str(), entry.target.as_str()))
        .collect();
    assert_eq!(refused, [("other", "tools")]);
}

/// What opencode is told at `path`, asked as `key` and by way of `headers`.
async fn told(
    gw: std::net::SocketAddr,
    path: &str,
    key: Option<&str>,
    headers: &[(&str, &str)],
) -> reqwest::Response {
    let mut request = reqwest::Client::new().get(format!("http://{gw}{path}"));
    if let Some(key) = key {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.send().await.unwrap()
}

const DISCOVERY: &str = "/.well-known/opencode";
const DISCOVERED: &str = "/.well-known/opencode/config";

fn servers(settings: &Value) -> Vec<&str> {
    settings["mcp"]["servers"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

#[tokio::test]
async fn opencode_is_told_the_servers_its_key_was_granted_and_no_others() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;

    // How to sign in is open to anyone, and says nothing about what is here.
    let resp = told(gw, DISCOVERY, None, &[]).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let manifest = json(resp).await;
    assert_eq!(manifest["auth"]["env"], "HOMEBASE_CLIENT_KEY");
    assert_eq!(
        manifest["remote_config"]["url"],
        format!("http://{gw}{DISCOVERED}")
    );
    let text = manifest.to_string();
    for private in ["tools", "custom", "quiet", "laptop"] {
        assert!(!text.contains(private), "{text}");
    }

    // The settings are for a key, and only what that key was granted.
    for (key, expected) in [
        (None, "missing_client_key"),
        (Some("not-a-key"), "invalid_client_key"),
    ] {
        let resp = told(gw, DISCOVERED, key, &[]).await;
        assert_eq!(refusal(&resp), (401, expected.to_owned()));
    }
    let resp = told(gw, DISCOVERED, Some(CLIENT_KEY), &[]).await;
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let settings = json(resp).await;
    assert_eq!(
        servers(&settings),
        ["custom", "dead", "open", "quiet", "tools"]
    );
    assert_eq!(
        settings["mcp"]["servers"]["tools"],
        serde_json::json!({
            "type": "remote",
            "url": format!("http://{gw}/mcp/tools"),
            "oauth": false,
            "headers": { "Authorization": "Bearer {env:HOMEBASE_CLIENT_KEY}" },
        })
    );
    let text = settings.to_string();
    assert!(!text.contains(CLIENT_KEY) && !text.contains(UPSTREAM_KEY));
    assert!(!text.contains(&mock.addr.to_string()), "{text}");

    let none = json(told(gw, DISCOVERED, Some(OTHER_KEY), &[]).await).await;
    assert!(servers(&none).is_empty());
    let every = json(told(gw, DISCOVERED, Some(EVERY_KEY), &[]).await).await;
    assert_eq!(servers(&every).len(), 5);

    // Behind a proxy that ends HTTPS, the addresses are the proxy's. What a
    // caller says its address is never reaches the command it is to run.
    let proxied = [
        ("host", "box.example.ts.net:8787"),
        ("x-forwarded-proto", "https"),
    ];
    let outside = json(told(gw, DISCOVERED, Some(CLIENT_KEY), &proxied).await).await;
    assert_eq!(
        outside["mcp"]["servers"]["tools"]["url"],
        "https://box.example.ts.net:8787/mcp/tools"
    );
    let outside = json(told(gw, DISCOVERY, None, &proxied).await).await;
    assert_eq!(
        outside["remote_config"]["url"],
        format!("https://box.example.ts.net:8787{DISCOVERED}")
    );
    assert_eq!(outside["auth"], manifest["auth"]);
}

#[tokio::test]
async fn what_opencode_is_told_follows_the_registry_and_the_key() {
    let mock = spawn_mock().await;
    let config = Config::from_toml("", std::path::Path::new("."), &|_| None).unwrap();
    let running = spawn_with_socket(config).await;
    let admin = socket_client(&running);
    let key = new_key(&admin, "editor", Role::Inference).await;
    let found = async || {
        let settings = json(told(running.addr, DISCOVERED, Some(&key), &[]).await).await;
        servers(&settings)
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    admin
        .create_mcp_server(&server("notes", format!("http://{}/open", mock.addr)))
        .await
        .unwrap();
    assert!(found().await.is_empty(), "registered, and not granted");
    // Some of a server's tools are enough to be told of the server.
    admin
        .set_client_grants("editor", &grant(&["notes/search*"]))
        .await
        .unwrap();
    assert_eq!(found().await, ["notes"]);
    let switched = |on: bool| UpdateMcpServer {
        enabled: Some(on),
        ..UpdateMcpServer::default()
    };
    admin
        .update_mcp_server("notes", &switched(false))
        .await
        .unwrap();
    assert!(found().await.is_empty(), "switched off");
    admin
        .update_mcp_server("notes", &switched(true))
        .await
        .unwrap();
    assert_eq!(found().await, ["notes"]);

    // A key that is switched off is told nothing.
    let off = UpdateClient {
        disabled: Some(true),
        ..UpdateClient::default()
    };
    admin.update_client("editor", &off).await.unwrap();
    let resp = told(running.addr, DISCOVERED, Some(&key), &[]).await;
    assert_eq!(refusal(&resp), (401, "client_key_disabled".into()));
}

#[tokio::test]
async fn keyless_loopback_access_does_not_reach_mcp_servers() {
    let mock = spawn_mock().await;
    let text = format!(
        r#"
        [providers.mock.openai]
        base_url = "http://{0}/o"

        [mcp_servers.open]
        url = "http://{0}/open"
        auth = "none"
        "#,
        mock.addr
    );
    let config = Config::from_toml(&text, std::path::Path::new("."), &|_| None).unwrap();
    let gw = spawn_gateway(config).await;
    let http = reqwest::Client::new();

    // With no client key in existence, inference is open on loopback.
    let open = http
        .post(format!("http://{gw}/mock/v1/chat/completions"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(open.status(), 200);
    // An MCP server is not, even one that needs no key of its own.
    let resp = http
        .post(format!("http://{gw}/mcp/open"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(refusal(&resp), (401, "missing_client_key".into()));
}

#[tokio::test]
async fn the_gateways_own_server_keeps_its_address() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;
    // `/mcp` is the gateway's own MCP server, which wants the read role:
    // the answer comes from it, not from the proxy.
    let resp = reqwest::Client::new()
        .post(format!("http://{gw}/mcp"))
        .header("authorization", format!("Bearer {EVERY_KEY}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    let (status, kind) = refusal(&resp);
    assert_eq!(status, 403);
    assert_ne!(kind, "unknown_mcp_server");
    assert_ne!(kind, "mcp_server_not_granted");
}

#[tokio::test]
async fn an_answer_streams_and_only_a_listening_stream_may_go_quiet() {
    let mock = spawn_mock().await;
    let gw = spawn_gateway(config_for(mock.addr)).await;
    let http = reqwest::Client::new();
    let ask = |method: reqwest::Method| {
        http.request(method, format!("http://{gw}/mcp/quiet?gap_ms=900"))
            .header("authorization", format!("Bearer {CLIENT_KEY}"))
            .send()
    };

    // A stream opened with GET only listens for what the server may send.
    // It says nothing for 900 ms, three times the idle timeout, and lives.
    let started = Instant::now();
    let mut resp = ask(reqwest::Method::GET).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    assert_eq!(resp.chunk().await.unwrap().unwrap().as_ref(), b"first\n");
    assert!(
        started.elapsed() < Duration::from_millis(600),
        "the first chunk was held back until the second was ready"
    );
    assert_eq!(resp.chunk().await.unwrap().unwrap().as_ref(), b"second\n");
    assert!(resp.chunk().await.unwrap().is_none());

    // The answer to a call that stalls for as long is cut, and not cleanly,
    // so a cut-off answer cannot be taken for a complete one.
    let mut resp = ask(reqwest::Method::POST).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.chunk().await.unwrap().unwrap().as_ref(), b"first\n");
    let started = Instant::now();
    let next = tokio::time::timeout(Duration::from_secs(3), resp.chunk())
        .await
        .expect("the stalled answer was never closed");
    assert!(
        next.is_err(),
        "a stalled answer must end with an error, got {next:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert!(started.elapsed() < Duration::from_millis(800));
}

#[tokio::test]
async fn a_server_is_registered_keyed_granted_moved_and_removed_without_a_restart() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    let http = reqwest::Client::new();
    let url = format!("{}/mcp/notes", running.url());
    let call = |key: &str| {
        http.post(&url)
            .header("authorization", format!("Bearer {key}"))
            .body("{}")
            .send()
    };
    let status = admin.status().await.unwrap();
    assert_eq!((status.mcp_servers, status.mcp_servers_enabled), (0, 0));

    // Names that would be confused with something else are refused.
    for name in ["all", "Bad Name", ""] {
        let made = admin
            .create_mcp_server(&server(name, format!("http://{}/notes", mock.addr)))
            .await;
        assert_eq!(api_error(made).0, StatusCode::BAD_REQUEST, "{name:?}");
    }
    // So is an address that carries a credential or a query of its own.
    for url in [
        "ftp://example.com/mcp".to_owned(),
        "https://user:pass@example.com/mcp".to_owned(),
        "https://example.com/mcp?key=1".to_owned(),
    ] {
        let made = admin.create_mcp_server(&server("notes", url.clone())).await;
        assert_eq!(api_error(made).0, StatusCode::BAD_REQUEST, "{url}");
    }

    let view = admin
        .create_mcp_server(&server("notes", format!("http://{}/notes", mock.addr)))
        .await
        .unwrap();
    assert_eq!(view.source, Source::Stored);
    assert!(view.enabled && !view.has_key && view.key.is_none());
    let twice = admin
        .create_mcp_server(&server("notes", format!("http://{}/notes", mock.addr)))
        .await;
    assert_eq!(api_error(twice).0, StatusCode::CONFLICT);
    let status = admin.status().await.unwrap();
    assert_eq!((status.mcp_servers, status.mcp_servers_enabled), (1, 1));

    // A new key reaches nothing, and creating one grants nothing.
    let key = new_key(&admin, "agent", Role::Inference).await;
    assert_eq!(
        refusal(&call(&key).await.unwrap()),
        (403, "mcp_server_not_granted".into())
    );
    // A grant must name a server that exists.
    let slip = admin.set_client_grants("agent", &grant(&["note"])).await;
    assert_eq!(api_error(slip).0, StatusCode::NOT_FOUND);
    let nobody = admin.set_client_grants("nobody", &grant(&["notes"])).await;
    assert_eq!(api_error(nobody).0, StatusCode::NOT_FOUND);

    let granted = admin
        .set_client_grants("agent", &grant(&["notes"]))
        .await
        .unwrap();
    assert_eq!(granted.mcp, ["notes"]);
    assert_eq!(granted.role, Role::Inference);
    let listed = admin.clients().await.unwrap();
    assert_eq!(listed[0].mcp, ["notes"]);

    // Granted, and the server has no key yet: the call goes out bare.
    let got = json(call(&key).await.unwrap()).await;
    assert_eq!(got["path"], "/notes");
    assert!(got["headers"].get("authorization").is_none());

    // The key is stored sealed, shown only as a hint, and used at once.
    let secret = "notes-key-0123456789";
    let view = admin.set_mcp_key("notes", secret).await.unwrap();
    let stored = view.key.expect("a key is stored");
    assert!(view.has_key);
    assert_eq!(stored.hint, "6789");
    assert_eq!(stored.origins, [format!("http://{}", mock.addr)]);
    assert!(
        !serde_json::to_string(&admin.mcp_servers().await.unwrap())
            .unwrap()
            .contains(secret)
    );
    let got = json(call(&key).await.unwrap()).await;
    assert_eq!(got["headers"]["authorization"], format!("Bearer {secret}"));

    // Sending the key another way needs no new key: the address is the same.
    let mut spec = admin.mcp_server("notes").await.unwrap().spec;
    spec.auth = Some(AuthSpec::Custom {
        header: "x-notes-key".into(),
        scheme: None,
    });
    spec.idle_timeout_secs = Some(30.0);
    let update = |spec: McpServerSpec| UpdateMcpServer {
        spec: Some(spec),
        enabled: None,
    };
    admin
        .update_mcp_server("notes", &update(spec.clone()))
        .await
        .unwrap();
    let got = json(call(&key).await.unwrap()).await;
    assert_eq!(got["headers"]["x-notes-key"], secret);
    assert!(got["headers"].get("authorization").is_none());

    // Moved to another origin, the key stays behind: it was entered for the
    // first one, and whoever moved the server may not be who entered it.
    let elsewhere = spawn_mock().await;
    spec.url = format!("http://{}/moved", elsewhere.addr);
    let moved = admin
        .update_mcp_server("notes", &update(spec.clone()))
        .await
        .unwrap();
    assert_eq!(moved.key.unwrap().unbound_surfaces, ["url"]);
    let resp = call(&key).await.unwrap();
    assert_eq!(refusal(&resp), (502, "key_not_bound_to_origin".into()));
    assert!(!resp.text().await.unwrap().contains(secret));
    // Entered again, it is bound to the new address.
    admin.set_mcp_key("notes", secret).await.unwrap();
    let got = json(call(&key).await.unwrap()).await;
    assert_eq!(got["path"], "/moved");
    assert_eq!(got["headers"]["x-notes-key"], secret);

    // Switched off, it answers nobody; switched on, it is back.
    let toggle = |enabled: bool| UpdateMcpServer {
        spec: None,
        enabled: Some(enabled),
    };
    admin
        .update_mcp_server("notes", &toggle(false))
        .await
        .unwrap();
    assert_eq!(
        refusal(&call(&key).await.unwrap()),
        (503, "mcp_server_disabled".into())
    );
    assert_eq!(admin.status().await.unwrap().mcp_servers_enabled, 0);
    admin
        .update_mcp_server("notes", &toggle(true))
        .await
        .unwrap();
    assert_eq!(call(&key).await.unwrap().status(), 200);

    // Without its key the call goes out bare again.
    let cleared = admin.clear_mcp_key("notes").await.unwrap();
    assert!(!cleared.has_key);
    let got = json(call(&key).await.unwrap()).await;
    assert!(got["headers"].get("x-notes-key").is_none());

    // Revoked, the key is refused; `all` covers servers added later.
    admin.set_client_grants("agent", &[]).await.unwrap();
    assert_eq!(
        refusal(&call(&key).await.unwrap()),
        (403, "mcp_server_not_granted".into())
    );
    let all = admin
        .set_client_grants("agent", &grant(&[ALL_MCP_SERVERS]))
        .await
        .unwrap();
    assert_eq!(all.mcp, [ALL_MCP_SERVERS]);
    admin
        .create_mcp_server(&server("later", format!("http://{}/later", mock.addr)))
        .await
        .unwrap();
    let later = http
        .post(format!("{}/mcp/later", running.url()))
        .header("authorization", format!("Bearer {key}"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(json(later).await["path"], "/later");

    // Removing a server removes the grants that name it, so a server added
    // under the same name later starts with none.
    admin
        .set_client_grants("agent", &grant(&["notes"]))
        .await
        .unwrap();
    admin.remove_mcp_server("notes").await.unwrap();
    assert_eq!(
        api_error(admin.mcp_server("notes").await).0,
        StatusCode::NOT_FOUND
    );
    assert!(admin.clients().await.unwrap()[0].mcp.is_empty());
    admin
        .create_mcp_server(&server("notes", format!("http://{}/notes", mock.addr)))
        .await
        .unwrap();
    assert_eq!(
        refusal(&call(&key).await.unwrap()),
        (403, "mcp_server_not_granted".into())
    );

    // Each of these was written down, and none of it holds the key.
    let audit = admin.audit(100).await.unwrap();
    for action in [
        "mcp_server.create",
        "mcp_server.update",
        "mcp_server.set_key",
        "mcp_server.clear_key",
        "mcp_server.remove",
        "client.grant",
    ] {
        assert!(audit.iter().any(|entry| entry.action == action), "{action}");
    }
    assert!(!serde_json::to_string(&audit).unwrap().contains(secret));
}

#[tokio::test]
async fn servers_from_the_config_file_are_shown_and_changed_only_there() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(config_for(mock.addr)).await;
    let admin = socket_client(&running);

    let servers = admin.mcp_servers().await.unwrap();
    let names: Vec<_> = servers.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["custom", "dead", "open", "quiet", "tools"]);
    let tools = servers.iter().find(|s| s.name == "tools").unwrap();
    assert_eq!(tools.source, Source::Config);
    assert!(tools.has_key && tools.key.is_none());
    assert!(
        !serde_json::to_string(&servers)
            .unwrap()
            .contains(UPSTREAM_KEY)
    );

    let toggle = UpdateMcpServer {
        spec: None,
        enabled: Some(false),
    };
    assert_eq!(
        api_error(admin.update_mcp_server("tools", &toggle).await).0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        api_error(admin.set_mcp_key("tools", "another-key-0123456789").await).0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        api_error(admin.remove_mcp_server("tools").await).0,
        StatusCode::CONFLICT
    );
    // Nor are the grants of a key that is declared in the file.
    let clients = admin.clients().await.unwrap();
    let every = clients.iter().find(|c| c.name == "every").unwrap();
    assert_eq!(every.mcp, [ALL_MCP_SERVERS]);
    assert_eq!(
        api_error(admin.set_client_grants("every", &[]).await).0,
        StatusCode::CONFLICT
    );

    // The settings for a harness name the gateway's address for the server
    // and a variable for the key, never a key.
    let settings = admin
        .mcp_client_config("tools", Some("https://gw.example"))
        .await
        .unwrap();
    assert_eq!(settings.gateway_url, "https://gw.example");
    let text = serde_json::to_string(&settings).unwrap();
    assert!(text.contains("https://gw.example/mcp/tools"), "{text}");
    assert!(text.contains("HOMEBASE_CLIENT_KEY"));
    assert!(!text.contains(UPSTREAM_KEY) && !text.contains(CLIENT_KEY));
    assert_eq!(
        api_error(admin.mcp_client_config("nothing", None).await).0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn each_change_needs_the_role_that_the_same_change_to_a_provider_needs() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let local = socket_client(&running);
    let reader = tcp_client(&running, &new_key(&local, "reader", Role::Read).await);
    let operator = tcp_client(&running, &new_key(&local, "operator", Role::Operate).await);
    let admin = tcp_client(&running, &new_key(&local, "admin", Role::Admin).await);
    let caller = tcp_client(&running, &new_key(&local, "caller", Role::Inference).await);
    let notes = || server("notes", format!("http://{}/notes", mock.addr));
    let toggle = |enabled: bool| UpdateMcpServer {
        spec: None,
        enabled: Some(enabled),
    };
    let respec = || UpdateMcpServer {
        spec: Some(McpServerSpec::new(format!("http://{}/other", mock.addr))),
        enabled: None,
    };
    let forbidden = (StatusCode::FORBIDDEN, "insufficient_role".to_owned());

    // A key that only calls sees none of the registry.
    assert_eq!(
        api_error(caller.mcp_servers().await).0,
        StatusCode::FORBIDDEN
    );

    for lesser in [&reader, &operator] {
        assert_eq!(
            api_error(lesser.create_mcp_server(&notes()).await),
            forbidden
        );
    }
    admin.create_mcp_server(&notes()).await.unwrap();

    assert_eq!(reader.mcp_servers().await.unwrap().len(), 1);
    assert_eq!(reader.mcp_server("notes").await.unwrap().name, "notes");
    reader.mcp_client_config("notes", None).await.unwrap();
    assert_eq!(
        api_error(reader.update_mcp_server("notes", &toggle(false)).await),
        forbidden
    );

    // An operator switches a server on and off, and does nothing else to it.
    let off = operator
        .update_mcp_server("notes", &toggle(false))
        .await
        .unwrap();
    assert!(!off.enabled);
    operator
        .update_mcp_server("notes", &toggle(true))
        .await
        .unwrap();
    assert_eq!(
        api_error(operator.update_mcp_server("notes", &respec()).await),
        forbidden
    );
    assert_eq!(
        api_error(operator.set_mcp_key("notes", "a-key-0123456789abc").await),
        forbidden
    );
    assert_eq!(api_error(operator.clear_mcp_key("notes").await), forbidden);
    assert_eq!(
        api_error(
            operator
                .set_client_grants("caller", &grant(&["notes"]))
                .await
        ),
        forbidden
    );
    assert_eq!(
        api_error(operator.remove_mcp_server("notes").await),
        forbidden
    );

    admin.update_mcp_server("notes", &respec()).await.unwrap();
    admin
        .set_mcp_key("notes", "a-key-0123456789abc")
        .await
        .unwrap();
    admin
        .set_client_grants("caller", &grant(&["notes"]))
        .await
        .unwrap();
    admin.clear_mcp_key("notes").await.unwrap();
    admin.remove_mcp_server("notes").await.unwrap();
}

#[tokio::test]
async fn calls_are_logged_apart_from_what_providers_were_asked() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(config_for(mock.addr)).await;
    let admin = socket_client(&running);
    let http = reqwest::Client::new();
    let resp = http
        .post(format!("{}/mcp/tools?x=1", running.url()))
        .header("authorization", format!("Bearer {CLIENT_KEY}"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let answer = resp.bytes().await.unwrap();

    // The row is written when the answer has ended.
    let mut rows = Vec::new();
    for _ in 0..50 {
        rows = admin.requests(10, None).await.unwrap();
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0].summary;
    assert_eq!(row.provider, "tools");
    assert_eq!(row.surface, "mcp");
    assert_eq!(row.client, "laptop");
    assert_eq!(row.method, "POST");
    // Neither the far end's path nor the caller's query is kept.
    assert_eq!(row.path, "/");
    assert_eq!(row.status, 200);
    assert_eq!(row.bytes, answer.len() as u64);
    assert!(row.completed && row.usage.is_none());
    // What the call was for is read from the message, which is not kept.
    assert_eq!(row.rpc_method.as_deref(), Some("tools/list"));
    assert_eq!(row.rpc_name, None);
    assert_eq!(admin.requests(10, Some("tools")).await.unwrap().len(), 1);

    // It is no inference request: usage reports do not count it, as a
    // request or as one whose usage could not be read.
    let report = admin
        .usage(0, i64::MAX / 2, None, &[UsageBy::Provider])
        .await
        .unwrap();
    assert!(report.rows.is_empty(), "{:?}", report.rows);
    assert_eq!(report.total.requests, 0);
    // And a server has no balance to be asked for.
    assert!(admin.balances().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_subscriber_that_does_not_know_the_new_event_is_told_to_read_again() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    let key = new_key(&admin, "window", Role::Read).await;

    // A client of this version asks for the events about MCP servers.
    let mut events = admin.events(None).await.unwrap();
    // One from before they existed asks as it always did.
    let mut older = reqwest::Client::new()
        .get(format!("{}/api/v1/events", running.url()))
        .header("authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(older.status(), 200);

    admin
        .create_mcp_server(&server("notes", format!("http://{}/notes", mock.addr)))
        .await
        .unwrap();

    let event = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("no event arrived")
        .unwrap()
        .unwrap();
    assert_eq!(
        event.kind,
        EventKind::McpServerChanged {
            name: "notes".into(),
            change: Change::Created,
        }
    );

    let mut seen = String::new();
    while !seen.contains("\n\n") {
        let chunk = tokio::time::timeout(Duration::from_secs(5), older.chunk())
            .await
            .expect("no event arrived")
            .unwrap()
            .expect("the feed ended");
        seen.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    assert!(seen.contains("event: reset"), "{seen}");
    assert!(seen.contains(&format!("id: {}", event.seq)), "{seen}");
    assert!(!seen.contains("mcp_server_changed"), "{seen}");
}

/// The request log's newest rows, once there are `count` of them.
async fn logged(admin: &Client, count: usize) -> Vec<homebase_api::RequestSummary> {
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = admin.requests(50, None).await.unwrap();
        if rows.len() >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rows.len(), count, "{rows:?}");
    rows.into_iter().map(|row| row.summary).collect()
}

#[tokio::test]
async fn the_log_says_what_each_call_was_for_and_nothing_of_what_it_carried() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(config_for(mock.addr)).await;
    let admin = socket_client(&running);
    let http = reqwest::Client::new();
    let post = |server: &str| {
        http.post(format!("{}/mcp/{server}", running.url()))
            .header("authorization", format!("Bearer {CLIENT_KEY}"))
    };
    let secret = "the-argument-nobody-should-log";
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"search","arguments":{{"query":"{secret}"}}}}}}"#
    );
    let what = |row: &homebase_api::RequestSummary| {
        (
            row.method.clone(),
            row.rpc_method.clone().unwrap_or_default(),
            row.rpc_name.clone().unwrap_or_default(),
        )
    };
    let expect =
        |method: &str, rpc: &str, name: &str| (method.to_owned(), rpc.to_owned(), name.to_owned());

    // A client of an older protocol version says nothing in its headers:
    // the message is read as it passes, and reaches the server unchanged.
    let got = json(
        post("tools")
            .header("content-type", "application/json")
            .body(call.clone())
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["body"], call);
    let rows = logged(&admin, 1).await;
    assert_eq!(what(&rows[0]), expect("POST", "tools/call", "search"));

    // A current client says it in headers, which are passed on as sent.
    let got = json(
        post("tools")
            .header("content-type", "application/json")
            .header("mcp-method", "tools/call")
            .header("mcp-name", "fetch")
            .body(call.clone())
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["headers"]["mcp-method"], "tools/call");
    assert_eq!(got["headers"]["mcp-name"], "fetch");
    let rows = logged(&admin, 2).await;
    assert_eq!(what(&rows[0]), expect("POST", "tools/call", "fetch"));

    // Several messages together are logged as the first that asks.
    post("tools")
        .header("content-type", "application/json")
        .body(r#"[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let rows = logged(&admin, 3).await;
    assert_eq!(what(&rows[0]), expect("POST", "ping", ""));

    // What cannot be read is logged without a method, and still forwarded.
    for (content_type, body) in [
        ("application/json", "{not json"),
        ("text/plain", r#"{"method":"tools/list"}"#),
    ] {
        let got = json(
            post("tools")
                .header("content-type", content_type)
                .body(body)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(got["body"], body);
    }
    let rows = logged(&admin, 5).await;
    assert_eq!(what(&rows[0]), expect("POST", "", ""));
    assert_eq!(what(&rows[1]), expect("POST", "", ""));

    // A stream opened to listen has nothing to say what it is for.
    http.get(format!("{}/mcp/tools", running.url()))
        .header("authorization", format!("Bearer {CLIENT_KEY}"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let rows = logged(&admin, 6).await;
    assert_eq!(what(&rows[0]), expect("GET", "", ""));

    // A call that never got an answer is logged with what it was for.
    let failed = post("dead")
        .header("content-type", "application/json")
        .header("mcp-method", "tools/call")
        .header("mcp-name", "search")
        .body(call.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), 502);
    let rows = logged(&admin, 7).await;
    assert_eq!(rows[0].status, 502);
    assert_eq!(what(&rows[0]), expect("POST", "tools/call", "search"));

    // The arguments are nowhere: not in the log, not in the audit log.
    let log = serde_json::to_string(&admin.requests(50, None).await.unwrap()).unwrap();
    assert!(!log.contains(secret) && !log.contains("query"), "{log}");
    let audit = serde_json::to_string(&admin.audit(50).await.unwrap()).unwrap();
    assert!(!audit.contains(secret));

    // An inference request is logged as it always was.
    let answer = http
        .post(format!("{}/mcp/tools", running.url()))
        .header("authorization", format!("Bearer {CLIENT_KEY}"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200);
    let rows = logged(&admin, 8).await;
    assert_eq!(what(&rows[0]), expect("POST", "", ""));
}

// ---------------------------------------------------------------------------
// A real MCP server behind the gateway
// ---------------------------------------------------------------------------

/// A second gateway stands in for somebody else's MCP server: its own `/mcp`
/// is a real one that wants a bearer key. The first gateway proxies it.
async fn behind() -> (common::Running, common::Running, String, String) {
    let far = spawn_with_socket(Config::default()).await;
    let far_key = new_key(&socket_client(&far), "gateway", Role::Read).await;
    let near = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&near);
    admin
        .create_mcp_server(&server("far", format!("{}/mcp", far.url())))
        .await
        .unwrap();
    admin.set_mcp_key("far", &far_key).await.unwrap();
    let key = new_key(&admin, "agent", Role::Inference).await;
    admin
        .set_client_grants("agent", &grant(&["far"]))
        .await
        .unwrap();
    (near, far, key, far_key)
}

async fn tools_through(
    near: &common::Running,
    key: &str,
    lifecycle: ClientLifecycleMode,
) -> Result<Vec<String>, String> {
    let config = StreamableHttpClientTransportConfig::with_uri(format!("{}/mcp/far", near.url()))
        .auth_header(key.to_owned());
    let agent = ClientConfig::default()
        .serve_with_lifecycle(
            StreamableHttpClientTransport::from_config(config),
            lifecycle,
        )
        .await
        .map_err(|e| e.to_string())?;
    let tools = agent.list_all_tools().await.map_err(|e| e.to_string())?;
    Ok(tools.into_iter().map(|t| t.name.into_owned()).collect())
}

#[tokio::test]
async fn an_mcp_client_works_through_the_gateway_in_both_protocol_styles() {
    let (near, far, key, far_key) = behind().await;
    for lifecycle in [
        ClientLifecycleMode::Discover {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        },
        ClientLifecycleMode::Initialize,
    ] {
        let tools = tools_through(&near, &key, lifecycle).await.unwrap();
        assert!(tools.iter().any(|t| t == "list_providers"), "{tools:?}");
    }

    // The far server saw its own key's name, not the caller's.
    let seen = socket_client(&far).audit(50).await.unwrap();
    assert!(!serde_json::to_string(&seen).unwrap().contains("agent"));
    // And the calls are in the near gateway's log, under the server's name.
    let admin = socket_client(&near);
    let mut rows = Vec::new();
    for _ in 0..50 {
        rows = admin.requests(50, Some("far")).await.unwrap();
        if rows.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(rows.len() >= 2, "{rows:?}");
    assert!(rows.iter().all(|r| r.summary.surface == "mcp"));
    assert!(rows.iter().all(|r| r.summary.client == "agent"));
    // Whichever way the SDK's client says what it asks, it is in the log.
    let listed = rows
        .iter()
        .filter(|r| r.summary.rpc_method.as_deref() == Some("tools/list"))
        .count();
    assert!(listed >= 2, "{rows:?}");

    // What the far server refuses comes back as it was sent. The far key
    // itself is not a key of the near gateway.
    assert!(
        tools_through(&near, &far_key, ClientLifecycleMode::Initialize)
            .await
            .is_err()
    );
    socket_client(&near).clear_mcp_key("far").await.unwrap();
    let bare = reqwest::Client::new()
        .post(format!("{}/mcp/far", near.url()))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bare.status(), 401);
    // The refusal is the far gateway's, passed on with its challenge.
    assert_eq!(refusal(&bare).1, "missing_client_key");
}

#[tokio::test]
async fn a_server_is_checked_as_a_client_would_find_it() {
    let (near, far, key, far_key) = behind().await;
    let mock = spawn_mock().await;
    let admin = socket_client(&near);
    let update = |url: String| UpdateMcpServer {
        spec: Some(McpServerSpec::new(url)),
        enabled: None,
    };

    // It answers, accepts the key, and offers what a client would be shown.
    let offered = tools_through(&near, &key, ClientLifecycleMode::Initialize)
        .await
        .unwrap()
        .len();
    let result = admin.test_mcp_server("far").await.unwrap();
    assert!(result.ok, "{result:?}");
    assert_eq!(result.server, "far");
    assert_eq!(result.tools, Some(offered));
    assert_eq!(result.protocol.as_deref(), Some("2026-07-28"));
    assert!(result.implementation.is_some() && result.error.is_none());
    // A server that is switched off can be checked before it is switched on.
    let off = UpdateMcpServer {
        spec: None,
        enabled: Some(false),
    };
    admin.update_mcp_server("far", &off).await.unwrap();
    assert!(admin.test_mcp_server("far").await.unwrap().ok);

    // A key the server does not know.
    let wrong = "not-the-key-0123456789";
    admin.set_mcp_key("far", wrong).await.unwrap();
    let result = admin.test_mcp_server("far").await.unwrap();
    assert!(!result.ok && result.tools.is_none(), "{result:?}");
    assert_eq!(
        result.error.as_deref(),
        Some("the MCP server rejected the stored key")
    );
    // No key, where one is wanted.
    admin.clear_mcp_key("far").await.unwrap();
    let result = admin.test_mcp_server("far").await.unwrap();
    assert!(!result.ok);
    let error = result.error.unwrap();
    assert!(error.contains("no key is stored"), "{error}");

    // A key that was entered for another address is not sent to this one,
    // and the check says so without asking the server anything.
    admin.set_mcp_key("far", &far_key).await.unwrap();
    assert!(admin.test_mcp_server("far").await.unwrap().ok);
    let before = socket_client(&far).requests(50, None).await.unwrap().len();
    admin
        .update_mcp_server("far", &update(format!("http://{}/echo", mock.addr)))
        .await
        .unwrap();
    let result = admin.test_mcp_server("far").await.unwrap();
    assert!(!result.ok);
    let error = result.error.unwrap();
    assert!(error.contains("enter the key again"), "{error}");
    assert_eq!(
        socket_client(&far).requests(50, None).await.unwrap().len(),
        before
    );

    // Something that answers, but is no MCP server; and nothing at all.
    admin
        .create_mcp_server(&server("echo", format!("http://{}/echo", mock.addr)))
        .await
        .unwrap();
    let result = admin.test_mcp_server("echo").await.unwrap();
    assert!(!result.ok, "{result:?}");
    let mut dead = server("dead", "http://127.0.0.1:1/mcp".into());
    dead.spec.connect_timeout_secs = Some(2.0);
    admin.create_mcp_server(&dead).await.unwrap();
    let result = admin.test_mcp_server("dead").await.unwrap();
    assert!(!result.ok, "{result:?}");
    assert_eq!(
        api_error(admin.test_mcp_server("nothing").await).0,
        StatusCode::NOT_FOUND
    );

    // Checking is an operator's job, and is written down. Neither key is
    // in what the check returned or recorded.
    let reader = tcp_client(&near, &new_key(&admin, "reader", Role::Read).await);
    assert_eq!(
        api_error(reader.test_mcp_server("far").await).0,
        StatusCode::FORBIDDEN
    );
    let operator = tcp_client(&near, &new_key(&admin, "operator", Role::Operate).await);
    let result = operator.test_mcp_server("echo").await.unwrap();
    let audit = admin.audit(100).await.unwrap();
    let tests = audit
        .iter()
        .filter(|entry| entry.action == "mcp_server.test")
        .count();
    assert_eq!(tests, 9);
    let text = serde_json::to_string(&audit).unwrap() + &serde_json::to_string(&result).unwrap();
    assert!(!text.contains(wrong) && !text.contains(&far_key));
}

// ---------------------------------------------------------------------------
// A key granted only some tools of a server
// ---------------------------------------------------------------------------

/// A gateway in front of the mock's echo route, registered as `tools`, with
/// two keys: `narrow`, granted its tools named `search*` and `read_note`,
/// and `whole`, granted the server.
async fn some_tools() -> (common::Running, Client, String, String) {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = socket_client(&running);
    admin
        .create_mcp_server(&server("tools", format!("http://{}/tools/mcp", mock.addr)))
        .await
        .unwrap();
    admin.set_mcp_key("tools", UPSTREAM_KEY).await.unwrap();
    let narrow = new_key(&admin, "narrow", Role::Inference).await;
    let whole = new_key(&admin, "whole", Role::Inference).await;
    let set = admin
        .set_client_grants("narrow", &grant(&["tools/search*", "tools/read_note"]))
        .await
        .unwrap();
    assert_eq!(set.mcp, ["tools/read_note", "tools/search*"]);
    admin
        .set_client_grants("whole", &grant(&["tools"]))
        .await
        .unwrap();
    (running, admin, narrow, whole)
}

fn tool_call(id: u32, name: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{{"query":"x"}}}}}}"#
    )
}

#[tokio::test]
async fn a_key_granted_some_tools_of_a_server_calls_only_those() {
    let (running, admin, narrow, whole) = some_tools().await;
    let http = reqwest::Client::new();
    let post = |key: &str, body: &str| {
        http.post(format!("{}/mcp/tools", running.url()))
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(body.to_owned())
    };

    // A granted tool: the message reaches the server as it was sent, with
    // the server's key, and is in the log as any call is.
    let spaced = "{ \"jsonrpc\": \"2.0\",\n \"id\": 1, \"method\": \"tools/call\", \"params\": {\"name\": \"search_notes\", \"arguments\": {\"name\": \"delete_note\"}} }";
    let got = json(post(&narrow, spaced).send().await.unwrap()).await;
    assert_eq!(
        got["body"], spaced,
        "the message must arrive byte-identical"
    );
    assert_eq!(
        got["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );
    assert_eq!(
        got["headers"]["content-length"],
        spaced.len().to_string(),
        "{got}"
    );
    let got = json(
        post(&narrow, &tool_call(2, "read_note"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(got["body"], tool_call(2, "read_note"));
    let rows = logged(&admin, 2).await;
    assert!(rows.iter().all(|row| row.client == "narrow"));
    assert_eq!(rows[1].rpc_name.as_deref(), Some("search_notes"));

    // Another tool: the server never hears of it. The caller is told as a
    // server tells of a tool it does not have, in an answer to that call.
    let refused = post(&narrow, &tool_call(3, "delete_note"))
        .send()
        .await
        .unwrap();
    assert_eq!(refusal(&refused), (200, "mcp_tool_not_granted".to_owned()));
    assert_eq!(refused.headers()["content-type"], "application/json");
    let answer = json(refused).await;
    assert_eq!(
        (&answer["jsonrpc"], &answer["id"]),
        (&"2.0".into(), &3.into())
    );
    assert_eq!(answer["error"]["code"], -32602);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains(r#"was not granted the tool "delete_note""#),
        "{answer}"
    );
    assert!(answer.get("body").is_none() && answer.get("result").is_none());

    // What reads the server's own data without being a tool does not go
    // on either; the handshake, the listings and the rest do.
    let read = post(
        &narrow,
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"note://1"}}"#,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(refusal(&read), (200, "mcp_method_not_granted".to_owned()));
    assert_eq!(json(read).await["error"]["code"], -32601);
    for passes in [
        r#"{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"resources/list"}"#,
    ] {
        let got = json(post(&narrow, passes).send().await.unwrap()).await;
        assert_eq!(got["body"], passes);
    }
    // Listening for what the server sends, and ending a session, are not
    // calls. No other method is a way MCP is spoken.
    for method in [reqwest::Method::GET, reqwest::Method::DELETE] {
        let got = http
            .request(method.clone(), format!("{}/mcp/tools", running.url()))
            .header("authorization", format!("Bearer {narrow}"))
            .send()
            .await
            .unwrap();
        assert_eq!(json(got).await["method"], method.as_str());
    }
    let put = http
        .put(format!("{}/mcp/tools", running.url()))
        .header("authorization", format!("Bearer {narrow}"))
        .header("content-type", "application/json")
        .body(tool_call(8, "delete_note"))
        .send()
        .await
        .unwrap();
    assert_eq!(refusal(&put), (403, "scope_not_enforceable".to_owned()));

    // A message the gateway cannot be sure it reads as the server would is
    // not sent: a member said twice, headers that say something else, a
    // body that is not JSON, or one too large to hold.
    let twice = r#"{"jsonrpc":"2.0","id":9,"method":"tools/list","method":"tools/call","params":{"name":"delete_note"}}"#;
    let resp = post(&narrow, twice).send().await.unwrap();
    assert_eq!(refusal(&resp), (400, "invalid_request".to_owned()));
    let resp = post(&narrow, &tool_call(10, "search"))
        .header("mcp-method", "tools/call")
        .header("mcp-name", "delete_note")
        .send()
        .await
        .unwrap();
    assert_eq!(refusal(&resp), (400, "invalid_request".to_owned()));
    let resp = post(&narrow, &tool_call(11, "search"))
        .header("mcp-method", "tools/call")
        .header("mcp-name", "search")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(json(resp).await["headers"]["mcp-name"], "search");
    let resp = http
        .post(format!("{}/mcp/tools", running.url()))
        .header("authorization", format!("Bearer {narrow}"))
        .body(tool_call(12, "search"))
        .send()
        .await
        .unwrap();
    assert_eq!(refusal(&resp), (400, "invalid_request".to_owned()));
    let large = format!(
        r#"{{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{{"name":"search","arguments":{{"blob":"{}"}}}}}}"#,
        "a".repeat(1024 * 1024)
    );
    let resp = post(&narrow, &large).send().await.unwrap();
    assert_eq!(refusal(&resp), (413, "body_too_large".to_owned()));

    // None of that reached the server or the log: seven calls did.
    let rows = logged(&admin, 9).await;
    assert!(
        rows.iter()
            .all(|row| row.rpc_name.as_deref() != Some("delete_note")),
        "{rows:?}"
    );

    // A key granted the whole server is not read at all: the same messages
    // go on as they are, and so does the large one.
    for body in [tool_call(14, "delete_note").as_str(), twice, "not json"] {
        let got = json(post(&whole, body).send().await.unwrap()).await;
        assert_eq!(got["body"], body);
    }
    assert_eq!(post(&whole, &large).send().await.unwrap().status(), 200);

    // The refusals are in the audit log under the key's name, once in a
    // while for each key and server, and not once a call.
    let audit = admin.audit(50).await.unwrap();
    let noted: Vec<_> = audit
        .iter()
        .filter(|entry| entry.action == "mcp_server.refused")
        .collect();
    assert_eq!(noted.len(), 1, "{noted:?}");
    assert_eq!(
        (noted[0].actor.as_str(), noted[0].target.as_str()),
        ("narrow", "tools")
    );
    assert_eq!(
        noted[0].detail["reason"],
        r#"the client key was not granted the tool "delete_note""#
    );
}

#[tokio::test]
async fn tool_grants_are_checked_changed_and_removed_with_their_server() {
    let (running, admin, _narrow, whole) = some_tools().await;
    let http = reqwest::Client::new();
    let call = |key: &str, name: &str| {
        http.post(format!("{}/mcp/tools", running.url()))
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .body(tool_call(1, name))
            .send()
    };

    // A grant is kept in its shortest form: the whole server takes in a
    // grant of some of its tools, and every server takes in every grant.
    for (written, kept) in [
        (&["tools/*"][..], &["tools"][..]),
        (&["tools/search*", "tools"][..], &["tools"][..]),
        (
            &["tools/b", "tools/a", "tools/b"][..],
            &["tools/a", "tools/b"][..],
        ),
        (&["tools/a", "*"][..], &["*"][..]),
    ] {
        let set = admin
            .set_client_grants("whole", &grant(written))
            .await
            .unwrap();
        assert_eq!(set.mcp, kept, "{written:?}");
    }
    // One that could not mean anything is refused, as is one for a server
    // that does not exist.
    for bad in [
        "tools/",
        "*/search",
        "tools/two words",
        "nothing/search*",
        "Tools/x",
    ] {
        let err = api_error(admin.set_client_grants("whole", &grant(&[bad])).await);
        assert!(
            err.0 == StatusCode::BAD_REQUEST || err.0 == StatusCode::NOT_FOUND,
            "{bad}: {err:?}"
        );
    }

    // A change is in force for the next call.
    admin
        .set_client_grants("whole", &grant(&["tools"]))
        .await
        .unwrap();
    assert!(
        refusal(&call(&whole, "delete_note").await.unwrap())
            .1
            .is_empty()
    );
    admin
        .set_client_grants("whole", &grant(&["tools/search*"]))
        .await
        .unwrap();
    assert_eq!(
        refusal(&call(&whole, "delete_note").await.unwrap()).1,
        "mcp_tool_not_granted"
    );
    assert!(refusal(&call(&whole, "search").await.unwrap()).1.is_empty());

    // A key granted some tools of a server counts as one that reaches it.
    let clients = admin.clients().await.unwrap();
    assert!(clients.iter().all(|client| {
        client
            .mcp
            .iter()
            .all(|granted| homebase_api::grant_reaches(granted, "tools"))
    }));
    assert!(!homebase_api::grant_reaches("toolshed/x", "tools"));
    assert!(!homebase_api::grant_reaches("tool", "tools"));

    // A server that is removed takes every grant that names it, whole or
    // in part: one registered later under its name is another server.
    admin.remove_mcp_server("tools").await.unwrap();
    let clients = admin.clients().await.unwrap();
    assert!(
        clients.iter().all(|client| client.mcp.is_empty()),
        "{clients:?}"
    );
    assert_eq!(
        refusal(&call(&whole, "search").await.unwrap()),
        (403, "mcp_server_not_granted".to_owned())
    );
}

#[tokio::test]
async fn an_mcp_client_holds_to_the_tools_its_key_was_granted() {
    use rmcp::model::CallToolRequestParams;

    // The far gateway's own MCP server, reached through the near one with
    // a key granted two of its tools.
    let (near, _far, key, _far_key) = behind().await;
    let admin = socket_client(&near);
    admin
        .set_client_grants("agent", &grant(&["far/list_*", "far/get_status"]))
        .await
        .unwrap();

    for lifecycle in [
        ClientLifecycleMode::Discover {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        },
        ClientLifecycleMode::Initialize,
    ] {
        let config =
            StreamableHttpClientTransportConfig::with_uri(format!("{}/mcp/far", near.url()))
                .auth_header(key.clone());
        let agent = ClientConfig::default()
            .serve_with_lifecycle(
                StreamableHttpClientTransport::from_config(config),
                lifecycle,
            )
            .await
            .unwrap();
        // The key sees every tool the server shows, and calls its own.
        let tools = agent.list_all_tools().await.unwrap();
        let other = tools
            .iter()
            .map(|tool| tool.name.to_string())
            .find(|name| !name.starts_with("list_") && name != "get_status")
            .expect("the far server offers a tool the key was not granted");
        let listed = agent
            .call_tool(CallToolRequestParams::new("list_providers"))
            .await
            .unwrap();
        assert_ne!(listed.is_error, Some(true));
        agent
            .call_tool(CallToolRequestParams::new("get_status"))
            .await
            .unwrap();
        // A tool it was not granted fails as a call, with the reason, and
        // the session goes on working afterwards.
        let refused = agent
            .call_tool(CallToolRequestParams::new(other.clone()))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("was not granted the tool") && refused.contains(&other),
            "{refused}"
        );
        agent
            .call_tool(CallToolRequestParams::new("get_status"))
            .await
            .unwrap();
    }
}
