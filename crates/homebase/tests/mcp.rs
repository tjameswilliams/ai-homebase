//! The MCP server, driven by the official SDK's client in both protocol
//! styles: the current one, where every request stands alone, and the older
//! one that starts with an `initialize` handshake.

mod common;

use common::{UPSTREAM_KEY, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{CreateClient, Role};
use homebase_client::{Client, Endpoint};
use rmcp::model::{CallToolRequestParams, CallToolResult, ClientConfig, ProtocolVersion};
use rmcp::service::RunningService;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{ClientLifecycleMode, ClientServiceExt, RoleClient};
use serde_json::{Value, json};

type Agent = RunningService<RoleClient, ClientConfig>;

/// The key of a proxied MCP server, as a person would enter it.
const MCP_KEY: &str = "mcp-upstream-key-do-not-leak-7c1e";

fn current() -> ClientLifecycleMode {
    ClientLifecycleMode::Discover {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
    }
}

fn older() -> ClientLifecycleMode {
    ClientLifecycleMode::Initialize
}

/// An MCP client connected over HTTP with a gateway client key.
async fn agent(running: &common::Running, key: &str, lifecycle: ClientLifecycleMode) -> Agent {
    let config = StreamableHttpClientTransportConfig::with_uri(format!("{}/mcp", running.url()))
        .auth_header(key.to_owned());
    ClientConfig::default()
        .serve_with_lifecycle(
            StreamableHttpClientTransport::from_config(config),
            lifecycle,
        )
        .await
        .expect("the MCP client should connect")
}

async fn tool_names(agent: &Agent) -> Vec<String> {
    agent
        .list_all_tools()
        .await
        .unwrap()
        .into_iter()
        .map(|tool| tool.name.into_owned())
        .collect()
}

async fn call(agent: &Agent, tool: &str, arguments: Value) -> CallToolResult {
    let Value::Object(arguments) = arguments else {
        panic!("arguments are an object")
    };
    agent
        .call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments))
        .await
        .unwrap_or_else(|e| panic!("{tool} failed as a request: {e}"))
}

/// The structured result of a call that must succeed.
async fn ok(agent: &Agent, tool: &str, arguments: Value) -> Value {
    let result = call(agent, tool, arguments).await;
    assert_ne!(
        result.is_error,
        Some(true),
        "{tool} was refused: {:?}",
        result.content
    );
    result.structured_content.expect("a structured result")
}

/// The message of a call that must be refused in a way the model can read.
async fn refused(agent: &Agent, tool: &str, arguments: Value) -> String {
    let result = call(agent, tool, arguments).await;
    assert_eq!(result.is_error, Some(true), "{tool} should be refused");
    serde_json::to_string(&result.content).unwrap()
}

fn admin(running: &common::Running) -> Client {
    Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap()
}

async fn key(admin: &Client, name: &str, role: Role) -> String {
    let request = CreateClient {
        name: name.into(),
        role,
        ..CreateClient::default()
    };
    admin.create_client(&request).await.unwrap().key
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_reads_and_manages_the_registry_as_far_as_its_role_allows() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin(&running);
    let reader_key = key(&admin, "reader", Role::Read).await;
    let operator_key = key(&admin, "operator", Role::Operate).await;
    let boss_key = key(&admin, "boss", Role::Admin).await;

    // Each role gets its own tool list, in both protocol styles.
    let reader = agent(&running, &reader_key, current()).await;
    let operator = agent(&running, &operator_key, older()).await;
    let boss = agent(&running, &boss_key, older()).await;
    let reading = tool_names(&reader).await;
    let operating = tool_names(&operator).await;
    let managing = tool_names(&boss).await;
    assert_eq!(reading.len(), 12, "{reading:?}");
    assert_eq!(operating.len(), 17, "{operating:?}");
    assert_eq!(managing.len(), 25, "{managing:?}");
    assert!(
        reading
            .iter()
            .all(|t| t.starts_with("get_") || t.starts_with("list_"))
    );
    assert_eq!(
        tool_names(&agent(&running, &boss_key, current()).await).await,
        managing
    );
    assert_eq!(
        ok(&reader, "get_status", json!({})).await["your_role"],
        "read"
    );

    // A tool above the caller's role is refused even when called by name.
    let said = refused(
        &reader,
        "register_provider",
        json!({"name": "sneaky", "template": "deepseek"}),
    )
    .await;
    assert!(said.contains("needs the admin role"), "{said}");
    let said = refused(&operator, "remove_provider", json!({"name": "m"})).await;
    assert!(said.contains("needs the admin role"), "{said}");
    assert_eq!(
        ok(&reader, "list_providers", json!({})).await["providers"],
        json!([])
    );

    // The administrator registers a provider. It has no key, and the answer
    // says who has to enter one and how.
    let spec = json!({
        "openai": {"base_url": format!("http://{}/m", mock.addr)},
        "balance": {"kind": "deepseek", "url": format!("http://{}/m/balance", mock.addr)},
    });
    let added = ok(
        &boss,
        "register_provider",
        json!({"name": "m", "spec": spec}),
    )
    .await;
    assert_eq!(added["has_key"], false);
    assert!(
        added["next_step"]
            .as_str()
            .unwrap()
            .contains("homebase provider set-key m"),
        "{added}"
    );
    let tested = ok(&operator, "test_provider", json!({"name": "m"})).await;
    assert_eq!(tested["ok"], false, "{tested}");
    // Nothing is said about how usable a key is while there is none.
    let listed = ok(&reader, "list_providers", json!({})).await;
    assert_eq!(listed["providers"][0]["has_key"], false);
    assert!(
        listed["providers"][0].get("key_usable").is_none(),
        "{listed}"
    );

    // A person enters the key, at the admin socket. Now it works.
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    let tested = ok(&operator, "test_provider", json!({"name": "m"})).await;
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(tested["models"], 2);
    let listed = ok(&reader, "list_providers", json!({})).await;
    assert_eq!(listed["providers"][0]["key_usable"], true, "{listed}");
    let models = ok(&reader, "list_models", json!({"provider": "m"})).await;
    assert_eq!(models["models"], json!(["model-a", "model-b"]));
    let everything = ok(&reader, "list_models", json!({})).await;
    assert_eq!(everything["providers"][0]["provider"], "m");

    // The balance comes from the provider and says so.
    let balance = ok(&operator, "refresh_balance", json!({"name": "m"})).await;
    assert_eq!(balance["source"], "provider_api", "{balance}");
    let balances = ok(&reader, "get_balances", json!({})).await;
    assert_eq!(balances["balances"][0]["provider"], "m");
    assert_eq!(balances["balances"][0]["source"], "provider_api");
    assert_eq!(balances["balances"][0]["amounts"][0]["amount"], "7.5");

    // Usage: a second provider answers a chat with token counts.
    let metered = json!({"openai": {"base_url": format!("http://{}/metered", mock.addr)}});
    ok(
        &boss,
        "register_provider",
        json!({"name": "metered", "spec": metered}),
    )
    .await;
    let chat = reqwest::Client::new()
        .post(format!("{}/metered/v1/chat/completions", running.url()))
        .bearer_auth(&reader_key)
        .json(&json!({"model": "model-a", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(chat.status(), 200);
    chat.bytes().await.unwrap();
    let priced = ok(
        &boss,
        "set_price",
        json!({"provider": "metered", "model": "model-a", "input": 1, "output": "2.5", "cache_read": 0.1}),
    )
    .await;
    assert_eq!(priced["pricing"]["models"]["model-a"]["output"], "2.5");
    let mut usage = Value::Null;
    for _ in 0..100 {
        usage = ok(
            &reader,
            "get_usage",
            json!({"provider": "metered", "hours": 1}),
        )
        .await;
        if usage["rows"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let row = &usage["rows"][0];
    assert_eq!(row["model"], "model-a", "{usage}");
    assert_eq!(row["requests"], 1);
    // 200 uncached at 1, 1000 cached at 0.1, 340 out at 2.5, per million.
    assert_eq!(row["cost"][0]["amount"], "0.00115", "{usage}");
    let recent = ok(&reader, "list_requests", json!({"limit": 5})).await;
    assert_eq!(recent["requests"][0]["client"], "reader", "{recent}");

    // An estimate is labelled as one.
    ok(
        &boss,
        "set_starting_balance",
        json!({"provider": "metered", "amount": 10, "currency": "usd"}),
    )
    .await;
    let estimate = ok(&reader, "get_balances", json!({"provider": "metered"})).await;
    assert_eq!(estimate["balances"][0]["source"], "estimated", "{estimate}");
    let said = refused(
        &boss,
        "set_starting_balance",
        json!({"provider": "m", "amount": 5, "currency": "USD"}),
    )
    .await;
    assert!(said.contains("has its own balance setting"), "{said}");

    // Turning a provider off and on needs only the operate role.
    let off = ok(
        &operator,
        "set_provider_enabled",
        json!({"name": "m", "enabled": false}),
    )
    .await;
    assert_eq!(off["enabled"], false);
    assert_eq!(
        reqwest::get(format!("{}/m/v1/models", running.url()))
            .await
            .unwrap()
            .status(),
        401,
        "a key is needed now that client keys exist"
    );
    ok(
        &operator,
        "set_provider_enabled",
        json!({"name": "m", "enabled": true}),
    )
    .await;

    // Moving a provider to another address leaves the key behind: the
    // gateway will not send it there, and the answer says what is needed.
    let moved = ok(
        &boss,
        "update_provider",
        json!({"name": "m", "spec": {"openai": {"base_url": "http://127.0.0.1:9/elsewhere"}}}),
    )
    .await;
    assert_eq!(moved["has_key"], true);
    assert!(
        moved["next_step"]
            .as_str()
            .unwrap()
            .contains("enter the key again"),
        "{moved}"
    );
    let listed = ok(&reader, "list_providers", json!({})).await;
    let m = listed["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "m")
        .unwrap();
    assert_eq!(m["key_usable"], false, "{listed}");

    // Mistakes come back as something the model can read and correct.
    let said = refused(&reader, "get_provider", json!({"name": "nope"})).await;
    assert!(said.contains("nope"), "{said}");
    let said = refused(&reader, "get_provider", json!({"nam": "m"})).await;
    assert!(said.contains("not valid for this tool"), "{said}");
    let said = refused(
        &boss,
        "register_provider",
        json!({"name": "m", "template": "deepseek"}),
    )
    .await;
    assert!(said.contains("already"), "{said}");
    let unknown = boss
        .call_tool(CallToolRequestParams::new("set_provider_key"))
        .await;
    assert!(unknown.is_err(), "there is no such tool");

    // Removal, and the record of who did what.
    assert_eq!(
        ok(&boss, "remove_provider", json!({"name": "m"})).await["removed"],
        "m"
    );
    let audit = ok(&reader, "get_audit_log", json!({"limit": 50})).await;
    let entries = audit["entries"].as_array().unwrap();
    let by = |action: &str| -> String {
        entries
            .iter()
            .find(|e| e["action"] == action)
            .unwrap_or_else(|| panic!("no {action} in {audit}"))["actor"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(by("provider.remove"), "client:boss (mcp)");
    assert_eq!(by("balance.refresh"), "client:operator (mcp)");
    assert_eq!(by("provider.set_key"), "local-socket");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_an_agent_can_ask_for_contains_a_key() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin(&running);
    let boss_key = key(&admin, "boss", Role::Admin).await;
    let other_key = key(&admin, "laptop", Role::Inference).await;
    let boss = agent(&running, &boss_key, current()).await;

    let spec = json!({
        "openai": {"base_url": format!("http://{}/m", mock.addr)},
        "balance": {"kind": "deepseek", "url": format!("http://{}/m/balance", mock.addr)},
    });
    ok(
        &boss,
        "register_provider",
        json!({"name": "m", "spec": spec}),
    )
    .await;
    admin.set_key("m", UPSTREAM_KEY).await.unwrap();
    // What the admin API shows a person about a key: its last characters
    // and a fingerprint. An agent is shown neither.
    let shown = admin.provider("m").await.unwrap().key.unwrap();
    assert!(UPSTREAM_KEY.ends_with(&shown.hint) && !shown.hint.is_empty());
    // The same of a proxied MCP server's key.
    ok(
        &boss,
        "register_mcp_server",
        json!({"name": "tools", "spec": {"url": format!("http://{}/echo", mock.addr)}}),
    )
    .await;
    admin.set_mcp_key("tools", MCP_KEY).await.unwrap();
    admin
        .set_client_grants("laptop", &["tools".to_owned()])
        .await
        .unwrap();
    let mcp_shown = admin.mcp_server("tools").await.unwrap().key.unwrap();
    assert!(MCP_KEY.ends_with(&mcp_shown.hint) && !mcp_shown.hint.is_empty());

    let tools = boss.list_all_tools().await.unwrap();
    let mut everything = serde_json::to_string(&tools).unwrap();
    for (tool, arguments) in [
        ("get_status", json!({})),
        ("list_providers", json!({})),
        ("get_provider", json!({"name": "m"})),
        ("list_models", json!({})),
        ("test_provider", json!({"name": "m"})),
        ("refresh_balance", json!({"name": "m"})),
        ("get_balances", json!({})),
        ("get_usage", json!({})),
        ("list_requests", json!({})),
        ("get_client_settings", json!({"provider": "m"})),
        ("list_templates", json!({})),
        (
            "set_provider_enabled",
            json!({"name": "m", "enabled": true}),
        ),
        ("list_mcp_servers", json!({})),
        ("get_mcp_server", json!({"name": "tools"})),
        ("test_mcp_server", json!({"name": "tools"})),
        (
            "set_mcp_server_enabled",
            json!({"name": "tools", "enabled": true}),
        ),
        (
            "update_mcp_server",
            json!({"name": "tools", "spec": {"url": format!("http://{}/echo", mock.addr), "idle_timeout_secs": 60}}),
        ),
        ("get_audit_log", json!({"limit": 200})),
    ] {
        let result = call(&boss, tool, arguments).await;
        assert_ne!(result.is_error, Some(true), "{tool}: {:?}", result.content);
        everything.push_str(&serde_json::to_string(&result).unwrap());
    }
    for secret in [UPSTREAM_KEY, MCP_KEY, boss_key.as_str(), other_key.as_str()] {
        assert!(!everything.contains(secret), "a key reached an agent");
    }
    assert!(!everything.contains(&shown.fingerprint));
    assert!(!everything.contains(&mcp_shown.fingerprint));
    // The record of the key being entered is there, without its traces.
    assert!(everything.contains("mcp_server.set_key"), "{everything}");
    assert!(!everything.contains("\"hint\""));
    assert!(!everything.contains("\"fingerprint\""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_manages_proxied_mcp_servers_but_not_their_keys_or_grants() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = admin(&running);
    let reader = agent(
        &running,
        &key(&admin, "reader", Role::Read).await,
        current(),
    )
    .await;
    let operator = agent(
        &running,
        &key(&admin, "operator", Role::Operate).await,
        older(),
    )
    .await;
    let boss = agent(&running, &key(&admin, "boss", Role::Admin).await, current()).await;
    key(&admin, "laptop", Role::Inference).await;

    // Reading is for every role with tools; changing is not.
    let reading = tool_names(&reader).await;
    for tool in ["list_mcp_servers", "get_mcp_server"] {
        assert!(reading.contains(&tool.to_owned()), "{reading:?}");
    }
    let operating = tool_names(&operator).await;
    for tool in ["test_mcp_server", "set_mcp_server_enabled"] {
        assert!(operating.contains(&tool.to_owned()) && !reading.contains(&tool.to_owned()));
    }
    for tool in [
        "register_mcp_server",
        "update_mcp_server",
        "remove_mcp_server",
    ] {
        assert!(!operating.contains(&tool.to_owned()), "{operating:?}");
    }
    // No tool, for any role, enters a key or says who may reach a server.
    let managing = tool_names(&boss).await;
    assert!(
        !managing
            .iter()
            .any(|tool| tool.contains("key") || tool.contains("grant")),
        "{managing:?}"
    );
    assert_eq!(
        ok(&reader, "list_mcp_servers", json!({})).await,
        json!({"mcp_servers": []})
    );
    let url = format!("http://{}/echo", mock.addr);
    let said = refused(
        &operator,
        "register_mcp_server",
        json!({"name": "tools", "spec": {"url": url}}),
    )
    .await;
    assert!(said.contains("admin"), "{said}");

    // Registered: there, and unusable until a person has done two things.
    let made = ok(
        &boss,
        "register_mcp_server",
        json!({"name": "tools", "spec": {"url": url, "auth": "x-api-key"}}),
    )
    .await;
    assert_eq!(made["path"], "/mcp/tools");
    assert_eq!(made["has_key"], false);
    assert_eq!(made["reached_by"], json!([]));
    let steps = serde_json::to_string(&made["next_steps"]).unwrap();
    assert!(steps.contains("homebase mcp set-key tools"), "{steps}");
    assert!(
        steps.contains("homebase client grant <client> tools"),
        "{steps}"
    );
    // What is not a description of a server is refused, in words.
    let said = refused(
        &boss,
        "register_mcp_server",
        json!({"name": "other", "spec": {"url": url, "api_key": "no"}}),
    )
    .await;
    assert!(said.contains("not valid for this tool"), "{said}");
    let said = refused(
        &boss,
        "register_mcp_server",
        json!({"name": "tools", "spec": {"url": url}}),
    )
    .await;
    assert!(said.contains("already"), "{said}");

    // The person's part, at the command line.
    admin.set_mcp_key("tools", MCP_KEY).await.unwrap();
    admin
        .set_client_grants("laptop", &["tools".to_owned()])
        .await
        .unwrap();
    let listed = ok(&reader, "list_mcp_servers", json!({})).await;
    let server = &listed["mcp_servers"][0];
    assert_eq!(server["name"], "tools");
    assert_eq!(server["url"], url);
    assert_eq!(server["has_key"], true);
    assert_eq!(server["key_usable"], true);
    assert_eq!(server["reached_by"], json!(["laptop"]));
    assert_eq!(server["next_steps"], json!([]));

    // In full, with settings for a harness that hold a placeholder.
    let detail = ok(&reader, "get_mcp_server", json!({"name": "tools"})).await;
    assert_eq!(detail["spec"]["auth"], "x-api-key");
    assert_eq!(detail["reached_by"], json!(["laptop"]));
    let settings = serde_json::to_string(&detail["client_settings"]).unwrap();
    assert!(settings.contains("/mcp/tools"), "{settings}");
    let said = refused(&reader, "get_mcp_server", json!({"name": "nothing"})).await;
    assert!(said.contains("nothing"), "{said}");

    // Checking and switching are an operator's. The mock answers, but not
    // as an MCP server; the agent is told so in the gateway's own words.
    let said = refused(&reader, "test_mcp_server", json!({"name": "tools"})).await;
    assert!(said.contains("operate"), "{said}");
    let checked = ok(&operator, "test_mcp_server", json!({"name": "tools"})).await;
    assert_eq!(checked["ok"], false);
    assert!(checked["error"].as_str().is_some_and(|e| !e.is_empty()));
    let off = ok(
        &operator,
        "set_mcp_server_enabled",
        json!({"name": "tools", "enabled": false}),
    )
    .await;
    assert_eq!(off["enabled"], false);
    let steps = serde_json::to_string(&off["next_steps"]).unwrap();
    assert!(steps.contains("switched off"), "{steps}");

    // Moved to another address, the key stays behind until entered again.
    let moved = ok(
        &boss,
        "update_mcp_server",
        json!({"name": "tools", "spec": {"url": "http://127.0.0.1:9/mcp", "auth": "x-api-key"}}),
    )
    .await;
    assert_eq!(moved["key_usable"], false);
    let steps = serde_json::to_string(&moved["next_steps"]).unwrap();
    assert!(steps.contains("enter it again"), "{steps}");

    // A server that does answer as one: the gateway's own, reached with a
    // key that may read. The agent learns that it works and how many tools
    // it has, and nothing the far server wrote about itself.
    let far_key = key(&admin, "far", Role::Read).await;
    ok(
        &boss,
        "register_mcp_server",
        json!({"name": "self", "spec": {"url": format!("{}/mcp", running.url())}}),
    )
    .await;
    admin.set_mcp_key("self", &far_key).await.unwrap();
    // One that takes no credential has none to be entered.
    let open = ok(
        &boss,
        "register_mcp_server",
        json!({"name": "open", "spec": {"url": url, "auth": "none"}}),
    )
    .await;
    let steps = serde_json::to_string(&open["next_steps"]).unwrap();
    assert!(
        !steps.contains("set-key") && steps.contains("client grant"),
        "{steps}"
    );
    ok(&boss, "remove_mcp_server", json!({"name": "open"})).await;
    let checked = ok(&operator, "test_mcp_server", json!({"name": "self"})).await;
    assert_eq!(checked["ok"], true, "{checked}");
    assert_eq!(checked["tools"], 12, "{checked}");
    let fields: Vec<&str> = checked
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert!(
        fields
            .iter()
            .all(|f| ["server", "ok", "latency_ms", "tools"].contains(f)),
        "{fields:?}"
    );
    assert!(!checked.to_string().contains(&far_key));
    ok(&boss, "remove_mcp_server", json!({"name": "self"})).await;

    // Each change is recorded as the agent's.
    let audit = admin.audit(50).await.unwrap();
    for action in ["mcp_server.create", "mcp_server.update", "mcp_server.test"] {
        assert!(
            audit
                .iter()
                .any(|entry| entry.action == action && entry.actor.ends_with("(mcp)")),
            "{action} by an agent is not in the audit log"
        );
    }

    // Removed, with its key and every grant of it.
    let said = refused(&operator, "remove_mcp_server", json!({"name": "tools"})).await;
    assert!(said.contains("admin"), "{said}");
    assert_eq!(
        ok(&boss, "remove_mcp_server", json!({"name": "tools"})).await,
        json!({"removed": "tools"})
    );
    assert!(admin.mcp_servers().await.unwrap().is_empty());
    let clients = admin.clients().await.unwrap();
    assert!(clients.iter().all(|client| client.mcp.is_empty()));
}

/// One JSON-RPC message over plain HTTP, with whatever headers the test sets.
async fn post(url: &str, key: Option<&str>, role: Option<&str>, message: Value) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(format!("{url}/mcp"))
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .json(&message);
    if let Some(key) = key {
        request = request.bearer_auth(key);
    }
    if let Some(role) = role {
        request = request.header("x-homebase-role", role);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn list() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
}

fn count(answer: &Value) -> usize {
    answer["result"]["tools"].as_array().map_or(0, Vec::len)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_endpoint_admits_only_whom_the_admin_api_admits() {
    let running = spawn_with_socket(Config::default()).await;
    let url = running.url();
    let admin = admin(&running);

    // With no client key in existence, loopback may send inference without
    // one. That allowance does not reach the MCP server.
    assert_eq!(
        reqwest::get(format!("{url}/nobody/v1/models"))
            .await
            .unwrap()
            .status(),
        404,
        "inference is open: the request got as far as looking for the provider"
    );
    let (status, answer) = post(&url, None, None, list()).await;
    assert_eq!(status, 401, "{answer}");
    assert_eq!(answer["error"]["type"], "missing_client_key");

    let inference = key(&admin, "laptop", Role::Inference).await;
    let reader = key(&admin, "reader", Role::Read).await;
    let boss = key(&admin, "boss", Role::Admin).await;
    let (status, answer) = post(&url, Some(&inference), None, list()).await;
    assert_eq!(
        (status, answer["error"]["type"].as_str()),
        (403, Some("insufficient_role"))
    );
    let (status, _) = post(&url, Some("hb_not-a-real-key"), None, list()).await;
    assert_eq!(status, 401);
    // Asking as an administrator does not make an inference key one.
    let (status, _) = post(&url, Some(&inference), Some("admin"), list()).await;
    assert_eq!(status, 403);

    // The role header lowers a role and never raises one.
    assert_eq!(count(&post(&url, Some(&boss), None, list()).await.1), 25);
    assert_eq!(
        count(&post(&url, Some(&boss), Some("read"), list()).await.1),
        12
    );
    assert_eq!(
        count(&post(&url, Some(&boss), Some("operate"), list()).await.1),
        17
    );
    assert_eq!(
        count(&post(&url, Some(&reader), Some("admin"), list()).await.1),
        12
    );
    let (status, _) = post(&url, Some(&boss), Some("inference"), list()).await;
    assert_eq!(status, 400);
    let (status, _) = post(&url, Some(&boss), Some("root"), list()).await;
    assert_eq!(status, 400);
    let lowered = post(
        &url,
        Some(&boss),
        Some("read"),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "register_provider", "arguments": {"name": "x", "template": "deepseek"}
        }}),
    )
    .await
    .1;
    assert_eq!(lowered["result"]["isError"], true, "{lowered}");
    assert!(admin.providers().await.unwrap().is_empty());
    // The same header limits the admin API.
    let limited = reqwest::Client::new()
        .post(format!("{url}/api/v1/providers"))
        .bearer_auth(&boss)
        .header("x-homebase-role", "read")
        .json(&json!({"name": "x", "template": "deepseek"}))
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), 403);

    // The server offers no stream to listen on, and funnel traffic is refused.
    let listen = reqwest::Client::new()
        .get(format!("{url}/mcp"))
        .bearer_auth(&boss)
        .header("accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(listen.status(), 405);
    let funnel = reqwest::Client::new()
        .post(format!("{url}/mcp"))
        .bearer_auth(&boss)
        .header("tailscale-funnel-request", "?1")
        .json(&list())
        .send()
        .await
        .unwrap();
    assert_eq!(funnel.status(), 403);

    // A provider cannot be given the name the server lives at.
    let taken = admin
        .create_provider(&homebase_api::CreateProvider {
            name: "mcp".into(),
            template: Some("deepseek".into()),
            ..Default::default()
        })
        .await;
    assert!(taken.is_err());

    // The admin socket is an administrator, unless it asks for less.
    let over_socket = |role: Option<&'static str>| {
        let admin = &admin;
        async move {
            let headers: Vec<(&str, &str)> = role
                .into_iter()
                .map(|role| ("x-homebase-role", role))
                .chain([("mcp-protocol-version", "2025-06-18")])
                .collect();
            let (status, _, body) = admin
                .post_mcp(list().to_string().into_bytes(), &headers)
                .await
                .unwrap();
            assert_eq!(status, 200);
            count(&serde_json::from_slice(&body).unwrap())
        }
    };
    assert_eq!(over_socket(None).await, 25);
    assert_eq!(over_socket(Some("read")).await, 12);
}
