//! `homebase mcp`: a stdio MCP server for agents on this machine, the
//! settings that point an agent at the gateway's MCP server, and the
//! registry of other people's MCP servers that the gateway proxies.
//!
//! The stdio server holds no tools of its own. It carries each message to
//! the gateway's `/mcp` endpoint and the answer back, so an agent started
//! with `homebase mcp stdio` sees exactly what one connected over HTTP sees.

use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use homebase::discover::KEY_FILE;
use homebase_api::{
    AuthSpec, CreateMcpServer, McpServerSpec, McpServerView, NamedAuth, Role, Source,
    UpdateMcpServer,
};
use homebase_client::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::{Cli, connect, print_json, read_secret, table, when};

#[derive(Subcommand)]
pub enum McpCmd {
    /// Serve MCP on standard input and output, for an agent on this machine
    Stdio {
        /// The most the agent may do: read, operate or admin
        #[arg(long, default_value = "read")]
        role: Role,
    },
    /// Print the settings that add an MCP server to an agent: the gateway's
    /// own when no name is given, else the proxied server of that name
    Connect {
        /// A proxied MCP server (see `homebase mcp list`)
        name: Option<String>,
        /// The address agents use to reach the gateway
        #[arg(long, value_name = "URL")]
        gateway_url: Option<String>,
    },
    /// List the MCP servers the gateway proxies
    List,
    /// Show one proxied MCP server
    Show { name: String },
    /// Register an MCP server, to be reached at /mcp/<name> on the gateway
    ///
    /// For a server that takes a fixed key or needs none. One that signs
    /// each person in with OAuth cannot be proxied: add it to the agent
    /// directly. No client key reaches a new server until it is granted
    /// with `homebase client grant`.
    Add {
        name: String,
        /// The server's address, as an agent would be given it
        // Not `url`: that is the global option that says where the gateway is.
        #[arg(value_name = "URL")]
        server_url: String,
        #[command(flatten)]
        options: ServerArgs,
        /// Register it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Change a proxied MCP server's address, key header or timeouts
    Update {
        name: String,
        /// A new address
        #[arg(long, value_name = "URL")]
        server_url: Option<String>,
        #[command(flatten)]
        options: ServerArgs,
    },
    /// Store the server's key (prompted, or read from standard input)
    SetKey { name: String },
    /// Delete the stored key
    ClearKey { name: String },
    /// Switch a proxied MCP server on
    Enable { name: String },
    /// Switch a proxied MCP server off without removing it
    Disable { name: String },
    /// Remove a proxied MCP server, its key and every grant of it
    Remove { name: String },
    /// Check that a proxied MCP server answers and accepts its key (all of
    /// them when no name is given)
    Test { name: Option<String> },
}

#[derive(Args, Default)]
pub struct ServerArgs {
    /// How the key is sent: bearer, x-api-key, none, or the name of a header
    /// that carries the bare key [default: bearer]
    #[arg(long, value_name = "HEADER")]
    auth_header: Option<String>,
    /// Longest wait for a connection
    #[arg(long, value_name = "SECONDS")]
    connect_timeout: Option<f64>,
    /// Longest wait for the first byte of an answer
    #[arg(long, value_name = "SECONDS")]
    first_byte_timeout: Option<f64>,
    /// Longest silence allowed in the answer to a call; 0 disables it
    #[arg(long, value_name = "SECONDS")]
    idle_timeout: Option<f64>,
}

impl ServerArgs {
    fn is_empty(&self) -> bool {
        self.auth_header.is_none()
            && self.connect_timeout.is_none()
            && self.first_byte_timeout.is_none()
            && self.idle_timeout.is_none()
    }

    fn apply(self, mut spec: McpServerSpec) -> McpServerSpec {
        if let Some(header) = self.auth_header {
            spec.auth = Some(auth_named(&header));
        }
        spec.connect_timeout_secs = self.connect_timeout.or(spec.connect_timeout_secs);
        spec.first_byte_timeout_secs = self.first_byte_timeout.or(spec.first_byte_timeout_secs);
        spec.idle_timeout_secs = self.idle_timeout.or(spec.idle_timeout_secs);
        spec
    }
}

/// What `--auth-header` means: one of the named ways, else a header name.
fn auth_named(value: &str) -> AuthSpec {
    match value.to_ascii_lowercase().as_str() {
        "bearer" => AuthSpec::Named(NamedAuth::Bearer),
        "x-api-key" => AuthSpec::Named(NamedAuth::XApiKey),
        "none" => AuthSpec::Named(NamedAuth::None),
        _ => AuthSpec::Custom {
            header: value.to_owned(),
            scheme: None,
        },
    }
}

fn auth_in_words(auth: Option<&AuthSpec>) -> String {
    match auth {
        None | Some(AuthSpec::Named(NamedAuth::Bearer)) => "Authorization: Bearer <key>".to_owned(),
        Some(AuthSpec::Named(NamedAuth::XApiKey)) => "x-api-key: <key>".to_owned(),
        Some(AuthSpec::Named(NamedAuth::Both)) => {
            "Authorization: Bearer <key> and x-api-key: <key>".to_owned()
        }
        Some(AuthSpec::Named(NamedAuth::None)) => "no key is sent".to_owned(),
        Some(AuthSpec::Custom { header, scheme }) => match scheme {
            Some(scheme) => format!("{header}: {scheme} <key>"),
            None => format!("{header}: <key>"),
        },
    }
}

fn key_summary(server: &McpServerView) -> String {
    match (&server.key, server.has_key) {
        (Some(key), _) if !key.unbound_surfaces.is_empty() => "re-enter (URL moved)".to_owned(),
        (Some(key), _) if key.hint.is_empty() => "set".to_owned(),
        (Some(key), _) => format!("...{}", key.hint),
        (None, true) => "from config".to_owned(),
        (None, false) => "none".to_owned(),
    }
}

fn show_server(server: &McpServerView) {
    println!("{}", server.name);
    println!(
        "  state:    {}",
        if server.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!(
        "  source:   {}",
        match server.source {
            Source::Config => "config file (read-only here)",
            Source::Stored => "registry",
        }
    );
    println!("  url:      {}", server.spec.url);
    println!("  reached:  /mcp/{} on the gateway", server.name);
    println!("  key sent: {}", auth_in_words(server.spec.auth.as_ref()));
    let timeout = |v: Option<f64>, default: &str| match v {
        Some(v) => format!("{v} s"),
        None => format!("{default} (default)"),
    };
    println!(
        "  timeouts: connect {}, first byte {}, idle {}",
        timeout(server.spec.connect_timeout_secs, "10 s"),
        timeout(server.spec.first_byte_timeout_secs, "300 s"),
        timeout(server.spec.idle_timeout_secs, "300 s"),
    );
    match &server.key {
        Some(key) => {
            println!(
                "  key:      {} (fingerprint {})",
                if key.hint.is_empty() {
                    "set".to_owned()
                } else {
                    format!("ends in {}", key.hint)
                },
                key.fingerprint
            );
            println!("    may be sent to: {}", key.origins.join(", "));
            if !key.unbound_surfaces.is_empty() {
                println!(
                    "    NOT sent now: the server's URL moved to another address after the key was entered; run `homebase mcp set-key {}` to allow it",
                    server.name
                );
            }
        }
        None if server.has_key => println!("  key:      from the config file"),
        None => println!("  key:      none"),
    }
    if server.created_at != 0 {
        println!("  added:    {}", when(server.created_at));
    }
}

async fn servers(cli: &Cli, command: McpCmd) -> Result<()> {
    let client = connect(cli)?;
    let show = |server: &McpServerView| {
        if cli.json {
            print_json(server)
        } else {
            show_server(server);
            Ok(())
        }
    };
    let set_enabled = |enabled: bool| UpdateMcpServer {
        spec: None,
        enabled: Some(enabled),
    };
    match command {
        McpCmd::Stdio { .. } | McpCmd::Connect { .. } => unreachable!("handled by run"),
        McpCmd::List => {
            let servers = client.mcp_servers().await?;
            if cli.json {
                return print_json(&servers);
            }
            if servers.is_empty() {
                println!("No MCP servers yet. Add one with: homebase mcp add <name> <url>");
                return Ok(());
            }
            let rows: Vec<Vec<String>> = servers
                .iter()
                .map(|server| {
                    vec![
                        server.name.clone(),
                        if server.enabled {
                            "enabled"
                        } else {
                            "disabled"
                        }
                        .to_owned(),
                        server.spec.url.clone(),
                        key_summary(server),
                        match server.source {
                            Source::Config => "config",
                            Source::Stored => "registry",
                        }
                        .to_owned(),
                    ]
                })
                .collect();
            table(&["NAME", "STATE", "URL", "KEY", "SOURCE"], &rows);
        }
        McpCmd::Show { name } => show(&client.mcp_server(&name).await?)?,
        McpCmd::Add {
            name,
            server_url,
            options,
            disabled,
        } => {
            let created = client
                .create_mcp_server(&CreateMcpServer {
                    name: name.clone(),
                    spec: options.apply(McpServerSpec::new(server_url)),
                    enabled: disabled.then_some(false),
                })
                .await?;
            show(&created)?;
            if !cli.json {
                println!(
                    "\nIf this server needs a key, store it with: homebase mcp set-key {name}\n\
                     No client key reaches it yet. Grant it with: homebase client grant <client> {name}"
                );
            }
        }
        McpCmd::Update {
            name,
            server_url,
            options,
        } => {
            if server_url.is_none() && options.is_empty() {
                bail!("nothing to change; see `homebase mcp update --help`");
            }
            let mut spec = client.mcp_server(&name).await?.spec;
            if let Some(url) = server_url {
                spec.url = url;
            }
            let request = UpdateMcpServer {
                spec: Some(options.apply(spec)),
                enabled: None,
            };
            show(&client.update_mcp_server(&name, &request).await?)?;
        }
        McpCmd::SetKey { name } => {
            // Fail before prompting if the server does not exist.
            client.mcp_server(&name).await?;
            let key = read_secret(&format!(
                "Key for the MCP server {name} (input is hidden): "
            ))?;
            let updated = client.set_mcp_key(&name, &key).await?;
            drop(key);
            show(&updated)?;
        }
        McpCmd::ClearKey { name } => show(&client.clear_mcp_key(&name).await?)?,
        McpCmd::Enable { name } => {
            show(&client.update_mcp_server(&name, &set_enabled(true)).await?)?
        }
        McpCmd::Disable { name } => {
            show(&client.update_mcp_server(&name, &set_enabled(false)).await?)?
        }
        McpCmd::Remove { name } => {
            client.remove_mcp_server(&name).await?;
            if !cli.json {
                println!("removed {name}");
            }
        }
        McpCmd::Test { name } => {
            let names = match name {
                Some(name) => vec![name],
                None => client
                    .mcp_servers()
                    .await?
                    .into_iter()
                    .map(|server| server.name)
                    .collect(),
            };
            let mut results = Vec::new();
            for name in names {
                results.push(client.test_mcp_server(&name).await?);
            }
            if cli.json {
                print_json(&results)?;
            } else if results.is_empty() {
                println!("No MCP servers yet. Add one with: homebase mcp add <name> <url>");
            } else {
                let rows: Vec<Vec<String>> = results
                    .iter()
                    .map(|r| {
                        vec![
                            r.server.clone(),
                            if r.ok { "ok" } else { "FAILED" }.to_owned(),
                            format!("{} ms", r.latency_ms),
                            match (&r.error, r.tools) {
                                (Some(error), _) => error.clone(),
                                (None, tools) => [
                                    tools.map(|n| format!("{n} tool(s)")),
                                    r.implementation.clone(),
                                    r.protocol.as_ref().map(|v| format!("protocol {v}")),
                                ]
                                .into_iter()
                                .flatten()
                                .collect::<Vec<_>>()
                                .join(", "),
                            },
                        ]
                    })
                    .collect();
                table(&["SERVER", "RESULT", "TIME", "DETAIL"], &rows);
            }
            if results.iter().any(|r| !r.ok) {
                bail!("at least one MCP server failed its test");
            }
        }
    }
    Ok(())
}

/// The settings that point an agent at the proxied server `name`.
async fn server_settings(cli: &Cli, name: &str, gateway_url: Option<String>) -> Result<()> {
    let config = connect(cli)?
        .mcp_client_config(name, gateway_url.as_deref())
        .await?;
    if cli.json {
        return print_json(&config);
    }
    for snippet in &config.snippets {
        println!("# {}\n{}", snippet.title, snippet.content);
    }
    for note in &config.notes {
        eprintln!("note: {note}");
    }
    Ok(())
}

pub async fn run(cli: &Cli, command: McpCmd) -> Result<()> {
    match command {
        McpCmd::Stdio { role } => {
            if role < Role::Read {
                anyhow::bail!("--role must be read, operate or admin");
            }
            let client = connect(cli)?;
            let stdin = tokio::io::BufReader::new(tokio::io::stdin());
            relay(client, role, stdin, tokio::io::stdout()).await
        }
        McpCmd::Connect {
            name: None,
            gateway_url,
        } => settings(cli, gateway_url).await,
        McpCmd::Connect {
            name: Some(name),
            gateway_url,
        } => server_settings(cli, &name, gateway_url).await,
        command => servers(cli, command).await,
    }
}

const PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// The request headers the protocol wants beside the message itself.
fn headers(message: &Value, role: Role, negotiated: Option<&str>) -> Vec<(&'static str, String)> {
    let mut out = vec![(homebase::admin::ROLE_HEADER, role.to_string())];
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return out;
    };
    out.push(("mcp-method", method.to_owned()));
    let params = message.get("params");
    // The name a tool call is for, when it can be sent as a header as it is.
    if method == "tools/call"
        && let Some(name) = params.and_then(|p| p.get("name")).and_then(Value::as_str)
        && !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_graphic())
    {
        out.push(("mcp-name", name.to_owned()));
    }
    // A current client states the version in every message; an older one
    // agreed it once, in the answer to `initialize`.
    let stated = params
        .and_then(|p| p.get("_meta"))
        .and_then(|meta| meta.get(PROTOCOL_VERSION))
        .and_then(Value::as_str);
    if let Some(version) = stated.or(negotiated)
        && method != "initialize"
    {
        out.push(("mcp-protocol-version", version.to_owned()));
    }
    out
}

/// The JSON-RPC messages in an answer from the MCP endpoint.
fn messages(content_type: Option<&str>, body: &[u8]) -> Vec<Value> {
    if content_type.is_some_and(|t| t.starts_with("text/event-stream")) {
        let text = String::from_utf8_lossy(body);
        return text
            .split("\n\n")
            .filter_map(|event| {
                let data: Vec<&str> = event
                    .lines()
                    .filter_map(|line| line.strip_prefix("data:"))
                    .map(|data| data.strip_prefix(' ').unwrap_or(data))
                    .collect();
                serde_json::from_str(&data.join("\n")).ok()
            })
            .collect();
    }
    serde_json::from_slice(body).into_iter().collect()
}

fn failure(id: &Value, message: String) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": message}})
}

/// Carry one message to the gateway and return what to write back.
async fn exchange(
    client: &Client,
    role: Role,
    negotiated: &Mutex<Option<String>>,
    message: Value,
) -> Vec<Value> {
    let version = negotiated.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let owned = headers(&message, role, version.as_deref());
    let borrowed: Vec<(&str, &str)> = owned.iter().map(|(n, v)| (*n, v.as_str())).collect();
    // Only a request, which has an id, is owed an answer.
    let id = message.get("id").filter(|id| !id.is_null()).cloned();
    let is_request = id.is_some() && message.get("method").is_some();

    let body = message.to_string().into_bytes();
    let (status, content_type, body) = match client.post_mcp(body, &borrowed).await {
        Ok(answer) => answer,
        Err(e) => {
            eprintln!("homebase mcp: {e}");
            return match (is_request, id) {
                (true, Some(id)) => vec![failure(&id, e.to_string())],
                _ => Vec::new(),
            };
        }
    };
    let answers: Vec<Value> = messages(content_type.as_deref(), &body)
        .into_iter()
        .filter(|answer| answer.get("jsonrpc").is_some())
        .collect();
    if !answers.is_empty() {
        if message.get("method").and_then(Value::as_str) == Some("initialize")
            && let Some(agreed) = answers[0]
                .pointer("/result/protocolVersion")
                .and_then(Value::as_str)
        {
            *negotiated.lock().unwrap_or_else(|e| e.into_inner()) = Some(agreed.to_owned());
        }
        return answers;
    }
    // The gateway refused the request itself, before the MCP server saw it.
    match (is_request, id) {
        (true, Some(id)) => {
            let reason = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.pointer("/error/message")?.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("the gateway answered with HTTP {}", status.as_u16()));
            vec![failure(&id, reason)]
        }
        _ => Vec::new(),
    }
}

/// Serve MCP over a pair of streams until the input ends.
pub async fn relay(
    client: Client,
    role: Role,
    input: impl AsyncBufRead + Unpin,
    mut output: impl AsyncWrite + Unpin + Send + 'static,
) -> Result<()> {
    let client = Arc::new(client);
    let negotiated = Arc::new(Mutex::new(None::<String>));
    let (tx, mut rx) = mpsc::channel::<Value>(64);
    let writer = tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            // One message per line: a serialized JSON value has no raw newline.
            let mut line = message.to_string().into_bytes();
            line.push(b'\n');
            if output.write_all(&line).await.is_err() || output.flush().await.is_err() {
                break;
            }
        }
    });

    let mut lines = input.lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(e) => {
                let error = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("not JSON: {e}")}});
                let _ = tx.send(error).await;
                continue;
            }
        };
        let handshake = message.get("method").and_then(Value::as_str) == Some("initialize");
        let (client, negotiated, tx) = (client.clone(), negotiated.clone(), tx.clone());
        let work = async move {
            for answer in exchange(&client, role, &negotiated, message).await {
                let _ = tx.send(answer).await;
            }
        };
        if handshake {
            // What follows depends on the version this agrees.
            work.await;
        } else {
            tokio::spawn(work);
        }
    }
    // The input ended; let answers still on their way be written.
    drop(tx);
    let _ = writer.await;
    Ok(())
}

async fn settings(cli: &Cli, gateway_url: Option<String>) -> Result<()> {
    let client = connect(cli)?;
    let base = match gateway_url {
        Some(url) => url,
        None => match client.settings().await?.public_url {
            Some(url) => url,
            None => format!("http://{}", client.status().await?.listen),
        },
    };
    let url = format!("{}/mcp", base.trim_end_matches('/'));
    if cli.json {
        return print_json(&json!({
            "url": url,
            "header": {"name": "Authorization", "value": "Bearer <client key>"},
            "stdio": ["homebase", "mcp", "stdio", "--role", "read"],
            "opencode_sign_in": ["opencode", "auth", "login", base.trim_end_matches('/')],
        }));
    }
    println!("The gateway's MCP server is at {url}");
    println!();
    println!("An agent needs a client key. Its role decides which tools it gets:");
    println!("  read     look at providers, models, balances and usage");
    println!("  operate  also test, enable and disable providers");
    println!("  admin    also add, change and remove providers");
    println!("Create one with: homebase client add <name> --role read");
    println!();
    println!("Claude Code:");
    println!(
        "  claude mcp add --transport http homebase {url} --header \"Authorization: Bearer <client key>\""
    );
    println!();
    println!("opencode:");
    println!(
        "  opencode mcp add homebase --url {url} --header \"Authorization=Bearer <client key>\""
    );
    println!();
    println!("Any other client: Streamable HTTP at the address above, with the header");
    println!("  Authorization: Bearer <client key>");
    println!();
    println!("For an agent on this machine, without a key (through the admin socket):");
    println!("  claude mcp add homebase -- homebase mcp stdio --role read");
    println!("  opencode mcp add homebase -- homebase mcp stdio --role read");
    println!();
    println!("To give opencode every MCP server its client key was granted, and the ones");
    println!("granted later, save the key in ~/{KEY_FILE} and run once:");
    println!("  opencode auth login {}", base.trim_end_matches('/'));
    println!();
    println!("No tool can read or set a provider key. Enter keys yourself, with");
    println!("  homebase provider set-key <name>");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(headers: &[(&'static str, String)], name: &str) -> Option<String> {
        headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    }

    #[test]
    fn a_message_is_sent_with_the_headers_its_protocol_version_wants() {
        // A current client: the version is in the message.
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "get_balances",
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
        }});
        let sent = headers(&call, Role::Read, None);
        assert_eq!(named(&sent, "x-homebase-role").as_deref(), Some("read"));
        assert_eq!(named(&sent, "mcp-method").as_deref(), Some("tools/call"));
        assert_eq!(named(&sent, "mcp-name").as_deref(), Some("get_balances"));
        assert_eq!(
            named(&sent, "mcp-protocol-version").as_deref(),
            Some("2026-07-28")
        );

        // An older client: the version is the one `initialize` agreed, and
        // `initialize` itself carries none.
        let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
        let sent = headers(&list, Role::Admin, Some("2025-06-18"));
        assert_eq!(named(&sent, "x-homebase-role").as_deref(), Some("admin"));
        assert_eq!(
            named(&sent, "mcp-protocol-version").as_deref(),
            Some("2025-06-18")
        );
        assert_eq!(named(&sent, "mcp-name"), None);
        let hello = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}});
        assert_eq!(
            named(
                &headers(&hello, Role::Read, Some("2025-06-18")),
                "mcp-protocol-version"
            ),
            None
        );

        // A name that cannot be a header value is left to the body.
        let odd = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "caf\u{e9} tool"}});
        assert_eq!(named(&headers(&odd, Role::Read, None), "mcp-name"), None);
    }

    #[test]
    fn answers_are_read_from_json_and_from_an_event_stream() {
        let one = messages(
            Some("application/json"),
            br#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
        );
        assert_eq!(one.len(), 1);
        let stream = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"n\"}\n\nid: 2\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        let two = messages(Some("text/event-stream; charset=utf-8"), stream);
        assert_eq!(two.len(), 2);
        assert_eq!(two[1]["id"], 1);
        assert!(messages(Some("application/json"), b"").is_empty());
        assert!(messages(None, b"not json").is_empty());
    }
}
