//! `homebase mcp`: a stdio MCP server for agents on this machine, and the
//! settings that point an agent at the gateway's MCP server.
//!
//! The stdio server holds no tools of its own. It carries each message to
//! the gateway's `/mcp` endpoint and the answer back, so an agent started
//! with `homebase mcp stdio` sees exactly what one connected over HTTP sees.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use clap::Subcommand;
use homebase_api::Role;
use homebase_client::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::{Cli, connect, print_json};

#[derive(Subcommand)]
pub enum McpCmd {
    /// Serve MCP on standard input and output, for an agent on this machine
    Stdio {
        /// The most the agent may do: read, operate or admin
        #[arg(long, default_value = "read")]
        role: Role,
    },
    /// Print the settings that add the gateway's MCP server to an agent
    Connect {
        /// The address agents use to reach the gateway
        #[arg(long, value_name = "URL")]
        gateway_url: Option<String>,
    },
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
        McpCmd::Connect { gateway_url } => settings(cli, gateway_url).await,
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
