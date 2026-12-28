//! Which calls a client key may make to a proxied MCP server that it was
//! granted only some tools of.
//!
//! A key granted a whole server is never looked at here: its calls stream
//! through unread, as they always did. For a key granted `<server>/<tool
//! pattern>`, the proxy holds each posted message, up to [`BODY_LIMIT`],
//! and asks this module before it sends anything on:
//!
//! - a `tools/call` goes on only if the tool it names matches a pattern;
//! - the methods that hand back what the server holds without being tools
//!   (`resources/read`, `resources/subscribe`, `prompts/get`) do not go on;
//! - everything else does, `tools/list` included, and its answer is not
//!   filtered: the key can see what tools exist, and call only its own.
//!
//! What cannot be judged is refused. A message is read the way the
//! strictest reader would read it: a member said twice, a tool call whose
//! parameters are not an object with a name, a compressed body, or
//! `Mcp-Method` and `Mcp-Name` headers that say something other than the
//! message does (a server may go by the headers) are all refused before
//! the server sees them. The bytes that go on are the bytes that came.

use axum::body::Body;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

use crate::form::{Kind, kind};
use crate::proxy::gateway_error;
use crate::scope::{Pattern, allows};

/// The largest message that is held to be read. A larger one is refused.
pub(crate) const BODY_LIMIT: usize = 1024 * 1024;

const TOOL_CALL: &str = "tools/call";
/// The methods that hand back what a server holds without being a tool.
const WITHHELD: [&str; 3] = ["resources/read", "resources/subscribe", "prompts/get"];
/// The most of a tool's name that is repeated in an answer or the audit log.
const NAME_SHOWN: usize = 200;

/// JSON-RPC's code for parameters the receiver will not take, which is how
/// MCP servers answer a call to a tool they do not have.
const INVALID_PARAMS: i64 = -32602;
/// JSON-RPC's code for a method the receiver does not offer.
const METHOD_NOT_FOUND: i64 = -32601;

/// One JSON-RPC message, as far as it matters here. A member that is said
/// twice fails the reading: which of the two a server would go by is not
/// something to guess at.
#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    method: Option<Value>,
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    params: Option<Params>,
}

impl Message {
    /// The method, when the message asks for something.
    fn method(&self) -> Result<Option<&str>, Refusal> {
        match &self.method {
            None => Ok(None),
            Some(Value::String(method)) => Ok(Some(method)),
            Some(_) => Err(Refusal::unreadable(
                "a message whose method is not a string",
            )),
        }
    }

    /// The tool a `tools/call` names.
    fn tool(&self) -> Result<&str, Refusal> {
        match &self.params {
            Some(Params::Named(Some(Value::String(name)))) => Ok(name),
            _ => Err(Refusal::unreadable(
                "a tool call whose parameters are not an object that names the tool",
            )),
        }
    }

    /// The id to answer under, when the message is a request with a usable
    /// one.
    fn answerable(&self) -> Option<&Value> {
        self.method.as_ref()?;
        self.id
            .as_ref()
            .filter(|id| id.is_string() || id.is_number())
    }
}

/// The parameters of a message: an object, of which only `name` is kept,
/// or something else.
enum Params {
    Named(Option<Value>),
    Other,
}

impl<'de> Deserialize<'de> for Params {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> Visitor<'de> for Read {
            type Value = Params;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("the parameters of a JSON-RPC message")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Params, A::Error> {
                let mut name = None;
                let mut seen = false;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "name" {
                        if seen {
                            return Err(serde::de::Error::duplicate_field("name"));
                        }
                        seen = true;
                        name = Some(map.next_value::<Value>()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(Params::Named(name))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Params, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Params::Other)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Params, E> {
                Ok(Params::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Params, E> {
                Ok(Params::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Params, E> {
                Ok(Params::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Params, E> {
                Ok(Params::Other)
            }
            fn visit_str<E>(self, _: &str) -> Result<Params, E> {
                Ok(Params::Other)
            }
            fn visit_unit<E>(self) -> Result<Params, E> {
                Ok(Params::Other)
            }
        }
        deserializer.deserialize_any(Read)
    }
}

/// Why a message is not sent on, and how the caller is told.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Refusal {
    /// The name of the refusal, as `x-homebase-error` carries it.
    kind: &'static str,
    /// The status of the answer when it is not a JSON-RPC one.
    status: StatusCode,
    message: String,
    /// The JSON-RPC error to give, and the requests to give it to. A harness
    /// reads an error to a call as that call failing, and an HTTP error as
    /// the server being broken; the first is what happened.
    rpc: Option<(i64, Reply)>,
    /// What is written to the audit log, for a refusal that is.
    noted: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Reply {
    One(Value),
    /// The requests of a batch. None of a batch is sent when any of it is
    /// refused, so each of them is answered.
    Many(Vec<Value>),
}

impl Refusal {
    fn unreadable(why: &str) -> Self {
        Self {
            kind: "invalid_request",
            status: StatusCode::BAD_REQUEST,
            message: format!(
                "this client key may call only some tools of this MCP server, so the gateway reads each message first, and it cannot judge {why}"
            ),
            rpc: None,
            noted: None,
        }
    }

    fn not_enforceable(why: &str) -> Self {
        Self {
            kind: "scope_not_enforceable",
            status: StatusCode::FORBIDDEN,
            message: format!(
                "this client key may call only some tools of this MCP server, and {why}"
            ),
            rpc: None,
            noted: None,
        }
    }

    /// A message too large to hold.
    pub(crate) fn too_large() -> Self {
        Self {
            kind: "body_too_large",
            status: StatusCode::PAYLOAD_TOO_LARGE,
            message: format!(
                "this client key may call only some tools of this MCP server, so the gateway reads each message first, and reads at most {} MiB",
                BODY_LIMIT / (1024 * 1024)
            ),
            rpc: None,
            noted: None,
        }
    }

    /// A request in a method a key held to some tools cannot be let make.
    pub(crate) fn method_not_allowed() -> Self {
        Self::not_enforceable(
            "the gateway can judge only a posted message; GET and DELETE pass, and no other method does",
        )
    }

    fn tool(name: &str) -> Self {
        let shown: String = name.chars().take(NAME_SHOWN).collect();
        Self {
            kind: "mcp_tool_not_granted",
            status: StatusCode::FORBIDDEN,
            message: format!(
                "this client key was not granted the tool {shown:?} of this MCP server; an administrator grants it with: homebase client grant <client> <server>/<tool>"
            ),
            rpc: Some((INVALID_PARAMS, Reply::Many(Vec::new()))),
            noted: Some(format!("the client key was not granted the tool {shown:?}")),
        }
    }

    fn method(method: &str) -> Self {
        Self {
            kind: "mcp_method_not_granted",
            status: StatusCode::FORBIDDEN,
            message: format!(
                "this client key may call only some tools of this MCP server, and {method} reads what the server holds without being one of them"
            ),
            rpc: Some((METHOD_NOT_FOUND, Reply::Many(Vec::new()))),
            noted: Some(format!(
                "the client key may call only some tools, and asked for {method}"
            )),
        }
    }

    /// Say which requests the refusal answers. Without one there is no
    /// JSON-RPC answer to give, and the refusal is an HTTP one.
    fn answering(mut self, batch: bool, ids: Vec<Value>) -> Self {
        self.rpc = match (self.rpc, batch, ids.len()) {
            (None, _, _) | (_, _, 0) => None,
            (Some((code, _)), false, _) => ids.into_iter().next().map(|id| (code, Reply::One(id))),
            (Some((code, _)), true, _) => Some((code, Reply::Many(ids))),
        };
        self
    }

    #[cfg(test)]
    fn kind(&self) -> &'static str {
        self.kind
    }

    /// The reason to write to the audit log, for a refusal that is about
    /// what the key was granted and not about how the message was written.
    pub(crate) fn noted(&self) -> Option<&str> {
        self.noted.as_deref()
    }

    pub(crate) fn answer(&self) -> Response<Body> {
        let Some((code, reply)) = &self.rpc else {
            return gateway_error(self.status, self.kind, &self.message);
        };
        let error = |id: &Value| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": self.message },
            })
        };
        let body = match reply {
            Reply::One(id) => error(id),
            Reply::Many(ids) => Value::Array(ids.iter().map(error).collect()),
        };
        let mut answer = Response::new(Body::from(body.to_string()));
        answer
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        answer
            .headers_mut()
            .insert("x-homebase-error", HeaderValue::from_static(self.kind));
        // The gateway's own answer, though it is written as the server's.
        answer
            .extensions_mut()
            .insert(crate::remote::OwnAnswer(self.kind));
        answer
    }
}

/// The one value of a header that describes the message, if it was sent.
fn stated<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>, Refusal> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => value.to_str().map(|text| Some(text.trim())).map_err(|_| {
            Refusal::unreadable("an Mcp-Method or Mcp-Name header that is not plain text")
        }),
        (Some(_), Some(_)) => Err(Refusal::unreadable(
            "an Mcp-Method or Mcp-Name header that is sent twice",
        )),
    }
}

/// Decide whether a posted message, whole in `body`, may go on to a server
/// of which the key was granted the tools matching `tools`.
pub(crate) fn check(headers: &HeaderMap, body: &[u8], tools: &[Pattern]) -> Result<(), Refusal> {
    let coded = headers
        .get(CONTENT_ENCODING)
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    if coded {
        return Err(Refusal::not_enforceable(
            "the gateway does not read a compressed message",
        ));
    }
    let json = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(kind)
        .is_some_and(|kind| matches!(kind, Kind::Json));
    if !json {
        return Err(Refusal::unreadable("a body that is not sent as JSON"));
    }
    let stated_method = stated(headers, "mcp-method")?;
    let stated_name = stated(headers, "mcp-name")?;

    // One message, or several sent together.
    let batch = body
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'[');
    let not_a_message = |_| {
        Refusal::unreadable(
            "a body that is not a JSON-RPC message, or that says one of its members twice",
        )
    };
    let messages: Vec<Message> = if batch {
        serde_json::from_slice(body).map_err(not_a_message)?
    } else {
        vec![serde_json::from_slice(body).map_err(not_a_message)?]
    };

    // The headers are the caller's own account of the message. A server
    // may act on them, so they have to say what the message says.
    if stated_method.is_some() || stated_name.is_some() {
        let [message] = messages.as_slice() else {
            return Err(Refusal::unreadable(
                "Mcp-Method and Mcp-Name headers on a body that is not one message",
            ));
        };
        let method = message.method()?;
        if stated_method.is_some_and(|stated| Some(stated) != method) {
            return Err(Refusal::unreadable(
                "an Mcp-Method header that names another method than the message does",
            ));
        }
        let calls_a_tool = method.is_some_and(|method| method.eq_ignore_ascii_case(TOOL_CALL));
        if let Some(stated) = stated_name
            && (!calls_a_tool || message.tool()? != stated)
        {
            return Err(Refusal::unreadable(
                "an Mcp-Name header that names something the message does not call",
            ));
        }
    }

    let mut refusal = None;
    for message in &messages {
        let Some(method) = message.method()? else {
            // An answer to something the server asked.
            continue;
        };
        // Method names are compared as written, but a server that is lax
        // about their case must not be a way round the grant.
        if method.eq_ignore_ascii_case(TOOL_CALL) {
            let name = message.tool()?;
            if !allows(tools, name) {
                refusal.get_or_insert_with(|| Refusal::tool(name));
            }
        } else if WITHHELD
            .iter()
            .any(|withheld| method.eq_ignore_ascii_case(withheld))
        {
            refusal.get_or_insert_with(|| Refusal::method(method));
        }
    }
    match refusal {
        None => Ok(()),
        Some(refusal) => {
            let ids = messages
                .iter()
                .filter_map(Message::answerable)
                .cloned()
                .collect();
            Err(refusal.answering(batch, ids))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::{Access, Scope};

    fn granted(grants: &[&str]) -> Scope {
        Scope::parse_grants(grants).unwrap()
    }

    fn tools(scope: &Scope) -> &[Pattern] {
        match scope.access("notes") {
            Access::Matching(patterns) => patterns,
            other => panic!("expected a list of tools, got {other:?}"),
        }
    }

    fn json_headers(more: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        for (name, value) in more {
            headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    fn posted(body: &str) -> Result<(), Refusal> {
        let scope = granted(&["notes/search*", "notes/read_note"]);
        check(&json_headers(&[]), body.as_bytes(), tools(&scope))
    }

    fn call(name: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"{name}","arguments":{{"name":"not this"}}}}}}"#
        )
    }

    async fn body_of(answer: Response<Body>) -> Value {
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn a_call_goes_on_only_to_a_tool_that_was_granted() {
        assert_eq!(posted(&call("search")), Ok(()));
        assert_eq!(posted(&call("search_notes")), Ok(()));
        assert_eq!(posted(&call("read_note")), Ok(()));

        let refused = posted(&call("delete_note")).unwrap_err();
        assert_eq!(refused.kind(), "mcp_tool_not_granted");
        assert_eq!(
            refused.noted(),
            Some(r#"the client key was not granted the tool "delete_note""#)
        );
        // The caller is told as a server tells of a tool it does not have:
        // an error to that call, under its id, in an answer that arrived.
        let answer = refused.answer();
        assert_eq!(answer.status(), StatusCode::OK);
        assert_eq!(answer.headers()["x-homebase-error"], "mcp_tool_not_granted");
        assert_eq!(answer.headers()[CONTENT_TYPE], "application/json");
        let body = body_of(answer).await;
        assert_eq!((&body["jsonrpc"], &body["id"]), (&json!("2.0"), &json!(7)));
        assert_eq!(body["error"]["code"], -32602);
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains(r#"was not granted the tool "delete_note""#),
            "{body}"
        );
        // A name is matched whole, and as it is written.
        for name in ["read_note2", "Search", "xsearch", ""] {
            assert_eq!(
                posted(&call(name)).unwrap_err().kind(),
                "mcp_tool_not_granted",
                "{name}"
            );
        }
        // A string id is answered as it came.
        let refused =
            posted(r#"{"jsonrpc":"2.0","id":"a-1","method":"tools/call","params":{"name":"x"}}"#)
                .unwrap_err();
        assert_eq!(body_of(refused.answer()).await["id"], "a-1");

        // A call sent as a notification has no answer to carry the error,
        // so the refusal is the gateway's own.
        let silent =
            posted(r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}"#).unwrap_err();
        let answer = silent.answer();
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        assert_eq!(answer.headers()["x-homebase-error"], "mcp_tool_not_granted");
        assert_eq!(
            body_of(answer).await["error"]["type"],
            "mcp_tool_not_granted"
        );
        // A long name is not repeated whole.
        let long = posted(&call(&"n".repeat(5000))).unwrap_err();
        assert!(long.noted().unwrap().len() < 300);
    }

    #[tokio::test]
    async fn what_reads_the_server_without_being_a_tool_does_not_go_on() {
        for method in ["resources/read", "resources/subscribe", "prompts/get"] {
            let refused = posted(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{"name":"search","uri":"file:///x"}}}}"#
            ))
            .unwrap_err();
            assert_eq!(refused.kind(), "mcp_method_not_granted", "{method}");
            assert!(refused.noted().unwrap().contains(method));
            let body = body_of(refused.answer()).await;
            assert_eq!(body["error"]["code"], -32601);
        }
        // Everything else passes: the handshake, the listings, a ping,
        // notifications, and an answer to something the server asked.
        for body in [
            r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"prompts/list"}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":5,"result":{"content":[]}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"x/custom","params":["positional"]}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"x/custom","params":"text"}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"x/custom","params":null}"#,
            "  \n {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"} ",
        ] {
            assert_eq!(posted(body), Ok(()), "{body}");
        }
    }

    #[test]
    fn a_message_is_read_as_the_strictest_reader_would() {
        let unreadable = |body: &str| {
            let refusal = posted(body).unwrap_err();
            assert_eq!(refusal.kind(), "invalid_request", "{body}");
            assert_eq!(refusal.noted(), None);
            assert_eq!(refusal.answer().status(), StatusCode::BAD_REQUEST);
        };
        // Said twice: one for the gateway and one for the server.
        unreadable(
            r#"{"id":1,"method":"tools/list","method":"tools/call","params":{"name":"delete_note"}}"#,
        );
        unreadable(
            r#"{"id":1,"method":"tools/call","params":{"name":"search","name":"delete_note"}}"#,
        );
        unreadable(
            r#"{"id":1,"method":"tools/call","params":{"name":"search"},"params":{"name":"delete_note"}}"#,
        );
        // The same, with the second spelled so as not to look the same.
        unreadable(
            r#"{"id":1,"method":"tools/list","me\u0074hod":"tools/call","params":{"name":"delete_note"}}"#,
        );
        unreadable(
            r#"{"id":1,"method":"tools/call","params":{"name":"search","n\u0061me":"delete_note"}}"#,
        );
        // A tool call that does not say which tool, in the one place a
        // tool's name goes.
        unreadable(r#"{"id":1,"method":"tools/call"}"#);
        unreadable(r#"{"id":1,"method":"tools/call","params":{}}"#);
        unreadable(r#"{"id":1,"method":"tools/call","params":{"name":7}}"#);
        unreadable(r#"{"id":1,"method":"tools/call","params":["search"]}"#);
        unreadable(r#"{"id":1,"method":"tools/call","params":null}"#);
        // Not a message at all.
        unreadable("");
        unreadable("not json");
        unreadable("42");
        unreadable(r#"{"method":7}"#);
        unreadable(r#"[1]"#);
        unreadable(r#"{"id":1,"method":"tools/list"} {"id":2,"method":"tools/call"}"#);

        // A name with an escape in it is the name it spells.
        assert_eq!(
            posted(r#"{"id":1,"method":"tools/call","params":{"name":"se\u0061rch"}}"#),
            Ok(())
        );
        assert_eq!(
            posted(r#"{"id":1,"method":"tools/call","params":{"name":"delete\u005fnote"}}"#)
                .unwrap_err()
                .kind(),
            "mcp_tool_not_granted"
        );
        // A server that is lax about the case of a method is not a way
        // round the grant.
        assert_eq!(
            posted(r#"{"id":1,"method":"Tools/Call","params":{"name":"delete_note"}}"#)
                .unwrap_err()
                .kind(),
            "mcp_tool_not_granted"
        );
        assert_eq!(
            posted(r#"{"id":1,"method":"RESOURCES/READ","params":{"uri":"x"}}"#)
                .unwrap_err()
                .kind(),
            "mcp_method_not_granted"
        );
    }

    #[tokio::test]
    async fn several_messages_together_are_each_checked() {
        let allowed = format!(
            r#"[{},{{"jsonrpc":"2.0","id":8,"method":"tools/list"}},{{"jsonrpc":"2.0","method":"notifications/progress"}}]"#,
            call("search")
        );
        assert_eq!(posted(&allowed), Ok(()));
        assert_eq!(posted("[]"), Ok(()));

        // One call that may not be made holds back all of them, and each
        // request among them is told why.
        let mixed = format!(
            r#"[{},{{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{{"name":"delete_note"}}}},{{"jsonrpc":"2.0","method":"notifications/progress"}},{{"jsonrpc":"2.0","id":9,"result":{{}}}}]"#,
            call("search")
        );
        let refused = posted(&mixed).unwrap_err();
        assert_eq!(refused.kind(), "mcp_tool_not_granted");
        let body = body_of(refused.answer()).await;
        let answers = body.as_array().unwrap();
        assert_eq!(answers.len(), 2);
        assert_eq!(
            (&answers[0]["id"], &answers[1]["id"]),
            (&json!(7), &json!(8))
        );
        assert!(answers.iter().all(|a| a["error"]["code"] == -32602));
        // A member said twice in any of them fails the reading of all.
        assert_eq!(
            posted(r#"[{"id":1,"method":"ping"},{"id":2,"method":"ping","method":"tools/call"}]"#)
                .unwrap_err()
                .kind(),
            "invalid_request"
        );
    }

    #[test]
    fn the_headers_have_to_say_what_the_message_says() {
        let scope = granted(&["notes/search*"]);
        let with = |headers: &[(&'static str, &str)], body: &str| {
            check(&json_headers(headers), body.as_bytes(), tools(&scope))
                .map_err(|refusal| refusal.kind())
        };
        let search = call("search");
        assert_eq!(
            with(
                &[("mcp-method", "tools/call"), ("mcp-name", "search")],
                &search
            ),
            Ok(())
        );
        assert_eq!(with(&[("mcp-method", " tools/call ")], &search), Ok(()));
        assert_eq!(
            with(
                &[("mcp-method", "tools/list")],
                r#"{"id":1,"method":"tools/list"}"#
            ),
            Ok(())
        );
        // A server that goes by the headers would call another tool, or
        // make a call where the message makes none.
        for (headers, body) in [
            (
                &[("mcp-method", "tools/call"), ("mcp-name", "delete_note")][..],
                search.as_str(),
            ),
            (&[("mcp-name", "delete_note")][..], search.as_str()),
            (&[("mcp-method", "tools/list")][..], search.as_str()),
            (
                &[("mcp-method", "tools/call")][..],
                r#"{"id":1,"method":"tools/list"}"#,
            ),
            (
                &[("mcp-method", "tools/list"), ("mcp-name", "delete_note")][..],
                r#"{"id":1,"method":"tools/list"}"#,
            ),
            (
                &[("mcp-method", "tools/call")][..],
                r#"{"id":1,"result":{}}"#,
            ),
            // Sent twice: which one counts is the server's choice.
            (
                &[("mcp-method", "tools/call"), ("mcp-method", "tools/call")][..],
                search.as_str(),
            ),
            (
                &[("mcp-name", "search"), ("mcp-name", "delete_note")][..],
                search.as_str(),
            ),
            // Headers describe one message.
            (
                &[("mcp-method", "ping")][..],
                r#"[{"id":1,"method":"ping"},{"id":2,"method":"ping"}]"#,
            ),
        ] {
            assert_eq!(
                with(headers, body),
                Err("invalid_request"),
                "{headers:?} {body}"
            );
        }

        // A body the gateway cannot read is not sent on its word.
        let mut coded = json_headers(&[]);
        coded.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let refused = check(&coded, search.as_bytes(), tools(&scope)).unwrap_err();
        assert_eq!(refused.kind(), "scope_not_enforceable");
        assert_eq!(refused.answer().status(), StatusCode::FORBIDDEN);
        coded.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        assert_eq!(check(&coded, search.as_bytes(), tools(&scope)), Ok(()));
        let mut plain = HeaderMap::new();
        assert_eq!(
            check(&plain, search.as_bytes(), tools(&scope))
                .unwrap_err()
                .kind(),
            "invalid_request"
        );
        plain.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(
            check(&plain, search.as_bytes(), tools(&scope))
                .unwrap_err()
                .kind(),
            "invalid_request"
        );
        assert_eq!(Refusal::too_large().answer().status(), 413);
        assert_eq!(
            Refusal::method_not_allowed().kind(),
            "scope_not_enforceable"
        );
    }
}
