//! What a call to a proxied MCP server was for: the JSON-RPC method and, for
//! a tool call, the name of the tool. That is all the request log keeps of
//! a call; arguments and results are never read out.
//!
//! A current client says both in request headers (`Mcp-Method`, `Mcp-Name`).
//! For one that does not, the proxy offers this module a copy of the request
//! body as it streams past, as [`crate::asked`] is offered the body of some
//! inference requests. Nothing here can slow or change what is sent: a
//! message this module cannot read is logged without a method.

use std::sync::{Arc, Mutex};

use homebase_api::RequestSummary;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue};
use serde_json::Value;

use crate::asked::Feed;
use crate::form::{Kind, kind};

/// The largest message that is kept to be read.
const MESSAGE_LIMIT: usize = 1024 * 1024;
/// The longest method that is recorded.
const METHOD_LIMIT: usize = 100;
/// The longest tool name that is recorded.
const NAME_LIMIT: usize = 200;
/// The one method whose target is recorded beside it.
const TOOL_CALL: &str = "tools/call";

/// What one call was for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Called {
    pub method: Option<String>,
    pub name: Option<String>,
}

impl Called {
    /// Keep what is fit to be logged: a method of ordinary length and
    /// characters, and a name only beside the method that has one.
    fn checked(method: Option<&str>, name: Option<&str>) -> Self {
        let method = method
            .filter(|m| !m.is_empty() && m.len() <= METHOD_LIMIT)
            .filter(|m| m.bytes().all(|b| b.is_ascii_graphic()));
        let name = name
            .filter(|_| method == Some(TOOL_CALL))
            .filter(|n| !n.is_empty() && n.len() <= NAME_LIMIT)
            .filter(|n| !n.chars().any(char::is_control));
        Self {
            method: method.map(str::to_owned),
            name: name.map(str::to_owned),
        }
    }

    /// Write this into the summary of the request it describes.
    pub(crate) fn note(self, summary: &mut RequestSummary) {
        summary.rpc_method = self.method;
        summary.rpc_name = self.name;
    }
}

/// What the request's own headers say it is for, when they say.
pub(crate) fn stated(headers: &HeaderMap) -> Option<Called> {
    let text = |value: &HeaderValue| value.to_str().ok().map(str::trim).map(str::to_owned);
    let method = headers.get("mcp-method").and_then(text)?;
    let name = headers.get("mcp-name").and_then(text);
    let called = Called::checked(Some(&method), name.as_deref());
    called.method.is_some().then_some(called)
}

/// Reads one posted message, frame by frame.
#[derive(Default)]
pub(crate) struct Reader {
    text: Vec<u8>,
    overflowed: bool,
}

/// A reader for a request with these headers, when its body is JSON.
pub(crate) fn reader(headers: &HeaderMap) -> Option<Shared> {
    let content_type = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    matches!(kind(content_type)?, Kind::Json).then(Shared::default)
}

impl Feed for Reader {
    fn feed(&mut self, chunk: &[u8]) {
        if self.overflowed {
            return;
        }
        if self.text.len() + chunk.len() > MESSAGE_LIMIT {
            self.overflowed = true;
            self.text = Vec::new();
        } else {
            self.text.extend_from_slice(chunk);
        }
    }
}

impl Reader {
    /// What the message asked for, as far as it could be read. Of several
    /// sent together, the first that asks for something. The copy is read
    /// here and dropped; nothing else in it is looked at.
    fn called(&self) -> Called {
        if self.overflowed {
            return Called::default();
        }
        let Ok(posted) = serde_json::from_slice::<Value>(&self.text) else {
            return Called::default();
        };
        let method_of = |message: &Value| -> Option<String> {
            // `get` finds nothing in anything but an object.
            message.get("method")?.as_str().map(str::to_owned)
        };
        let message = match &posted {
            Value::Array(messages) => messages.iter().find(|m| method_of(m).is_some()),
            other => Some(other),
        };
        let Some(message) = message else {
            return Called::default();
        };
        let name = message
            .get("params")
            .and_then(Value::as_object)
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str);
        Called::checked(method_of(message).as_deref(), name)
    }
}

/// A reader shared between the request on its way out and the response
/// that reports on it.
pub(crate) type Shared = Arc<Mutex<Reader>>;

/// What the request asked for, as far as it had been sent.
pub(crate) fn read(reader: &Shared) -> Called {
    reader.lock().unwrap_or_else(|e| e.into_inner()).called()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    fn called(method: &str, name: Option<&str>) -> Called {
        Called {
            method: Some(method.to_owned()),
            name: name.map(str::to_owned),
        }
    }

    fn read_body(body: &[u8], step: usize) -> Called {
        let mut reader = Reader::default();
        for chunk in body.chunks(step) {
            reader.feed(chunk);
        }
        reader.called()
    }

    #[test]
    fn the_headers_say_what_a_call_is_for() {
        assert_eq!(
            stated(&headers(&[
                ("mcp-method", "tools/call"),
                ("mcp-name", "search")
            ])),
            Some(called("tools/call", Some("search")))
        );
        assert_eq!(
            stated(&headers(&[("mcp-method", " tools/list ")])),
            Some(called("tools/list", None))
        );
        // A name is kept only for a tool call: what a resource is called
        // can say more than a log should hold.
        assert_eq!(
            stated(&headers(&[
                ("mcp-method", "resources/read"),
                ("mcp-name", "file:///home/me/notes.txt")
            ])),
            Some(called("resources/read", None))
        );
        // No method, no reading; and nothing odd is written down.
        assert_eq!(stated(&headers(&[("mcp-name", "search")])), None);
        assert_eq!(stated(&headers(&[("mcp-method", "")])), None);
        assert_eq!(stated(&headers(&[("mcp-method", "two words")])), None);
        assert_eq!(stated(&headers(&[("mcp-method", &"m".repeat(101))])), None);
        assert_eq!(
            stated(&headers(&[
                ("mcp-method", "tools/call"),
                ("mcp-name", &"n".repeat(201))
            ])),
            Some(called("tools/call", None))
        );
    }

    #[test]
    fn a_message_says_what_it_is_for_however_it_arrives() {
        let call = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"query":"a secret","name":"not this"}}}"#;
        for step in [1, 7, call.len()] {
            assert_eq!(read_body(call, step), called("tools/call", Some("search")));
        }
        assert_eq!(
            read_body(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, 64),
            called("tools/list", None)
        );
        assert_eq!(
            read_body(
                br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                64
            ),
            called("notifications/initialized", None)
        );
        // Only a tool call's name is kept.
        assert_eq!(
            read_body(
                br#"{"id":1,"method":"prompts/get","params":{"name":"daily"}}"#,
                64
            ),
            called("prompts/get", None)
        );
        // Several together: the first that asks for something.
        assert_eq!(
            read_body(
                br#"[{"jsonrpc":"2.0","id":3,"result":{}},{"id":4,"method":"tools/call","params":{"name":"b"}},{"id":5,"method":"ping"}]"#,
                16
            ),
            called("tools/call", Some("b"))
        );
    }

    #[test]
    fn what_cannot_be_read_is_recorded_as_nothing() {
        let nothing = Called::default();
        // An answer to something the server asked: no method of its own.
        assert_eq!(
            read_body(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#, 64),
            nothing
        );
        for odd in [
            &b""[..],
            b"not json",
            b"[]",
            b"42",
            br#"{"method":7}"#,
            br#"{"method":"tools/call","params":["positional"]}"#,
            br#"{"method":"tools/call","params":{"name":{"nested":1}}}"#,
            br#"{"method":"tools/call""#,
        ] {
            let read = read_body(odd, 5);
            assert_eq!(read.name, None, "{}", String::from_utf8_lossy(odd));
            if !odd.starts_with(br#"{"method":"tools/call","params""#) {
                assert_eq!(read, nothing, "{}", String::from_utf8_lossy(odd));
            }
        }
        // A method that is there is kept even when its target is not.
        assert_eq!(
            read_body(br#"{"method":"tools/call","params":["positional"]}"#, 64),
            called("tools/call", None)
        );
        // Too large to keep: nothing is, and nothing is guessed.
        let mut large =
            br#"{"method":"tools/call","params":{"name":"big","arguments":{"blob":""#.to_vec();
        large.resize(MESSAGE_LIMIT + 10, b'a');
        large.extend_from_slice(br#""}}}"#);
        assert_eq!(read_body(&large, 64 * 1024), nothing);

        // A body that is not JSON gets no reader at all.
        assert!(
            reader(&headers(&[(
                "content-type",
                "application/json; charset=utf-8"
            )]))
            .is_some()
        );
        assert!(reader(&headers(&[("content-type", "text/plain")])).is_none());
        assert!(reader(&HeaderMap::new()).is_none());
    }
}
