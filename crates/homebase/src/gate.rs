//! Reading what a client sends over a WebSocket before the provider gets it.
//!
//! An upgraded connection is relayed byte for byte, and for most keys the
//! gateway never looks at what the client sends. A key that may use only
//! some models, or has a limit on some, is different: over a WebSocket the
//! model is named, or can be, in the client's own messages. For such a key
//! the client's side of the session goes through a [`Gate`], which holds
//! each message until it is whole, reads it, and passes on the same bytes
//! or ends the session. Nothing of a message that is refused reaches the
//! provider.
//!
//! Two kinds of session are known, by the address they were opened at:
//!
//! - **Realtime** (`/v1/realtime`). The session's model is named in the
//!   address and was checked before the session opened. A message may still
//!   name a model, as `session.update` does for the model that transcribes
//!   what the session hears, so every string under a member called `model`,
//!   anywhere in a message, has to be a model the key may use.
//! - **Responses** (`/v1/responses`). Every message asks for a response and
//!   carries what a request to the same address would, so it is held to the
//!   same rule: exactly one top-level `model`, which the key may use. Each
//!   one is a request under the key's limits.
//!
//! The gateway does not pass on a client's offer of `permessage-deflate`
//! for a session it reads, so the messages are never compressed. A frame it
//! cannot follow, a message that is not text, and one that is not a JSON
//! object end the session like a refusal does: what cannot be judged is not
//! sent.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::admit::{Check, Models, Refusal};
use crate::scope::{Pattern, allows};
use crate::unified::BODY_LIMIT;

/// The longest message that is held to be read.
const MESSAGE_LIMIT: usize = BODY_LIMIT;
/// How much may wait behind a message that is still arriving: the frames
/// that keep a connection alive, which may come between its pieces.
const HELD_SLACK: usize = 64 * 1024;
/// How long the client is given to take the word that its session ended.
const TELL_TIMEOUT: Duration = Duration::from_secs(5);

/// The kind of session, by the address it was opened at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Realtime,
    Responses,
}

/// Why a session was ended, as the client is told.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Stop {
    /// The name of the refusal, as `x-homebase-error` would carry it.
    pub kind: &'static str,
    /// The status a request refused for the same reason is answered with.
    pub status: u16,
    pub message: String,
    /// The model that was refused, when that is the reason.
    pub model: Option<String>,
}

impl Stop {
    /// The WebSocket status the session is closed with.
    fn close_code(&self) -> u16 {
        match self.kind {
            "body_too_large" => 1009,
            _ => 1008,
        }
    }

    /// The last two frames the client is sent: an `error` event in the
    /// shape the API's own errors have, and the close.
    fn frames(&self, mode: Mode) -> Vec<u8> {
        let mut error = serde_json::json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "code": self.kind,
                "message": self.message,
                "param": null,
            },
        });
        match mode {
            Mode::Realtime => {
                error["event_id"] = "event_homebase".into();
                error["error"]["event_id"] = serde_json::Value::Null;
            }
            Mode::Responses => error["status"] = self.status.into(),
        }
        let mut out = Vec::new();
        frame(&mut out, 0x1, error.to_string().as_bytes());
        // A close frame carries at most 123 bytes of reason.
        let mut close = self.close_code().to_be_bytes().to_vec();
        close.extend_from_slice(self.kind.as_bytes());
        close.truncate(125);
        frame(&mut out, 0x8, &close);
        out
    }
}

/// Write one whole frame, as a server sends it: unmasked.
fn frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8]) {
    out.push(0x80 | opcode);
    match payload.len() {
        len @ 0..=125 => out.push(len as u8),
        len @ 126..=0xffff => {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        len => {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
}

/// Which models a session's messages may name.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Held {
    /// Any, but each has to be named: a limit of the key is on some models.
    Named,
    /// Only these.
    Allowed(Vec<Pattern>),
}

/// What a request for a response in a Responses session is counted under:
/// called with its model, and says no when a limit that covers it is used
/// up.
pub(crate) type Count = Box<dyn FnMut(&str) -> Result<(), Stop> + Send>;

/// What a session's messages are held to.
pub(crate) struct Rules {
    pub mode: Mode,
    pub models: Held,
    /// A limit of the key is on tokens or money.
    pub usage: bool,
    pub count: Count,
}

impl Rules {
    fn check(&self) -> Check<'_> {
        Check {
            models: match &self.models {
                Held::Named => Models::Named,
                Held::Allowed(patterns) => Models::Allowed(patterns),
            },
            usage: self.usage,
        }
    }

    fn stop(&self, refusal: Refusal) -> Stop {
        let model = match &refusal {
            Refusal::NotGranted(model) => Some(model.clone()),
            _ => None,
        };
        Stop {
            kind: refusal.kind(),
            status: refusal.status().as_u16(),
            message: refusal.message(&self.check()),
            model,
        }
    }

    /// Read one whole message, and say whether it may go on.
    fn message(&mut self, text: &[u8]) -> Result<(), Stop> {
        match judge(self.mode, &self.models, text) {
            Ok(Some(model)) => (self.count)(&model),
            Ok(None) => Ok(()),
            Err(refusal) => Err(self.stop(refusal)),
        }
    }
}

// ---------------------------------------------------------------------------
// Reading a message
// ---------------------------------------------------------------------------

/// The models a message names.
#[derive(Default)]
struct Found {
    /// Strings under a top-level `model`.
    top: Vec<String>,
    /// A top-level `model` that is not a string.
    top_other: bool,
    /// Strings under a `model` further down.
    deep: Vec<String>,
}

/// Walks a JSON value and notes every string under a member called
/// `model`. Every member is visited, so one that is said twice is read
/// twice, however a provider would choose between the two.
struct Walk<'a> {
    found: &'a mut Found,
    depth: usize,
    model: bool,
}

impl Walk<'_> {
    fn other(&mut self) {
        if self.model && self.depth == 1 {
            self.found.top_other = true;
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        if self.model {
            let list = match self.depth {
                1 => &mut self.found.top,
                _ => &mut self.found.deep,
            };
            list.push(text.to_owned());
        }
        Ok(())
    }

    fn visit_bool<E>(mut self, _: bool) -> Result<(), E> {
        self.other();
        Ok(())
    }

    fn visit_i64<E>(mut self, _: i64) -> Result<(), E> {
        self.other();
        Ok(())
    }

    fn visit_u64<E>(mut self, _: u64) -> Result<(), E> {
        self.other();
        Ok(())
    }

    fn visit_f64<E>(mut self, _: f64) -> Result<(), E> {
        self.other();
        Ok(())
    }

    fn visit_unit<E>(mut self) -> Result<(), E> {
        self.other();
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        self.other();
        // A list under `model` is a list of models.
        while seq
            .next_element_seed(Walk {
                found: self.found,
                depth: self.depth.max(2),
                model: self.model,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        self.other();
        while let Some(key) = map.next_key::<String>()? {
            map.next_value_seed(Walk {
                found: self.found,
                depth: self.depth + 1,
                // A provider that reads its members without regard to case
                // would take `Model` for the model.
                model: key.eq_ignore_ascii_case("model"),
            })?;
        }
        Ok(())
    }
}

/// The top of a message: an object, and nothing else.
struct Top<'a>(&'a mut Found);

impl<'de> Visitor<'de> for Top<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        Walk {
            found: self.0,
            depth: 0,
            model: false,
        }
        .visit_map(map)
    }
}

/// Judge one message. For a Responses session, gives the model it asks a
/// response of.
fn judge(mode: Mode, models: &Held, text: &[u8]) -> Result<Option<String>, Refusal> {
    const NOT_AN_OBJECT: Refusal =
        Refusal::Unreadable("a message of the session is not a JSON object");
    let mut found = Found::default();
    let mut json = serde_json::Deserializer::from_slice(text);
    json.deserialize_map(Top(&mut found))
        .and_then(|()| json.end())
        .map_err(|_| NOT_AN_OBJECT)?;

    let allowed = |model: &String| match models {
        Held::Allowed(patterns) => allows(patterns, model),
        Held::Named => true,
    };
    match mode {
        Mode::Realtime => match found.top.iter().chain(&found.deep).find(|m| !allowed(m)) {
            Some(model) => Err(Refusal::NotGranted(model.clone())),
            None => Ok(None),
        },
        // The rule a request to the same address is held to.
        Mode::Responses => {
            if found.top_other || found.top.len() != 1 {
                return Err(Refusal::NotNamed(
                    "each message of a Responses session must name exactly one model, as its top-level \"model\"",
                ));
            }
            let model = found.top.swap_remove(0);
            match allowed(&model) {
                true => Ok(Some(model)),
                false => Err(Refusal::NotGranted(model)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Following the frames
// ---------------------------------------------------------------------------

/// What kind of frame is arriving.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Part of a message, the last part when `fin`.
    Data { fin: bool },
    /// A ping, a pong or a close.
    Control,
}

/// The client's frames, as they arrive: held until the message they belong
/// to has been read.
struct Frames {
    /// The head of the frame that is arriving, until it is whole.
    head: Vec<u8>,
    /// What is left of the frame's payload, once its head is read.
    left: u64,
    in_frame: bool,
    kind: Kind,
    mask: [u8; 4],
    /// How far into the payload the frame is, for the mask.
    at: usize,
    /// A message has begun and not ended.
    open: bool,
    /// The bytes of the wire that have not been let through.
    held: Vec<u8>,
    /// The message so far, unmasked.
    text: Vec<u8>,
}

fn unreadable(why: &'static str) -> Refusal {
    Refusal::NotEnforceable(why)
}

impl Frames {
    fn new() -> Self {
        Self {
            head: Vec::with_capacity(14),
            left: 0,
            in_frame: false,
            kind: Kind::Control,
            mask: [0; 4],
            at: 0,
            open: false,
            held: Vec::new(),
            text: Vec::new(),
        }
    }

    /// Take what the client sent. What may go on is added to `ready`.
    fn feed(
        &mut self,
        mut data: &[u8],
        rules: &mut Rules,
        ready: &mut Vec<u8>,
    ) -> Result<(), Stop> {
        while !data.is_empty() {
            if !self.in_frame {
                if !self.take_head(&mut data) {
                    return Ok(());
                }
                self.begin().map_err(|refusal| rules.stop(refusal))?;
            } else {
                let take =
                    usize::try_from(self.left).map_or(data.len(), |left| left.min(data.len()));
                let (piece, rest) = data.split_at(take);
                data = rest;
                self.held.extend_from_slice(piece);
                if matches!(self.kind, Kind::Data { .. }) {
                    let (mask, at) = (self.mask, self.at);
                    self.text.extend(
                        piece
                            .iter()
                            .enumerate()
                            .map(|(i, byte)| byte ^ mask[(at + i) & 3]),
                    );
                }
                self.at += take;
                self.left -= take as u64;
            }
            if self.in_frame && self.left == 0 {
                self.end(rules, ready)?;
            }
        }
        Ok(())
    }

    /// Collect the frame's head. True once it is whole.
    fn take_head(&mut self, data: &mut &[u8]) -> bool {
        loop {
            let need = match self.head.get(1) {
                None => 2,
                Some(second) => {
                    2 + match second & 0x7f {
                        126 => 2,
                        127 => 8,
                        _ => 0,
                    } + 4
                }
            };
            if self.head.len() >= need && self.head.len() >= 2 {
                return true;
            }
            let Some((first, rest)) = data.split_first() else {
                return false;
            };
            self.head.push(*first);
            *data = rest;
        }
    }

    /// Read the head that was collected, and start on the frame.
    fn begin(&mut self) -> Result<(), Refusal> {
        let head = std::mem::take(&mut self.head);
        let (first, second) = (head[0], head[1]);
        if first & 0x70 != 0 {
            return Err(unreadable(
                "the session uses a WebSocket extension the gateway does not read",
            ));
        }
        // A client masks everything it sends; one that does not is not
        // speaking the protocol, and the provider may read it otherwise.
        if second & 0x80 == 0 {
            return Err(unreadable("a frame of the session is not masked"));
        }
        let fin = first & 0x80 != 0;
        let short = second & 0x7f;
        let length = match short {
            126 => u64::from(u16::from_be_bytes([head[2], head[3]])),
            127 => u64::from_be_bytes(head[2..10].try_into().expect("eight bytes")),
            short => u64::from(short),
        };
        self.kind = match first & 0x0f {
            0x1 if !self.open => Kind::Data { fin },
            0x0 if self.open => Kind::Data { fin },
            0x8..=0xa if fin && short <= 125 => Kind::Control,
            0x2 => {
                return Err(unreadable(
                    "the session sent a binary message, which the gateway does not read",
                ));
            }
            _ => return Err(unreadable("a frame of the session is out of order")),
        };
        let room = (MESSAGE_LIMIT - self.text.len().min(MESSAGE_LIMIT)) as u64;
        if matches!(self.kind, Kind::Data { .. }) && length > room
            || self.held.len() > MESSAGE_LIMIT + HELD_SLACK
        {
            return Err(Refusal::TooLarge);
        }
        self.mask.copy_from_slice(&head[head.len() - 4..]);
        self.at = 0;
        self.left = length;
        self.in_frame = true;
        self.held.extend_from_slice(&head);
        self.head = head;
        self.head.clear();
        Ok(())
    }

    /// A frame has arrived whole.
    fn end(&mut self, rules: &mut Rules, ready: &mut Vec<u8>) -> Result<(), Stop> {
        self.in_frame = false;
        match self.kind {
            Kind::Data { fin: false } => {
                self.open = true;
                return Ok(());
            }
            Kind::Data { fin: true } => {
                self.open = false;
                let judged = rules.message(&self.text);
                self.text.clear();
                judged?;
            }
            // Between the pieces of a message, it waits its turn.
            Kind::Control if self.open => return Ok(()),
            Kind::Control => {}
        }
        ready.append(&mut self.held);
        Ok(())
    }
}

/// Where the frames the client is sent stand: whether one is part-way
/// through, so that nothing is written into the middle of it.
#[derive(Default)]
struct Sent {
    head: Vec<u8>,
    left: u64,
}

impl Sent {
    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.left > 0 {
                let take =
                    usize::try_from(self.left).map_or(data.len(), |left| left.min(data.len()));
                data = &data[take..];
                self.left -= take as u64;
                continue;
            }
            self.head.push(data[0]);
            data = &data[1..];
            let Some(second) = self.head.get(1).copied() else {
                continue;
            };
            let long = match second & 0x7f {
                126 => 2,
                127 => 8,
                _ => 0,
            };
            let masked = if second & 0x80 != 0 { 4 } else { 0 };
            if self.head.len() < 2 + long + masked {
                continue;
            }
            self.left = match long {
                2 => u64::from(u16::from_be_bytes([self.head[2], self.head[3]])),
                8 => u64::from_be_bytes(self.head[2..10].try_into().expect("eight bytes")),
                _ => u64::from(second & 0x7f),
            };
            self.head.clear();
        }
    }

    fn between_frames(&self) -> bool {
        self.head.is_empty() && self.left == 0
    }
}

// ---------------------------------------------------------------------------
// The client's side of a session
// ---------------------------------------------------------------------------

struct Reading {
    rules: Rules,
    frames: Frames,
    /// What has been read and may go on.
    ready: Vec<u8>,
    /// How much of `ready` has gone.
    gone: usize,
    scratch: Box<[u8]>,
    ended: bool,
    stop: Option<Stop>,
    sent: Sent,
}

/// The client's side of an upgraded connection. With rules, what is read
/// from it comes out only once the message it belongs to has been read and
/// let through; without, it is the connection itself.
pub(crate) struct Gate<T> {
    inner: T,
    reading: Option<Box<Reading>>,
}

impl<T> Gate<T> {
    pub(crate) fn new(inner: T, rules: Option<Rules>) -> Self {
        let reading = rules.map(|rules| {
            Box::new(Reading {
                rules,
                frames: Frames::new(),
                ready: Vec::new(),
                gone: 0,
                scratch: vec![0; 16 * 1024].into_boxed_slice(),
                ended: false,
                stop: None,
                sent: Sent::default(),
            })
        });
        Self { inner, reading }
    }

    /// Why the session was ended, when the gateway ended it.
    pub(crate) fn stopped(&self) -> Option<&Stop> {
        self.reading.as_ref()?.stop.as_ref()
    }
}

impl<T: AsyncWrite + Unpin> Gate<T> {
    /// Tell the client why its session ended and close it, where that can
    /// be said: between two frames of what the provider was sending.
    pub(crate) async fn tell(&mut self) {
        let Some(reading) = &self.reading else {
            return;
        };
        let Some(stop) = &reading.stop else {
            return;
        };
        if !reading.sent.between_frames() {
            return;
        }
        let last = stop.frames(reading.rules.mode);
        let inner = &mut self.inner;
        let _ = tokio::time::timeout(TELL_TIMEOUT, async {
            inner.write_all(&last).await?;
            inner.shutdown().await
        })
        .await;
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Gate<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(reading) = this.reading.as_deref_mut() else {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        };
        loop {
            if reading.gone < reading.ready.len() {
                let take = buf.remaining().min(reading.ready.len() - reading.gone);
                buf.put_slice(&reading.ready[reading.gone..reading.gone + take]);
                reading.gone += take;
                if reading.gone == reading.ready.len() {
                    reading.ready.clear();
                    reading.gone = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if reading.stop.is_some() {
                return Poll::Ready(Err(io::Error::other("the gateway ended the session")));
            }
            // What was held of a message that never ended goes nowhere.
            if reading.ended {
                return Poll::Ready(Ok(()));
            }
            let mut scratch = ReadBuf::new(&mut reading.scratch);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut scratch))?;
            let got = scratch.filled();
            if got.is_empty() {
                reading.ended = true;
                continue;
            }
            if let Err(stop) = reading
                .frames
                .feed(got, &mut reading.rules, &mut reading.ready)
            {
                reading.stop = Some(stop);
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Gate<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let wrote = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        if let Some(reading) = this.reading.as_deref_mut() {
            reading.sent.feed(&buf[..wrote]);
        }
        Poll::Ready(Ok(wrote))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::{Access, Scope};

    fn patterns(rules: &[&str]) -> Vec<Pattern> {
        let scope = Scope::parse(rules).unwrap();
        match scope.access("openai") {
            Access::Matching(patterns) => patterns.to_vec(),
            other => panic!("expected a list of models, got {other:?}"),
        }
    }

    fn rules(mode: Mode) -> Rules {
        Rules {
            mode,
            models: Held::Allowed(patterns(&["openai/gpt-5*", "openai/gpt-realtime"])),
            usage: false,
            count: Box::new(|_| Ok(())),
        }
    }

    /// One frame as a client sends it: masked.
    fn masked(first: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x1f, 0x8b, 0x03, 0xc4];
        let mut out = vec![first];
        match payload.len() {
            len @ 0..=125 => out.push(0x80 | len as u8),
            len @ 126..=0xffff => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        out
    }

    fn text(event: &str) -> Vec<u8> {
        masked(0x81, event.as_bytes())
    }

    /// Feed `wire` in pieces of `step` bytes, and give what was let
    /// through and why the session was stopped, if it was.
    fn pass(rules: &mut Rules, wire: &[u8], step: usize) -> (Vec<u8>, Option<Stop>) {
        let mut frames = Frames::new();
        let mut ready = Vec::new();
        for piece in wire.chunks(step) {
            if let Err(stop) = frames.feed(piece, rules, &mut ready) {
                return (ready, Some(stop));
            }
        }
        (ready, None)
    }

    fn kind(mode: Mode, event: &str) -> Option<&'static str> {
        let rules = rules(mode);
        judge(mode, &rules.models, event.as_bytes())
            .err()
            .map(|refusal| refusal.kind())
    }

    #[test]
    fn a_realtime_message_may_name_only_models_the_key_may_use() {
        let ok = |event| assert_eq!(kind(Mode::Realtime, event), None, "{event}");
        let refused = |event| {
            assert_eq!(
                kind(Mode::Realtime, event),
                Some("model_not_granted"),
                "{event}"
            )
        };
        ok(r#"{"type":"input_audio_buffer.append","audio":"AAAA"}"#);
        ok(r#"{"type":"response.create"}"#);
        ok(r#"{"type":"session.update","session":{"model":"gpt-realtime"}}"#);
        // The text of a conversation is not the name of a model.
        ok(
            r#"{"type":"conversation.item.create","item":{"content":[{"type":"input_text","text":"which model? gpt-4o"}]}}"#,
        );
        // Neither is a tool's parameter that happens to be called that.
        ok(
            r#"{"type":"session.update","session":{"tools":[{"parameters":{"properties":{"model":{"type":"string"}}}}]}}"#,
        );
        refused(r#"{"type":"session.update","session":{"model":"gpt-4o-realtime"}}"#);
        refused(
            r#"{"type":"session.update","session":{"audio":{"input":{"transcription":{"model":"gpt-transcribe"}}}}}"#,
        );
        refused(
            r#"{"type":"session.update","session":{"input_audio_transcription":{"model":"whisper-1"}}}"#,
        );
        // Said twice, both are read; so is a spelling that hides the name.
        refused(r#"{"session":{"model":"gpt-realtime","model":"gpt-4o-realtime"}}"#);
        refused(r#"{"session":{"mod\u0065l":"gpt-4o-realtime"}}"#);
        refused(r#"{"session":{"Model":"gpt-4o-realtime"}}"#);
        refused(r#"{"session":{"model":["gpt-realtime","gpt-4o-realtime"]}}"#);
        refused(r#"{"model":"gpt-4o-realtime"}"#);
    }

    #[test]
    fn a_responses_message_names_exactly_one_allowed_model() {
        let of = |event| kind(Mode::Responses, event);
        assert_eq!(
            of(r#"{"type":"response.create","model":"gpt-5-mini","input":[]}"#),
            None
        );
        // A model named further down is the provider's to read, as it is
        // for a request.
        assert_eq!(
            of(
                r#"{"type":"response.create","model":"gpt-5","tools":[{"type":"image_generation","model":"gpt-image-1"}]}"#
            ),
            None
        );
        assert_eq!(
            of(r#"{"type":"response.create","model":"gpt-4o"}"#),
            Some("model_not_granted")
        );
        for unnamed in [
            r#"{"type":"response.create","input":[]}"#,
            r#"{"type":"response.create","previous_response_id":"resp_1"}"#,
            r#"{"type":"response.create","model":"gpt-5","model":"gpt-4o"}"#,
            r#"{"type":"response.create","model":"gpt-5","Model":"gpt-4o"}"#,
            r#"{"type":"response.create","model":null}"#,
            r#"{"type":"response.create","model":["gpt-5"]}"#,
            r#"{"type":"response.create","model":{"id":"gpt-5"}}"#,
            r#"{"type":"something.else"}"#,
        ] {
            assert_eq!(of(unnamed), Some("model_not_named"), "{unnamed}");
        }
    }

    #[test]
    fn a_message_that_is_not_a_json_object_is_not_judged() {
        for mode in [Mode::Realtime, Mode::Responses] {
            for event in [
                "",
                "[]",
                "\"model\"",
                "{",
                r#"{"model":"gpt-5"} {"model":"gpt-4o"}"#,
                r#"{"model":"gpt-5"}x"#,
            ] {
                assert_eq!(kind(mode, event), Some("invalid_request"), "{event}");
            }
            assert_eq!(kind(mode, "\u{0}"), Some("invalid_request"));
        }
    }

    #[test]
    fn what_is_let_through_is_what_was_sent_however_it_is_cut_up() {
        let mut wire = text(r#"{"type":"session.update","session":{"model":"gpt-realtime"}}"#);
        wire.extend(masked(0x89, b"ping"));
        // A message in three pieces, with a ping between two of them.
        let long = format!(
            r#"{{"type":"input_audio_buffer.append","audio":"{}"}}"#,
            "QUJD".repeat(40_000)
        );
        let (a, rest) = long.as_bytes().split_at(70_000);
        let (b, c) = rest.split_at(300);
        wire.extend(masked(0x01, a));
        wire.extend(masked(0x00, b));
        wire.extend(masked(0x8a, b""));
        wire.extend(masked(0x80, c));
        wire.extend(text(r#"{"type":"response.create"}"#));
        wire.extend(masked(0x88, &[0x03, 0xe8]));

        for step in [1, 2, 3, 7, 13, 1000, 65_536, wire.len()] {
            let (through, stop) = pass(&mut rules(Mode::Realtime), &wire, step);
            assert_eq!(stop, None, "in pieces of {step}");
            assert!(through == wire, "in pieces of {step}");
        }
    }

    #[test]
    fn nothing_of_a_refused_message_is_let_through() {
        let first = text(r#"{"type":"response.create","model":"gpt-5"}"#);
        let refused = r#"{"type":"response.create","model":"gpt-4o","input":"hello"}"#;
        let (a, b) = refused.as_bytes().split_at(20);
        let mut wire = first.clone();
        wire.extend(masked(0x01, a));
        wire.extend(masked(0x80, b));
        wire.extend(text(r#"{"type":"response.create","model":"gpt-5"}"#));

        for step in [1, 5, 64, wire.len()] {
            let (through, stop) = pass(&mut rules(Mode::Responses), &wire, step);
            assert!(through == first, "in pieces of {step}");
            let stop = stop.expect("the session is stopped");
            assert_eq!(stop.kind, "model_not_granted");
            assert_eq!(stop.model.as_deref(), Some("gpt-4o"));
            assert_eq!(stop.status, 403);
        }
    }

    #[test]
    fn each_response_asked_for_is_counted_with_its_model() {
        use std::sync::{Arc, Mutex};
        let seen = Arc::new(Mutex::new(Vec::new()));
        let counted = seen.clone();
        let mut rules = Rules {
            count: Box::new(move |model| {
                let mut seen = counted.lock().unwrap();
                seen.push(model.to_owned());
                if seen.len() > 2 {
                    return Err(Stop {
                        kind: "limit_reached",
                        status: 429,
                        message: "no more".into(),
                        model: None,
                    });
                }
                Ok(())
            }),
            ..rules(Mode::Responses)
        };
        let one = text(r#"{"type":"response.create","model":"gpt-5"}"#);
        let two = text(r#"{"type":"response.create","model":"gpt-5-mini"}"#);
        let wire = [one.clone(), two.clone(), one.clone(), two.clone()].concat();
        let (through, stop) = pass(&mut rules, &wire, 9);
        assert!(through == [one, two].concat());
        assert_eq!(stop.unwrap().kind, "limit_reached");
        assert_eq!(*seen.lock().unwrap(), ["gpt-5", "gpt-5-mini", "gpt-5"]);
    }

    #[test]
    fn a_frame_that_cannot_be_followed_ends_the_session() {
        let event = br#"{"type":"response.create"}"#;
        let stopped = |wire: &[u8]| {
            let (through, stop) = pass(&mut rules(Mode::Realtime), wire, 4);
            assert!(through.is_empty());
            stop.expect("the session is stopped").kind
        };
        // Binary.
        assert_eq!(stopped(&masked(0x82, event)), "scope_not_enforceable");
        // Compressed, or some other extension.
        assert_eq!(stopped(&masked(0xc1, event)), "scope_not_enforceable");
        // Not masked.
        let mut bare = vec![0x81, event.len() as u8];
        bare.extend_from_slice(event);
        assert_eq!(stopped(&bare), "scope_not_enforceable");
        // A continuation of nothing, and a message begun inside another.
        assert_eq!(stopped(&masked(0x80, event)), "scope_not_enforceable");
        let mut nested = masked(0x01, b"{");
        nested.extend(masked(0x81, event));
        assert_eq!(stopped(&nested), "scope_not_enforceable");
        // A ping in pieces, and an opcode nobody defined.
        assert_eq!(stopped(&masked(0x09, b"")), "scope_not_enforceable");
        assert_eq!(stopped(&masked(0x83, b"")), "scope_not_enforceable");
        // A frame that says it is longer than the gateway holds.
        let mut huge = vec![0x81, 0x80 | 127];
        huge.extend_from_slice(&(MESSAGE_LIMIT as u64 + 1).to_be_bytes());
        huge.extend_from_slice(&[0; 4]);
        assert_eq!(stopped(&huge), "body_too_large");
    }

    #[test]
    fn the_client_is_told_between_frames_only() {
        let mut sent = Sent::default();
        assert!(sent.between_frames());
        let mut out = Vec::new();
        frame(&mut out, 0x1, &vec![b'a'; 300]);
        frame(&mut out, 0x1, b"b");
        for (i, byte) in out.iter().enumerate() {
            sent.feed(std::slice::from_ref(byte));
            let whole = i + 1 == 304 || i + 1 == out.len();
            assert_eq!(sent.between_frames(), whole, "after {} bytes", i + 1);
        }

        let stop = Stop {
            kind: "model_not_granted",
            status: 403,
            message: "no".into(),
            model: None,
        };
        let last = stop.frames(Mode::Responses);
        assert_eq!(last[0], 0x81);
        let length = last[1] as usize;
        let event: serde_json::Value = serde_json::from_slice(&last[2..2 + length]).unwrap();
        assert_eq!(event["type"], "error");
        assert_eq!(event["status"], 403);
        assert_eq!(event["error"]["code"], "model_not_granted");
        let close = &last[2 + length..];
        assert_eq!(close[..4], [0x88, 19, 0x03, 0xf0]);
        assert_eq!(&close[4..], b"model_not_granted");
    }

    #[tokio::test]
    async fn the_gate_lets_through_what_was_read_and_ends_at_a_refusal() {
        use tokio::io::{AsyncReadExt, duplex};
        let (mut client, gateway) = duplex(1024);
        let mut gate = Gate::new(gateway, Some(rules(Mode::Responses)));
        let good = text(r#"{"type":"response.create","model":"gpt-5"}"#);
        let bad = text(r#"{"type":"response.create","model":"gpt-4o"}"#);
        client.write_all(&good).await.unwrap();
        client.write_all(&bad).await.unwrap();

        let mut through = vec![0; good.len()];
        gate.read_exact(&mut through).await.unwrap();
        assert!(through == good);
        assert!(gate.read(&mut [0; 16]).await.is_err());
        assert_eq!(gate.stopped().unwrap().kind, "model_not_granted");

        gate.tell().await;
        let mut told = Vec::new();
        client.read_to_end(&mut told).await.unwrap();
        assert_eq!(told[0], 0x81);
        assert!(told.ends_with(b"model_not_granted"));
    }

    #[tokio::test]
    async fn without_rules_the_gate_is_the_connection() {
        use tokio::io::{AsyncReadExt, duplex};
        let (mut client, gateway) = duplex(1024);
        let mut gate = Gate::new(gateway, None);
        client.write_all(b"anything at all").await.unwrap();
        drop(client);
        let mut through = Vec::new();
        gate.read_to_end(&mut through).await.unwrap();
        assert_eq!(through, b"anything at all");
        assert!(gate.stopped().is_none());
    }
}
