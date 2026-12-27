//! Reading usage out of a provider's answer, without touching the answer.
//!
//! The proxy hands this module a copy of each response frame after it has
//! forwarded the frame. Nothing here can slow or change what a client
//! receives: if an answer is in a shape this module does not know, the
//! request is simply recorded without usage.
//!
//! Providers report usage in three shapes, and all three arrive both as one
//! JSON document and as a stream of events:
//!
//! * OpenAI Chat Completions: `usage.prompt_tokens` and `completion_tokens`,
//!   with cached input counted inside `prompt_tokens`. On a stream it comes
//!   in a final chunk, on the last content chunk (DeepSeek), inside
//!   `choices[0]` (Moonshot), or not at all unless the client asked.
//! * OpenAI Responses: `response.usage.input_tokens` and `output_tokens` on
//!   the closing event, again with cached input counted inside the input.
//! * Anthropic Messages: `input_tokens` excludes cached input, which is
//!   reported beside it; a stream splits usage between `message_start` and a
//!   running total in `message_delta`.
//!
//! A transcription says how much audio it heard instead: `usage.seconds`, or
//! `duration` in the more detailed answer formats. What a request used that
//! no answer reports (text to be spoken, images asked for, and the length
//! of a recording when the answer leaves it out) is counted from the
//! request, in [`crate::asked`], and joined to this by [`combine`].

use std::io::Write;
use std::sync::{Arc, Mutex};

use homebase_api::{Decimal, Usage};
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{HeaderMap, Method, StatusCode};
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny};

use crate::route::SurfaceKind;

/// The largest JSON answer that is kept to look for usage at its end.
const JSON_LIMIT: usize = 8 * 1024 * 1024;
/// The longest line of an event stream that is looked at.
const LINE_LIMIT: usize = 1024 * 1024;
/// The most one compressed frame may expand to.
const INFLATE_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    OpenAi,
    Anthropic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Plain,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

/// How to read one response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Plan {
    dialect: Dialect,
    stream: bool,
    encoding: Encoding,
    /// The answer is a transcription, whose `duration` is audio heard.
    transcript: bool,
}

impl Plan {
    /// Read the answer as a transcription, or not.
    pub(crate) fn transcript(mut self, yes: bool) -> Self {
        self.transcript = yes;
        self
    }
}

/// Decide whether a response can carry usage, from its headers alone.
pub(crate) fn plan(
    surface: SurfaceKind,
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
) -> Option<Plan> {
    let dialect = match surface {
        SurfaceKind::OpenAi => Dialect::OpenAi,
        SurfaceKind::Anthropic => Dialect::Anthropic,
        SurfaceKind::Raw | SurfaceKind::Mcp => return None,
    };
    if method != Method::POST || !status.is_success() {
        return None;
    }
    let content_type = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let media = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let stream = match media.as_str() {
        "text/event-stream" => true,
        "application/json" => false,
        _ => return None,
    };
    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    let encoding = match (encodings.next(), encodings.next()) {
        (None, _) => Encoding::Plain,
        (Some(value), None) => match value.to_str().ok()?.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => Encoding::Plain,
            "gzip" | "x-gzip" => Encoding::Gzip,
            "deflate" => Encoding::Deflate,
            "br" => Encoding::Brotli,
            "zstd" => Encoding::Zstd,
            _ => return None,
        },
        (Some(_), Some(_)) => return None,
    };
    Some(Plan {
        dialect,
        stream,
        encoding,
        transcript: false,
    })
}

// ---------------------------------------------------------------------------
// Decompression of the copy
// ---------------------------------------------------------------------------

/// Where a decoder writes. Refuses to grow past [`INFLATE_LIMIT`] between
/// two reads, so a hostile answer cannot be expanded without bound.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Sink {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut buffer = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if buffer.len() + data.len() > INFLATE_LIMIT {
            return Err(std::io::Error::other("the answer expands too far"));
        }
        buffer.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum Decoder {
    Plain,
    Coded(Box<dyn Write + Send>, Sink),
}

impl Decoder {
    fn new(encoding: Encoding) -> Option<Self> {
        let sink = Sink::default();
        let writer: Box<dyn Write + Send> = match encoding {
            Encoding::Plain => return Some(Decoder::Plain),
            Encoding::Gzip => Box::new(flate2::write::GzDecoder::new(sink.clone())),
            Encoding::Deflate => Box::new(flate2::write::ZlibDecoder::new(sink.clone())),
            Encoding::Brotli => Box::new(brotli_decompressor::DecompressorWriter::new(
                sink.clone(),
                4096,
            )),
            Encoding::Zstd => Box::new(zstd::stream::write::Decoder::new(sink.clone()).ok()?),
        };
        Some(Decoder::Coded(writer, sink))
    }

    /// The plain bytes `chunk` adds, or `None` once the data cannot be read.
    fn feed<'a>(&mut self, chunk: &'a [u8]) -> Option<std::borrow::Cow<'a, [u8]>> {
        match self {
            Decoder::Plain => Some(chunk.into()),
            Decoder::Coded(writer, sink) => {
                writer.write_all(chunk).ok()?;
                writer.flush().ok()?;
                Some(sink.take().into())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The shapes usage arrives in
// ---------------------------------------------------------------------------

/// Accept a value of the expected shape, and treat anything else as absent
/// instead of as an error: one odd field must not hide the rest.
pub(crate) fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either<T> {
        Expected(T),
        Other(IgnoredAny),
    }
    Ok(match Either::<T>::deserialize(deserializer)? {
        Either::Expected(value) => Some(value),
        Either::Other(_) => None,
    })
}

#[derive(Deserialize, Default)]
struct Envelope {
    #[serde(default, deserialize_with = "lenient")]
    model: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    usage: Option<RawUsage>,
    /// OpenAI Responses events carry the response object.
    #[serde(default, deserialize_with = "lenient")]
    response: Option<Inner>,
    /// Anthropic `message_start` carries the message object.
    #[serde(default, deserialize_with = "lenient")]
    message: Option<Inner>,
    #[serde(default, deserialize_with = "lenient")]
    choices: Option<Vec<Choice>>,
    /// A detailed transcription gives the length of the audio, in seconds.
    #[serde(default, deserialize_with = "lenient")]
    duration: Option<f64>,
}

#[derive(Deserialize, Default)]
struct Inner {
    #[serde(default, deserialize_with = "lenient")]
    model: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    usage: Option<RawUsage>,
}

#[derive(Deserialize, Default)]
struct Choice {
    #[serde(default, deserialize_with = "lenient")]
    usage: Option<RawUsage>,
}

#[derive(Deserialize, Default)]
struct RawUsage {
    // Chat Completions.
    #[serde(default, deserialize_with = "lenient")]
    prompt_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    completion_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    prompt_tokens_details: Option<Details>,
    #[serde(default, deserialize_with = "lenient")]
    completion_tokens_details: Option<Details>,
    // DeepSeek and Moonshot name cached input at the top level.
    #[serde(default, deserialize_with = "lenient")]
    prompt_cache_hit_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    cached_tokens: Option<u64>,
    // Responses and Anthropic Messages.
    #[serde(default, deserialize_with = "lenient")]
    input_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    output_tokens: Option<u64>,
    // The Realtime API spells the two below without the plural.
    #[serde(default, alias = "input_token_details", deserialize_with = "lenient")]
    input_tokens_details: Option<Details>,
    #[serde(default, alias = "output_token_details", deserialize_with = "lenient")]
    output_tokens_details: Option<Details>,
    #[serde(default, deserialize_with = "lenient")]
    cache_read_input_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    cache_creation_input_tokens: Option<u64>,
    /// A transcription billed by length gives the seconds of audio.
    #[serde(default, deserialize_with = "lenient")]
    seconds: Option<f64>,
    /// Some providers (OpenRouter) report what the request cost.
    #[serde(default, deserialize_with = "lenient")]
    cost: Option<Decimal>,
}

/// Seconds as whole milliseconds, when the figure can be a length of audio.
fn millis(seconds: f64) -> Option<u64> {
    (seconds.is_finite() && (0.0..1e9).contains(&seconds))
        .then(|| (seconds * 1000.0).round() as u64)
}

#[derive(Deserialize, Default)]
struct Details {
    #[serde(default, deserialize_with = "lenient")]
    cached_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    cache_write_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient")]
    reasoning_tokens: Option<u64>,
}

/// Bring one usage object to the gateway's meaning of the counts.
fn normalise(dialect: Dialect, raw: &RawUsage) -> Usage {
    let mut usage = Usage {
        cost: raw.cost.filter(|cost| !cost.is_negative()),
        audio_ms: raw.seconds.and_then(millis),
        ..Usage::default()
    };
    match dialect {
        Dialect::Anthropic => {
            usage.input_tokens = raw.input_tokens;
            usage.output_tokens = raw.output_tokens;
            usage.cache_read_tokens = raw.cache_read_input_tokens;
            usage.cache_write_tokens = raw.cache_creation_input_tokens;
        }
        Dialect::OpenAi => {
            // Chat Completions when it names prompt tokens, Responses when it
            // names input tokens. In both, cached input is part of the total.
            let (total, details, output, output_details) = if raw.prompt_tokens.is_some() {
                (
                    raw.prompt_tokens,
                    raw.prompt_tokens_details.as_ref(),
                    raw.completion_tokens,
                    raw.completion_tokens_details.as_ref(),
                )
            } else {
                (
                    raw.input_tokens,
                    raw.input_tokens_details.as_ref(),
                    raw.output_tokens.or(raw.completion_tokens),
                    raw.output_tokens_details.as_ref(),
                )
            };
            let cache_read = details
                .and_then(|d| d.cached_tokens)
                .or(raw.prompt_cache_hit_tokens)
                .or(raw.cached_tokens);
            let cache_write = details.and_then(|d| d.cache_write_tokens);
            usage.input_tokens = total.map(|total| {
                total
                    .saturating_sub(cache_read.unwrap_or(0))
                    .saturating_sub(cache_write.unwrap_or(0))
            });
            usage.cache_read_tokens = cache_read;
            usage.cache_write_tokens = cache_write;
            usage.output_tokens = output;
            usage.reasoning_tokens = output_details.and_then(|d| d.reasoning_tokens);
        }
    }
    usage
}

/// Later figures replace earlier ones, field by field: a stream's closing
/// usage is a running total, and may leave out what an earlier event gave.
fn merge(into: &mut Usage, from: Usage) {
    into.model = into.model.take().or(from.model);
    into.input_tokens = from.input_tokens.or(into.input_tokens);
    into.output_tokens = from.output_tokens.or(into.output_tokens);
    into.cache_read_tokens = from.cache_read_tokens.or(into.cache_read_tokens);
    into.cache_write_tokens = from.cache_write_tokens.or(into.cache_write_tokens);
    into.reasoning_tokens = from.reasoning_tokens.or(into.reasoning_tokens);
    into.audio_ms = from.audio_ms.or(into.audio_ms);
    into.cost = from.cost.or(into.cost);
}

/// What a request asked for and what its answer reported, as one record.
/// Where both speak, the answer is believed.
pub(crate) fn combine(asked: Option<Usage>, answered: Option<Usage>) -> Option<Usage> {
    let (Some(asked), Some(mut usage)) = (&asked, answered.clone()) else {
        return answered.or(asked);
    };
    usage.model = usage.model.or_else(|| asked.model.clone());
    usage.characters = usage.characters.or(asked.characters);
    usage.audio_ms = usage.audio_ms.or(asked.audio_ms);
    usage.images = usage.images.or(asked.images);
    Some(usage)
}

fn absorb(plan: Plan, usage: &mut Usage, text: &[u8]) {
    let dialect = plan.dialect;
    let Ok(envelope) = serde_json::from_slice::<Envelope>(text) else {
        return;
    };
    if plan.transcript && usage.audio_ms.is_none() {
        usage.audio_ms = envelope.duration.and_then(millis);
    }
    let inner = envelope.response.or(envelope.message).unwrap_or_default();
    let model = envelope.model.or(inner.model).filter(|m| !m.is_empty());
    if usage.model.is_none() {
        usage.model = model.map(|model| truncate(model, 200));
    }
    let raw = envelope.usage.or(inner.usage).or_else(|| {
        envelope
            .choices
            .and_then(|choices| choices.into_iter().find_map(|choice| choice.usage))
    });
    if let Some(raw) = raw {
        merge(usage, normalise(dialect, &raw));
    }
}

// ---------------------------------------------------------------------------
// The events of a WebSocket session
// ---------------------------------------------------------------------------

/// One event a provider sent on a WebSocket session, in the shapes of the
/// OpenAI Realtime API and of the Responses API's WebSocket mode.
#[derive(Deserialize, Default)]
struct Event {
    #[serde(default, rename = "type", deserialize_with = "lenient")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    response: Option<Inner>,
    /// A finished transcription of what the session heard carries its own.
    #[serde(default, deserialize_with = "lenient")]
    usage: Option<RawUsage>,
    #[serde(default, deserialize_with = "lenient")]
    session: Option<Session>,
}

#[derive(Deserialize, Default)]
struct Session {
    #[serde(default, deserialize_with = "lenient")]
    model: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    audio: Option<SessionAudio>,
    /// Where the transcribing model was named before the API settled.
    #[serde(default, deserialize_with = "lenient")]
    input_audio_transcription: Option<Named>,
}

#[derive(Deserialize, Default)]
struct SessionAudio {
    #[serde(default, deserialize_with = "lenient")]
    input: Option<SessionInput>,
}

#[derive(Deserialize, Default)]
struct SessionInput {
    #[serde(default, deserialize_with = "lenient")]
    transcription: Option<Named>,
}

#[derive(Deserialize, Default)]
struct Named {
    #[serde(default, deserialize_with = "lenient")]
    model: Option<String>,
}

/// What one event of a session says that matters to the ledger.
#[derive(Debug, PartialEq)]
pub(crate) enum Said {
    /// The session's settings: its model, and the model that transcribes
    /// what it hears, where each is named.
    Session {
        model: Option<String>,
        transcriber: Option<String>,
    },
    /// A response ended, having used this much. `model` is the response's
    /// own, where it names one.
    Response { model: Option<String>, usage: Usage },
    /// Something the session heard was transcribed, by the transcribing
    /// model and at its price.
    Heard(Usage),
}

/// True when an event may be one [`said`] reads, without parsing it. Most of
/// a session is audio, in events this turns away.
pub(crate) fn may_say(text: &[u8]) -> bool {
    let holds = |word: &[u8]| text.windows(word.len()).any(|at| at == word);
    has_usage_object(text) || holds(b"session.created") || holds(b"session.updated")
}

/// Read one event of a session. Usage is taken only from the events that
/// close something, each of which comes once: a running total would
/// otherwise be counted twice.
pub(crate) fn said(text: &[u8]) -> Option<Said> {
    let event = serde_json::from_slice::<Event>(text).ok()?;
    let name = |model: Option<String>| {
        model
            .filter(|model| !model.is_empty())
            .map(|model| truncate(model, 200))
    };
    match event.kind?.as_str() {
        "session.created"
        | "session.updated"
        | "transcription_session.created"
        | "transcription_session.updated" => {
            let session = event.session?;
            let transcriber = session
                .audio
                .and_then(|audio| audio.input)
                .and_then(|input| input.transcription)
                .or(session.input_audio_transcription)
                .and_then(|named| named.model);
            Some(Said::Session {
                model: name(session.model),
                transcriber: name(transcriber),
            })
        }
        "response.done" | "response.completed" | "response.incomplete" | "response.failed" => {
            let response = event.response?;
            Some(Said::Response {
                model: name(response.model),
                usage: normalise(Dialect::OpenAi, &response.usage?),
            })
        }
        "conversation.item.input_audio_transcription.completed" => {
            Some(Said::Heard(normalise(Dialect::OpenAi, &event.usage?)))
        }
        _ => None,
    }
}

/// Add what one part of a session used to what the parts before it used.
pub(crate) fn add(into: &mut Usage, from: &Usage) {
    let sum = |into: &mut Option<u64>, from: Option<u64>| {
        if let Some(from) = from {
            *into = Some(into.unwrap_or(0).saturating_add(from));
        }
    };
    sum(&mut into.input_tokens, from.input_tokens);
    sum(&mut into.output_tokens, from.output_tokens);
    sum(&mut into.cache_read_tokens, from.cache_read_tokens);
    sum(&mut into.cache_write_tokens, from.cache_write_tokens);
    sum(&mut into.reasoning_tokens, from.reasoning_tokens);
    sum(&mut into.audio_ms, from.audio_ms);
    if let Some(cost) = from.cost {
        into.cost = Some(
            into.cost
                .map_or(cost, |so_far| so_far.checked_add(cost).unwrap_or(so_far)),
        );
    }
}

fn truncate(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// True when `payload` holds a `"usage"` member whose value is an object.
/// Streams repeat `"usage":null` on every chunk; those are not worth parsing.
fn has_usage_object(payload: &[u8]) -> bool {
    const KEY: &[u8] = b"\"usage\"";
    let mut rest = payload;
    while let Some(at) = rest.windows(KEY.len()).position(|w| w == KEY) {
        rest = &rest[at + KEY.len()..];
        let mut after = rest.iter().skip_while(|b| b.is_ascii_whitespace());
        if after.next() == Some(&b':') && after.find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// The observer
// ---------------------------------------------------------------------------

/// Reads one response, frame by frame.
pub(crate) struct Observer {
    plan: Plan,
    decoder: Option<Decoder>,
    usage: Usage,
    /// Stream: the unfinished line. JSON: the whole body so far.
    pending: Vec<u8>,
    /// Stream: the current line is too long and is being skipped.
    skipping: bool,
    /// JSON: the body outgrew what is kept.
    overflowed: bool,
}

impl Observer {
    pub(crate) fn new(plan: Plan) -> Self {
        Self {
            plan,
            decoder: Decoder::new(plan.encoding),
            usage: Usage::default(),
            pending: Vec::new(),
            skipping: false,
            overflowed: false,
        }
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        let Some(decoder) = self.decoder.as_mut() else {
            return;
        };
        let Some(plain) = decoder.feed(chunk) else {
            // Undecodable from here on; what was read so far cannot be
            // trusted to be the whole story.
            self.decoder = None;
            return;
        };
        if self.plan.stream {
            self.feed_stream(&plain);
        } else if !self.overflowed {
            if self.pending.len() + plain.len() > JSON_LIMIT {
                self.overflowed = true;
                self.pending = Vec::new();
            } else {
                self.pending.extend_from_slice(&plain);
            }
        }
    }

    fn feed_stream(&mut self, mut data: &[u8]) {
        while let Some(newline) = data.iter().position(|b| *b == b'\n') {
            let (head, rest) = data.split_at(newline);
            data = &rest[1..];
            if self.skipping {
                self.skipping = false;
                self.pending.clear();
                continue;
            }
            if self.pending.is_empty() {
                self.line(head);
            } else {
                self.pending.extend_from_slice(head);
                let line = std::mem::take(&mut self.pending);
                self.line(&line);
            }
        }
        if self.skipping {
            return;
        }
        if self.pending.len() + data.len() > LINE_LIMIT {
            self.skipping = true;
            self.pending = Vec::new();
        } else {
            self.pending.extend_from_slice(data);
        }
    }

    fn line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(payload) = line.strip_prefix(b"data:") else {
            return;
        };
        // The first event names the model; after that only events that carry
        // a usage object are worth parsing.
        if self.usage.model.is_none() || has_usage_object(payload) {
            absorb(self.plan, &mut self.usage, payload);
        }
    }

    /// What the response said, or `None` when it said nothing readable.
    pub(crate) fn finish(mut self) -> Option<Usage> {
        self.decoder.as_ref()?;
        if self.plan.stream {
            // A last line without its newline.
            if !self.skipping && !self.pending.is_empty() {
                let line = std::mem::take(&mut self.pending);
                self.line(&line);
            }
        } else if self.overflowed {
            return None;
        } else {
            let body = std::mem::take(&mut self.pending);
            absorb(self.plan, &mut self.usage, &body);
        }
        let usage = self.usage;
        (usage.model.is_some() || usage.has_counts() || usage.cost.is_some()).then_some(usage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                http::HeaderName::try_from(*k).unwrap(),
                HeaderValue::try_from(*v).unwrap(),
            );
        }
        h
    }

    fn stream(dialect: Dialect) -> Plan {
        Plan {
            dialect,
            stream: true,
            encoding: Encoding::Plain,
            transcript: false,
        }
    }

    fn stream_plan() -> Plan {
        stream(Dialect::OpenAi)
    }

    fn json(dialect: Dialect) -> Plan {
        Plan {
            dialect,
            stream: false,
            encoding: Encoding::Plain,
            transcript: false,
        }
    }

    /// Feed `body` in pieces of `step` bytes, so lines are split everywhere.
    fn read(plan: Plan, body: &[u8], step: usize) -> Option<Usage> {
        let mut observer = Observer::new(plan);
        for chunk in body.chunks(step.max(1)) {
            observer.feed(chunk);
        }
        observer.finish()
    }

    /// Input, output, cache read, cache write, reasoning.
    type Counts = (
        Option<u64>,
        Option<u64>,
        Option<u64>,
        Option<u64>,
        Option<u64>,
    );

    fn counts(u: &Usage) -> Counts {
        (
            u.input_tokens,
            u.output_tokens,
            u.cache_read_tokens,
            u.cache_write_tokens,
            u.reasoning_tokens,
        )
    }

    const OPENAI_STREAM: &str = concat!(
        "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-x\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}],\"usage\":null}\n\n",
        "data: {\"id\":\"c1\",\"model\":\"gpt-x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"the \\\"usage\\\": {tokens} trap\"}}],\"usage\":null}\n\n",
        "data: {\"id\":\"c1\",\"model\":\"gpt-x\",\"choices\":[],\"usage\":{\"prompt_tokens\":1200,\"completion_tokens\":340,\"total_tokens\":1540,\"prompt_tokens_details\":{\"cached_tokens\":1000},\"completion_tokens_details\":{\"reasoning_tokens\":300}}}\n\n",
        "data: [DONE]\n\n",
    );

    #[test]
    fn decides_from_the_headers_what_can_be_read() {
        let sse = headers(&[("content-type", "text/event-stream; charset=utf-8")]);
        let post = Method::POST;
        let ok = StatusCode::OK;
        assert_eq!(
            plan(SurfaceKind::OpenAi, &post, ok, &sse),
            Some(stream(Dialect::OpenAi))
        );
        assert_eq!(
            plan(
                SurfaceKind::Anthropic,
                &post,
                ok,
                &headers(&[("content-type", "application/json")])
            ),
            Some(json(Dialect::Anthropic))
        );
        let gz = headers(&[
            ("content-type", "application/json"),
            ("content-encoding", "GZIP"),
        ]);
        assert_eq!(
            plan(SurfaceKind::OpenAi, &post, ok, &gz).map(|p| p.encoding),
            Some(Encoding::Gzip)
        );
        // Nothing to read: other surfaces, methods, statuses and bodies.
        assert_eq!(plan(SurfaceKind::Raw, &post, ok, &sse), None);
        assert_eq!(plan(SurfaceKind::OpenAi, &Method::GET, ok, &sse), None);
        assert_eq!(
            plan(
                SurfaceKind::OpenAi,
                &post,
                StatusCode::TOO_MANY_REQUESTS,
                &sse
            ),
            None
        );
        assert_eq!(
            plan(
                SurfaceKind::OpenAi,
                &post,
                ok,
                &headers(&[("content-type", "audio/mpeg")])
            ),
            None
        );
        assert_eq!(plan(SurfaceKind::OpenAi, &post, ok, &headers(&[])), None);
        let odd = headers(&[
            ("content-type", "application/json"),
            ("content-encoding", "compress"),
        ]);
        assert_eq!(plan(SurfaceKind::OpenAi, &post, ok, &odd), None);
        let two = headers(&[
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
            ("content-encoding", "br"),
        ]);
        assert_eq!(plan(SurfaceKind::OpenAi, &post, ok, &two), None);
    }

    #[test]
    fn reads_an_openai_stream_however_it_is_cut_up() {
        for step in [1, 2, 7, 64, 100_000] {
            let usage = read(stream(Dialect::OpenAi), OPENAI_STREAM.as_bytes(), step).unwrap();
            assert_eq!(usage.model.as_deref(), Some("gpt-x"), "step {step}");
            // 1200 prompt tokens, 1000 of them from the cache.
            assert_eq!(
                counts(&usage),
                (Some(200), Some(340), Some(1000), None, Some(300)),
                "step {step}"
            );
        }
        // Windows line endings, and no blank line or newline at the very end.
        let crlf = OPENAI_STREAM.replace('\n', "\r\n");
        let crlf = crlf.trim_end_matches("data: [DONE]\r\n\r\n").trim_end();
        let usage = read(stream(Dialect::OpenAi), crlf.as_bytes(), 5).unwrap();
        assert_eq!(usage.output_tokens, Some(340));
    }

    #[test]
    fn a_stream_without_usage_still_names_the_model() {
        let body = "data: {\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n";
        let usage = read(stream(Dialect::OpenAi), body.as_bytes(), 9).unwrap();
        assert_eq!(usage.model.as_deref(), Some("m"));
        assert!(!usage.has_counts());
        // Nothing readable at all.
        assert_eq!(
            read(stream(Dialect::OpenAi), b": keep-alive\n\n\n", 3),
            None
        );
        assert_eq!(read(stream(Dialect::OpenAi), b"", 3), None);
        assert_eq!(read(json(Dialect::OpenAi), b"not json", 3), None);
    }

    #[test]
    fn reads_the_ways_other_providers_attach_usage() {
        // DeepSeek: on the last content chunk, with blank lines and
        // keep-alive comments in between, and its own name for cached input.
        let deepseek = concat!(
            ": keep-alive\n\n",
            "data: {\"model\":\"deepseek-chat\",\"choices\":[{\"delta\":{\"content\":\"a\"}}],\"usage\":null}\n\n\n\n",
            ": keep-alive\n\n",
            "data: {\"model\":\"deepseek-chat\",\"choices\":[{\"delta\":{\"content\":\"\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":7,\"total_tokens\":57,\"prompt_cache_hit_tokens\":32,\"prompt_cache_miss_tokens\":18}}\n\n",
            "data: [DONE]\n\n",
        );
        let usage = read(stream(Dialect::OpenAi), deepseek.as_bytes(), 11).unwrap();
        assert_eq!(counts(&usage), (Some(18), Some(7), Some(32), None, None));

        // Moonshot: inside the last choice.
        let moonshot = concat!(
            "data: {\"model\":\"kimi\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\n",
            "data: {\"model\":\"kimi\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\",\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4,\"total_tokens\":13,\"cached_tokens\":5}}]}\n\n",
        );
        let usage = read(stream(Dialect::OpenAi), moonshot.as_bytes(), 13).unwrap();
        assert_eq!(counts(&usage), (Some(4), Some(4), Some(5), None, None));

        // OpenRouter: the cost of the request, and tokens written to a cache.
        let openrouter = br#"{"model":"vendor/model","usage":{"prompt_tokens":100,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":10,"cache_write_tokens":30},"cost":0.00042}}"#;
        let usage = read(json(Dialect::OpenAi), openrouter, 16).unwrap();
        assert_eq!(
            counts(&usage),
            (Some(60), Some(20), Some(10), Some(30), None)
        );
        assert_eq!(usage.cost.unwrap().to_string(), "0.00042");
    }

    #[test]
    fn reads_the_responses_format() {
        let events = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\",\"model\":\"gpt-y\",\"usage\":null}}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"model\":\"gpt-y\",\"usage\":{\"input_tokens\":500,\"input_tokens_details\":{\"cached_tokens\":400},\"output_tokens\":60,\"output_tokens_details\":{\"reasoning_tokens\":20},\"total_tokens\":560}}}\n\n",
        );
        let usage = read(stream(Dialect::OpenAi), events.as_bytes(), 17).unwrap();
        assert_eq!(usage.model.as_deref(), Some("gpt-y"));
        assert_eq!(
            counts(&usage),
            (Some(100), Some(60), Some(400), None, Some(20))
        );

        let whole = br#"{"id":"r1","object":"response","model":"gpt-y","output":[],"usage":{"input_tokens":12,"output_tokens":3,"total_tokens":15}}"#;
        let usage = read(json(Dialect::OpenAi), whole, 1000).unwrap();
        assert_eq!(counts(&usage), (Some(12), Some(3), None, None, None));
    }

    #[test]
    fn reads_the_anthropic_format() {
        let events = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"model\":\"claude-z\",\"usage\":{\"input_tokens\":25,\"cache_creation_input_tokens\":300,\"cache_read_input_tokens\":2000,\"output_tokens\":1}}}\n\n",
            "event: ping\ndata: {\"type\":\"ping\"}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":88}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        );
        for step in [1, 10, 4096] {
            let usage = read(stream(Dialect::Anthropic), events.as_bytes(), step).unwrap();
            assert_eq!(usage.model.as_deref(), Some("claude-z"));
            // Input excludes the cache here; the closing total replaces the
            // opening output count and keeps everything else.
            assert_eq!(
                counts(&usage),
                (Some(25), Some(88), Some(2000), Some(300), None),
                "step {step}"
            );
        }

        let whole = br#"{"id":"m1","type":"message","model":"claude-z","content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":0}}"#;
        let usage = read(json(Dialect::Anthropic), whole, 31).unwrap();
        assert_eq!(counts(&usage), (Some(10), Some(5), Some(0), None, None));

        // A stream cut off before its closing event keeps the opening counts.
        let cut = &events[..events.find("event: message_delta").unwrap()];
        let usage = read(stream(Dialect::Anthropic), cut.as_bytes(), 50).unwrap();
        assert_eq!(
            counts(&usage),
            (Some(25), Some(1), Some(2000), Some(300), None)
        );
    }

    #[test]
    fn odd_values_hide_only_themselves() {
        // A model that is not a string, a count that is a string, usage that
        // is a string, and choices that are not a list.
        let body = br#"{"model":17,"choices":"none","usage":{"prompt_tokens":"many","completion_tokens":4,"prompt_tokens_details":[1,2],"cost":"free"}}"#;
        let usage = read(json(Dialect::OpenAi), body, 8).unwrap();
        assert_eq!(usage.model, None);
        assert_eq!(counts(&usage), (None, Some(4), None, None, None));
        assert_eq!(usage.cost, None);

        let body = br#"{"model":"m","usage":"unavailable"}"#;
        let usage = read(json(Dialect::OpenAi), body, 8).unwrap();
        assert_eq!(usage.model.as_deref(), Some("m"));
        assert!(!usage.has_counts());

        // An over-long model name is cut, on a character boundary.
        let long = format!("{{\"model\":\"{}é\"}}", "x".repeat(199));
        let usage = read(json(Dialect::OpenAi), long.as_bytes(), 64).unwrap();
        assert_eq!(usage.model.unwrap().len(), 199);
    }

    #[test]
    fn reads_how_much_audio_a_transcription_heard() {
        let heard = |body: &str| {
            read(json(Dialect::OpenAi).transcript(true), body.as_bytes(), 9)
                .and_then(|usage| usage.audio_ms)
        };
        // Billed by length, and the more detailed format's own figure.
        assert_eq!(
            heard(r#"{"text":"hi","usage":{"type":"duration","seconds":90}}"#),
            Some(90_000)
        );
        assert_eq!(
            heard(r#"{"task":"transcribe","duration":12.3456,"text":"hi","segments":[]}"#),
            Some(12_346)
        );
        // The usage object is believed over the other figure.
        assert_eq!(
            heard(r#"{"duration":7,"text":"hi","usage":{"seconds":8.5}}"#),
            Some(8_500)
        );
        for silent in [
            r#"{"text":"hi"}"#,
            r#"{"text":"hi","duration":"long"}"#,
            r#"{"text":"hi","duration":-1}"#,
            r#"{"text":"hi","duration":1e300}"#,
        ] {
            assert_eq!(heard(silent), None, "{silent}");
        }
        // Billed by tokens, it reads as any other answer.
        let tokens = read(
            json(Dialect::OpenAi).transcript(true),
            br#"{"text":"hi","usage":{"type":"tokens","input_tokens":30,"input_token_details":{"text_tokens":4,"audio_tokens":26},"output_tokens":12,"total_tokens":42}}"#,
            9,
        )
        .unwrap();
        assert_eq!(
            (tokens.input_tokens, tokens.output_tokens),
            (Some(30), Some(12))
        );
        assert_eq!(tokens.audio_ms, None);
        // In any other answer, `duration` is not audio.
        let chat = read(
            json(Dialect::OpenAi),
            br#"{"model":"m","duration":3.5,"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            9,
        )
        .unwrap();
        assert_eq!(chat.audio_ms, None);

        // A stream reports it on the closing event.
        let stream = "data: {\"type\":\"transcript.text.delta\",\"delta\":\"hi\"}\n\ndata: {\"type\":\"transcript.text.done\",\"text\":\"hi\",\"usage\":{\"type\":\"duration\",\"seconds\":4}}\n\n";
        let streamed = read(stream_plan().transcript(true), stream.as_bytes(), 5).unwrap();
        assert_eq!(streamed.audio_ms, Some(4_000));
    }

    #[test]
    fn joins_what_was_asked_to_what_was_answered() {
        let asked = Usage {
            model: Some("asked".into()),
            characters: Some(12),
            images: Some(2),
            ..Usage::default()
        };
        let answered = Usage {
            model: Some("answered".into()),
            input_tokens: Some(5),
            audio_ms: Some(900),
            ..Usage::default()
        };
        let both = combine(Some(asked.clone()), Some(answered.clone())).unwrap();
        assert_eq!(both.model.as_deref(), Some("answered"));
        assert_eq!(
            (
                both.characters,
                both.images,
                both.audio_ms,
                both.input_tokens
            ),
            (Some(12), Some(2), Some(900), Some(5))
        );
        let nameless = Usage {
            model: None,
            ..answered.clone()
        };
        assert_eq!(
            combine(Some(asked.clone()), Some(nameless))
                .unwrap()
                .model
                .as_deref(),
            Some("asked")
        );
        assert_eq!(combine(Some(asked.clone()), None), Some(asked));
        assert_eq!(combine(None, Some(answered.clone())), Some(answered));
        assert_eq!(combine(None, None), None);
    }

    #[test]
    fn spots_a_usage_object_without_parsing() {
        assert!(has_usage_object(br#"{"usage":{"a":1}}"#));
        assert!(has_usage_object(b"{\"usage\" :\n {\"a\":1}}"));
        assert!(has_usage_object(
            br#"{"x":"\"usage\":null","usage":{"a":1}}"#
        ));
        assert!(!has_usage_object(br#"{"usage":null}"#));
        assert!(!has_usage_object(br#"{"usage":"x","other":{}}"#));
        assert!(!has_usage_object(br#"{"usages":{}}"#));
        assert!(!has_usage_object(b"\"usage\""));
        assert!(!has_usage_object(b""));
    }

    fn compress(encoding: Encoding, data: &[u8]) -> Vec<u8> {
        match encoding {
            Encoding::Plain => data.to_vec(),
            Encoding::Gzip => {
                let mut e =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            Encoding::Deflate => {
                let mut e =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            Encoding::Brotli => {
                let mut out = Vec::new();
                {
                    let mut e = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
                    e.write_all(data).unwrap();
                }
                out
            }
            Encoding::Zstd => zstd::stream::encode_all(data, 3).unwrap(),
        }
    }

    #[test]
    fn reads_compressed_answers() {
        let whole =
            br#"{"model":"m","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}"#;
        for encoding in [
            Encoding::Gzip,
            Encoding::Deflate,
            Encoding::Brotli,
            Encoding::Zstd,
        ] {
            for step in [1, 13, 100_000] {
                let plan = Plan {
                    encoding,
                    ..json(Dialect::OpenAi)
                };
                let usage = read(plan, &compress(encoding, whole), step).unwrap();
                assert_eq!(usage.input_tokens, Some(3), "{encoding:?} step {step}");

                let plan = Plan {
                    encoding,
                    ..stream(Dialect::OpenAi)
                };
                let usage =
                    read(plan, &compress(encoding, OPENAI_STREAM.as_bytes()), step).unwrap();
                assert_eq!(usage.output_tokens, Some(340), "{encoding:?} step {step}");
            }
        }
        // Bytes that are not what the header says: nothing is claimed.
        let plan = Plan {
            encoding: Encoding::Gzip,
            ..json(Dialect::OpenAi)
        };
        assert_eq!(read(plan, whole, 10), None);
    }

    #[test]
    fn large_and_hostile_answers_are_bounded() {
        // A JSON answer too large to keep is recorded without usage.
        let mut big = Vec::from(&br#"{"model":"m","data":""#[..]);
        big.resize(JSON_LIMIT + 10, b'a');
        big.extend_from_slice(br#"","usage":{"prompt_tokens":1}}"#);
        assert_eq!(read(json(Dialect::OpenAi), &big, 65_536), None);

        // An over-long stream line is skipped; the lines after it are read.
        let mut body = Vec::from(&b"data: {\"model\":\"m\"}\n\ndata: "[..]);
        body.resize(body.len() + LINE_LIMIT + 5, b'x');
        body.extend_from_slice(
            b"\n\ndata: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":1}}\n\n",
        );
        let usage = read(stream(Dialect::OpenAi), &body, 30_000).unwrap();
        assert_eq!(usage.input_tokens, Some(7));

        // A small compressed frame that expands enormously is given up on.
        let bomb = compress(Encoding::Gzip, &vec![b' '; INFLATE_LIMIT * 3]);
        assert!(bomb.len() < 100_000);
        let plan = Plan {
            encoding: Encoding::Gzip,
            ..json(Dialect::OpenAi)
        };
        assert_eq!(read(plan, &bomb, bomb.len()), None);
    }
}
