//! Reading usage out of a WebSocket session, without touching the session.
//!
//! An upgraded connection is relayed byte for byte. This module is shown the
//! bytes the provider sends, after they were read and on their way to the
//! client, and follows them as WebSocket frames: it puts the text messages
//! together, and reads the few that say what the session used. Audio is
//! most of a session; it is looked at only as far as it takes to see that
//! it is not one of those.
//!
//! The shapes are those of the OpenAI Realtime API (`response.done`, and
//! the transcription of what a session heard) and of the Responses API's
//! WebSocket mode (`response.completed`). A session is long and may use
//! more than one model, so what it used is summed per model, and the
//! session is recorded once for each when it ends.
//!
//! Nothing here can change what the client receives. A session this module
//! cannot follow (frames it does not understand, an extension it does not
//! know, events in another shape) is recorded without usage.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use flate2::{Decompress, FlushDecompress, Status};
use homebase_api::Usage;
use http::header::SEC_WEBSOCKET_EXTENSIONS;
use http::{HeaderMap, HeaderValue};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::route::SurfaceKind;
use crate::usage::{self, Said};

/// The longest message that is kept to be read. A longer one is let by.
const MESSAGE_LIMIT: usize = 8 * 1024 * 1024;
/// The most one compressed message may expand to before the session is
/// given up on.
const INFLATE_LIMIT: u64 = 256 * 1024 * 1024;
/// How many models one session is recorded for.
const MODELS_LIMIT: usize = 8;
/// What ends every message compressed with `permessage-deflate`, and is
/// left off on the wire.
const DEFLATE_TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// How the provider packs its messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Packing {
    Plain,
    /// `permessage-deflate`; `fresh` when each message starts over, and
    /// otherwise a message may refer back to the ones before it.
    Deflate {
        fresh: bool,
    },
}

/// Decide from the handshake whether a session can be read: a WebSocket on
/// the OpenAI format, with no extension but the one for compression.
/// `query` is the request's, which may name the model.
pub(crate) fn plan(
    surface: SurfaceKind,
    protocol: &HeaderValue,
    query: Option<&str>,
    answer: &HeaderMap,
) -> Option<Reader> {
    if surface != SurfaceKind::OpenAi || !protocol.as_bytes().eq_ignore_ascii_case(b"websocket") {
        return None;
    }
    let mut packing = Packing::Plain;
    for header in answer.get_all(SEC_WEBSOCKET_EXTENSIONS) {
        for extension in header.to_str().ok()?.split(',') {
            let mut words = extension.split(';').map(str::trim);
            match words.next() {
                Some("") => continue,
                Some(name)
                    if name.eq_ignore_ascii_case("permessage-deflate")
                        && packing == Packing::Plain =>
                {
                    let fresh = words.any(|word| {
                        word.split('=').next().is_some_and(|key| {
                            key.trim()
                                .eq_ignore_ascii_case("server_no_context_takeover")
                        })
                    });
                    packing = Packing::Deflate { fresh };
                }
                _ => return None,
            }
        }
    }
    Some(Reader::new(packing, asked_model(query)))
}

/// The model a request names in its query, as `?model=` does on the
/// Realtime API. Only a plain name is taken.
fn asked_model(query: Option<&str>) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let name = pair.strip_prefix("model=")?;
        let plain = |c: char| c.is_ascii_alphanumeric() || "._:@/-".contains(c);
        (!name.is_empty() && name.len() <= 200 && name.chars().all(plain)).then(|| name.to_owned())
    })
}

// ---------------------------------------------------------------------------
// What a session used
// ---------------------------------------------------------------------------

/// The sums of one session.
#[derive(Default)]
struct Tally {
    /// Text messages that arrived whole.
    events: u64,
    /// The session told of itself in a shape this module knows.
    known: bool,
    /// The session's model, as the session and as the request named it.
    model: Option<String>,
    asked: Option<String>,
    /// The model that transcribes what the session hears.
    transcriber: Option<String>,
    /// Responses that named no model of their own.
    responses: Option<Usage>,
    /// Responses that did, by model.
    named: Vec<(String, Usage)>,
    /// Transcriptions of what the session heard.
    heard: Option<Usage>,
}

impl Tally {
    fn message(&mut self, text: &[u8]) {
        self.events += 1;
        if !usage::may_say(text) {
            return;
        }
        match usage::said(text) {
            Some(Said::Session { model, transcriber }) => {
                self.known = true;
                self.model = model.or(self.model.take());
                self.transcriber = transcriber.or(self.transcriber.take());
            }
            Some(Said::Response {
                model: Some(model),
                usage,
            }) => {
                self.known = true;
                // More models than one session is recorded for are counted
                // under the last of them.
                let at = self
                    .named
                    .iter()
                    .position(|(name, _)| *name == model)
                    .or((self.named.len() >= MODELS_LIMIT).then_some(MODELS_LIMIT - 1));
                match at.and_then(|at| self.named.get_mut(at)) {
                    Some((_, sum)) => usage::add(sum, &usage),
                    None => self.named.push((model, usage)),
                }
            }
            Some(Said::Response { model: None, usage }) => {
                self.known = true;
                usage::add(self.responses.get_or_insert_with(Usage::default), &usage);
            }
            Some(Said::Heard(usage)) => {
                self.known = true;
                usage::add(self.heard.get_or_insert_with(Usage::default), &usage);
            }
            None => {}
        }
    }

    /// What the session used, one record for each model, the session's own
    /// first. Empty when the session was not one this module knows.
    fn finish(self) -> Vec<Usage> {
        if self.events == 0 || !self.known {
            return Vec::new();
        }
        let mut records: Vec<Usage> = Vec::new();
        let mut record = |model: Option<String>, usage: Usage| {
            let same = records
                .iter_mut()
                .find(|record| model.is_some() && record.model == model);
            match same {
                Some(record) => usage::add(record, &usage),
                None => records.push(Usage { model, ..usage }),
            }
        };
        let model = self.model.or(self.asked);
        if let Some(usage) = self.responses {
            record(model.clone(), usage);
        }
        for (name, usage) in self.named {
            record(Some(name), usage);
        }
        if let Some(usage) = self.heard {
            record(self.transcriber, usage);
        }
        if records.is_empty() {
            // A session that was followed to its end and asked for nothing:
            // it used nothing, which is not the same as not knowing.
            records.push(Usage {
                model,
                input_tokens: Some(0),
                output_tokens: Some(0),
                ..Usage::default()
            });
        }
        records
    }
}

// ---------------------------------------------------------------------------
// The frames
// ---------------------------------------------------------------------------

/// Follows the provider's side of one session.
pub(crate) struct Reader {
    packing: Packing,
    inflater: Option<Box<Decompress>>,
    /// The start of the frame being read, and how much of it has arrived.
    head: [u8; 14],
    have: usize,
    /// Inside a frame's payload, with this much of it still to come.
    in_payload: bool,
    left: u64,
    mask: Option<[u8; 4]>,
    masked: usize,
    /// The frame is a ping, a pong or a close, which may come in the middle
    /// of a message and is no part of it.
    control: bool,
    /// The frame is the last of its message.
    last: bool,
    /// A message has begun and not ended; whether it is text, and whether
    /// it is compressed.
    open: bool,
    text: bool,
    packed: bool,
    /// How much the message has expanded to.
    inflated: u64,
    message: Vec<u8>,
    /// The message outgrew what is kept and is being let by.
    skipping: bool,
    /// The session can no longer be followed.
    lost: bool,
    tally: Tally,
}

impl Reader {
    fn new(packing: Packing, asked: Option<String>) -> Self {
        Self {
            packing,
            inflater: matches!(packing, Packing::Deflate { .. })
                .then(|| Box::new(Decompress::new(false))),
            head: [0; 14],
            have: 0,
            in_payload: false,
            left: 0,
            mask: None,
            masked: 0,
            control: false,
            last: false,
            open: false,
            text: false,
            packed: false,
            inflated: 0,
            message: Vec::new(),
            skipping: false,
            lost: false,
            tally: Tally {
                asked,
                ..Tally::default()
            },
        }
    }

    /// Bytes the provider sent, in the order and the pieces they came in.
    pub(crate) fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() && !self.lost {
            if !self.in_payload {
                if !self.take_head(&mut data) {
                    return;
                }
                self.begin();
                continue;
            }
            let size = usize::try_from(self.left).map_or(data.len(), |left| left.min(data.len()));
            let (piece, rest) = data.split_at(size);
            data = rest;
            self.left -= size as u64;
            if !self.control {
                match self.mask {
                    Some(mask) => {
                        let clear: Vec<u8> = piece
                            .iter()
                            .enumerate()
                            .map(|(at, byte)| byte ^ mask[(self.masked + at) % 4])
                            .collect();
                        self.masked = (self.masked + size) % 4;
                        self.payload(&clear);
                    }
                    None => self.payload(piece),
                }
            }
            if self.left == 0 {
                self.end_frame();
            }
        }
    }

    /// Gather the start of a frame. False while more of it is to come.
    fn take_head(&mut self, data: &mut &[u8]) -> bool {
        loop {
            // The second byte says how long the start is.
            if self.have >= 2 {
                let extended = match self.head[1] & 0x7f {
                    126 => 2,
                    127 => 8,
                    _ => 0,
                };
                let mask = if self.head[1] & 0x80 != 0 { 4 } else { 0 };
                if self.have == 2 + extended + mask {
                    return true;
                }
            }
            let Some((byte, rest)) = data.split_first() else {
                return false;
            };
            self.head[self.have] = *byte;
            self.have += 1;
            *data = rest;
        }
    }

    /// Take in the start of a frame, now that all of it is here.
    fn begin(&mut self) {
        let head = self.head;
        let first = head[0];
        let short = head[1] & 0x7f;
        let (size, at) = match short {
            126 => (u64::from(u16::from_be_bytes([head[2], head[3]])), 4),
            127 => {
                let mut wide = [0; 8];
                wide.copy_from_slice(&head[2..10]);
                (u64::from_be_bytes(wide), 10)
            }
            short => (u64::from(short), 2),
        };
        self.mask =
            (head[1] & 0x80 != 0).then(|| [head[at], head[at + 1], head[at + 2], head[at + 3]]);
        self.masked = 0;
        self.have = 0;
        self.last = first & 0x80 != 0;
        let packed = first & 0x40 != 0;
        let opcode = first & 0x0f;
        self.control = opcode >= 0x8;
        // Two of the bits belong to extensions this module does not know,
        // and a length may not use its top bit.
        let mut sound = first & 0x30 == 0 && size >> 63 == 0;
        match opcode {
            0x0 => sound &= self.open && !packed,
            0x1 | 0x2 => {
                sound &= !self.open && (!packed || self.inflater.is_some());
                self.open = true;
                self.text = opcode == 0x1;
                self.packed = packed;
                self.inflated = 0;
            }
            // A control frame is short, whole and never compressed.
            0x8..=0xa => sound &= self.last && !packed && size <= 125,
            _ => sound = false,
        }
        if !sound {
            return self.lose();
        }
        self.left = size;
        self.in_payload = true;
        if size == 0 {
            self.end_frame();
        }
    }

    fn end_frame(&mut self) {
        self.in_payload = false;
        if self.control || !self.last {
            return;
        }
        if self.packed {
            self.inflate(&DEFLATE_TAIL);
            if let (Packing::Deflate { fresh: true }, Some(inflater)) =
                (self.packing, self.inflater.as_mut())
            {
                inflater.reset(false);
            }
        }
        self.open = false;
        if self.lost {
            return;
        }
        if self.text && !self.skipping {
            self.tally.message(&self.message);
        }
        self.skipping = false;
        // An unusually long message does not keep its room for good.
        if self.message.capacity() > 256 * 1024 {
            self.message = Vec::new();
        } else {
            self.message.clear();
        }
    }

    /// A piece of a message, as it was sent.
    fn payload(&mut self, piece: &[u8]) {
        if self.packed {
            self.inflate(piece);
        } else if self.text {
            self.keep(piece);
        }
    }

    /// Expand a piece of a compressed message. A message that is not text
    /// is expanded all the same, because a later one may refer back to it.
    fn inflate(&mut self, mut piece: &[u8]) {
        let mut room = [0u8; 8192];
        loop {
            let Some(inflater) = self.inflater.as_mut() else {
                return self.lose();
            };
            let (read, written) = (inflater.total_in(), inflater.total_out());
            let status = inflater.decompress(piece, &mut room, FlushDecompress::Sync);
            let used = (inflater.total_in() - read) as usize;
            let made = (inflater.total_out() - written) as usize;
            self.inflated += made as u64;
            // A stream that ends is one this module does not follow on from.
            if !matches!(status, Ok(Status::Ok | Status::BufError))
                || self.inflated > INFLATE_LIMIT
                || used > piece.len()
                || made > room.len()
            {
                return self.lose();
            }
            piece = &piece[used..];
            if self.text {
                self.keep(&room[..made]);
            }
            if (piece.is_empty() && made < room.len()) || (used == 0 && made == 0) {
                return;
            }
        }
    }

    fn keep(&mut self, plain: &[u8]) {
        if self.skipping {
            return;
        }
        if self.message.len() + plain.len() > MESSAGE_LIMIT {
            self.skipping = true;
            self.message = Vec::new();
        } else {
            self.message.extend_from_slice(plain);
        }
    }

    fn lose(&mut self) {
        self.lost = true;
        self.inflater = None;
        self.message = Vec::new();
    }

    /// What the session used: one record for each model it used, the
    /// session's own first, and none when the session could not be followed.
    pub(crate) fn finish(self) -> Vec<Usage> {
        if self.lost {
            return Vec::new();
        }
        self.tally.finish()
    }
}

// ---------------------------------------------------------------------------
// The connection
// ---------------------------------------------------------------------------

/// The provider's end of an upgraded connection, showing a [`Reader`] what
/// is read from it.
pub(crate) struct Tapped<T> {
    inner: T,
    reader: Option<Reader>,
}

impl<T> Tapped<T> {
    pub(crate) fn new(inner: T, reader: Option<Reader>) -> Self {
        Self { inner, reader }
    }

    /// What the session used, once it is over.
    pub(crate) fn finish(self) -> Vec<Usage> {
        self.reader.map(Reader::finish).unwrap_or_default()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tapped<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let (Poll::Ready(Ok(())), Some(reader)) = (&polled, this.reader.as_mut()) {
            reader.feed(&buf.filled()[before..]);
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tapped<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use flate2::{Compress, Compression, FlushCompress};

    use super::*;

    /// One frame as a provider sends it: not masked.
    fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![first];
        match payload.len() {
            size @ 0..=125 => out.push(size as u8),
            size @ 126..=65535 => {
                out.push(126);
                out.extend((size as u16).to_be_bytes());
            }
            size => {
                out.push(127);
                out.extend((size as u64).to_be_bytes());
            }
        }
        out.extend(payload);
        out
    }

    fn text(event: &str) -> Vec<u8> {
        frame(0x81, event.as_bytes())
    }

    /// A text message compressed as `permessage-deflate` has it.
    fn packed(packer: &mut Compress, first: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 64);
        packer
            .compress_vec(payload, &mut out, FlushCompress::Sync)
            .unwrap();
        assert!(out.ends_with(&DEFLATE_TAIL));
        out.truncate(out.len() - 4);
        frame(first, &out)
    }

    fn read(packing: Packing, asked: Option<&str>, wire: &[u8], step: usize) -> Vec<Usage> {
        let mut reader = Reader::new(packing, asked.map(str::to_owned));
        for piece in wire.chunks(step) {
            reader.feed(piece);
        }
        reader.finish()
    }

    /// Model, input, cached input, output, and milliseconds of audio.
    type Counts = (
        Option<String>,
        Option<u64>,
        Option<u64>,
        Option<u64>,
        Option<u64>,
    );

    fn counts(records: &[Usage]) -> Vec<Counts> {
        records
            .iter()
            .map(|u| {
                (
                    u.model.clone(),
                    u.input_tokens,
                    u.cache_read_tokens,
                    u.output_tokens,
                    u.audio_ms,
                )
            })
            .collect()
    }

    fn of(model: &str, input: u64, cached: Option<u64>, output: u64, audio: Option<u64>) -> Counts {
        (Some(model.into()), Some(input), cached, Some(output), audio)
    }

    const CREATED: &str = r#"{"type":"session.created","event_id":"e1","session":{"type":"realtime","object":"realtime.session","id":"sess_1","model":"gpt-realtime","audio":{"input":{"transcription":{"model":"gpt-4o-transcribe"}},"output":{"voice":"marin"}}}}"#;
    const DONE_1: &str = r#"{"type":"response.done","event_id":"e9","response":{"object":"realtime.response","id":"resp_1","status":"completed","output":[],"usage":{"total_tokens":253,"input_tokens":132,"output_tokens":121,"input_token_details":{"text_tokens":119,"audio_tokens":13,"image_tokens":0,"cached_tokens":64,"cached_tokens_details":{"text_tokens":64,"audio_tokens":0}},"output_token_details":{"text_tokens":30,"audio_tokens":91}}}}"#;
    const DONE_2: &str = r#"{"type":"response.done","response":{"id":"resp_2","status":"cancelled","usage":{"total_tokens":450,"input_tokens":400,"output_tokens":50,"input_token_details":{"cached_tokens":320}}}}"#;
    const HEARD_TOKENS: &str = r#"{"type":"conversation.item.input_audio_transcription.completed","item_id":"i1","content_index":0,"transcript":"hello there","usage":{"type":"tokens","total_tokens":26,"input_tokens":17,"input_token_details":{"text_tokens":0,"audio_tokens":17},"output_tokens":9}}"#;
    const HEARD_SECONDS: &str = r#"{"type":"conversation.item.input_audio_transcription.completed","item_id":"i2","transcript":"and again","usage":{"type":"duration","seconds":3.5}}"#;

    fn audio_delta() -> String {
        format!(
            r#"{{"type":"response.output_audio.delta","response_id":"resp_1","delta":"{}"}}"#,
            "QUJD".repeat(5_000)
        )
    }

    /// A session as the Realtime API has it, with what is not usage mixed in.
    fn realtime() -> Vec<u8> {
        let mut wire = text(CREATED);
        wire.extend(text(r#"{"type":"response.created","response":{"id":"resp_1","status":"in_progress","usage":null}}"#));
        wire.extend(text(&audio_delta()));
        // Audio as bytes, which is never read, whatever it looks like.
        wire.extend(frame(
            0x82,
            br#"{"type":"response.done","response":{"usage":{"input_tokens":9999}}}"#,
        ));
        // A message in three frames, with a ping in the middle of it.
        let (a, rest) = DONE_1.as_bytes().split_at(40);
        let (b, c) = rest.split_at(200);
        wire.extend(frame(0x01, a));
        wire.extend(frame(0x00, b));
        wire.extend(frame(0x89, b"still there?"));
        wire.extend(frame(0x80, c));
        wire.extend(text(HEARD_TOKENS));
        wire.extend(text(&audio_delta()));
        wire.extend(frame(0x8a, b""));
        wire.extend(text(DONE_2));
        wire.extend(text(HEARD_SECONDS));
        wire.extend(text(
            r#"{"type":"rate_limits.updated","rate_limits":[{"name":"tokens","remaining":1}]}"#,
        ));
        wire.extend(frame(0x88, &[0x03, 0xe8]));
        wire
    }

    fn realtime_counts() -> Vec<Counts> {
        vec![
            of("gpt-realtime", 148, Some(384), 171, None),
            of("gpt-4o-transcribe", 17, None, 9, Some(3_500)),
        ]
    }

    #[test]
    fn reads_a_realtime_session_however_it_is_cut_up() {
        let wire = realtime();
        for step in [1, 2, 7, 125, 4096, wire.len()] {
            assert_eq!(
                counts(&read(Packing::Plain, None, &wire, step)),
                realtime_counts(),
                "in pieces of {step}"
            );
        }
    }

    #[test]
    fn reads_frames_that_are_masked() {
        let mut wire = text(CREATED);
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut masked = vec![0x81, 0x80 | 126];
        masked.extend((DONE_1.len() as u16).to_be_bytes());
        masked.extend(mask);
        masked.extend(DONE_1.bytes().enumerate().map(|(at, b)| b ^ mask[at % 4]));
        wire.extend(masked);
        for step in [1, 3, wire.len()] {
            assert_eq!(
                counts(&read(Packing::Plain, None, &wire, step)),
                [of("gpt-realtime", 68, Some(64), 121, None)]
            );
        }
    }

    #[test]
    fn reads_a_compressed_session() {
        // One compressor for the whole session: a message may refer back to
        // the ones before it, audio sent as bytes included.
        let mut packer = Compress::new(Compression::default(), false);
        let mut wire = packed(&mut packer, 0xc1, CREATED.as_bytes());
        wire.extend(packed(&mut packer, 0xc2, DONE_1.as_bytes()));
        wire.extend(packed(&mut packer, 0xc1, audio_delta().as_bytes()));
        wire.extend(packed(&mut packer, 0xc1, DONE_1.as_bytes()));
        // A message need not be compressed, and may come in pieces.
        wire.extend(text(HEARD_SECONDS));
        let whole = packed(&mut packer, 0xc1, DONE_2.as_bytes());
        let payload = &whole[2..];
        assert!(whole[1] < 126);
        wire.extend(frame(0x41, &payload[..10]));
        wire.extend(frame(0x80, &payload[10..]));
        let expected = vec![
            of("gpt-realtime", 148, Some(384), 171, None),
            (
                Some("gpt-4o-transcribe".into()),
                None,
                None,
                None,
                Some(3_500),
            ),
        ];
        for step in [1, 5, 1000, wire.len()] {
            assert_eq!(
                counts(&read(Packing::Deflate { fresh: false }, None, &wire, step)),
                expected,
                "in pieces of {step}"
            );
        }

        // Each message starting over.
        let mut wire = Vec::new();
        for event in [CREATED, DONE_1, DONE_2] {
            let mut packer = Compress::new(Compression::default(), false);
            wire.extend(packed(&mut packer, 0xc1, event.as_bytes()));
        }
        for fresh in [true, false] {
            assert_eq!(
                counts(&read(Packing::Deflate { fresh }, None, &wire, 9)),
                [of("gpt-realtime", 148, Some(384), 171, None)],
            );
        }
        // Compressed frames in a session that agreed to none.
        assert!(read(Packing::Plain, None, &wire, 9).is_empty());
    }

    #[test]
    fn reads_the_responses_format_by_model() {
        let done = |kind: &str, model: &str, input: u64, cached: u64, output: u64| {
            text(&format!(
                r#"{{"type":"{kind}","sequence_number":7,"response":{{"id":"resp_1","model":"{model}","status":"completed","usage":{{"input_tokens":{input},"input_tokens_details":{{"cached_tokens":{cached}}},"output_tokens":{output},"output_tokens_details":{{"reasoning_tokens":2}},"total_tokens":0}}}}}}"#
            ))
        };
        let mut wire = text(
            r#"{"type":"response.created","response":{"id":"resp_1","model":"gpt-5","usage":null}}"#,
        );
        wire.extend(done("response.completed", "gpt-5", 100, 60, 20));
        wire.extend(done("response.completed", "gpt-5-mini", 30, 0, 5));
        wire.extend(done("response.incomplete", "gpt-5", 200, 150, 7));
        // An event that is not the end of a response is not counted.
        wire.extend(done("response.in_progress", "gpt-5", 1_000, 0, 1_000));
        let records = read(Packing::Plain, Some("unused"), &wire, 11);
        assert_eq!(
            counts(&records),
            [
                of("gpt-5", 90, Some(210), 27, None),
                of("gpt-5-mini", 30, Some(0), 5, None),
            ]
        );
        assert_eq!(records[0].reasoning_tokens, Some(4));

        // More models than a session is recorded for lose none of the count.
        let mut wire = Vec::new();
        for model in 0..MODELS_LIMIT + 3 {
            wire.extend(done("response.completed", &format!("m{model}"), 10, 0, 1));
        }
        let records = read(Packing::Plain, None, &wire, 64);
        assert_eq!(records.len(), MODELS_LIMIT);
        assert_eq!(
            records.iter().filter_map(|u| u.input_tokens).sum::<u64>(),
            10 * (MODELS_LIMIT as u64 + 3)
        );
    }

    #[test]
    fn a_session_is_named_by_what_names_it() {
        // The session's own word, then the request's.
        let bare = r#"{"type":"session.created","session":{"type":"realtime"}}"#;
        let mut wire = text(bare);
        wire.extend(text(DONE_2));
        assert_eq!(
            counts(&read(Packing::Plain, Some("gpt-realtime-mini"), &wire, 50)),
            [of("gpt-realtime-mini", 80, Some(320), 50, None)]
        );
        assert_eq!(
            counts(&read(Packing::Plain, None, &wire, 50)),
            [(None, Some(80), Some(320), Some(50), None)]
        );
        // A session that only transcribes, and says later with which model.
        let mut wire = text(r#"{"type":"session.created","session":{"type":"transcription"}}"#);
        wire.extend(text(r#"{"type":"session.updated","session":{"type":"transcription","audio":{"input":{"transcription":{"model":"gpt-4o-mini-transcribe"}}}}}"#));
        wire.extend(text(HEARD_TOKENS));
        wire.extend(text(HEARD_TOKENS));
        assert_eq!(
            counts(&read(Packing::Plain, None, &wire, 50)),
            [of("gpt-4o-mini-transcribe", 34, None, 18, None)]
        );
        // As the model was named before the API settled.
        let mut wire = text(
            r#"{"type":"transcription_session.updated","session":{"input_audio_transcription":{"model":"whisper-1"}}}"#,
        );
        wire.extend(text(HEARD_SECONDS));
        assert_eq!(
            counts(&read(Packing::Plain, None, &wire, 50)),
            [(Some("whisper-1".into()), None, None, None, Some(3_500))]
        );
        // The same model answering and transcribing is one record.
        let mut wire = text(
            r#"{"type":"session.created","session":{"model":"m","audio":{"input":{"transcription":{"model":"m"}}}}}"#,
        );
        wire.extend(text(DONE_2));
        wire.extend(text(HEARD_TOKENS));
        assert_eq!(
            counts(&read(Packing::Plain, None, &wire, 50)),
            [of("m", 97, Some(320), 59, None)]
        );
    }

    #[test]
    fn a_session_that_asked_for_nothing_used_nothing() {
        let wire = text(CREATED);
        assert_eq!(
            counts(&read(Packing::Plain, None, &wire, 50)),
            [of("gpt-realtime", 0, None, 0, None)]
        );
        // Not so a session that is in no shape this module knows, or one
        // that said nothing at all.
        let mut wire = text(r#"{"event":"ready","model":"x"}"#);
        wire.extend(text(r#"{"event":"done","usage":{"input_tokens":5}}"#));
        wire.extend(text("not json"));
        assert!(read(Packing::Plain, Some("x"), &wire, 50).is_empty());
        assert!(read(Packing::Plain, Some("x"), &frame(0x88, &[]), 50).is_empty());
        assert!(read(Packing::Plain, Some("x"), &[], 50).is_empty());
    }

    #[test]
    fn a_message_too_long_to_keep_is_let_by() {
        let mut wire = text(CREATED);
        let long = format!(
            r#"{{"type":"response.done","response":{{"usage":{{"input_tokens":5}},"pad":"{}"}}}}"#,
            "x".repeat(MESSAGE_LIMIT)
        );
        wire.extend(text(&long));
        wire.extend(text(DONE_2));
        assert_eq!(
            counts(&read(Packing::Plain, None, &wire, 65_536)),
            [of("gpt-realtime", 80, Some(320), 50, None)]
        );
        // Compressed, it is still expanded, for what follows to be read.
        let mut packer = Compress::new(Compression::fast(), false);
        let mut wire = packed(&mut packer, 0xc1, CREATED.as_bytes());
        wire.extend(packed(&mut packer, 0xc1, long.as_bytes()));
        wire.extend(packed(&mut packer, 0xc1, DONE_2.as_bytes()));
        assert_eq!(
            counts(&read(
                Packing::Deflate { fresh: false },
                None,
                &wire,
                65_536
            )),
            [of("gpt-realtime", 80, Some(320), 50, None)]
        );
    }

    #[test]
    fn a_session_that_cannot_be_followed_has_no_usage() {
        let good = {
            let mut wire = text(CREATED);
            wire.extend(text(DONE_1));
            wire
        };
        let after = |bad: Vec<u8>| {
            let mut wire = good.clone();
            wire.extend(bad);
            wire.extend(text(DONE_2));
            read(Packing::Plain, None, &wire, 33)
        };
        assert_eq!(after(Vec::new()).len(), 1);
        // A kind of frame that does not exist.
        assert!(after(frame(0x83, b"?")).is_empty());
        // A bit that belongs to an extension nobody agreed to.
        assert!(after(frame(0xa1, b"{}")).is_empty());
        // The rest of a message that never began.
        assert!(after(frame(0x80, b"{}")).is_empty());
        // A message begun inside another.
        assert!(after([frame(0x01, b"{"), frame(0x81, b"{}")].concat()).is_empty());
        // A ping in pieces, and one longer than a ping may be.
        assert!(after(frame(0x09, b"ping")).is_empty());
        assert!(after(frame(0x89, &[0; 126])).is_empty());
        // A length with its top bit set.
        assert!(after([&[0x81, 127][..], &[0xff; 8]].concat()).is_empty());
        // Compressed data that is not.
        let mut wire = frame(0xc1, &[0xff; 40]);
        wire.extend(text(DONE_2));
        assert!(read(Packing::Deflate { fresh: false }, None, &wire, 33).is_empty());
    }

    #[test]
    fn decides_from_the_handshake_what_can_be_read() {
        let ws = HeaderValue::from_static("WebSocket");
        let answer = |extensions: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in extensions {
                headers.append(SEC_WEBSOCKET_EXTENSIONS, value.parse().unwrap());
            }
            headers
        };
        let packing = |extensions: &[&str]| {
            plan(SurfaceKind::OpenAi, &ws, None, &answer(extensions)).map(|r| r.packing)
        };
        assert_eq!(packing(&[]), Some(Packing::Plain));
        assert_eq!(
            packing(&["permessage-deflate"]),
            Some(Packing::Deflate { fresh: false })
        );
        assert_eq!(
            packing(&["permessage-deflate; client_no_context_takeover; server_max_window_bits=12"]),
            Some(Packing::Deflate { fresh: false })
        );
        assert_eq!(
            packing(&["Permessage-Deflate ; Server_No_Context_Takeover"]),
            Some(Packing::Deflate { fresh: true })
        );
        // An extension this module does not know, alone or beside the other.
        assert_eq!(packing(&["x-webkit-deflate-frame"]), None);
        assert_eq!(packing(&["permessage-deflate, mux"]), None);
        assert_eq!(packing(&["permessage-deflate", "permessage-deflate"]), None);

        let none = HeaderMap::new();
        assert!(plan(SurfaceKind::Raw, &ws, None, &none).is_none());
        assert!(plan(SurfaceKind::Anthropic, &ws, None, &none).is_none());
        let other = HeaderValue::from_static("h2c");
        assert!(plan(SurfaceKind::OpenAi, &other, None, &none).is_none());

        let asked = |query| asked_model(Some(query));
        assert_eq!(asked("model=gpt-realtime").as_deref(), Some("gpt-realtime"));
        assert_eq!(
            asked("a=b&model=org/m:1.5@x&c").as_deref(),
            Some("org/m:1.5@x")
        );
        assert_eq!(asked("xmodel=a&intent=transcription"), None);
        assert_eq!(asked("model="), None);
        assert_eq!(asked("model=a%20b"), None);
        assert_eq!(asked_model(None), None);
    }

    /// Damaged sessions, cut up at random: nothing may panic, loop or
    /// depend on where the cuts fall.
    #[test]
    fn damaged_sessions_are_read_the_same_however_they_are_cut_up() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below.max(1) as u64) as usize
        };
        let plain = realtime();
        let mut packer = Compress::new(Compression::default(), false);
        let mut squeezed = Vec::new();
        for event in [CREATED, DONE_1, HEARD_TOKENS, DONE_2] {
            squeezed.extend(packed(&mut packer, 0xc1, event.as_bytes()));
        }
        for round in 0..3_000 {
            let (packing, mut wire) = match round % 3 {
                0 => (Packing::Plain, plain.clone()),
                1 => (Packing::Deflate { fresh: false }, squeezed.clone()),
                _ => (Packing::Deflate { fresh: true }, squeezed.clone()),
            };
            for _ in 0..next(4) {
                let at = next(wire.len());
                match next(4) {
                    0 => wire[at] = next(256) as u8,
                    1 => wire[at] ^= 1 << next(8),
                    2 => wire.truncate(at),
                    _ => {
                        let end = (at + next(40)).min(wire.len());
                        wire.drain(at..end);
                    }
                }
                if wire.is_empty() {
                    break;
                }
            }
            let whole = counts(&read(packing, None, &wire, wire.len().max(1)));
            let mut reader = Reader::new(packing, None);
            let mut rest = &wire[..];
            while !rest.is_empty() {
                let (piece, after) = rest.split_at(1 + next(rest.len().min(300)));
                reader.feed(piece);
                rest = after;
            }
            assert_eq!(counts(&reader.finish()), whole, "round {round}");
        }
    }
}
