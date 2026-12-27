//! Reading what a request asks for, where the answer will not say.
//!
//! Speech comes back as audio and images as pictures: neither answer names
//! the model or says how much was used. A transcription names no model
//! either, and may not say how long the audio was, which the recording
//! itself often does (see [`crate::audio`]). For those endpoints the proxy offers this module a copy of the
//! request body as it streams past. As with answers, nothing here can slow
//! or change what is sent: a request in a shape this module does not know
//! is simply recorded without what it asked for.
//!
//! What is counted is what the request asked for, so it is only recorded
//! when the provider went on to answer with success.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use homebase_api::Usage;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, Method};
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use serde::Deserialize;

use crate::form::{Kind, Scanner, kind};
use crate::route::SurfaceKind;
use crate::usage::lenient;

/// The largest JSON request that is kept to be read.
const JSON_LIMIT: usize = 1024 * 1024;
/// The longest model name that is recorded.
const MODEL_LIMIT: usize = 200;
/// The most images one request is believed to ask for.
const IMAGES_LIMIT: u64 = 1000;

/// The endpoints whose requests are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endpoint {
    /// Text to speech: the text's length is what is used.
    Speech,
    /// Speech to text: the answer does not say which model, and may not
    /// say how much audio.
    Transcription,
    /// Image generation and editing: the number of images is what is used.
    Images,
}

/// Which of those endpoints a request is for, from the path after
/// `/<provider>/`.
pub(crate) fn endpoint(surface: SurfaceKind, method: &Method, tail: &str) -> Option<Endpoint> {
    if !matches!(surface, SurfaceKind::OpenAi) || method != Method::POST {
        return None;
    }
    let tail = tail.trim_end_matches('/');
    let rel = tail.strip_prefix("v1/").unwrap_or(tail);
    match rel {
        "audio/speech" => Some(Endpoint::Speech),
        "audio/transcriptions" | "audio/translations" => Some(Endpoint::Transcription),
        "images/generations" | "images/edits" | "images/variations" => Some(Endpoint::Images),
        _ => None,
    }
}

enum Shape {
    Json { text: Vec<u8>, overflowed: bool },
    Form(Box<Scanner>),
}

/// Reads one request body, frame by frame.
pub(crate) struct Reader {
    endpoint: Endpoint,
    shape: Shape,
}

/// A reader for a request to `endpoint`, when its body is of a kind that
/// can be read.
pub(crate) fn reader(endpoint: Endpoint, headers: &HeaderMap) -> Option<Reader> {
    let content_type = headers.get(CONTENT_TYPE)?.to_str().ok()?;
    let shape = match kind(content_type)? {
        Kind::Json => Shape::Json {
            text: Vec::new(),
            overflowed: false,
        },
        Kind::Form(boundary) => {
            let scanner = Scanner::new(boundary?, &["model", "n"]);
            Shape::Form(Box::new(match endpoint {
                // The recording says how long it is, should the answer not.
                Endpoint::Transcription => scanner.measuring("file"),
                _ => scanner,
            }))
        }
    };
    Some(Reader { endpoint, shape })
}

#[derive(Deserialize)]
struct Fields {
    #[serde(default, deserialize_with = "lenient")]
    model: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    input: Option<String>,
    /// How many images: `None` when the request does not say, and
    /// `Some(None)` when it says something that is not a whole number.
    #[serde(default, deserialize_with = "number")]
    n: Option<Option<u64>>,
}

fn number<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<u64>>, D::Error> {
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::Null => None,
        value => Some(value.as_u64()),
    })
}

impl Reader {
    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        match &mut self.shape {
            Shape::Json { overflowed, .. } if *overflowed => {}
            Shape::Json { text, overflowed } => {
                if text.len() + chunk.len() > JSON_LIMIT {
                    *overflowed = true;
                    *text = Vec::new();
                } else {
                    text.extend_from_slice(chunk);
                }
            }
            Shape::Form(scanner) => scanner.feed(chunk),
        }
    }

    /// What the request asked for, or `None` when it could not be read.
    pub(crate) fn asked(&self) -> Option<Usage> {
        let mut audio_ms = None;
        let fields = match &self.shape {
            Shape::Json { overflowed, .. } if *overflowed => return None,
            Shape::Json { text, .. } => serde_json::from_slice::<Fields>(text).ok()?,
            Shape::Form(scanner) if !scanner.complete() => return None,
            Shape::Form(scanner) => {
                audio_ms = scanner.audio_millis();
                Fields {
                    model: scanner.field("model").map(str::to_owned),
                    input: None,
                    n: scanner
                        .has("n")
                        .then(|| scanner.field("n").and_then(|n| n.trim().parse().ok())),
                }
            }
        };
        let mut usage = Usage {
            model: fields
                .model
                .filter(|model| !model.is_empty() && model.len() <= MODEL_LIMIT),
            ..Usage::default()
        };
        match self.endpoint {
            Endpoint::Speech => {
                usage.characters = fields.input.map(|text| text.chars().count() as u64);
            }
            // One image unless the request says otherwise. A number that
            // cannot be read, or cannot be meant, is no count at all.
            Endpoint::Images => {
                usage.images = match fields.n {
                    None => Some(1),
                    Some(n) => n.filter(|n| *n <= IMAGES_LIMIT),
                }
            }
            Endpoint::Transcription => usage.audio_ms = audio_ms,
        }
        (usage.model.is_some() || usage.has_counts()).then_some(usage)
    }
}

/// A reader shared between the request on its way out and the response
/// that reports on it.
pub(crate) type Shared = Arc<Mutex<Reader>>;

/// What the request asked for, as far as it had been sent.
pub(crate) fn read(reader: &Shared) -> Option<Usage> {
    reader.lock().unwrap_or_else(|e| e.into_inner()).asked()
}

/// Something that is shown a request body as it streams past.
pub(crate) trait Feed {
    fn feed(&mut self, chunk: &[u8]);
}

impl Feed for Reader {
    fn feed(&mut self, chunk: &[u8]) {
        Reader::feed(self, chunk);
    }
}

pin_project! {
    /// A request body that passes every frame through exactly as received,
    /// showing each to a reader on the way.
    pub(crate) struct Watched<B, R> {
        #[pin]
        inner: B,
        reader: Arc<Mutex<R>>,
    }
}

impl<B, R> Watched<B, R> {
    pub(crate) fn new(inner: B, reader: Arc<Mutex<R>>) -> Self {
        Self { inner, reader }
    }
}

impl<B: Body<Data = Bytes>, R: Feed> Body for Watched<B, R> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.project();
        let polled = this.inner.poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            this.reader
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .feed(data);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn asked(endpoint: Endpoint, content_type: &str, body: &[u8], step: usize) -> Option<Usage> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
        let mut reader = reader(endpoint, &headers)?;
        for chunk in body.chunks(step) {
            reader.feed(chunk);
        }
        reader.asked()
    }

    fn counts(usage: Option<Usage>) -> Option<(Option<String>, Option<u64>, Option<u64>)> {
        usage.map(|u| {
            assert!(!u.has_tokens() && u.audio_ms.is_none() && u.cost.is_none());
            (u.model, u.characters, u.images)
        })
    }

    #[test]
    fn knows_which_requests_to_read() {
        let post = Method::POST;
        for (tail, expected) in [
            ("v1/audio/speech", Some(Endpoint::Speech)),
            ("audio/speech/", Some(Endpoint::Speech)),
            ("v1/audio/transcriptions", Some(Endpoint::Transcription)),
            ("v1/audio/translations", Some(Endpoint::Transcription)),
            ("v1/images/generations", Some(Endpoint::Images)),
            ("images/edits", Some(Endpoint::Images)),
            ("v1/images/variations", Some(Endpoint::Images)),
            ("v1/chat/completions", None),
            ("v1/audio", None),
            ("v1/audio/speech/extra", None),
            ("v2/audio/speech", None),
        ] {
            assert_eq!(
                endpoint(SurfaceKind::OpenAi, &post, tail),
                expected,
                "{tail}"
            );
        }
        assert_eq!(
            endpoint(SurfaceKind::OpenAi, &Method::GET, "v1/audio/speech"),
            None
        );
        assert_eq!(endpoint(SurfaceKind::Raw, &post, "v1/audio/speech"), None);
        assert_eq!(
            endpoint(SurfaceKind::Anthropic, &post, "v1/audio/speech"),
            None
        );
    }

    #[test]
    fn counts_the_characters_to_be_spoken() {
        let body = r#"{"model":"tts-1","voice":"alloy","input":"Héllo, wörld! 👋"}"#;
        for step in [1, 7, body.len()] {
            assert_eq!(
                counts(asked(
                    Endpoint::Speech,
                    "application/json",
                    body.as_bytes(),
                    step
                )),
                Some((Some("tts-1".into()), Some(15), None))
            );
        }
        // Without text there is nothing to count, but the model is known.
        assert_eq!(
            counts(asked(
                Endpoint::Speech,
                "application/json",
                br#"{"model":"tts-1","input":7}"#,
                64
            )),
            Some((Some("tts-1".into()), None, None))
        );
        assert_eq!(
            counts(asked(
                Endpoint::Speech,
                "application/json",
                br#"{"model":7,"input":""}"#,
                64
            )),
            Some((None, Some(0), None))
        );
        // Nothing is made of a body that is not what it says, or is too big.
        for body in [&b"{}"[..], b"[]", b"", br#"{"model":"tts-1""#] {
            assert_eq!(asked(Endpoint::Speech, "application/json", body, 64), None);
        }
        let huge = format!(
            r#"{{"model":"tts-1","input":"{}"}}"#,
            "a".repeat(JSON_LIMIT)
        );
        assert_eq!(
            asked(Endpoint::Speech, "application/json", huge.as_bytes(), 8192),
            None
        );
        assert_eq!(
            asked(Endpoint::Speech, "text/plain", body.as_bytes(), 64),
            None
        );
    }

    #[test]
    fn counts_the_images_asked_for() {
        let json = "application/json";
        for (body, expected) in [
            (
                r#"{"model":"img-1","prompt":"a cat","n":3}"#,
                (Some("img-1".into()), None, Some(3)),
            ),
            (
                r#"{"model":"img-1","prompt":"a cat"}"#,
                (Some("img-1".into()), None, Some(1)),
            ),
            // A count that cannot be read is not taken for one image.
            (
                r#"{"model":"img-1","n":"many"}"#,
                (Some("img-1".into()), None, None),
            ),
            (
                r#"{"model":"img-1","n":2.5}"#,
                (Some("img-1".into()), None, None),
            ),
            (
                r#"{"model":"img-1","n":1000000}"#,
                (Some("img-1".into()), None, None),
            ),
            (
                r#"{"model":"img-1","n":null}"#,
                (Some("img-1".into()), None, Some(1)),
            ),
        ] {
            assert_eq!(
                counts(asked(Endpoint::Images, json, body.as_bytes(), 5)),
                Some(expected),
                "{body}"
            );
        }

        let form = "--x\r\nContent-Disposition: form-data; name=\"image\"; filename=\"a.png\"\r\n\r\n\x7fPNG\r\n--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nimg-1\r\n--x\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n 2 \r\n--x--\r\n";
        let kind = "multipart/form-data; boundary=x";
        // Given twice, the count is not known, and is not taken for one.
        let twice = form.replace(
            "--x--",
            "--x\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n10\r\n--x--",
        );
        assert_eq!(
            counts(asked(Endpoint::Images, kind, twice.as_bytes(), 7)),
            Some((Some("img-1".into()), None, None))
        );
        for step in [1, 9, form.len()] {
            assert_eq!(
                counts(asked(Endpoint::Images, kind, form.as_bytes(), step)),
                Some((Some("img-1".into()), None, Some(2)))
            );
        }
        // A form cut short, or with no boundary named, says nothing.
        assert_eq!(
            asked(
                Endpoint::Images,
                kind,
                &form.as_bytes()[..form.len() - 6],
                9
            ),
            None
        );
        assert_eq!(
            asked(Endpoint::Images, "multipart/form-data", form.as_bytes(), 9),
            None
        );
    }

    #[test]
    fn a_transcription_request_names_only_its_model() {
        let form = "--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-large\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\nRIFF\r\n--x--";
        assert_eq!(
            counts(asked(
                Endpoint::Transcription,
                "multipart/form-data; boundary=x",
                form.as_bytes(),
                4
            )),
            Some((Some("whisper-large".into()), None, None))
        );
        // A recording that says how long it is adds its length.
        let recording = crate::audio::tests::wav(8_000, b"", 24_000, &[0u8; 24_000]);
        let upload = [
            b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\n".as_slice(),
            &recording,
            b"\r\n--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper-large\r\n--x--",
        ]
        .concat();
        let heard = asked(
            Endpoint::Transcription,
            "multipart/form-data; boundary=x",
            &upload,
            100,
        )
        .unwrap();
        assert_eq!(
            (heard.model.as_deref(), heard.audio_ms),
            (Some("whisper-large"), Some(1500))
        );
        // An image is not measured, whatever it is called.
        let image = asked(
            Endpoint::Images,
            "multipart/form-data; boundary=x",
            &upload,
            100,
        )
        .unwrap();
        assert_eq!((image.audio_ms, image.images), (None, Some(1)));
        // A length with no model is still worth recording.
        let unnamed = [
            b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\n"
                .as_slice(),
            &recording,
            b"\r\n--x--",
        ]
        .concat();
        let heard = asked(
            Endpoint::Transcription,
            "multipart/form-data; boundary=x",
            &unnamed,
            100,
        )
        .unwrap();
        assert_eq!((heard.model, heard.audio_ms), (None, Some(1500)));

        let nameless = "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\r\nRIFF\r\n--x--";
        assert_eq!(
            asked(
                Endpoint::Transcription,
                "multipart/form-data; boundary=x",
                nameless.as_bytes(),
                4
            ),
            None
        );
    }
}
