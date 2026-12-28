//! Reading a request before it is forwarded, for a client key whose rules
//! or limits cannot be judged from the address alone.
//!
//! Every other request passes through the gateway unread. This path exists
//! for three kinds of key. One that may use only some of a provider's
//! models, and one with a limit on some of its models: the model is in the
//! body. And one with a limit on tokens or money: whether a streamed answer
//! will say what it used is in the body too. So the body is held, read, and
//! the same bytes are then sent on. Nothing is rewritten here.
//!
//! The rule is to refuse what cannot be judged. Where the model matters, a
//! request is forwarded only if it names exactly one, at the top of a JSON
//! object or in the `model` field of a form, and that model is allowed; or
//! if it is one of the few requests known to run no model at all. A body
//! is read to its end before a byte of it is sent, because a second `model`
//! member further on would otherwise reach the provider, and which of the
//! two a provider honours is not for the gateway to guess.

use axum::body::Body;
use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use serde::Deserialize;

use crate::form::{Kind, kind, model_field};
use crate::gate::Mode;
use crate::proxy::{gateway_error, is_upgrade};
use crate::route::SurfaceKind;
use crate::scope::{Pattern, allows};
use crate::unified::{BODY_LIMIT, Members};

/// What a request has to say about the model it is for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Models<'a> {
    /// Nothing: no rule or limit of the key turns on the model.
    Any,
    /// Which one: a limit of the key is on some models only.
    Named,
    /// One of these: the key may use only some models.
    Allowed(&'a [Pattern]),
}

/// What a key's rules and limits ask of its requests to one provider.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Check<'a> {
    pub models: Models<'a>,
    /// A limit is on tokens or money, so an answer has to say what was
    /// used.
    pub usage: bool,
}

impl<'a> Check<'a> {
    #[cfg(test)]
    fn allowed(patterns: &'a [Pattern]) -> Self {
        Self {
            models: Models::Allowed(patterns),
            usage: false,
        }
    }

    /// False when nothing about a request needs looking at.
    pub(crate) fn applies(&self) -> bool {
        self.reads_model() || self.usage
    }

    fn reads_model(&self) -> bool {
        self.models != Models::Any
    }

    /// Why the gateway looks at this key's requests, to end a refusal with.
    fn how(&self) -> &'static str {
        match self.models {
            Models::Allowed(_) => {
                "this client key may use only some of this provider's models, so the gateway has to read which one a request is for"
            }
            Models::Named => {
                "this client key has a limit on some of this provider's models, so the gateway has to read which one a request is for"
            }
            Models::Any => {
                "this client key has a limit on tokens or cost here, so the gateway has to be able to read what a request used"
            }
        }
    }
}

/// A request that was let through, ready to forward.
pub(crate) struct Admitted {
    pub req: Request<Body>,
    /// The models the request names, where that was read: the one it is
    /// for, then any it may fall back on.
    pub models: Vec<String>,
    /// For a request that opens a WebSocket session whose messages have to
    /// be read as the client sends them: which kind of session it is.
    pub session: Option<Mode>,
}

/// Why a request was not let through.
#[derive(Debug, PartialEq)]
pub(crate) enum Refusal {
    /// The model is one the key's rules do not allow.
    NotGranted(String),
    /// The request names no model, or more than one, where the gateway can
    /// read it.
    NotNamed(&'static str),
    /// The model cannot be known for a request of this kind.
    NotEnforceable(&'static str),
    /// What the request uses cannot be known, and a limit needs it.
    NotMeasurable(&'static str),
    /// A streamed answer that would not say what it used.
    UsageNotRequested,
    /// The body is not what its `Content-Type` says.
    Unreadable(&'static str),
    TooLarge,
}

impl Refusal {
    /// The name of the refusal, as `x-homebase-error` carries it.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Refusal::NotGranted(_) => "model_not_granted",
            Refusal::NotNamed(_) => "model_not_named",
            Refusal::NotEnforceable(_) => "scope_not_enforceable",
            Refusal::NotMeasurable(_) => "limit_not_enforceable",
            Refusal::UsageNotRequested => "usage_not_requested",
            Refusal::Unreadable(_) => "invalid_request",
            Refusal::TooLarge => "body_too_large",
        }
    }

    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Refusal::NotGranted(_)
            | Refusal::NotNamed(_)
            | Refusal::NotEnforceable(_)
            | Refusal::NotMeasurable(_) => StatusCode::FORBIDDEN,
            Refusal::UsageNotRequested | Refusal::Unreadable(_) => StatusCode::BAD_REQUEST,
            Refusal::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    pub(crate) fn message(&self, check: &Check<'_>) -> String {
        let how = check.how();
        match self {
            Refusal::NotGranted(model) => format!(
                "this client key may not use the model {model:?} at this provider; an administrator allows it with: homebase client scope <client> --add <provider>/<model>"
            ),
            Refusal::NotNamed(why)
            | Refusal::NotEnforceable(why)
            | Refusal::NotMeasurable(why)
            | Refusal::Unreadable(why) => format!("{why}; {how}"),
            Refusal::UsageNotRequested => format!(
                "a streamed request to this address says what it used only when asked: add \"stream_options\": {{\"include_usage\": true}} to the request; {how}"
            ),
            Refusal::TooLarge => format!(
                "the request body could not be read, or is larger than {} MiB; {how}",
                BODY_LIMIT / (1024 * 1024)
            ),
        }
    }

    /// The answer to give, for a request that was looked at for `check`.
    pub(crate) fn answer(&self, check: &Check<'_>) -> Response<Body> {
        gateway_error(self.status(), self.kind(), &self.message(check))
    }
}

/// What a request has to show before it is forwarded.
#[derive(Debug, PartialEq)]
enum Needs<'a> {
    /// Nothing: it runs no model.
    Nothing,
    /// The model is in the address.
    Named(&'a str),
    /// The model is in the body.
    Body,
}

/// The path below the versioned base, as [`crate::route::resolve`] takes it.
fn below_version(tail: &str) -> &str {
    let tail = tail.trim_end_matches('/');
    match tail.strip_prefix("v1") {
        Some("") => "",
        Some(rest) if rest.starts_with('/') => &rest[1..],
        _ => tail,
    }
}

/// `rel` is `<first>/<id>` followed by exactly `after`, with a plain id.
fn one_below<'a>(rel: &'a str, first: &str, after: &str) -> Option<&'a str> {
    let rest = rel.strip_prefix(first)?.strip_prefix('/')?;
    let id = match after {
        "" => rest,
        after => rest.strip_suffix(after)?.strip_suffix('/')?,
    };
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

/// What a request to `tail` has to show, from its method and address alone.
fn needs<'a>(method: &Method, tail: &'a str) -> Result<Needs<'a>, Refusal> {
    let rel = below_version(tail);
    if method == Method::GET || method == Method::HEAD {
        // A provider's own list of models is its answer to give, whole.
        if rel == "models" {
            return Ok(Needs::Nothing);
        }
        if let Some(model) = rel.strip_prefix("models/") {
            // An escaped name is not compared: what it stands for is the
            // provider's reading, not the gateway's.
            if model.is_empty() || model.contains('%') {
                return Err(Refusal::NotNamed(
                    "the address does not name a model the gateway can read",
                ));
            }
            return Ok(Needs::Named(model));
        }
        // Fetching an answer that was already made runs nothing.
        if one_below(rel, "responses", "").is_some()
            || one_below(rel, "responses", "input_items").is_some()
        {
            return Ok(Needs::Nothing);
        }
    }
    if method == Method::POST {
        // Neither does stopping one.
        if one_below(rel, "responses", "cancel").is_some() {
            return Ok(Needs::Nothing);
        }
        return Ok(Needs::Body);
    }
    Err(Refusal::NotNamed("this request names no model"))
}

/// True for the two addresses whose streamed answers say what they used
/// only when the request asks: Chat Completions and the older Completions.
fn usage_on_request(tail: &str) -> bool {
    matches!(below_version(tail), "chat/completions" | "completions")
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Listed {
    Names(Vec<String>),
    Other(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct StreamOptions {
    #[serde(default)]
    include_usage: Option<bool>,
}

/// Check a JSON request, and give the models it names. `models`, where a
/// provider reads it as a list of models to fall back on, is held to the
/// same rules as `model`. With `streamed_usage`, a request for a streamed
/// answer also has to ask for its usage.
fn check_json(
    check: &Check<'_>,
    body: &[u8],
    streamed_usage: bool,
) -> Result<Vec<String>, Refusal> {
    const NOT_AN_OBJECT: Refusal = Refusal::Unreadable("the request body is not a JSON object");
    let text = std::str::from_utf8(body).map_err(|_| NOT_AN_OBJECT)?;
    let Members(members) = serde_json::from_str(text).map_err(|_| NOT_AN_OBJECT)?;
    let named = |name: &'static str| {
        members
            .iter()
            .filter(move |(key, _)| key == name)
            .map(|(_, raw)| raw.get())
    };
    let allowed = |model: &str| match check.models {
        Models::Allowed(patterns) => allows(patterns, model),
        Models::Any | Models::Named => true,
    };

    let mut found = Vec::new();
    let mut models = named("model");
    match (models.next(), models.next()) {
        (Some(raw), None) => match serde_json::from_str::<String>(raw) {
            Ok(model) if allowed(&model) => found.push(model),
            Ok(model) => return Err(Refusal::NotGranted(model)),
            Err(_) if check.reads_model() => {
                return Err(Refusal::NotNamed(
                    "the \"model\" of the request is not a string",
                ));
            }
            Err(_) => {}
        },
        _ if check.reads_model() => {
            return Err(Refusal::NotNamed(
                "the request must name exactly one model, as the top-level \"model\" of its JSON body",
            ));
        }
        _ => {}
    }

    for raw in named("models") {
        match serde_json::from_str(raw) {
            Ok(Listed::Names(names)) => {
                if let Some(other) = names.iter().find(|name| !allowed(name)) {
                    return Err(Refusal::NotGranted(other.clone()));
                }
                found.extend(names);
            }
            _ if check.reads_model() => {
                return Err(Refusal::NotNamed(
                    "the \"models\" of the request is not a list of model names",
                ));
            }
            _ => {}
        }
    }

    if streamed_usage {
        let streamed = named("stream").any(|raw| raw == "true");
        let mut options = named("stream_options").peekable();
        let asked = options.peek().is_some()
            && options.all(|raw| {
                serde_json::from_str::<StreamOptions>(raw)
                    .is_ok_and(|options| options.include_usage == Some(true))
            });
        if streamed && !asked {
            return Err(Refusal::UsageNotRequested);
        }
    }
    Ok(found)
}

/// Check the model a multipart form names in its one `model` field.
fn check_form(check: &Check<'_>, body: &[u8], boundary: &str) -> Result<Vec<String>, Refusal> {
    let field = model_field(body, boundary).map_err(|e| match e {
        crate::form::FormError::NotForm => Refusal::Unreadable(
            "the request body is not a multipart form divided by the boundary its Content-Type names",
        ),
        crate::form::FormError::NoModel => Refusal::NotNamed(
            "the request must name exactly one model, in the \"model\" field of its form",
        ),
    })?;
    let model = std::str::from_utf8(&body[field])
        .map_err(|_| Refusal::NotNamed("the \"model\" field of the form is not text"))?;
    if let Models::Allowed(patterns) = check.models
        && !allows(patterns, model)
    {
        return Err(Refusal::NotGranted(model.to_owned()));
    }
    Ok(vec![model.to_owned()])
}

/// Check a body that is held in memory, by the kind its request says it is.
fn check_body(
    check: &Check<'_>,
    content_type: &str,
    body: &[u8],
    streamed_usage: bool,
) -> Result<Vec<String>, Refusal> {
    match kind(content_type) {
        Some(Kind::Json) => check_json(check, body, streamed_usage),
        // Only the model is ever read from a form.
        Some(Kind::Form(_)) | None if !check.reads_model() => Err(Refusal::Unreadable(
            "a request to this address has a JSON body, and this one does not say it is JSON",
        )),
        Some(Kind::Form(Some(boundary))) => check_form(check, body, boundary),
        Some(Kind::Form(None)) => Err(Refusal::Unreadable(
            "the request is a multipart form whose Content-Type names no boundary",
        )),
        None => Err(Refusal::NotNamed(
            "the request body is neither JSON nor a multipart form, so it names no model the gateway can read",
        )),
    }
}

/// Let a request through if it passes `check`, and give it back ready to
/// forward: unread where nothing in its body matters, and otherwise with a
/// body of the bytes that arrived. `tail` is the path after `/<provider>/`.
pub(crate) async fn admit(
    check: &Check<'_>,
    surface: SurfaceKind,
    tail: &str,
    req: Request<Body>,
) -> Result<Admitted, Refusal> {
    let unread = |req, models| {
        Ok(Admitted {
            req,
            models,
            session: None,
        })
    };
    // A raw surface forwards an API the gateway knows nothing about.
    if !matches!(surface, SurfaceKind::OpenAi | SurfaceKind::Anthropic) {
        if check.reads_model() {
            return Err(Refusal::NotEnforceable(
                "the gateway cannot tell which model a request to this provider's own API is for",
            ));
        }
        if check.usage {
            return Err(Refusal::NotMeasurable(
                "the gateway cannot read what a request to this provider's own API used",
            ));
        }
        return unread(req, Vec::new());
    }
    // Over a WebSocket the model is named, or can be, in the messages the
    // client sends. For a key whose model matters they are read as they
    // pass, by `gate`; what a session used is read from the provider's
    // side either way, and counted when it ends.
    if is_upgrade(req.headers()) {
        if !check.reads_model() {
            return unread(req, Vec::new());
        }
        let (models, session) = session(check, surface, tail, &req)?;
        return Ok(Admitted {
            req,
            models,
            session: Some(session),
        });
    }
    match needs(req.method(), tail) {
        Ok(Needs::Nothing) => return unread(req, Vec::new()),
        Ok(Needs::Named(model)) => {
            if let Models::Allowed(patterns) = check.models
                && !allows(patterns, model)
            {
                return Err(Refusal::NotGranted(model.to_owned()));
            }
            let models = vec![model.to_owned()];
            return unread(req, models);
        }
        Ok(Needs::Body) => {}
        // Which model it is for matters only to some keys.
        Err(refusal) if check.reads_model() => return Err(refusal),
        Err(_) => return unread(req, Vec::new()),
    }
    let streamed_usage = check.usage && usage_on_request(tail);
    if !check.reads_model() && !streamed_usage {
        return unread(req, Vec::new());
    }

    let coded = req
        .headers()
        .get(CONTENT_ENCODING)
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
    if coded {
        return Err(Refusal::NotEnforceable(
            "the gateway does not read a compressed request",
        ));
    }
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();

    let (mut parts, body) = req.into_parts();
    let bytes: Bytes = axum::body::to_bytes(body, BODY_LIMIT)
        .await
        .map_err(|_| Refusal::TooLarge)?;
    let models = check_body(check, &content_type, &bytes, streamed_usage)?;

    // The body is whole now, whatever framing it arrived in.
    parts.headers.remove(TRANSFER_ENCODING);
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
    Ok(Admitted {
        req: Request::from_parts(parts, Body::from(bytes)),
        models,
        session: None,
    })
}

/// What kind of WebSocket session a request opens, and the model its
/// address names, for a key whose model matters. The two kinds the gateway
/// can read are told apart by their address; any other is refused.
fn session(
    check: &Check<'_>,
    surface: SurfaceKind,
    tail: &str,
    req: &Request<Body>,
) -> Result<(Vec<String>, Mode), Refusal> {
    const UNKNOWN: Refusal = Refusal::NotEnforceable(
        "the gateway cannot tell which model each message of a WebSocket session at this address is for",
    );
    let websocket = req
        .headers()
        .get(UPGRADE)
        .is_some_and(|protocol| protocol.as_bytes().eq_ignore_ascii_case(b"websocket"));
    if surface != SurfaceKind::OpenAi || !websocket || req.method() != Method::GET {
        return Err(UNKNOWN);
    }
    match below_version(tail) {
        // Each message names its own model.
        "responses" => Ok((Vec::new(), Mode::Responses)),
        // The session's model is in the address.
        "realtime" => {
            let model = model_in_query(req.uri().query().unwrap_or(""))?;
            if let Models::Allowed(patterns) = check.models
                && !allows(patterns, model)
            {
                return Err(Refusal::NotGranted(model.to_owned()));
            }
            Ok((vec![model.to_owned()], Mode::Realtime))
        }
        _ => Err(UNKNOWN),
    }
}

/// The one model a query names, as `?model=` does for a Realtime session.
/// A query the gateway might read differently from the provider is not
/// read at all: one with an escaped name, or more than one model.
fn model_in_query(query: &str) -> Result<&str, Refusal> {
    const UNREAD: Refusal =
        Refusal::NotNamed("the address must name exactly one model, plainly, as ?model= does");
    let mut found = None;
    for pair in query.split(['&', ';']) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name.contains(['%', '+']) {
            return Err(UNREAD);
        }
        if !name.eq_ignore_ascii_case("model") {
            continue;
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || "._:@/-".contains(c);
        if name != "model" || found.is_some() || value.is_empty() || !value.chars().all(plain) {
            return Err(UNREAD);
        }
        found = Some(value);
    }
    found.ok_or(UNREAD)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::{Access, Scope};

    fn rules(rules: &[&str]) -> Scope {
        Scope::parse(rules).unwrap()
    }

    fn patterns(scope: &Scope) -> &[Pattern] {
        match scope.access("openai") {
            Access::Matching(patterns) => patterns,
            other => panic!("expected a list of models, got {other:?}"),
        }
    }

    fn json(body: &str) -> Result<(), Refusal> {
        let scope = rules(&["openai/gpt-5*", "openai/o4"]);
        check_json(&Check::allowed(patterns(&scope)), body.as_bytes(), false).map(drop)
    }

    #[test]
    fn a_json_request_names_exactly_one_allowed_model() {
        assert_eq!(json(r#"{"model":"gpt-5-mini","messages":[]}"#), Ok(()));
        assert_eq!(json(r#"{"messages":[],"model":"o4"}"#), Ok(()));
        assert_eq!(
            json(r#"{"model":"gpt-4","messages":[]}"#),
            Err(Refusal::NotGranted("gpt-4".into()))
        );
        // No model, two models, or a model that is not a name.
        for body in [
            r#"{"messages":[]}"#,
            r#"{"model":"gpt-5","model":"gpt-4"}"#,
            r#"{"model":"gpt-4","model":"gpt-5"}"#,
            r#"{"model":["gpt-5"]}"#,
            r#"{"model":null}"#,
            r#"{"model":5}"#,
        ] {
            assert!(matches!(json(body), Err(Refusal::NotNamed(_))), "{body}");
        }
        // A model named further down is not the request's model.
        assert!(matches!(
            json(r#"{"requests":[{"params":{"model":"gpt-5"}}]}"#),
            Err(Refusal::NotNamed(_))
        ));
        assert_eq!(
            json(r#"{"model":"gpt-5","input":{"model":"gpt-4"}}"#),
            Ok(())
        );
    }

    #[test]
    fn a_member_name_is_read_as_a_provider_would_read_it() {
        // Escapes in a name are undone before it is compared, so a second
        // model cannot hide behind one, and neither can the only model.
        assert!(matches!(
            json(r#"{"model":"gpt-5","mod\u0065l":"gpt-4"}"#),
            Err(Refusal::NotNamed(_))
        ));
        assert_eq!(
            json(r#"{"mod\u0065l":"gpt-4"}"#),
            Err(Refusal::NotGranted("gpt-4".into()))
        );
        // So are escapes in the value.
        assert_eq!(json(r#"{"model":"gpt-\u0035-mini"}"#), Ok(()));
        assert_eq!(
            json(r#"{"model":"gpt-\u0034"}"#),
            Err(Refusal::NotGranted("gpt-4".into()))
        );
        // A name that differs only in case is another member.
        assert!(matches!(
            json(r#"{"Model":"gpt-5"}"#),
            Err(Refusal::NotNamed(_))
        ));
    }

    #[test]
    fn models_to_fall_back_on_are_held_to_the_same_rules() {
        assert_eq!(
            json(r#"{"model":"gpt-5","models":["gpt-5-mini","o4"]}"#),
            Ok(())
        );
        assert_eq!(json(r#"{"model":"gpt-5","models":[]}"#), Ok(()));
        assert_eq!(
            json(r#"{"model":"gpt-5","models":["gpt-5-mini","gpt-4"]}"#),
            Err(Refusal::NotGranted("gpt-4".into()))
        );
        for body in [
            r#"{"model":"gpt-5","models":"gpt-4"}"#,
            r#"{"model":"gpt-5","models":[{"id":"gpt-4"}]}"#,
            r#"{"model":"gpt-5","models":null}"#,
        ] {
            assert!(matches!(json(body), Err(Refusal::NotNamed(_))), "{body}");
        }
        // A list alone does not stand in for the model.
        assert!(matches!(
            json(r#"{"models":["gpt-5"]}"#),
            Err(Refusal::NotNamed(_))
        ));
    }

    #[test]
    fn a_body_that_is_not_a_json_object_is_refused() {
        for body in ["", "[]", "\"gpt-5\"", "{", "{\"model\":\"gpt-5\"} trailing"] {
            assert!(
                matches!(json(body), Err(Refusal::Unreadable(_))),
                "{body:?}"
            );
        }
        let scope = rules(&["openai/gpt-5*"]);
        assert!(matches!(
            check_json(
                &Check::allowed(patterns(&scope)),
                b"{\"model\":\"gpt-5\xff\"}",
                false
            ),
            Err(Refusal::Unreadable(_))
        ));
    }

    fn body_of(patterns: &[Pattern], content_type: &str, body: &[u8]) -> Result<(), Refusal> {
        check_body(&Check::allowed(patterns), content_type, body, false).map(drop)
    }

    fn form(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, value) in parts {
            body.extend(
                format!(
                    "--xyz\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                )
                .bytes(),
            );
        }
        body.extend(b"--xyz--\r\n");
        body
    }

    #[test]
    fn a_form_names_its_model_in_one_field() {
        let scope = rules(&["openai/whisper-*"]);
        let check = |parts: &[(&str, &str)]| {
            body_of(
                patterns(&scope),
                "multipart/form-data; boundary=xyz",
                &form(parts),
            )
        };
        assert_eq!(check(&[("file", "RIFF"), ("model", "whisper-1")]), Ok(()));
        assert_eq!(
            check(&[("model", "gpt-4o-transcribe"), ("file", "RIFF")]),
            Err(Refusal::NotGranted("gpt-4o-transcribe".into()))
        );
        assert!(matches!(
            check(&[("file", "RIFF")]),
            Err(Refusal::NotNamed(_))
        ));
        assert!(matches!(
            check(&[("model", "whisper-1"), ("model", "gpt-4o-transcribe")]),
            Err(Refusal::NotNamed(_))
        ));
        assert!(matches!(
            body_of(patterns(&scope), "multipart/form-data", &form(&[])),
            Err(Refusal::Unreadable(_))
        ));
        assert!(matches!(
            body_of(
                patterns(&scope),
                "multipart/form-data; boundary=other",
                &form(&[("model", "whisper-1")])
            ),
            Err(Refusal::Unreadable(_))
        ));
        // A body of some other kind names no model the gateway can read.
        assert!(matches!(
            body_of(patterns(&scope), "application/octet-stream", b"whisper-1"),
            Err(Refusal::NotNamed(_))
        ));
        assert!(matches!(
            body_of(patterns(&scope), "", b"{\"model\":\"whisper-1\"}"),
            Err(Refusal::NotNamed(_))
        ));
    }

    #[test]
    fn the_address_says_what_a_request_has_to_show() {
        let get = |tail| needs(&Method::GET, tail);
        let post = |tail| needs(&Method::POST, tail);

        assert_eq!(get("v1/models"), Ok(Needs::Nothing));
        assert_eq!(get("models/"), Ok(Needs::Nothing));
        assert_eq!(get("v1/models/gpt-5"), Ok(Needs::Named("gpt-5")));
        assert_eq!(
            get("v1/models/anthropic/claude-sonnet-5"),
            Ok(Needs::Named("anthropic/claude-sonnet-5"))
        );
        assert!(get("v1/models/gpt%2D5").is_err());
        assert_eq!(get("v1/responses/resp_1"), Ok(Needs::Nothing));
        assert_eq!(get("responses/resp_1/input_items"), Ok(Needs::Nothing));
        assert_eq!(post("v1/responses/resp_1/cancel"), Ok(Needs::Nothing));

        assert_eq!(post("v1/chat/completions"), Ok(Needs::Body));
        assert_eq!(post("v1/responses"), Ok(Needs::Body));
        assert_eq!(post("v1/messages"), Ok(Needs::Body));
        assert_eq!(post("v1/messages/batches"), Ok(Needs::Body));
        assert_eq!(post("v1/audio/transcriptions"), Ok(Needs::Body));
        // Not on the short list of requests that run nothing.
        assert_eq!(post("v1/responses/resp_1/other"), Ok(Needs::Body));
        assert!(get("v1/responses").is_err());
        assert!(get("v1/responses/resp_1/input_items/x").is_err());
        assert!(get("v1/messages/batches/b1/results").is_err());
        assert!(get("v1/files").is_err());
        assert!(needs(&Method::DELETE, "v1/responses/resp_1").is_err());
        assert!(needs(&Method::DELETE, "v1/models/gpt-5").is_err());
        assert!(needs(&Method::PUT, "v1/chat/completions").is_err());
    }

    #[test]
    fn a_limit_on_some_models_wants_the_model_named_and_no_more() {
        let check = Check {
            models: Models::Named,
            usage: false,
        };
        let read = |body: &str| check_json(&check, body.as_bytes(), false);
        // Any model will do, and the ones it may fall back on are told too.
        assert_eq!(read(r#"{"model":"anything"}"#), Ok(vec!["anything".into()]));
        assert_eq!(
            read(r#"{"model":"a","models":["b","c"]}"#),
            Ok(vec!["a".into(), "b".into(), "c".into()])
        );
        for body in [
            r#"{"messages":[]}"#,
            r#"{"model":"a","model":"b"}"#,
            r#"{"model":7}"#,
            r#"{"model":"a","models":"b"}"#,
        ] {
            assert!(matches!(read(body), Err(Refusal::NotNamed(_))), "{body}");
        }
        assert!(matches!(read("[]"), Err(Refusal::Unreadable(_))));
        assert_eq!(
            check_body(&check, "text/plain", b"{}", false).map(drop),
            Err(Refusal::NotNamed(
                "the request body is neither JSON nor a multipart form, so it names no model the gateway can read"
            ))
        );
    }

    #[test]
    fn a_limit_on_tokens_wants_a_streamed_answer_to_say_what_it_used() {
        let check = Check {
            models: Models::Any,
            usage: true,
        };
        let read = |body: &str| check_json(&check, body.as_bytes(), true);
        // Not streamed: the answer carries its usage without being asked.
        assert_eq!(read(r#"{"model":"a"}"#), Ok(vec!["a".into()]));
        assert_eq!(
            read(r#"{"model":"a","stream":false}"#),
            Ok(vec!["a".into()])
        );
        assert_eq!(
            read(r#"{"stream":true,"stream_options":{"include_usage":true},"model":"a"}"#),
            Ok(vec!["a".into()])
        );
        for body in [
            r#"{"model":"a","stream":true}"#,
            r#"{"model":"a","stream":true,"stream_options":{"include_usage":false}}"#,
            r#"{"model":"a","stream":true,"stream_options":{"include_usage":"yes"}}"#,
            r#"{"model":"a","stream":true,"stream_options":[]}"#,
            // Said twice, and one of them does not ask.
            r#"{"stream":true,"stream_options":{"include_usage":true},"stream_options":{}}"#,
            r#"{"stream":false,"stream":true}"#,
        ] {
            assert_eq!(read(body), Err(Refusal::UsageNotRequested), "{body}");
        }
        // Which model it is for does not matter to this key: a request
        // that names none, or two, is the provider's to answer.
        assert_eq!(read(r#"{"messages":[]}"#), Ok(Vec::new()));
        assert_eq!(read(r#"{"model":"a","model":"b"}"#), Ok(Vec::new()));
        assert_eq!(read(r#"{"model":5,"models":"x"}"#), Ok(Vec::new()));
        // Elsewhere nothing is asked of the stream.
        assert_eq!(
            check_json(&check, br#"{"model":"a","stream":true}"#, false),
            Ok(vec!["a".into()])
        );
        assert!(matches!(
            check_body(&check, "multipart/form-data; boundary=x", b"", true),
            Err(Refusal::Unreadable(_))
        ));
        assert!(matches!(
            check_body(&check, "", b"{}", true),
            Err(Refusal::Unreadable(_))
        ));
        assert!(usage_on_request("v1/chat/completions"));
        assert!(usage_on_request("completions/"));
        assert!(!usage_on_request("v1/responses"));
        assert!(!usage_on_request("v1/chat/completions/c1"));

        let answer = Refusal::UsageNotRequested.answer(&check);
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
        assert_eq!(answer.headers()["x-homebase-error"], "usage_not_requested");
    }

    #[tokio::test]
    async fn a_request_is_read_only_where_its_body_matters() {
        let usage = Check {
            models: Models::Any,
            usage: true,
        };
        // A body that would not pass is not looked at on another address.
        let unread = admit(
            &usage,
            SurfaceKind::OpenAi,
            "v1/embeddings",
            request(Method::POST, "application/json", "not json"),
        )
        .await
        .unwrap();
        assert!(unread.models.is_empty());
        // It still has the framing it arrived in: nothing was held.
        assert!(unread.req.headers().get(TRANSFER_ENCODING).is_some());
        // Nor is a request that has no model to name refused.
        let listing = admit(
            &usage,
            SurfaceKind::OpenAi,
            "v1/audio/voices",
            request(Method::GET, "", ""),
        )
        .await;
        assert!(listing.is_ok());
        let raw = admit(
            &usage,
            SurfaceKind::Raw,
            "v1/speak",
            request(Method::POST, "application/json", "{}"),
        )
        .await;
        assert!(matches!(raw.map(drop), Err(Refusal::NotMeasurable(_))));
        let read = admit(
            &usage,
            SurfaceKind::OpenAi,
            "v1/chat/completions",
            request(Method::POST, "application/json", r#"{"stream":true}"#),
        )
        .await;
        assert_eq!(read.map(drop), Err(Refusal::UsageNotRequested));

        // With nothing to ask of a request, nothing applies.
        let nothing = Check {
            models: Models::Any,
            usage: false,
        };
        assert!(!nothing.applies());
        assert!(usage.applies());
    }

    fn request(method: Method, content_type: &str, body: &'static str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri("/openai/v1/chat/completions")
            .header(CONTENT_TYPE, content_type)
            .header(TRANSFER_ENCODING, "chunked")
            .body(Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn an_admitted_request_carries_the_bytes_that_arrived() {
        let scope = rules(&["openai/gpt-5*"]);
        // Spacing, order and escapes are the client's, and stay.
        let sent = "{ \"messages\" : [ ] ,\n \"model\":\"gpt-\\u0035\" }";
        let req = request(Method::POST, "application/json", sent);
        let admitted = admit(
            &Check::allowed(patterns(&scope)),
            SurfaceKind::OpenAi,
            "v1/chat/completions",
            req,
        )
        .await
        .unwrap();
        assert_eq!(admitted.models, ["gpt-5"]);
        let admitted = admitted.req;
        assert_eq!(
            admitted.headers()[CONTENT_LENGTH],
            sent.len().to_string().as_str()
        );
        assert!(admitted.headers().get(TRANSFER_ENCODING).is_none());
        assert_eq!(admitted.headers()[CONTENT_TYPE], "application/json");
        let body = axum::body::to_bytes(admitted.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body, sent.as_bytes());
    }

    #[tokio::test]
    async fn a_websocket_session_is_opened_where_its_model_can_be_read() {
        let scope = rules(&["openai/gpt-5*", "openai/gpt-realtime"]);
        let check = Check::allowed(patterns(&scope));
        let open = |surface, method: Method, protocol: &'static str, uri: &'static str| async move {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(http::header::CONNECTION, "Upgrade")
                .header(UPGRADE, protocol)
                .body(Body::empty())
                .unwrap();
            let tail = uri
                .split('?')
                .next()
                .unwrap()
                .trim_start_matches("/openai/");
            admit(&check, surface, tail, req)
                .await
                .map(|admitted| (admitted.models, admitted.session))
        };
        let get = |uri| open(SurfaceKind::OpenAi, Method::GET, "websocket", uri);

        assert_eq!(
            get("/openai/v1/realtime?model=gpt-realtime").await,
            Ok((vec!["gpt-realtime".to_owned()], Some(Mode::Realtime)))
        );
        assert_eq!(
            get("/openai/v1/realtime?intent=x&model=gpt-realtime&a=b").await,
            Ok((vec!["gpt-realtime".to_owned()], Some(Mode::Realtime)))
        );
        assert_eq!(
            get("/openai/v1/responses").await,
            Ok((Vec::new(), Some(Mode::Responses)))
        );
        assert_eq!(
            get("/openai/v1/realtime?model=gpt-4o-realtime").await,
            Err(Refusal::NotGranted("gpt-4o-realtime".to_owned()))
        );
        // A query the provider might read another way is not read.
        for unread in [
            "/openai/v1/realtime",
            "/openai/v1/realtime?intent=transcription",
            "/openai/v1/realtime?model=",
            "/openai/v1/realtime?model=gpt-realtime&model=gpt-4o-realtime",
            "/openai/v1/realtime?model=gpt-realtime;model=gpt-4o-realtime",
            "/openai/v1/realtime?model=gpt-realtime&mod%65l=gpt-4o-realtime",
            "/openai/v1/realtime?model=gpt-realtime&Model=gpt-4o-realtime",
            "/openai/v1/realtime?model=gpt%2Drealtime",
            "/openai/v1/realtime?model=gpt-realtime+x",
        ] {
            assert!(
                matches!(get(unread).await, Err(Refusal::NotNamed(_))),
                "{unread}"
            );
        }
        // Nor a session at an address the gateway does not know, in another
        // protocol, or on a format that has none.
        assert!(matches!(
            get("/openai/v1/realtime/calls?model=gpt-realtime").await,
            Err(Refusal::NotEnforceable(_))
        ));
        assert!(matches!(
            open(
                SurfaceKind::OpenAi,
                Method::GET,
                "h2c",
                "/openai/v1/responses"
            )
            .await,
            Err(Refusal::NotEnforceable(_))
        ));
        assert!(matches!(
            open(
                SurfaceKind::OpenAi,
                Method::POST,
                "websocket",
                "/openai/v1/responses"
            )
            .await,
            Err(Refusal::NotEnforceable(_))
        ));
        assert!(matches!(
            open(
                SurfaceKind::Anthropic,
                Method::GET,
                "websocket",
                "/openai/v1/responses"
            )
            .await,
            Err(Refusal::NotEnforceable(_))
        ));

        // A key whose model does not matter opens any session, unread.
        let nothing = Check {
            models: Models::Any,
            usage: true,
        };
        let req = Request::builder()
            .uri("/openai/v1/realtime")
            .header(http::header::CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .body(Body::empty())
            .unwrap();
        let admitted = admit(&nothing, SurfaceKind::OpenAi, "v1/realtime", req)
            .await
            .unwrap();
        assert_eq!(admitted.session, None);
    }

    #[tokio::test]
    async fn what_cannot_be_judged_is_refused() {
        let scope = rules(&["openai/gpt-5*"]);
        let patterns = patterns(&scope);
        let ok = r#"{"model":"gpt-5"}"#;
        let check = Check::allowed(patterns);
        let try_at = |surface, req| async move {
            admit(&check, surface, "v1/chat/completions", req)
                .await
                .map(drop)
        };

        let raw = try_at(
            SurfaceKind::Raw,
            request(Method::POST, "application/json", ok),
        )
        .await;
        assert!(matches!(raw, Err(Refusal::NotEnforceable(_))));

        let mut socket = request(Method::GET, "application/json", "");
        socket.headers_mut().insert(
            http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        socket
            .headers_mut()
            .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        let upgraded = try_at(SurfaceKind::OpenAi, socket).await;
        assert!(matches!(upgraded, Err(Refusal::NotEnforceable(_))));

        let mut packed = request(Method::POST, "application/json", ok);
        packed
            .headers_mut()
            .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let coded = try_at(SurfaceKind::OpenAi, packed).await;
        assert!(matches!(coded, Err(Refusal::NotEnforceable(_))));

        let refused = try_at(
            SurfaceKind::Anthropic,
            request(Method::POST, "application/json", r#"{"model":"claude"}"#),
        )
        .await;
        assert_eq!(refused.err(), Some(Refusal::NotGranted("claude".into())));

        // Each refusal has its own name and a status that says whose fault.
        let answer = Refusal::NotGranted("gpt-4".into()).answer(&check);
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        assert_eq!(answer.headers()["x-homebase-error"], "model_not_granted");
        assert_eq!(
            Refusal::TooLarge.answer(&check).status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            Refusal::Unreadable("x").answer(&check).status(),
            StatusCode::BAD_REQUEST
        );
    }
}
