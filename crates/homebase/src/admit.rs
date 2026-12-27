//! Reading a request before it is forwarded, for a client key that may use
//! only some of a provider's models.
//!
//! Every other request passes through the gateway unread. This path exists
//! because such a key's request cannot be judged from its address: the
//! model is in the body. So the body is held, the model it names is checked
//! against the key's rules, and the same bytes are then sent on. Nothing is
//! rewritten here.
//!
//! The rule is to refuse what cannot be judged. A request is forwarded only
//! if it names exactly one model, at the top of a JSON object or in the
//! `model` field of a form, and that model is allowed; or if it is one of
//! the few requests known to run no model at all. A body is read to its end
//! before a byte of it is sent, because a second `model` member further on
//! would otherwise reach the provider, and which of the two a provider
//! honours is not for the gateway to guess.

use axum::body::Body;
use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use serde::Deserialize;

use crate::form::{Kind, kind, model_field};
use crate::proxy::{gateway_error, is_upgrade};
use crate::route::SurfaceKind;
use crate::scope::{Pattern, allows};
use crate::unified::{BODY_LIMIT, Members};

const HOW: &str = "this client key may use only some of this provider's models, so the gateway has to read which one a request is for";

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
            Refusal::Unreadable(_) => "invalid_request",
            Refusal::TooLarge => "body_too_large",
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            Refusal::NotGranted(_) | Refusal::NotNamed(_) | Refusal::NotEnforceable(_) => {
                StatusCode::FORBIDDEN
            }
            Refusal::Unreadable(_) => StatusCode::BAD_REQUEST,
            Refusal::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    fn message(&self) -> String {
        match self {
            Refusal::NotGranted(model) => format!(
                "this client key may not use the model {model:?} at this provider; an administrator allows it with: homebase client scope <client> --add <provider>/<model>"
            ),
            Refusal::NotNamed(why) | Refusal::NotEnforceable(why) | Refusal::Unreadable(why) => {
                format!("{why}; {HOW}")
            }
            Refusal::TooLarge => format!(
                "the request body could not be read, or is larger than {} MiB; {HOW}",
                BODY_LIMIT / (1024 * 1024)
            ),
        }
    }

    pub(crate) fn answer(&self) -> Response<Body> {
        gateway_error(self.status(), self.kind(), &self.message())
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

#[derive(Deserialize)]
#[serde(untagged)]
enum Listed {
    Names(Vec<String>),
    Other(serde::de::IgnoredAny),
}

/// Check the model a JSON request names. `models`, where a provider reads
/// it as a list of models to fall back on, is held to the same rules.
fn check_json(patterns: &[Pattern], body: &[u8]) -> Result<(), Refusal> {
    const NOT_AN_OBJECT: Refusal = Refusal::Unreadable("the request body is not a JSON object");
    let text = std::str::from_utf8(body).map_err(|_| NOT_AN_OBJECT)?;
    let Members(members) = serde_json::from_str(text).map_err(|_| NOT_AN_OBJECT)?;

    let mut models = members.iter().filter(|(key, _)| key == "model");
    let (Some((_, raw)), None) = (models.next(), models.next()) else {
        return Err(Refusal::NotNamed(
            "the request must name exactly one model, as the top-level \"model\" of its JSON body",
        ));
    };
    let model: String = serde_json::from_str(raw.get())
        .map_err(|_| Refusal::NotNamed("the \"model\" of the request is not a string"))?;
    if !allows(patterns, &model) {
        return Err(Refusal::NotGranted(model));
    }

    for (_, raw) in members.iter().filter(|(key, _)| key == "models") {
        match serde_json::from_str(raw.get()) {
            Ok(Listed::Names(names)) => {
                if let Some(other) = names.into_iter().find(|name| !allows(patterns, name)) {
                    return Err(Refusal::NotGranted(other));
                }
            }
            _ => {
                return Err(Refusal::NotNamed(
                    "the \"models\" of the request is not a list of model names",
                ));
            }
        }
    }
    Ok(())
}

/// Check the model a multipart form names in its one `model` field.
fn check_form(patterns: &[Pattern], body: &[u8], boundary: &str) -> Result<(), Refusal> {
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
    if !allows(patterns, model) {
        return Err(Refusal::NotGranted(model.to_owned()));
    }
    Ok(())
}

/// Check a body that is held in memory, by the kind its request says it is.
fn check_body(patterns: &[Pattern], content_type: &str, body: &[u8]) -> Result<(), Refusal> {
    match kind(content_type) {
        Some(Kind::Json) => check_json(patterns, body),
        Some(Kind::Form(Some(boundary))) => check_form(patterns, body, boundary),
        Some(Kind::Form(None)) => Err(Refusal::Unreadable(
            "the request is a multipart form whose Content-Type names no boundary",
        )),
        None => Err(Refusal::NotNamed(
            "the request body is neither JSON nor a multipart form, so it names no model the gateway can read",
        )),
    }
}

/// Let a request through if the model it is for is one of `patterns`, and
/// give it back ready to forward, its body the bytes that arrived. `tail`
/// is the path after `/<provider>/`.
pub(crate) async fn admit(
    patterns: &[Pattern],
    surface: SurfaceKind,
    tail: &str,
    req: Request<Body>,
) -> Result<Request<Body>, Refusal> {
    // A raw surface forwards an API the gateway knows nothing about.
    if !matches!(surface, SurfaceKind::OpenAi | SurfaceKind::Anthropic) {
        return Err(Refusal::NotEnforceable(
            "the gateway cannot tell which model a request to this provider's own API is for",
        ));
    }
    // Over a WebSocket the model is named, or changed, in messages the
    // gateway relays without reading what the client sends.
    if is_upgrade(req.headers()) {
        return Err(Refusal::NotEnforceable(
            "the gateway cannot tell which model each message of a WebSocket session is for",
        ));
    }
    match needs(req.method(), tail)? {
        Needs::Nothing => return Ok(req),
        Needs::Named(model) => {
            return if allows(patterns, model) {
                Ok(req)
            } else {
                Err(Refusal::NotGranted(model.to_owned()))
            };
        }
        Needs::Body => {}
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
    check_body(patterns, &content_type, &bytes)?;

    // The body is whole now, whatever framing it arrived in.
    parts.headers.remove(TRANSFER_ENCODING);
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
    Ok(Request::from_parts(parts, Body::from(bytes)))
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
        check_json(patterns(&scope), body.as_bytes())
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
            check_json(patterns(&scope), b"{\"model\":\"gpt-5\xff\"}"),
            Err(Refusal::Unreadable(_))
        ));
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
            check_body(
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
            check_body(patterns(&scope), "multipart/form-data", &form(&[])),
            Err(Refusal::Unreadable(_))
        ));
        assert!(matches!(
            check_body(
                patterns(&scope),
                "multipart/form-data; boundary=other",
                &form(&[("model", "whisper-1")])
            ),
            Err(Refusal::Unreadable(_))
        ));
        // A body of some other kind names no model the gateway can read.
        assert!(matches!(
            check_body(patterns(&scope), "application/octet-stream", b"whisper-1"),
            Err(Refusal::NotNamed(_))
        ));
        assert!(matches!(
            check_body(patterns(&scope), "", b"{\"model\":\"whisper-1\"}"),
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
            patterns(&scope),
            SurfaceKind::OpenAi,
            "v1/chat/completions",
            req,
        )
        .await
        .unwrap();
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
    async fn what_cannot_be_judged_is_refused() {
        let scope = rules(&["openai/gpt-5*"]);
        let patterns = patterns(&scope);
        let ok = r#"{"model":"gpt-5"}"#;
        let try_at = |surface, req| admit(patterns, surface, "v1/chat/completions", req);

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
        let answer = Refusal::NotGranted("gpt-4".into()).answer();
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        assert_eq!(answer.headers()["x-homebase-error"], "model_not_granted");
        assert_eq!(
            Refusal::TooLarge.answer().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            Refusal::Unreadable("x").answer().status(),
            StatusCode::BAD_REQUEST
        );
    }
}
