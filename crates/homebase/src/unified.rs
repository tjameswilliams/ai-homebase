//! One address for every provider: `/v1/...`.
//!
//! A client configured with the gateway's `/v1` sees the models of all
//! providers, named `<provider>/<model>`, and its requests are routed by that
//! prefix. Nothing else about a request changes: it is handed to the same
//! per-provider path as `/<provider>/v1/...`, with only the `model` value in
//! its body shortened to the provider's own name for the model. The body is
//! a JSON object, or a multipart form (transcriptions, image edits) with a
//! `model` field.
//!
//! Finding the model means reading the request body first, so this address
//! holds a request in memory (up to [`BODY_LIMIT`]) before forwarding it.
//! Responses are streamed exactly as on the per-provider addresses, and
//! larger uploads belong on those addresses.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use futures_util::future::join_all;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

use crate::form::{FormError, Kind, kind, model_field};
use crate::gateway::{Gateway, Snapshot};
use crate::proxy::gateway_error;
use crate::scope::{Access, Scope};

/// The path segment this address lives under. It is a reserved provider name.
pub const PREFIX: &str = "v1";

/// The largest request body this address will read to find the model.
pub const BODY_LIMIT: usize = 64 * 1024 * 1024;

/// How long one provider may take to list its models before it is left out.
const LISTING_TIMEOUT: Duration = Duration::from_secs(15);

const HOW: &str = "name the model as <provider>/<model>, as listed by GET /v1/models";

/// Split `<provider>/<model>` if the provider is registered.
fn split<'a>(snapshot: &Snapshot, model: &'a str) -> Option<(&'a str, &'a str)> {
    let (provider, rest) = model.split_once('/')?;
    (!rest.is_empty() && snapshot.providers.contains_key(provider)).then_some((provider, rest))
}

/// The members of a JSON object, in order, each value kept as written. A
/// name is kept as it reads once its escapes are undone.
pub(crate) struct Members<'a>(pub(crate) Vec<(String, &'a RawValue)>);

impl<'de> serde::Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Collect;
        impl<'de> Visitor<'de> for Collect {
            type Value = Members<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                while let Some(member) = map.next_entry::<String, &'de RawValue>()? {
                    members.push(member);
                }
                Ok(Members(members))
            }
        }
        deserializer.deserialize_map(Collect)
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum BodyError {
    NotJson,
    NotForm,
    NoModel,
    UnknownModel(String),
}

impl From<FormError> for BodyError {
    fn from(error: FormError) -> Self {
        match error {
            FormError::NotForm => BodyError::NotForm,
            FormError::NoModel => BodyError::NoModel,
        }
    }
}

/// Find the provider a JSON request body names, and return the body with the
/// model shortened to the provider's own name for it. Every other value is
/// copied byte for byte.
pub(crate) fn reroute(snapshot: &Snapshot, body: &[u8]) -> Result<(String, Vec<u8>), BodyError> {
    let text = std::str::from_utf8(body).map_err(|_| BodyError::NotJson)?;
    let Members(members) = serde_json::from_str(text).map_err(|_| BodyError::NotJson)?;
    let mut models = members.iter().filter(|(key, _)| key == "model");
    let (Some((_, raw)), None) = (models.next(), models.next()) else {
        return Err(BodyError::NoModel);
    };
    let model: String = serde_json::from_str(raw.get()).map_err(|_| BodyError::NoModel)?;
    let Some((provider, rest)) = split(snapshot, &model) else {
        return Err(BodyError::UnknownModel(model));
    };

    let mut out = Vec::with_capacity(body.len());
    out.push(b'{');
    for (i, (key, value)) in members.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        // Serialising a string cannot fail.
        out.extend(serde_json::to_vec(key).unwrap_or_default());
        out.push(b':');
        if key == "model" {
            out.extend(serde_json::to_vec(rest).unwrap_or_default());
        } else {
            out.extend(value.get().as_bytes());
        }
    }
    out.push(b'}');
    Ok((provider.to_owned(), out))
}

/// Find the provider a multipart form names in its `model` field, and return
/// the form with that value shortened to the provider's own name for the
/// model. The shorter name is the end of the longer one, so the form is the
/// same bytes with a few left out, and nothing is copied.
pub(crate) fn reroute_form(
    snapshot: &Snapshot,
    body: &Bytes,
    boundary: &str,
) -> Result<(String, [Bytes; 2]), BodyError> {
    let field = model_field(body, boundary)?;
    let model = std::str::from_utf8(&body[field.clone()]).map_err(|_| BodyError::NoModel)?;
    let Some((provider, rest)) = split(snapshot, model) else {
        return Err(BodyError::UnknownModel(model.to_owned()));
    };
    let kept = [
        body.slice(..field.start),
        body.slice(field.end - rest.len()..),
    ];
    Ok((provider.to_owned(), kept))
}

fn with_path(uri: &Uri, path: &str) -> Result<Uri, http::Error> {
    let path_and_query = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    Uri::builder().path_and_query(path_and_query).build()
}

fn unknown_model(model: &str) -> Response<Body> {
    gateway_error(
        StatusCode::NOT_FOUND,
        "unknown_model",
        &format!("no provider is registered for the model {model:?}; {HOW}"),
    )
}

/// Turn a request for `/v1/<tail>` into the same request for one provider's
/// `/<provider>/v1/<tail>`, or answer it here. `scope` is what the caller's
/// key may reach, when it has a key: the list of models is the gateway's
/// own answer, so it shows such a caller only those. Whether a request is
/// let through is decided where every request is, once it has a provider.
pub(crate) async fn prepare(
    gateway: &Arc<Gateway>,
    snapshot: &Snapshot,
    scope: Option<&Scope>,
    req: Request<Body>,
    tail: &str,
) -> Result<Request<Body>, Response<Body>> {
    let tail = tail.trim_end_matches('/');
    if tail == "models" && req.method() == Method::GET {
        return Err(list_models(gateway, snapshot, scope).await);
    }
    // One model: GET /v1/models/<provider>/<model>.
    if let Some(model) = tail.strip_prefix("models/") {
        let Some((provider, rest)) = split(snapshot, model) else {
            return Err(unknown_model(model));
        };
        let (mut parts, body) = req.into_parts();
        parts.uri = with_path(&parts.uri, &format!("/{provider}/v1/models/{rest}"))
            .map_err(|e| gateway_error(StatusCode::BAD_REQUEST, "invalid_path", &e.to_string()))?;
        return Ok(Request::from_parts(parts, body));
    }

    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let Some(kind) = kind(&content_type) else {
        return Err(gateway_error(
            StatusCode::BAD_REQUEST,
            "provider_not_named",
            "this address picks the provider from the model named in a JSON body or a multipart form; send other requests to /<provider>/v1/...",
        ));
    };

    let (mut parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, BODY_LIMIT).await else {
        return Err(gateway_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "the request body could not be read, or is larger than this address accepts; send large uploads to /<provider>/v1/...",
        ));
    };
    let routed = match kind {
        Kind::Json => reroute(snapshot, &bytes)
            .map(|(provider, body)| (provider, body.len(), Body::from(body))),
        Kind::Form(None) => Err(BodyError::NotForm),
        Kind::Form(Some(boundary)) => {
            reroute_form(snapshot, &bytes, boundary).map(|(provider, kept)| {
                let length = kept.iter().map(Bytes::len).sum();
                let kept = futures_util::stream::iter(kept.map(Ok::<_, Infallible>));
                (provider, length, Body::from_stream(kept))
            })
        }
    };
    let (provider, length, body) = match routed {
        Ok(routed) => routed,
        Err(BodyError::NotJson) => {
            return Err(gateway_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "the request body is not a JSON object",
            ));
        }
        Err(BodyError::NotForm) => {
            return Err(gateway_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "the request body is not a multipart form divided by the boundary its Content-Type names",
            ));
        }
        Err(BodyError::NoModel) => {
            return Err(gateway_error(
                StatusCode::BAD_REQUEST,
                "provider_not_named",
                &format!("the request names no model; {HOW}"),
            ));
        }
        Err(BodyError::UnknownModel(model)) => return Err(unknown_model(&model)),
    };
    parts.uri = with_path(&parts.uri, &format!("/{provider}/v1/{tail}"))
        .map_err(|e| gateway_error(StatusCode::BAD_REQUEST, "invalid_path", &e.to_string()))?;
    // The body changed length, and is no longer chunked.
    parts.headers.remove(TRANSFER_ENCODING);
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(length));
    Ok(Request::from_parts(parts, body))
}

/// The models of every enabled provider, each named `<provider>/<model>`.
///
/// The answer carries the fields of both the OpenAI and the Anthropic model
/// list, so a client of either kind can read it. A provider that cannot be
/// asked right now is left out and named in `x-homebase-skipped`. A caller
/// whose key reaches only some providers and models is shown only those,
/// and a provider it cannot reach is not asked.
async fn list_models(
    gateway: &Arc<Gateway>,
    snapshot: &Snapshot,
    scope: Option<&Scope>,
) -> Response<Body> {
    let reaches = |provider: &str, model: &str| scope.is_none_or(|s| s.reaches(provider, model));
    let names: Vec<&String> = snapshot
        .providers
        .iter()
        .filter(|(_, entry)| {
            entry.enabled && (entry.provider.openai.is_some() || entry.provider.anthropic.is_some())
        })
        .map(|(name, _)| name)
        .filter(|name| scope.is_none_or(|s| s.access(name) != Access::Refused))
        .collect();
    let listings = join_all(names.iter().map(|name| async move {
        match tokio::time::timeout(LISTING_TIMEOUT, gateway.models(name, false)).await {
            Ok(Ok(view)) => Ok(view.models),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no answer in time".to_owned()),
        }
    }))
    .await;

    let mut data = Vec::new();
    let mut skipped = Vec::new();
    for (name, listing) in names.iter().zip(listings) {
        match listing {
            Ok(models) => data.extend(models.into_iter().filter(|model| reaches(name, model)).map(
                |model| {
                    serde_json::json!({
                        "id": format!("{name}/{model}"),
                        "object": "model",
                        "type": "model",
                        "display_name": format!("{model} ({name})"),
                        "owned_by": name,
                        "created": 0,
                        "created_at": "1970-01-01T00:00:00Z",
                    })
                },
            )),
            Err(error) => {
                tracing::warn!(provider = %name, %error, "left out of the combined model list");
                skipped.push(name.as_str());
            }
        }
    }
    let id = |entry: Option<&serde_json::Value>| entry.and_then(|m| m.get("id")).cloned();
    let body = serde_json::json!({
        "object": "list",
        "first_id": id(data.first()),
        "last_id": id(data.last()),
        "has_more": false,
        "data": data,
    });
    let mut resp = Response::new(Body::from(body.to_string()));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if !skipped.is_empty()
        && let Ok(value) = HeaderValue::try_from(skipped.join(","))
    {
        resp.headers_mut().insert("x-homebase-skipped", value);
    }
    resp
}
