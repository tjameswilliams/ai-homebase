//! The pages a person uses in a browser: approving a change and enrolling a
//! passkey (here), the status page and its sign-in ([`status`]), and the
//! page where a provider key is entered ([`key`]).
//!
//! They are plain HTML written here, with a little script each. Nothing is
//! loaded from anywhere else. These are the only routes of the gateway that
//! take no client key: what they guard is guarded by a passkey, by a
//! session a passkey or a one-time link started, or by a link that cannot
//! be guessed.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use homebase_api::{PendingChange, PendingState};
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY};
use http::{HeaderValue, StatusCode};
use serde::Serialize;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::admin::ApiError;
use crate::gateway::{Applied, Gateway};

mod key;
mod status;

pub fn router() -> Router<Arc<Gateway>> {
    Router::new()
        .merge(status::router())
        .merge(key::router())
        .route("/ui/approve/{id}", get(approve_page))
        .route("/ui/approve/{id}/begin", post(approve_begin))
        .route("/ui/approve/{id}/finish", post(approve_finish))
        .route("/ui/approve/{id}/deny", post(approve_deny))
        .route("/ui/enrol/{code}", get(enrol_page))
        .route("/ui/enrol/{code}/begin", post(enrol_begin))
        .route("/ui/enrol/{code}/finish", post(enrol_finish))
}

type Api<T> = Result<Json<T>, ApiError>;

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

/// Text made safe to put inside an element or a quoted attribute.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
:root { color-scheme: light dark; --line: #8884; --dim: #777; --bad: #b3261e; --good: #1b7f3b; }
* { box-sizing: border-box; }
body { font: 16px/1.5 system-ui, sans-serif; margin: 0; padding: 24px 16px 48px; }
main { max-width: 640px; margin: 0 auto; }
.brand { color: var(--dim); font-size: 14px; letter-spacing: .04em; text-transform: uppercase; }
h1 { font-size: 22px; line-height: 1.3; margin: 8px 0 16px; overflow-wrap: anywhere; }
dl { margin: 0 0 16px; border-top: 1px solid var(--line); }
dl div { padding: 10px 0; border-bottom: 1px solid var(--line); }
dt { color: var(--dim); font-size: 14px; }
dd { margin: 2px 0 0; overflow-wrap: anywhere; }
p { margin: 0 0 16px; }
.dim { color: var(--dim); font-size: 14px; }
.buttons { display: flex; gap: 12px; flex-wrap: wrap; margin: 24px 0 16px; }
button { font: inherit; padding: 12px 20px; border-radius: 10px; border: 1px solid var(--line); background: transparent; color: inherit; cursor: pointer; }
button.main { background: #1a56db; border-color: #1a56db; color: #fff; font-weight: 600; }
button:disabled { opacity: .5; cursor: default; }
#said { min-height: 24px; }
#said.bad { color: var(--bad); }
#said.good { color: var(--good); font-weight: 600; }
code.secret { display: block; padding: 12px; border: 1px solid var(--line); border-radius: 8px; overflow-wrap: anywhere; user-select: all; margin: 8px 0 16px; }
a { color: #1a56db; }
h2 { font-size: 14px; letter-spacing: .04em; text-transform: uppercase; color: var(--dim); margin: 32px 0 8px; }
.bad { color: var(--bad); }
.good { color: var(--good); }
button.small { padding: 6px 12px; border-radius: 8px; font-size: 14px; }
button.plain { padding: 0; border: 0; color: #1a56db; text-decoration: underline; font-size: inherit; }
.card { border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; margin: 0 0 12px; }
.card .head { display: flex; gap: 8px; align-items: baseline; flex-wrap: wrap; }
.card .head strong { font-size: 17px; overflow-wrap: anywhere; }
.card .head .grow { flex: 1; }
.card dl { border-top: 0; margin: 6px 0 0; }
.card dl div { padding: 4px 0; border-bottom: 0; display: grid; grid-template-columns: 96px 1fr; gap: 8px; }
.card dd { margin: 0; }
.tag { font-size: 12px; padding: 1px 8px; border: 1px solid var(--line); border-radius: 999px; color: var(--dim); }
label { display: block; color: var(--dim); font-size: 14px; margin: 0 0 4px; }
input { font: inherit; width: 100%; padding: 12px; border-radius: 10px; border: 1px solid var(--line); background: transparent; color: inherit; }
@media (prefers-color-scheme: dark) { a, button.plain { color: #7aa7ff; } }
"#;

/// What both pages' scripts share: the encoding passkeys travel in, and a
/// POST to an address under this page's own.
const SHARED: &str = r#"
const said = document.getElementById('said');
function say(text, kind) { said.textContent = text; said.className = kind || ''; }
function bytes(text) {
  const plain = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(plain, c => c.charCodeAt(0));
}
function text(buffer) {
  let plain = '';
  for (const byte of new Uint8Array(buffer)) plain += String.fromCharCode(byte);
  return btoa(plain).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function post(step, body) {
  const answer = await fetch(location.pathname.replace(/\/$/, '') + '/' + step, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
  const read = await answer.json().catch(() => ({}));
  if (!answer.ok) throw new Error((read.error && read.error.message) || 'the gateway answered ' + answer.status);
  return read;
}
async function assertion(asked) {
  asked.challenge = bytes(asked.challenge);
  for (const allowed of asked.allowCredentials || []) allowed.id = bytes(allowed.id);
  const passkey = await navigator.credentials.get({ publicKey: asked });
  const response = passkey.response;
  return {
    id: passkey.id,
    rawId: text(passkey.rawId),
    type: passkey.type,
    response: {
      authenticatorData: text(response.authenticatorData),
      clientDataJSON: text(response.clientDataJSON),
      signature: text(response.signature),
      userHandle: response.userHandle ? text(response.userHandle) : null,
    },
  };
}
function needsPasskeys() {
  if (!window.PublicKeyCredential) say('This browser cannot use passkeys.', 'bad');
}
function why(error) {
  if (error && error.name === 'NotAllowedError') return 'Nothing was done: the passkey prompt was dismissed or timed out.';
  if (error && error.name === 'SecurityError') return 'This page is not open at the address the passkeys belong to.';
  if (error && error.name === 'InvalidStateError') return 'This device already has a passkey for this gateway.';
  return (error && error.message) || String(error);
}
function wrongPlace(origin) {
  if (!origin || origin === location.origin) return false;
  say('Open this page at ' + origin + ': the passkeys of this gateway belong to that address, and a browser will not use them here.', 'bad');
  return true;
}
for (const stamp of document.querySelectorAll('time')) {
  stamp.textContent = new Date(Number(stamp.dataset.at) * 1000).toLocaleString();
}
"#;

const APPROVE: &str = r#"
const approve = document.getElementById('approve');
const deny = document.getElementById('deny');
needsPasskeys();
function finished() { for (const button of [approve, deny]) if (button) button.disabled = true; }
function reveal(label, value) {
  const note = document.createElement('p');
  note.textContent = label;
  const secret = document.createElement('code');
  secret.className = 'secret';
  secret.textContent = value;
  said.after(note, secret);
}
if (approve) approve.addEventListener('click', async () => {
  if (wrongPlace(document.body.dataset.origin)) return;
  approve.disabled = true;
  say('Waiting for the passkey…');
  try {
    const done = await post('finish', await assertion((await post('begin')).publicKey));
    finished();
    if (done.state !== 'approved') {
      say('Approved, but the change could not be made: ' + (done.note || 'see the gateway log') + '.', 'bad');
      return;
    }
    say('Approved. The change is made.', 'good');
    if (done.client_key) reveal('The new client key. It is shown this once and cannot be read again:', done.client_key);
    if (done.enrol_url) {
      const next = document.createElement('p');
      const link = document.createElement('a');
      link.href = done.enrol_url;
      link.textContent = 'Enrol the new passkey';
      next.append(link, ' on the device it belongs to. The link works once, for fifteen minutes.');
      said.after(next);
    }
  } catch (error) {
    approve.disabled = false;
    say(why(error), 'bad');
  }
});
if (deny) deny.addEventListener('click', async () => {
  deny.disabled = true;
  try {
    await post('deny');
    finished();
    say('Denied. Nothing was changed.', 'good');
  } catch (error) {
    deny.disabled = false;
    say(why(error), 'bad');
  }
});
"#;

const ENROL: &str = r#"
const enrol = document.getElementById('enrol');
needsPasskeys();
if (enrol) enrol.addEventListener('click', async () => {
  enrol.disabled = true;
  say('Waiting for the passkey…');
  try {
    const asked = (await post('begin')).publicKey;
    asked.challenge = bytes(asked.challenge);
    asked.user.id = bytes(asked.user.id);
    for (const known of asked.excludeCredentials || []) known.id = bytes(known.id);
    const passkey = await navigator.credentials.create({ publicKey: asked });
    const response = passkey.response;
    const done = await post('finish', {
      id: passkey.id,
      rawId: text(passkey.rawId),
      type: passkey.type,
      response: {
        attestationObject: text(response.attestationObject),
        clientDataJSON: text(response.clientDataJSON),
        transports: response.getTransports ? response.getTransports() : null,
      },
    });
    say('The passkey "' + done.name + '" is enrolled. Sensitive changes to this gateway now wait for it.', 'good');
  } catch (error) {
    enrol.disabled = false;
    say(why(error), 'bad');
  }
});
"#;

/// A whole page. `body` is trusted HTML built here; everything that came
/// from outside is escaped before it gets there.
fn page(
    status: StatusCode,
    title: &str,
    origin: Option<&str>,
    body: &str,
    script: &str,
) -> Response {
    let nonce = crate::gateway::page_nonce();
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{title} · homebase</title>
<style nonce="{nonce}">{STYLE}</style>
</head>
<body data-origin="{origin}">
<main>
<div class="brand">homebase</div>
{body}
<p id="said" role="status"></p>
</main>
<script nonce="{nonce}">{SHARED}{script}</script>
</body>
</html>
"#,
        title = escape(title),
        origin = escape(origin.unwrap_or_default()),
    );
    let policy = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    let mut response = (status, html).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // The address of the enrolment page is itself the permission to enrol.
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(policy) = HeaderValue::from_str(&policy) {
        headers.insert(CONTENT_SECURITY_POLICY, policy);
    }
    response
}

fn stamp(at: i64) -> String {
    format!(r#"<time data-at="{at}">{at}</time>"#)
}

// ---------------------------------------------------------------------------
// Approving
// ---------------------------------------------------------------------------

async fn approve_page(State(gw): State<Arc<Gateway>>, Path(id): Path<String>) -> Response {
    let (change, origin) = match (gw.pending_change(&id), gw.approvals()) {
        (Ok(change), Ok(approvals)) => (change, approvals.origin),
        _ => {
            return page(
                StatusCode::NOT_FOUND,
                "No such change",
                None,
                "<h1>There is no such change</h1><p>It may be more than a month old, or the link is not whole.</p>",
                "",
            );
        }
    };
    let mut body = format!("<h1>{}</h1>\n<dl>\n", escape(&change.summary));
    for detail in &change.details {
        body.push_str(&format!(
            "<div><dt>{}</dt><dd>{}</dd></div>\n",
            escape(&detail.label),
            escape(&detail.value)
        ));
    }
    body.push_str(&format!(
        "<div><dt>Asked for by</dt><dd>{}, {}</dd></div>\n</dl>\n",
        escape(&change.requested_by),
        stamp(change.requested_at)
    ));
    let waiting = change.state == PendingState::Pending;
    if waiting {
        body.push_str(&format!(
            r#"<p>Approve this only if you asked for it yourself, or know who did. Nothing changes until you do, and it stops waiting {}.</p>
<div class="buttons"><button class="main" id="approve">Approve with a passkey</button><button id="deny">Deny</button></div>
"#,
            stamp(change.expires_at)
        ));
    } else {
        body.push_str(&format!("<p>{}</p>\n", escape(&outcome(&change))));
    }
    page(
        StatusCode::OK,
        "Approve a change",
        origin.as_deref(),
        &body,
        if waiting { APPROVE } else { "" },
    )
}

/// What became of a change that is no longer waiting, in a sentence.
fn outcome(change: &PendingChange) -> String {
    let by = change.decided_by.as_deref().unwrap_or("someone");
    match change.state {
        PendingState::Pending => "This change is waiting.".into(),
        PendingState::Approved => format!("This change was approved by {by}, and made."),
        PendingState::Denied => format!("This change was denied by {by}. Nothing was changed."),
        PendingState::Expired => {
            "Nobody approved this change within a day, so it was given up. Nothing was changed."
                .into()
        }
        PendingState::Failed => format!(
            "This change was approved by {by}, but could not be made: {}.",
            change.note.as_deref().unwrap_or("see the gateway log")
        ),
    }
}

async fn approve_begin(
    State(gw): State<Arc<Gateway>>,
    Path(id): Path<String>,
) -> Api<webauthn_rs::prelude::RequestChallengeResponse> {
    Ok(Json(gw.approve_begin(&id)?))
}

/// What the page is told once a change is approved.
#[derive(Serialize)]
struct Approved {
    state: PendingState,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    /// A new client key, shown to the person who approved it and nobody else.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrol_url: Option<String>,
}

async fn approve_finish(
    State(gw): State<Arc<Gateway>>,
    Path(id): Path<String>,
    answer: Result<Json<PublicKeyCredential>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(answer) = answer.map_err(ApiError::unreadable)?;
    let (change, applied) = gw.approve_finish(&id, &answer)?;
    let mut said = Approved {
        state: change.state,
        note: change.note,
        client_key: None,
        enrol_url: None,
    };
    match applied {
        Applied::Done => {}
        Applied::Client(created) => said.client_key = Some(created.key),
        Applied::Enrolment(enrolment) => said.enrol_url = Some(enrolment.url),
    }
    let mut response = Json(said).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn approve_deny(
    State(gw): State<Arc<Gateway>>,
    Path(id): Path<String>,
    // A JSON body is asked for so that no other site's form can send this.
    body: Result<Json<serde_json::Value>, JsonRejection>,
) -> Api<PendingChange> {
    let _ = body.map_err(ApiError::unreadable)?;
    Ok(Json(gw.withdraw_pending("approval page", &id)?))
}

// ---------------------------------------------------------------------------
// Enrolling
// ---------------------------------------------------------------------------

async fn enrol_page(State(gw): State<Arc<Gateway>>, Path(code): Path<String>) -> Response {
    let Ok(name) = gw.enrolment_name(&code) else {
        return page(
            StatusCode::NOT_FOUND,
            "Enrolment link not valid",
            None,
            "<h1>This enrolment link is not valid</h1><p>It works once, for fifteen minutes. Ask for a new one with <code>homebase passkey add</code>.</p>",
            "",
        );
    };
    let body = format!(
        r#"<h1>Enrol the passkey “{}”</h1>
<p>A passkey lets you, and only you, approve sensitive changes to this gateway: where a provider sends its requests and its key, replacing or deleting a key, removing a provider, and creating an administrator's client key.</p>
<p>Use a passkey that asks for your fingerprint, face or PIN each time. From the moment one is enrolled, those changes wait for it.</p>
<div class="buttons"><button class="main" id="enrol">Create the passkey</button></div>
"#,
        escape(&name)
    );
    page(StatusCode::OK, "Enrol a passkey", None, &body, ENROL)
}

async fn enrol_begin(
    State(gw): State<Arc<Gateway>>,
    Path(code): Path<String>,
) -> Api<webauthn_rs::prelude::CreationChallengeResponse> {
    Ok(Json(gw.enrol_begin(&code)?))
}

async fn enrol_finish(
    State(gw): State<Arc<Gateway>>,
    Path(code): Path<String>,
    answer: Result<Json<RegisterPublicKeyCredential>, JsonRejection>,
) -> Api<homebase_api::PasskeyView> {
    let Json(answer) = answer.map_err(ApiError::unreadable)?;
    Ok(Json(gw.enrol_finish(&code, &answer)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_comes_from_outside_is_escaped() {
        assert_eq!(
            escape(r#"<img src=x onerror="alert('1')">&"#),
            "&lt;img src=x onerror=&quot;alert(&#39;1&#39;)&quot;&gt;&amp;"
        );
    }
}
