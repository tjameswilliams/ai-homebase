//! The page where the key of one provider is entered.
//!
//! It is reached by a link that works once: from `homebase provider
//! key-page`, or from the status page of a browser that signed in with a
//! passkey. The key goes from the page to the gateway and nowhere else, so
//! whoever asked for the link, an agent included, never holds it.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use homebase_api::SetKey;
use http::header::CACHE_CONTROL;
use http::{HeaderValue, StatusCode};
use serde::Serialize;

use super::{escape, page, stamp};
use crate::admin::ApiError;
use crate::gateway::{Gateway, KeyStored};

pub fn router() -> Router<Arc<Gateway>> {
    Router::new()
        .route("/ui/key/{code}", get(key_page))
        .route("/ui/key/{code}/store", post(key_store))
}

const KEY: &str = r#"
const store = document.getElementById('store');
const field = document.getElementById('key');
if (store) {
  store.addEventListener('click', async () => {
    const key = field.value.trim();
    if (!key) { say('Enter the key first.', 'bad'); return; }
    store.disabled = true;
    say('Storing…');
    try {
      const done = await post('store', { key });
      field.value = '';
      field.disabled = true;
      if (done.state === 'stored') {
        say('Stored.' + (done.hint ? ' The key ends in ' + done.hint + '.' : '') + ' You can close this page.', 'good');
        return;
      }
      say('Not stored yet: it replaces the key that is there, so it waits for approval.');
      if (done.approve_url) {
        const next = document.createElement('p');
        const link = document.createElement('a');
        link.href = done.approve_url;
        link.textContent = 'Approve it with a passkey';
        next.append(link, '. Until then the old key stays in use.');
        said.after(next);
      }
    } catch (error) {
      store.disabled = false;
      say(why(error), 'bad');
    }
  });
  field.addEventListener('keydown', event => { if (event.key === 'Enter') store.click(); });
}
"#;

async fn key_page(State(gw): State<Arc<Gateway>>, Path(code): Path<String>) -> Response {
    let Ok(asked) = gw.key_ticket(&code) else {
        return page(
            StatusCode::NOT_FOUND,
            "Link not valid",
            None,
            "<h1>This link is not valid</h1><p>It works once, for fifteen minutes. Ask for a new one with <code>homebase provider key-page</code>, or from the status page.</p>",
            "",
        );
    };
    let mut body = format!(
        "<h1>Enter the key for \u{201c}{}\u{201d}</h1>\n<dl>\n",
        escape(&asked.provider)
    );
    let sent_to: Vec<String> = asked.origins.iter().map(|origin| escape(origin)).collect();
    body.push_str(&format!(
        "<div><dt>The key will be sent only to</dt><dd><strong>{}</strong>{}</dd></div>\n",
        sent_to.join("<br>"),
        match &asked.template {
            Some(template) => format!(
                " <span class=\"dim\">(the built-in description of {})</span>",
                escape(template)
            ),
            None => String::new(),
        }
    ));
    body.push_str(&match &asked.current {
        None => "<div><dt>Stored now</dt><dd>no key</dd></div>\n".to_owned(),
        Some(key) => format!(
            "<div><dt>Stored now</dt><dd>a key{}, entered {}. A new one replaces it{}.</dd></div>\n",
            if key.hint.is_empty() {
                String::new()
            } else {
                format!(" ending in {}", escape(&key.hint))
            },
            stamp(key.set_at),
            if asked.approvals {
                ", once that is approved with a passkey"
            } else {
                ""
            }
        ),
    });
    body.push_str(&format!(
        "<div><dt>Asked for by</dt><dd>{}</dd></div>\n</dl>\n",
        escape(&asked.asked_by)
    ));
    body.push_str(
        r#"<p>Enter it only if that address is the provider's own. The key goes from this page to the gateway, which seals it; nobody, the gateway's own tools included, can read it back.</p>
<label for="key">API key</label>
<input id="key" type="password" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">
<div class="buttons"><button class="main" id="store">Store the key</button></div>
"#,
    );
    page(StatusCode::OK, "Enter a key", None, &body, KEY)
}

/// What the page is told once the key is taken.
#[derive(Serialize)]
struct Taken {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approve_url: Option<String>,
}

async fn key_store(
    State(gw): State<Arc<Gateway>>,
    Path(code): Path<String>,
    body: Result<Json<SetKey>, JsonRejection>,
) -> Result<Response, ApiError> {
    // What was sent is not echoed back: it may hold the key.
    let Json(entered) = body.map_err(ApiError::unreadable)?;
    let taken = match gw.key_store(&code, &entered.key)? {
        KeyStored::Stored { hint } => Taken {
            state: "stored",
            hint: (!hint.is_empty()).then_some(hint),
            approve_url: None,
        },
        KeyStored::Waiting(change) => Taken {
            state: "waiting",
            hint: None,
            approve_url: change.approve_url,
        },
    };
    let mut response = Json(taken).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
