//! The status page: what the gateway holds and what waits for approval,
//! for a browser that has signed in. It only reads. The one thing on it
//! that leads to a change is a button to the page where a provider key is
//! entered, shown to a browser that signed in with a passkey.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use homebase_api::{
    AuthSpec, BalanceSource, BalanceView, ClientView, McpServerView, NamedAuth, PendingChange,
    PendingState, ProviderView, Source, UsageBy, UsageRow,
};
use homebase_app_state::format;
use http::header::{CACHE_CONTROL, COOKIE, HOST, SET_COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::PublicKeyCredential;

use super::{Api, escape, outcome, page, stamp};
use crate::admin::ApiError;
use crate::gateway::{
    Gateway, OpError, SESSION_TTL, SessionView, SigninChallenge, is_this_machine,
};
use crate::store::now;

pub fn router() -> Router<Arc<Gateway>> {
    Router::new()
        .route("/ui", get(home))
        .route("/ui/", get(home))
        .route("/ui/signin/begin", post(signin_begin))
        .route("/ui/signin/finish", post(signin_finish))
        .route("/ui/signout", post(signout))
        .route("/ui/key-link", post(key_link))
        .route("/ui/link/{code}", get(link_page))
        .route("/ui/link/{code}/use", post(link_use))
}

// ---------------------------------------------------------------------------
// The session cookie
// ---------------------------------------------------------------------------

const SESSION_COOKIE: &str = "homebase_session";

/// The secret of the session this request's cookie names, if it has one.
fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| {
            pair.trim()
                .strip_prefix(SESSION_COOKIE)
                .and_then(|rest| rest.strip_prefix('='))
        })
}

pub(super) fn session(gw: &Gateway, headers: &HeaderMap) -> Option<SessionView> {
    gw.session(session_token(headers)?)
}

/// The cookie that holds a session, or with no token the one that ends it.
/// Scripts cannot read it, other sites' requests do not carry it, and it is
/// only sent over HTTPS unless the browser is on this machine itself.
fn cookie(headers: &HeaderMap, token: Option<&str>) -> HeaderValue {
    let forwarded_https = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|proto| proto.eq_ignore_ascii_case("https"));
    let local = headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_this_machine);
    let secure = if forwarded_https || !local {
        "; Secure"
    } else {
        ""
    };
    let (value, age) = match token {
        Some(token) => (token, SESSION_TTL.as_secs()),
        None => ("", 0),
    };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Path=/ui; Max-Age={age}; HttpOnly; SameSite=Lax{secure}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// The answer to a sign-in or a sign-out: the cookie, and nothing to keep.
fn with_cookie(headers: &HeaderMap, token: Option<&str>) -> Response {
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
    let out = response.headers_mut();
    out.insert(SET_COOKIE, cookie(headers, token));
    out.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// ---------------------------------------------------------------------------
// Signing in and out
// ---------------------------------------------------------------------------

const SIGNIN: &str = r#"
const signin = document.getElementById('signin');
if (signin) {
  needsPasskeys();
  signin.addEventListener('click', async () => {
    if (wrongPlace(document.body.dataset.origin)) return;
    signin.disabled = true;
    say('Waiting for the passkey…');
    try {
      const asked = await post('signin/begin');
      await post('signin/finish', { ceremony: asked.ceremony, credential: await assertion(asked.publicKey) });
      location.reload();
    } catch (error) {
      signin.disabled = false;
      say(why(error), 'bad');
    }
  });
}
"#;

const LINK: &str = r#"
const use = document.getElementById('use');
if (use) use.addEventListener('click', async () => {
  use.disabled = true;
  try {
    await post('use');
    location.replace('/ui/');
  } catch (error) {
    say(why(error), 'bad');
  }
});
"#;

fn signin_page(gw: &Gateway) -> Response {
    let approvals = gw.approvals().unwrap_or_default();
    let link = "Run <code>homebase web</code> on the machine the gateway runs on: it prints a link that signs one browser in, once.";
    let body = if approvals.enforced {
        format!(
            r#"<h1>Sign in to the gateway</h1>
<p>This page shows what the gateway holds and what is waiting for approval. Sign in with a passkey enrolled on it.</p>
<div class="buttons"><button class="main" id="signin">Sign in with a passkey</button></div>
<p class="dim">Without the passkey at hand? {link} A browser signed in that way can look, and nothing more.</p>
"#
        )
    } else {
        format!(
            r#"<h1>Sign in to the gateway</h1>
<p>This page shows what the gateway holds. No passkey is enrolled on it, so there is none to sign in with.</p>
<p>{link}</p>
"#
        )
    };
    page(
        StatusCode::UNAUTHORIZED,
        "Sign in",
        approvals.origin.as_deref(),
        &body,
        SIGNIN,
    )
}

async fn signin_begin(State(gw): State<Arc<Gateway>>) -> Api<SigninChallenge> {
    Ok(Json(gw.signin_begin()?))
}

#[derive(Deserialize)]
struct SigninAnswer {
    ceremony: String,
    credential: PublicKeyCredential,
}

async fn signin_finish(
    State(gw): State<Arc<Gateway>>,
    headers: HeaderMap,
    answer: Result<Json<SigninAnswer>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(answer) = answer.map_err(ApiError::unreadable)?;
    let token = gw.signin_finish(&answer.ceremony, &answer.credential)?;
    Ok(with_cookie(&headers, Some(&token)))
}

async fn link_page(State(gw): State<Arc<Gateway>>, Path(code): Path<String>) -> Response {
    if !gw.signin_link_valid(&code) {
        return page(
            StatusCode::NOT_FOUND,
            "Sign-in link not valid",
            None,
            "<h1>This sign-in link is not valid</h1><p>It works once, for fifteen minutes. Ask for a new one with <code>homebase web</code>.</p>",
            "",
        );
    }
    page(
        StatusCode::OK,
        "Sign in",
        None,
        r#"<h1>Sign this browser in</h1>
<p>It will be able to see what the gateway holds and what is waiting for approval, for twelve hours. It cannot change anything.</p>
<div class="buttons"><button class="main" id="use">Sign in</button></div>
"#,
        LINK,
    )
}

async fn link_use(
    State(gw): State<Arc<Gateway>>,
    Path(code): Path<String>,
    headers: HeaderMap,
    // A JSON body is asked for so that no other site's form can send this.
    body: Result<Json<serde_json::Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    let _ = body.map_err(ApiError::unreadable)?;
    let token = gw.signin_with_link(&code)?;
    Ok(with_cookie(&headers, Some(&token)))
}

async fn signout(
    State(gw): State<Arc<Gateway>>,
    headers: HeaderMap,
    body: Result<Json<serde_json::Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    let _ = body.map_err(ApiError::unreadable)?;
    if let Some(token) = session_token(&headers) {
        gw.signout(token);
    }
    Ok(with_cookie(&headers, None))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForProvider {
    provider: String,
}

#[derive(Serialize)]
struct Goto {
    path: String,
}

/// The page where one provider's key is entered, for a browser that signed
/// in with a passkey.
async fn key_link(
    State(gw): State<Arc<Gateway>>,
    headers: HeaderMap,
    body: Result<Json<ForProvider>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(asked) = body.map_err(ApiError::unreadable)?;
    let session = session(&gw, &headers)
        .ok_or_else(|| OpError::Forbidden("this browser is not signed in".into()))?;
    let path = gw.key_page_for(&session, &asked.provider)?;
    let mut response = Json(Goto { path }).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

const STATUS: &str = r#"
const out = document.getElementById('signout');
if (out) out.addEventListener('click', async () => {
  try { await post('signout'); } catch (error) {}
  location.reload();
});
for (const button of document.querySelectorAll('button[data-provider]')) {
  button.addEventListener('click', async () => {
    button.disabled = true;
    try {
      location.href = (await post('key-link', { provider: button.dataset.provider })).path;
    } catch (error) {
      button.disabled = false;
      say(why(error), 'bad');
      said.scrollIntoView();
    }
  });
}
// Keep what is shown current while someone is looking at it.
setInterval(() => { if (document.visibilityState === 'visible') location.reload(); }, 30000);
"#;

async fn home(State(gw): State<Arc<Gateway>>, headers: HeaderMap) -> Response {
    let Some(session) = session(&gw, &headers) else {
        return signin_page(&gw);
    };
    match status_body(&gw, &session) {
        Ok(body) => page(StatusCode::OK, "Status", None, &body, STATUS),
        Err(e) => {
            tracing::error!(error = %e, "the status page could not be drawn");
            page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Status",
                None,
                "<h1>The status could not be read</h1><p>The gateway's log says why.</p>",
                "",
            )
        }
    }
}

fn plural(n: u64, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// What a group of requests used, in a line.
fn used(row: &UsageRow) -> String {
    if row.requests == 0 {
        return "no requests".to_owned();
    }
    let mut parts = vec![plural(row.requests, "request")];
    if row.failed > 0 {
        parts.push(format!("{} failed", row.failed));
    }
    if row.input_tokens + row.output_tokens > 0 {
        parts.push(format!(
            "{} in, {} out",
            format::tokens(row.input_tokens),
            format::tokens(row.output_tokens)
        ));
    }
    parts.extend(format::row_other_counts(row));
    if !row.cost.is_empty() {
        parts.push(format!("about {}", format::monies(&row.cost)));
    }
    parts.join(" · ")
}

/// A provider's key, in words, and whether something is wrong with it.
fn key_words(provider: &ProviderView) -> (String, bool) {
    match (&provider.key, provider.has_key) {
        (Some(key), _) if !key.unbound_surfaces.is_empty() => (
            format!(
                "stored, but not sent for {}: the address changed since the key was entered. Enter it again.",
                escape(&key.unbound_surfaces.join(", "))
            ),
            true,
        ),
        (Some(key), _) => {
            let ending = if key.hint.is_empty() {
                String::new()
            } else {
                format!(", ends in {}", escape(&key.hint))
            };
            (
                format!("stored{ending}, entered {}", stamp(key.set_at)),
                false,
            )
        }
        (None, true) => ("set in the config file".to_owned(), false),
        (None, false) => match &provider.signing {
            Some(signing) => (
                format!("none: requests are {}", escape(&signing.in_words())),
                false,
            ),
            None => ("none".to_owned(), false),
        },
    }
}

/// A balance in words: the figure, then what has to be said about it.
fn balance_words(balance: Option<&BalanceView>) -> String {
    let Some(balance) = balance else {
        return "not known".to_owned();
    };
    let figure = match balance.source {
        BalanceSource::NotApplicable => "none".to_owned(),
        BalanceSource::Unknown => "not known".to_owned(),
        _ => format::balance_short(balance),
    };
    let note = format::balance_note(balance);
    let read = match (balance.source, balance.as_of) {
        (BalanceSource::ProviderApi, Some(at)) if !balance.amounts.is_empty() => {
            format!(" <span class=\"dim\">read {}</span>", stamp(at))
        }
        _ => String::new(),
    };
    if note.is_empty() {
        format!("{}{read}", escape(&figure))
    } else {
        format!(
            "{}{read} <span class=\"dim\">{}</span>",
            escape(&figure),
            escape(&note)
        )
    }
}

fn provider_card(
    provider: &ProviderView,
    balance: Option<&BalanceView>,
    usage: Option<&UsageRow>,
    session: &SessionView,
) -> String {
    let mut tags = String::new();
    if !provider.enabled {
        tags.push_str("<span class=\"tag\">off</span>");
    }
    let mut about = vec![escape(&format::surfaces(&provider.spec).replace(',', ", "))];
    if let Some(template) = &provider.template {
        about.push(format!("built-in {}", escape(template)));
    }
    if provider.source == Source::Config {
        about.push("from the config file".to_owned());
    }
    let (key, wrong) = key_words(provider);
    let button = if session.may_enter_keys && provider.source == Source::Stored {
        let label = match (&provider.key, wrong) {
            (Some(_), true) => "Enter key again",
            (Some(_), false) => "Replace key",
            (None, _) => "Enter key",
        };
        format!(
            "<button class=\"small\" data-provider=\"{}\">{label}</button>",
            escape(&provider.name)
        )
    } else {
        String::new()
    };
    format!(
        r#"<div class="card">
<div class="head"><strong>{name}</strong>{tags}<span class="dim grow">{about}</span>{button}</div>
<dl>
<div><dt>Key</dt><dd{key_class}>{key}</dd></div>
<div><dt>Balance</dt><dd>{balance}</dd></div>
<div><dt>24 hours</dt><dd>{used}</dd></div>
</dl>
</div>
"#,
        name = escape(&provider.name),
        about = about.join(" · "),
        key_class = if wrong { " class=\"bad\"" } else { "" },
        balance = balance_words(balance),
        used = escape(&usage.map(used).unwrap_or_else(|| "no requests".to_owned())),
    )
}

/// A proxied MCP server: where it is, the state of its key and who may
/// reach it. Its key is entered at a terminal, so the card has no button.
fn mcp_card(server: &McpServerView, clients: &[ClientView], base: &str) -> String {
    let mut tags = String::new();
    if !server.enabled {
        tags.push_str("<span class=\"tag\">off</span>");
    }
    let mut about = vec![escape(&server.spec.url)];
    if server.source == Source::Config {
        about.push("from the config file".to_owned());
    }
    let sends_no_key = matches!(server.spec.auth, Some(AuthSpec::Named(NamedAuth::None)));
    let (key, wrong) = match (&server.key, server.has_key) {
        (Some(key), _) if !key.unbound_surfaces.is_empty() => (
            "stored, but not sent: the address changed since the key was entered. Enter it again with <code>homebase mcp set-key</code>.".to_owned(),
            true,
        ),
        (Some(key), _) => {
            let ending = if key.hint.is_empty() {
                String::new()
            } else {
                format!(", ends in {}", escape(&key.hint))
            };
            (
                format!("stored{ending}, entered {}", stamp(key.set_at)),
                false,
            )
        }
        (None, true) => ("set in the config file".to_owned(), false),
        (None, false) if sends_no_key => ("none: this server is sent no key".to_owned(), false),
        (None, false) => ("none".to_owned(), false),
    };
    let granted: Vec<String> = clients
        .iter()
        .filter(|client| {
            client
                .mcp
                .iter()
                .any(|grant| homebase_api::grant_reaches(grant, &server.name))
        })
        .map(|client| escape(&client.name))
        .collect();
    let (reached, unreached) = if granted.is_empty() {
        (
            "no client key: grant it with <code>homebase client grant</code>".to_owned(),
            true,
        )
    } else {
        (granted.join(", "), false)
    };
    format!(
        r#"<div class="card">
<div class="head"><strong>{name}</strong>{tags}<span class="dim grow">{about}</span></div>
<dl>
<div><dt>Clients use</dt><dd>{base}/mcp/{name}</dd></div>
<div><dt>Key</dt><dd{key_class}>{key}</dd></div>
<div><dt>Reached by</dt><dd{reached_class}>{reached}</dd></div>
</dl>
</div>
"#,
        name = escape(&server.name),
        about = about.join(" · "),
        base = escape(base),
        key_class = if wrong { " class=\"bad\"" } else { "" },
        reached_class = if unreached { " class=\"dim\"" } else { "" },
    )
}

fn waiting_card(change: &PendingChange) -> String {
    let title = match &change.approve_url {
        Some(url) => format!(
            "<a href=\"{}\">{}</a>",
            escape(url),
            escape(&change.summary)
        ),
        None => escape(&change.summary),
    };
    format!(
        r#"<div class="card">
<div class="head"><strong>{title}</strong></div>
<div class="dim">asked for by {by}, {asked} · waits until {until}</div>
</div>
"#,
        by = escape(&change.requested_by),
        asked = stamp(change.requested_at),
        until = stamp(change.expires_at),
    )
}

fn fact(label: &str, value: &str) -> String {
    format!("<div><dt>{label}</dt><dd>{value}</dd></div>\n")
}

fn status_body(gw: &Gateway, session: &SessionView) -> anyhow::Result<String> {
    let at = now();
    let status = gw.status();
    let settings = gw.settings()?;
    let providers = gw.providers()?;
    let balances = gw.balances()?;
    // Up to and including this second, as the admin API counts it.
    let usage = gw.usage(at - 86_400, at + 1, None, &[UsageBy::Provider])?;
    let changes = gw.pending_changes(true)?;

    let mut body = format!(
        r#"<h1>Gateway status</h1>
<p class="dim">homebase {version} · up for {up} · signed in with {how} · <button class="plain" id="signout">Sign out</button></p>
"#,
        version = escape(&status.version),
        up = format::span(status.uptime_secs),
        how = escape(&session.how),
    );

    body.push_str("<h2>Waiting for approval</h2>\n");
    let (waiting, decided): (Vec<_>, Vec<_>) = changes
        .iter()
        .partition(|change| change.state == PendingState::Pending);
    if !status.approvals.enforced {
        body.push_str("<p class=\"dim\">Approvals are off: no passkey is enrolled, so every change is applied at once.</p>\n");
    } else if waiting.is_empty() {
        body.push_str("<p class=\"dim\">Nothing is waiting.</p>\n");
    }
    for change in &waiting {
        body.push_str(&waiting_card(change));
    }
    if !decided.is_empty() {
        body.push_str("<p class=\"dim\">Earlier: ");
        let lines: Vec<String> = decided
            .iter()
            .take(5)
            .map(|change| {
                format!(
                    "{} <span title=\"{}\">({})</span>",
                    escape(&change.summary),
                    escape(&outcome(change)),
                    change.state.as_str()
                )
            })
            .collect();
        body.push_str(&lines.join("; "));
        body.push_str(".</p>\n");
    }

    body.push_str("<h2>Providers</h2>\n");
    if providers.is_empty() {
        body.push_str(
            "<p class=\"dim\">None yet. Add one with <code>homebase provider add</code>.</p>\n",
        );
    }
    for provider in &providers {
        body.push_str(&provider_card(
            provider,
            balances.iter().find(|b| b.provider == provider.name),
            usage
                .rows
                .iter()
                .find(|row| row.provider.as_deref() == Some(provider.name.as_str())),
            session,
        ));
    }

    // Only where there are some: most gateways proxy none.
    let mcp_servers = gw.mcp_servers()?;
    if !mcp_servers.is_empty() {
        let clients = gw.clients()?;
        let base = match &settings.public_url {
            Some(url) => url.trim_end_matches('/').to_owned(),
            None => format!("http://{}", status.listen),
        };
        body.push_str("<h2>MCP servers</h2>\n");
        for server in &mcp_servers {
            body.push_str(&mcp_card(server, &clients, &base));
        }
    }

    body.push_str("<h2>Last 24 hours</h2>\n");
    body.push_str(&format!("<p>{}</p>\n", escape(&used(&usage.total))));
    if !usage.total.cost.is_empty() || usage.total.unpriced > 0 {
        let mut note = "Costs are estimates from what the gateway counted and the prices set for each provider, not a bill.".to_owned();
        if usage.total.unpriced > 0 {
            note.push_str(&format!(
                " {} with no price set {} left out.",
                plural(usage.total.unpriced, "metered request"),
                if usage.total.unpriced == 1 {
                    "is"
                } else {
                    "are"
                }
            ));
        }
        body.push_str(&format!("<p class=\"dim\">{}</p>\n", escape(&note)));
    }

    body.push_str("<h2>Gateway</h2>\n<dl>\n");
    body.push_str(&fact("Listening on", &escape(&status.listen)));
    body.push_str(&fact(
        "Address for clients",
        &settings
            .public_url
            .as_deref()
            .map(escape)
            .unwrap_or_else(|| "not set".to_owned()),
    ));
    body.push_str(&fact(
        "Providers",
        &format!(
            "{} ({} switched on)",
            status.providers, status.providers_enabled
        ),
    ));
    if status.mcp_servers > 0 {
        body.push_str(&fact(
            "MCP servers",
            &format!(
                "{} ({} switched on)",
                status.mcp_servers, status.mcp_servers_enabled
            ),
        ));
    }
    body.push_str(&fact("Client keys", &status.clients.to_string()));
    body.push_str(&fact(
        "Open access",
        if status.open_access {
            "<span class=\"bad\">on: requests from this machine need no client key</span>"
        } else {
            "off: every request needs a client key"
        },
    ));
    body.push_str(&fact(
        "Storage",
        if status.persistent {
            "on disk"
        } else {
            "<span class=\"bad\">in memory only: everything is lost on exit</span>"
        },
    ));
    body.push_str(&fact("Master key", &escape(&status.master_key_source)));
    body.push_str(&fact(
        "Approvals",
        &match (&status.approvals.origin, status.approvals.enforced) {
            (Some(origin), true) => format!(
                "on: {} enrolled at {}",
                plural(status.approvals.passkeys as u64, "passkey"),
                escape(origin)
            ),
            _ => "off: no passkey is enrolled".to_owned(),
        },
    ));
    body.push_str("</dl>\n");
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn the_session_is_read_from_its_own_cookie_only() {
        for (cookies, token) in [
            ("homebase_session=abc", Some("abc")),
            ("theme=dark; homebase_session=abc; other=1", Some("abc")),
            (
                "homebase_session_old=zzz; homebase_session=abc",
                Some("abc"),
            ),
            ("xhomebase_session=abc", None),
            ("homebase_session", None),
            ("", None),
        ] {
            assert_eq!(
                session_token(&headers(&[("cookie", cookies)])),
                token,
                "{cookies:?}"
            );
        }
        assert_eq!(session_token(&HeaderMap::new()), None);
        // A browser may send its cookies in more than one header.
        let two = headers(&[("cookie", "a=1"), ("cookie", "homebase_session=abc")]);
        assert_eq!(session_token(&two), Some("abc"));
    }

    #[test]
    fn the_cookie_is_kept_from_scripts_other_sites_and_plain_http() {
        let text = |headers: &HeaderMap, token| cookie(headers, token).to_str().unwrap().to_owned();
        let local = text(&headers(&[("host", "localhost:8787")]), Some("abc"));
        assert_eq!(
            local,
            "homebase_session=abc; Path=/ui; Max-Age=43200; HttpOnly; SameSite=Lax"
        );
        // Anywhere else it is only ever sent back over HTTPS.
        for request in [
            headers(&[("host", "gateway.example.ts.net")]),
            headers(&[("host", "10.0.0.5:8787")]),
            headers(&[("host", "127.0.0.1:8787"), ("x-forwarded-proto", "https")]),
            HeaderMap::new(),
        ] {
            assert!(text(&request, Some("abc")).ends_with("; SameSite=Lax; Secure"));
        }
        // Signing out replaces it with one that is gone at once.
        let gone = text(&headers(&[("host", "localhost:8787")]), None);
        assert!(
            gone.starts_with("homebase_session=; Path=/ui; Max-Age=0;"),
            "{gone}"
        );
    }

    #[test]
    fn usage_is_put_in_a_line() {
        assert_eq!(used(&UsageRow::default()), "no requests");
        let row = UsageRow {
            requests: 12,
            failed: 1,
            input_tokens: 12_300,
            output_tokens: 340,
            images: 2,
            cost: vec![homebase_api::Money {
                amount: "0.0421".parse().unwrap(),
                currency: "USD".into(),
            }],
            ..UsageRow::default()
        };
        assert_eq!(
            used(&row),
            "12 requests · 1 failed · 12.3k in, 340 out · 2 images · about 0.0421 USD"
        );
        let one = UsageRow {
            requests: 1,
            ..UsageRow::default()
        };
        assert_eq!(used(&one), "1 request");
    }
}
