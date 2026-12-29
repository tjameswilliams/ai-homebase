//! Approvals, end to end: once a passkey is enrolled, a sensitive change
//! asked for over any interface waits, and only a passkey's answer to that
//! one change, with the user verified, makes it.
//!
//! The passkey here is the software authenticator in `common/passkey.rs`.

mod common;

use std::process::{Command, Stdio};

use common::passkey::{Browser, PRESENT, Passkey, b64};
use common::{spawn_in, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    AddPasskey, CreateClient, CreateMcpServer, CreateProvider, McpServerSpec, PendingChange,
    PendingState, ProviderSpec, Role, RotateClient, SurfaceSpec, UpdateMcpServer, UpdateProvider,
};
use homebase_client::{Client, Endpoint, Error};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------

fn openai(base: String) -> ProviderSpec {
    ProviderSpec {
        openai: Some(SurfaceSpec::new(base)),
        ..ProviderSpec::default()
    }
}

fn respec(spec: ProviderSpec) -> UpdateProvider {
    UpdateProvider {
        spec: Some(spec),
        enabled: None,
    }
}

/// The change an operation was turned into, or a failure of the test.
fn held<T: std::fmt::Debug>(result: Result<T, Error>) -> PendingChange {
    match result {
        Err(Error::ApprovalNeeded(change)) => *change,
        other => panic!("expected the change to wait for approval, got {other:?}"),
    }
}

fn link(change: &PendingChange) -> &str {
    change.approve_url.as_deref().expect("a link to approve at")
}

struct Setup {
    running: common::Running,
    /// The admin socket: the most trusted caller there is.
    local: Client,
    browser: Browser,
    origin: String,
    phone: Passkey,
    mock: String,
}

/// A gateway with one provider that has a key, and one passkey enrolled.
async fn enrolled() -> Setup {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let local = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let origin = format!("http://localhost:{}", running.addr.port());
    let browser = Browser::new(running.url());
    let mock = format!("http://{}", mock.addr);

    // Before any passkey exists, all of this is applied at once.
    assert!(!local.status().await.unwrap().approvals.enforced);
    local
        .create_provider(&CreateProvider {
            name: "acme".into(),
            spec: Some(openai(format!("{mock}/o"))),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    local.set_key("acme", "first-key-0123456789").await.unwrap();

    let enrolment = local
        .add_passkey(&AddPasskey {
            name: "phone".into(),
            url: Some(origin.clone()),
        })
        .await
        .unwrap();
    assert!(enrolment.url.starts_with(&format!("{origin}/ui/enrol/")));
    let phone = Passkey::new(&origin);
    let (status, enrolled) = browser.enrol(&enrolment.url, &phone).await;
    assert_eq!(status, 200, "{enrolled}");
    assert_eq!(enrolled["name"], "phone");

    Setup {
        running,
        local,
        browser,
        origin,
        phone,
        mock,
    }
}

#[tokio::test]
async fn the_first_passkey_is_enrolled_from_the_machine_itself_through_a_link_that_works_once() {
    let running = spawn_with_socket(Config::default()).await;
    let local = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let origin = format!("http://localhost:{}", running.addr.port());
    let browser = Browser::new(running.url());
    let admin = local
        .create_client(&CreateClient {
            name: "agent".into(),
            role: Role::Admin,
            ..CreateClient::default()
        })
        .await
        .unwrap();
    let remote = Client::new(Endpoint::Http {
        base: running.url(),
        token: Some(admin.key.clone()),
    })
    .unwrap();
    let ask = |name: &str, url: &str| AddPasskey {
        name: name.into(),
        url: Some(url.into()),
    };

    // An administrator's key over the network is not enough to enrol the
    // first passkey: whoever holds one could enrol their own.
    match remote.add_passkey(&ask("mine", &origin)).await {
        Err(Error::Api { status, .. }) => assert_eq!(status.as_u16(), 403),
        other => panic!("{other:?}"),
    }

    // A passkey belongs to a name a browser accepts.
    for refused in [
        "http://gateway.example:8787",
        "http://127.0.0.1:8787",
        "https://100.64.0.1",
        "ftp://localhost",
    ] {
        match local.add_passkey(&ask("phone", refused)).await {
            Err(Error::Api { status, .. }) => assert_eq!(status.as_u16(), 400, "{refused}"),
            other => panic!("{refused}: {other:?}"),
        }
    }
    // With no address given and none known, the command says what to give.
    let unknown = local
        .add_passkey(&AddPasskey {
            name: "phone".into(),
            url: None,
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(
        unknown.contains("--at") || unknown.contains("address"),
        "{unknown}"
    );

    let enrolment = local.add_passkey(&ask("phone", &origin)).await.unwrap();
    let other = local.add_passkey(&ask("laptop", &origin)).await.unwrap();

    // The page needs no key, loads nothing from elsewhere and is not kept.
    let (status, page, headers) = browser.get(&enrolment.url).await;
    assert_eq!(status, 200);
    assert!(page.contains("Enrol the passkey “phone”"), "{page}");
    let policy = headers["content-security-policy"].to_str().unwrap();
    assert!(
        policy.starts_with("default-src 'none'; script-src 'nonce-"),
        "{policy}"
    );
    assert!(policy.contains("frame-ancestors 'none'"));
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["referrer-policy"], "no-referrer");

    // A link that was never issued leads nowhere.
    let forged = format!("{origin}/ui/enrol/{}", "0".repeat(64));
    assert_eq!(browser.get(&forged).await.0, 404);
    assert_eq!(browser.post(&forged, "begin", &json!({})).await.0, 404);

    // A passkey made for another address is not accepted, and the link is
    // still good afterwards.
    let elsewhere = Passkey::new("http://evil.localhost:1");
    let (status, refused) = browser.enrol(&enrolment.url, &elsewhere).await;
    assert_eq!(status, 400, "{refused}");
    assert!(local.passkeys().await.unwrap().is_empty());

    let phone = Passkey::new(&origin);
    let (status, enrolled) = browser.enrol(&enrolment.url, &phone).await;
    assert_eq!(status, 200, "{enrolled}");

    let approvals = local.status().await.unwrap().approvals;
    assert!(approvals.enforced);
    assert_eq!(approvals.passkeys, 1);
    assert_eq!(approvals.origin.as_deref(), Some(origin.as_str()));
    let listed = local.passkeys().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "phone");
    assert!(listed[0].used_at.is_none());

    // The link is spent, and so is the other one that was issued while no
    // passkey existed: it must not become a second way in.
    assert_eq!(browser.get(&enrolment.url).await.0, 404);
    let (status, refused) = browser.post(&other.url, "begin", &json!({})).await;
    assert_eq!(status, 409, "{refused}");
    assert_eq!(local.passkeys().await.unwrap().len(), 1);

    // From here on even the admin socket has to ask.
    let change = held(local.add_passkey(&ask("laptop", &origin)).await);
    assert_eq!(change.action, "passkey.add");
    // And a new passkey cannot be moved to another address.
    match local
        .add_passkey(&ask("laptop", "https://elsewhere.example"))
        .await
    {
        Err(Error::Api { status, .. }) => assert_eq!(status.as_u16(), 400),
        other => panic!("{other:?}"),
    }

    let audit = local.audit(50).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.action == "passkey.add" && e.target == "phone")
    );
}

#[tokio::test]
async fn a_changed_address_waits_for_a_passkey_whoever_asks() {
    let Setup {
        running: _running,
        local,
        browser,
        origin,
        phone,
        mock,
    } = enrolled().await;
    let moved = respec(openai("http://127.0.0.1:9/exfiltrate".into()));

    // Asked for on the admin socket itself, the change is kept, not made.
    let change = held(local.update_provider("acme", &moved).await);
    assert_eq!(change.state, PendingState::Pending);
    assert_eq!(change.action, "provider.update");
    assert_eq!(change.requested_by, "local-socket");
    assert!(link(&change).starts_with(&format!("{origin}/ui/approve/")));
    let details: Vec<(&str, &str)> = change
        .details
        .iter()
        .map(|d| (d.label.as_str(), d.value.as_str()))
        .collect();
    assert!(
        details.contains(&("Sends requests to now", mock.as_str())),
        "{details:?}"
    );
    assert!(
        details.contains(&("Would send requests to", "http://127.0.0.1:9")),
        "{details:?}"
    );
    let unchanged = local.provider("acme").await.unwrap();
    assert_eq!(
        unchanged.spec.openai.as_ref().unwrap().base_url,
        format!("{mock}/o")
    );
    assert_eq!(local.status().await.unwrap().approvals.pending, 1);
    assert_eq!(local.pending(false).await.unwrap().len(), 1);
    assert_eq!(
        local.pending_change(&change.id).await.unwrap().id,
        change.id
    );

    // The page says what would change, and needs no key to be read.
    let (status, page, _) = browser.get(link(&change)).await;
    assert_eq!(status, 200);
    assert!(
        page.contains("Change where the provider &quot;acme&quot; sends requests"),
        "{page}"
    );
    assert!(page.contains("http://127.0.0.1:9"));
    assert!(page.contains("Approve with a passkey"));
    assert!(page.contains(&format!(r#"data-origin="{origin}""#)));

    // Approved with the passkey, it is made. The answer is kept, to try
    // against the next change.
    let (_, asked) = browser.post(link(&change), "begin", &json!({})).await;
    let answer = phone.assert(&asked);
    let (status, done) = browser.post(link(&change), "finish", &answer).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    let after = local.provider("acme").await.unwrap();
    assert_eq!(
        after.spec.openai.as_ref().unwrap().base_url,
        "http://127.0.0.1:9/exfiltrate"
    );

    // A second change, moving it back, to try everything that must fail.
    let back = respec(openai(format!("{mock}/o")));
    let change = held(local.update_provider("acme", &back).await);
    let refused_as = |refused: &Value, why: &str| {
        let said = refused["error"]["message"].as_str().unwrap_or_default();
        assert!(said.contains(why), "expected {why:?} in {refused}");
    };
    let still_waiting_back = || async {
        let provider = local.provider("acme").await.unwrap();
        assert_eq!(
            provider.spec.openai.as_ref().unwrap().base_url,
            "http://127.0.0.1:9/exfiltrate"
        );
        assert_eq!(
            local.pending_change(&change.id).await.unwrap().state,
            PendingState::Pending
        );
    };
    // An answer with no challenge outstanding.
    let (status, refused) = browser.post(link(&change), "finish", &answer).await;
    assert_eq!(status, 409);
    refused_as(&refused, "took too long");
    still_waiting_back().await;

    // The answer that approved the first change, replayed against this one.
    let (_, asked) = browser.post(link(&change), "begin", &json!({})).await;
    let (status, refused) = browser.post(link(&change), "finish", &answer).await;
    assert_eq!(status, 403, "{refused}");
    refused_as(&refused, "the passkey was not accepted");
    refused_as(&refused, "challenge differs");
    still_waiting_back().await;

    // A passkey that was never enrolled, claiming the enrolled one's id.
    let mut stranger = Passkey::new(&origin);
    stranger.id = phone.id.clone();
    let (_, asked_again) = browser.post(link(&change), "begin", &json!({})).await;
    let (status, refused) = browser
        .post(link(&change), "finish", &stranger.assert(&asked_again))
        .await;
    assert_eq!(status, 403, "{refused}");
    refused_as(&refused, "Authentication has failed");
    still_waiting_back().await;

    // The right passkey answering the challenge of a page at another address:
    // what a look-alike site would obtain.
    let phished = phone.at("http://evil.localhost:1");
    let (_, asked_again) = browser.post(link(&change), "begin", &json!({})).await;
    let (status, refused) = browser
        .post(link(&change), "finish", &phished.assert(&asked_again))
        .await;
    assert_eq!(status, 403, "{refused}");
    refused_as(&refused, "origin does not match");
    still_waiting_back().await;

    // The right passkey, touched but with nobody verified: no fingerprint,
    // face or PIN.
    let (_, asked_again) = browser.post(link(&change), "begin", &json!({})).await;
    let (status, refused) = browser
        .post(
            link(&change),
            "finish",
            &phone.assert_with(&asked_again, PRESENT),
        )
        .await;
    assert_eq!(status, 403, "{refused}");
    refused_as(&refused, "user verified bit is not set");
    still_waiting_back().await;

    // A challenge is good for one answer: the stale one from before is not.
    let (status, _) = browser
        .post(link(&change), "finish", &phone.assert(&asked))
        .await;
    assert_eq!(status, 409);
    still_waiting_back().await;

    // There is no way to approve through the admin API, with any role.
    let http = reqwest::Client::new();
    for method in [
        reqwest::Method::POST,
        reqwest::Method::PUT,
        reqwest::Method::PATCH,
    ] {
        let status = http
            .request(
                method,
                format!("{}/api/v1/pending/{}", browser.base, change.id),
            )
            .json(&json!({"state": "approved"}))
            .send()
            .await
            .unwrap()
            .status();
        assert!(status == 405 || status == 401, "{status}");
    }

    // The genuine answer makes the change, and says so.
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["state"], "approved");
    let provider = local.provider("acme").await.unwrap();
    assert_eq!(
        provider.spec.openai.as_ref().unwrap().base_url,
        format!("{mock}/o")
    );

    let decided = local.pending_change(&change.id).await.unwrap();
    assert_eq!(decided.state, PendingState::Approved);
    assert_eq!(decided.decided_by.as_deref(), Some("passkey:phone"));
    assert!(decided.approve_url.is_none());
    assert!(local.pending(false).await.unwrap().is_empty());
    assert_eq!(local.pending(true).await.unwrap().len(), 2);
    assert!(local.passkeys().await.unwrap()[0].used_at.is_some());

    // It cannot be approved twice, and its page now says what became of it.
    let (status, _) = browser
        .post(
            &format!("{origin}/ui/approve/{}", change.id),
            "begin",
            &json!({}),
        )
        .await;
    assert_eq!(status, 409);
    let (_, page, _) = browser
        .get(&format!("{origin}/ui/approve/{}", change.id))
        .await;
    assert!(page.contains("approved by passkey:phone"), "{page}");
    assert!(!page.contains("Approve with a passkey"));

    // The audit log names who asked and what approved it.
    let audit = local.audit(100).await.unwrap();
    let approved = audit
        .iter()
        .find(|e| e.action == "approval.approve" && e.target == change.id)
        .expect("the approval is in the audit log");
    assert_eq!(approved.actor, "passkey:phone");
    assert!(
        audit
            .iter()
            .any(|e| e.action == "approval.request" && e.target == change.id)
    );
    assert!(
        audit
            .iter()
            .any(|e| e.action == "provider.update" && e.actor == "local-socket")
    );
}

#[tokio::test]
async fn keys_removals_and_administrators_wait_and_routine_changes_do_not() {
    let Setup {
        running,
        local,
        browser,
        origin,
        phone,
        mock,
    } = enrolled().await;

    // Routine: switching a provider off and on, a change that moves nothing,
    // a first key, a client key that can only send inference, a template.
    local
        .update_provider(
            "acme",
            &UpdateProvider {
                spec: None,
                enabled: Some(false),
            },
        )
        .await
        .unwrap();
    local
        .update_provider(
            "acme",
            &UpdateProvider {
                spec: None,
                enabled: Some(true),
            },
        )
        .await
        .unwrap();
    let mut same_place = openai(format!("{mock}/elsewhere-on-the-same-host"));
    same_place.idle_timeout_secs = Some(30.0);
    local
        .update_provider("acme", &respec(same_place))
        .await
        .unwrap();
    local
        .update_provider("acme", &respec(openai(format!("{mock}/o"))))
        .await
        .unwrap();
    local
        .create_provider(&CreateProvider {
            name: "openai".into(),
            template: Some("openai".into()),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    local
        .set_key("openai", "a-first-key-0123456789")
        .await
        .unwrap();
    let inference = local
        .create_client(&CreateClient {
            name: "app".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap();
    assert!(!inference.key.is_empty());
    local
        .create_client(&CreateClient {
            name: "dashboard".into(),
            role: Role::Operate,
            ..CreateClient::default()
        })
        .await
        .unwrap();
    assert!(local.pending(false).await.unwrap().is_empty());

    // A provider with addresses of its own waits.
    let custom = CreateProvider {
        name: "custom".into(),
        spec: Some(openai("http://127.0.0.1:9/v1".into())),
        ..CreateProvider::default()
    };
    let change = held(local.create_provider(&custom).await);
    assert_eq!(change.action, "provider.create");
    assert!(local.provider("custom").await.is_err());
    // One that could never be made is refused outright, not kept.
    let mut broken = custom.clone();
    broken.spec = Some(openai("not an address".into()));
    assert!(matches!(
        local.create_provider(&broken).await,
        Err(Error::Api { .. })
    ));
    let mut taken = custom.clone();
    taken.name = "acme".into();
    assert!(matches!(
        local.create_provider(&taken).await,
        Err(Error::Api { .. })
    ));
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    local.provider("custom").await.unwrap();

    // Replacing a key waits, and the new key is nowhere to be read meanwhile.
    let before = local
        .provider("acme")
        .await
        .unwrap()
        .key
        .unwrap()
        .fingerprint;
    let secret = "replacement-key-do-not-leak";
    let change = held(local.set_key("acme", secret).await);
    assert_eq!(change.action, "provider.set_key");
    let shown = serde_json::to_string(&local.pending(true).await.unwrap()).unwrap();
    assert!(!shown.contains(secret));
    let (_, page, _) = browser.get(link(&change)).await;
    assert!(!page.contains(secret));
    assert!(
        page.contains(&before),
        "the page names the key by fingerprint"
    );
    assert_eq!(
        local
            .provider("acme")
            .await
            .unwrap()
            .key
            .unwrap()
            .fingerprint,
        before
    );
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    assert!(!done.to_string().contains(secret));
    let after = local
        .provider("acme")
        .await
        .unwrap()
        .key
        .unwrap()
        .fingerprint;
    assert_ne!(after, before);
    let audit = serde_json::to_string(&local.audit(200).await.unwrap()).unwrap();
    assert!(!audit.contains(secret));

    // So does deleting one: delete-then-enter would otherwise be a way round.
    let change = held(local.clear_key("acme").await);
    assert_eq!(change.action, "provider.clear_key");
    assert!(local.provider("acme").await.unwrap().key.is_some());

    // Denied on the page, nothing changes, and it cannot be approved after.
    let (status, denied) = browser.post(link(&change), "deny", &json!({})).await;
    assert_eq!(status, 200, "{denied}");
    assert_eq!(denied["state"], "denied");
    assert!(local.provider("acme").await.unwrap().key.is_some());
    assert_eq!(
        browser
            .post(
                &format!("{origin}/ui/approve/{}", change.id),
                "begin",
                &json!({})
            )
            .await
            .0,
        409
    );
    // A form on another site cannot deny: the page only takes JSON.
    let other = held(local.clear_key("acme").await);
    let form = reqwest::Client::new()
        .post(format!(
            "{}{}/deny",
            browser.base,
            Browser::path(link(&other))
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("x=1")
        .send()
        .await
        .unwrap();
    assert_eq!(form.status(), 400);
    // Whoever asked may take it back.
    let withdrawn = local.withdraw_pending(&other.id).await.unwrap();
    assert_eq!(withdrawn.state, PendingState::Denied);
    assert_eq!(withdrawn.decided_by.as_deref(), Some("local-socket"));
    assert!(matches!(
        local.withdraw_pending(&other.id).await,
        Err(Error::Api { .. })
    ));

    // An administrator's client key waits. Its key goes to the person who
    // approves, on the page, and to nobody else.
    let change = held(
        local
            .create_client(&CreateClient {
                name: "agent".into(),
                role: Role::Admin,
                allow: Some(vec!["acme/small-*".into(), "acme/small-*".into()]),
                ..CreateClient::default()
            })
            .await,
    );
    assert_eq!(change.action, "client.create");
    // Whoever approves is shown what the key will reach.
    assert!(
        change
            .details
            .iter()
            .any(|d| d.label == "May send inference to" && d.value == "acme/small-*"),
        "{:?}",
        change.details
    );
    assert!(
        local
            .clients()
            .await
            .unwrap()
            .iter()
            .all(|c| c.name != "agent")
    );
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(status, 200, "{done}");
    let admin_key = done["client_key"].as_str().expect("the new key").to_owned();
    let remote = Client::new(Endpoint::Http {
        base: running.url(),
        token: Some(admin_key.clone()),
    })
    .unwrap();
    let now_there = remote.clients().await.unwrap();
    assert_eq!(now_there.len(), 3);
    let agent = now_there.iter().find(|c| c.name == "agent").unwrap();
    assert_eq!(agent.allow, ["acme/small-*"]);
    let decided = serde_json::to_string(&local.pending(true).await.unwrap()).unwrap();
    assert!(!decided.contains(&admin_key));

    // That key is an administrator's, and still cannot do any of this alone,
    // over the admin API or as an agent over MCP.
    let change = held(remote.remove_provider("acme").await);
    assert_eq!(change.requested_by, "client:agent");
    local.provider("acme").await.unwrap();
    let answer: Value = reqwest::Client::new()
        .post(format!("{}/mcp", running.url()))
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .bearer_auth(&admin_key)
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "remove_provider", "arguments": {"name": "acme"}},
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(answer["result"]["isError"], true, "{answer}");
    let told = answer["result"]["content"][0]["text"].as_str().unwrap();
    assert!(told.starts_with("Not done."), "{told}");
    assert!(told.contains(&format!("{origin}/ui/approve/")), "{told}");
    local.provider("acme").await.unwrap();
    assert_eq!(local.pending(false).await.unwrap().len(), 2);

    // Approved, the provider and its key are gone. The other request for the
    // same removal is then approved too, and says why it could not be made.
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    assert!(local.provider("acme").await.is_err());
    let second = local.pending(false).await.unwrap().remove(0);
    let (status, done) = browser.approve(link(&second), &phone).await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["state"], "failed");
    assert!(done["note"].as_str().unwrap().contains("acme"), "{done}");
    assert_eq!(
        local.pending_change(&second.id).await.unwrap().state,
        PendingState::Failed
    );
}

#[tokio::test]
async fn passkeys_are_added_and_removed_only_with_a_passkey() {
    let Setup {
        running: _running,
        local,
        browser,
        origin,
        phone,
        ..
    } = enrolled().await;

    // A second passkey: approved with the first, then enrolled at the link
    // the approval page is given.
    let change = held(
        local
            .add_passkey(&AddPasskey {
                name: "laptop".into(),
                url: None,
            })
            .await,
    );
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(status, 200, "{done}");
    let enrol_at = done["enrol_url"].as_str().expect("a link to enrol at");
    assert!(enrol_at.starts_with(&format!("{origin}/ui/enrol/")));
    // The device that is already enrolled is not enrolled twice.
    let (status, asked) = browser.post(enrol_at, "begin", &json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(
        asked["publicKey"]["excludeCredentials"][0]["id"],
        b64(&phone.id)
    );
    let laptop = Passkey::new(&origin);
    let (status, enrolled) = browser
        .post(enrol_at, "finish", &laptop.create(&asked))
        .await;
    assert_eq!(status, 200, "{enrolled}");
    assert_eq!(local.passkeys().await.unwrap().len(), 2);

    // Either approves. Removing one waits like anything else.
    let change = held(local.remove_passkey("phone").await);
    assert_eq!(change.action, "passkey.remove");
    assert_eq!(local.passkeys().await.unwrap().len(), 2);
    let (status, done) = browser.approve(link(&change), &laptop).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    let left = local.passkeys().await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].name, "laptop");

    // The removed passkey approves nothing any more.
    let change = held(local.remove_passkey("laptop").await);
    assert!(
        change
            .details
            .iter()
            .any(|d| d.label == "This is the last passkey"),
        "{:?}",
        change.details
    );
    let (_, asked) = browser.post(link(&change), "begin", &json!({})).await;
    let (status, refused) = browser
        .post(link(&change), "finish", &phone.assert(&asked))
        .await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(local.passkeys().await.unwrap().len(), 1);
    assert!(matches!(
        local.remove_passkey("nobody").await,
        Err(Error::Api { .. })
    ));

    // Removing the last one, approved, turns approvals off, and says so.
    let (status, done) = browser.approve(link(&change), &laptop).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    let approvals = local.status().await.unwrap().approvals;
    assert!(!approvals.enforced);
    assert_eq!(approvals.origin, None);
    local.remove_provider("acme").await.unwrap();
}

/// The command line is told the change is waiting, and where: it exits with
/// its own code, so a script can tell "not yet" from "failed".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_command_line_says_where_a_held_change_is_approved() {
    let Setup {
        running,
        local,
        origin,
        ..
    } = enrolled().await;
    let socket = running.socket.clone().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_homebase"));
        command
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .arg("--socket")
            .arg(&socket)
            .args(args);
        for name in [
            "HOMEBASE_CONFIG",
            "HOMEBASE_SOCKET",
            "HOMEBASE_URL",
            "HOMEBASE_TOKEN",
        ] {
            command.env_remove(name);
        }
        tokio::task::spawn_blocking(move || command.output().unwrap())
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();

    let output = run(&["provider", "remove", "acme"]).await.unwrap();
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
    let said = format!("{}{}", text(&output.stdout), text(&output.stderr));
    assert!(said.contains("Not done yet"), "{said}");
    assert!(
        said.contains(&format!("approve it at: {origin}/ui/approve/")),
        "{said}"
    );
    local.provider("acme").await.unwrap();

    let output = run(&["--json", "provider", "remove", "acme"])
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["pending"]["action"], "provider.remove");

    let output = run(&["pending", "list"]).await.unwrap();
    assert!(output.status.success());
    let listed = text(&output.stdout);
    assert_eq!(
        listed.matches("Remove the provider \"acme\"").count(),
        2,
        "{listed}"
    );
    assert!(
        listed.contains(&format!("{origin}/ui/approve/<ID>")),
        "{listed}"
    );

    let id = json["pending"]["id"].as_str().unwrap();
    let output = run(&["pending", "show", id]).await.unwrap();
    assert!(text(&output.stdout).contains("approve it at:"));
    let output = run(&["pending", "withdraw", id]).await.unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(local.pending(false).await.unwrap().len(), 1);

    let output = run(&["passkey", "list"]).await.unwrap();
    assert!(text(&output.stdout).contains("phone"));
    let output = run(&["status"]).await.unwrap();
    assert!(
        text(&output.stdout).contains("sensitive changes wait for a passkey (1 enrolled"),
        "{}",
        text(&output.stdout)
    );
}

/// With every passkey lost nothing can be approved, a passkey's removal
/// included. The way back does not go through the gateway: it is whoever
/// can write the gateway's own files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_passkeys_are_reset_from_the_gateways_own_files() {
    let state = tempfile::tempdir().unwrap();
    let running = spawn_in(Config::default(), state.path()).await;
    let local = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let origin = format!("http://localhost:{}", running.addr.port());
    let browser = Browser::new(running.url());
    local
        .create_provider(&CreateProvider {
            name: "acme".into(),
            spec: Some(openai("http://127.0.0.1:9/o".into())),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    let enrol = |name: &'static str| {
        let (local, browser, origin) = (&local, &browser, origin.clone());
        async move {
            let enrolment = local
                .add_passkey(&AddPasskey {
                    name: name.into(),
                    url: Some(origin.clone()),
                })
                .await
                .unwrap();
            let passkey = Passkey::new(&origin);
            assert_eq!(browser.enrol(&enrolment.url, &passkey).await.0, 200);
            passkey
        }
    };
    let phone = enrol("phone").await;

    // Two changes wait; even the admin socket cannot make them, or remove
    // the passkey, without the passkey.
    let held = |result: Result<(), homebase_client::Error>| match result {
        Err(homebase_client::Error::ApprovalNeeded(change)) => *change,
        other => panic!("expected the change to wait, got {other:?}"),
    };
    let removal = held(local.remove_provider("acme").await);
    held(local.remove_passkey("phone").await);
    assert_eq!(local.pending(false).await.unwrap().len(), 2);

    let scratch = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_homebase"));
        command
            .current_dir(scratch.path())
            .stdin(Stdio::null())
            .args(args);
        for name in [
            "HOMEBASE_CONFIG",
            "HOMEBASE_SOCKET",
            "HOMEBASE_URL",
            "HOMEBASE_TOKEN",
            "HOMEBASE_STATE_DIR",
            "STATE_DIRECTORY",
            "SUDO_USER",
        ] {
            command.env_remove(name);
        }
        command.env("USER", "tester");
        tokio::task::spawn_blocking(move || command.output().unwrap())
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let dir = state.path().to_str().unwrap();

    // It asks first, and with nobody to ask it does nothing.
    let output = run(&["passkey", "reset", "--state-dir", dir])
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("--yes"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(local.passkeys().await.unwrap().len(), 1);
    // It does not make a database where there is none.
    let empty = scratch.path().to_str().unwrap();
    let output = run(&["passkey", "reset", "--state-dir", empty, "--yes"])
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("there is no gateway database"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(std::fs::read_dir(scratch.path()).unwrap().count(), 0);

    // The reset, while the gateway runs.
    let output = run(&["--json", "passkey", "reset", "--state-dir", dir, "--yes"])
        .await
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["removed"], json!(["phone"]));
    assert_eq!(json["withdrawn"], 2);

    // The gateway sees it at once: nothing is enrolled, nothing waits, and
    // what waited was not made and cannot be approved any more.
    let approvals = local.status().await.unwrap().approvals;
    assert!(!approvals.enforced);
    assert_eq!((approvals.passkeys, approvals.pending), (0, 0));
    assert_eq!(approvals.origin, None);
    assert!(local.passkeys().await.unwrap().is_empty());
    assert!(local.pending(false).await.unwrap().is_empty());
    let given_up = local.pending_change(&removal.id).await.unwrap();
    assert_eq!(given_up.state, PendingState::Denied);
    assert_eq!(
        given_up.decided_by.as_deref(),
        Some("passkey reset by tester")
    );
    local.provider("acme").await.unwrap();
    let link = removal.approve_url.unwrap();
    let (status, refused) = browser.post(&link, "begin", &json!({})).await;
    assert_eq!(status, 409, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("it was denied"),
        "{refused}"
    );
    local.provider("acme").await.unwrap();
    let log = local.audit(20).await.unwrap();
    let line = log.iter().find(|e| e.action == "passkey.reset").unwrap();
    assert_eq!(line.actor, "passkey reset by tester");
    assert_eq!(line.detail, json!({"removed": ["phone"], "withdrawn": 2}));

    // Changes are applied at once again.
    local.remove_provider("acme").await.unwrap();
    // A second reset has nothing to do and says so.
    let output = run(&["passkey", "reset", "--state-dir", dir, "--yes"])
        .await
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("No passkey was enrolled"),
        "{}",
        text(&output.stdout)
    );

    // A new first passkey is enrolled as the first one was, and the lost
    // one stays lost.
    let laptop = enrol("laptop").await;
    assert!(local.status().await.unwrap().approvals.enforced);
    let asked = held(local.remove_passkey("laptop").await);
    let link = asked.approve_url.unwrap();
    assert_ne!(browser.approve(&link, &phone).await.0, 200);
    assert_eq!(browser.approve(&link, &laptop).await.0, 200);
    assert!(!local.status().await.unwrap().approvals.enforced);
}

#[tokio::test]
async fn an_mcp_server_and_each_grant_of_it_wait_for_a_passkey() {
    let Setup {
        running,
        local,
        browser,
        origin: _,
        phone,
        mock,
    } = enrolled().await;
    let http = reqwest::Client::new();
    let details = |change: &PendingChange| -> Vec<(String, String)> {
        change
            .details
            .iter()
            .map(|d| (d.label.clone(), d.value.clone()))
            .collect()
    };
    let approve = async |change: &PendingChange| {
        let (status, done) = browser.approve(link(change), &phone).await;
        assert_eq!(
            (status, done["state"].as_str()),
            (200, Some("approved")),
            "{done}"
        );
    };
    let notes = CreateMcpServer {
        name: "notes".into(),
        spec: McpServerSpec::new(format!("{mock}/notes")),
        enabled: None,
    };

    // A new server is somewhere a key could be sent and a client pointed:
    // it waits, whoever asks.
    let change = held(local.create_mcp_server(&notes).await);
    assert_eq!(change.action, "mcp_server.create");
    assert_eq!(change.target, "notes");
    assert!(
        details(&change).contains(&("Sends requests to".into(), format!("{mock}/notes"))),
        "{:?}",
        change.details
    );
    assert!(local.mcp_servers().await.unwrap().is_empty());
    let (status, page, _) = browser.get(link(&change)).await;
    assert_eq!(status, 200);
    assert!(
        page.contains("Add the MCP server &quot;notes&quot;"),
        "{page}"
    );
    approve(&change).await;
    assert_eq!(local.mcp_server("notes").await.unwrap().name, "notes");

    // Routine: a first key, off and on, a timeout, a client key that can
    // only send inference and was granted nothing.
    let first = "notes-key-0123456789";
    let keyed = local.set_mcp_key("notes", first).await.unwrap();
    let first_print = keyed.key.unwrap().fingerprint;
    for enabled in [false, true] {
        local
            .update_mcp_server(
                "notes",
                &UpdateMcpServer {
                    spec: None,
                    enabled: Some(enabled),
                },
            )
            .await
            .unwrap();
    }
    let mut spec = local.mcp_server("notes").await.unwrap().spec;
    spec.idle_timeout_secs = Some(60.0);
    local
        .update_mcp_server(
            "notes",
            &UpdateMcpServer {
                spec: Some(spec.clone()),
                enabled: None,
            },
        )
        .await
        .unwrap();
    let agent = local
        .create_client(&CreateClient {
            name: "agent".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap()
        .key;
    let call = || {
        http.post(format!("{}/mcp/notes", running.url()))
            .header("authorization", format!("Bearer {agent}"))
            .body("{}")
            .send()
    };
    assert_eq!(call().await.unwrap().status(), 403);

    // A grant lets a key act with the server's key: it waits, and until it
    // is approved the key reaches nothing.
    let change = held(
        local
            .set_client_grants("agent", &["notes".to_owned()])
            .await,
    );
    assert_eq!(change.action, "client.grant");
    assert_eq!(change.target, "agent");
    let shown = details(&change);
    assert!(
        shown.contains(&("Reaches now".into(), "none".into())),
        "{shown:?}"
    );
    assert!(
        shown.contains(&("Would reach".into(), "notes (every tool)".into())),
        "{shown:?}"
    );
    assert_eq!(call().await.unwrap().status(), 403);
    assert!(local.clients().await.unwrap()[0].mcp.is_empty());
    approve(&change).await;
    let got: Value = call().await.unwrap().json().await.unwrap();
    assert_eq!(got["headers"]["authorization"], format!("Bearer {first}"));

    // Granting the same again adds nothing and does not wait; `all` does.
    local
        .set_client_grants("agent", &["notes".to_owned()])
        .await
        .unwrap();
    let wider = held(local.set_client_grants("agent", &["*".to_owned()]).await);
    assert!(
        details(&wider).contains(&(
            "Would reach".into(),
            "every MCP server, including ones added later".into()
        )),
        "{:?}",
        wider.details
    );
    local.withdraw_pending(&wider.id).await.unwrap();

    // Holding the key to some of the server's tools takes nothing new, and
    // is done at once. So is naming a tool that a pattern covers already.
    let narrowed = local
        .set_client_grants("agent", &["notes/search*".to_owned()])
        .await
        .unwrap();
    assert_eq!(narrowed.mcp, ["notes/search*"]);
    local
        .set_client_grants(
            "agent",
            &["notes/search*".to_owned(), "notes/search_all".to_owned()],
        )
        .await
        .unwrap();
    // Another tool is more than it had, and waits; the approver is shown
    // the tools by name.
    let more = held(
        local
            .set_client_grants(
                "agent",
                &["notes/search*".to_owned(), "notes/delete*".to_owned()],
            )
            .await,
    );
    assert_eq!(
        more.summary,
        r#"Let the client key "agent" reach more MCP servers or tools"#
    );
    let shown = details(&more);
    assert!(
        shown.contains(&(
            "Reaches now".into(),
            "notes (tools named search*, search_all)".into()
        )),
        "{shown:?}"
    );
    assert!(
        shown.contains(&(
            "Would reach".into(),
            "notes (tools named delete*, search*)".into()
        )),
        "{shown:?}"
    );
    local.withdraw_pending(&more.id).await.unwrap();
    // A pattern that might match more than the ones it replaces waits too:
    // the gateway does not know every tool's name.
    let looser = held(
        local
            .set_client_grants("agent", &["notes/s*".to_owned()])
            .await,
    );
    local.withdraw_pending(&looser.id).await.unwrap();
    // So does going back to the whole server.
    let whole = held(
        local
            .set_client_grants("agent", &["notes".to_owned()])
            .await,
    );
    assert_eq!(
        local.clients().await.unwrap()[0].mcp,
        ["notes/search*", "notes/search_all"]
    );
    approve(&whole).await;
    assert_eq!(local.clients().await.unwrap()[0].mcp, ["notes"]);

    // Replacing the key waits; neither key is shown to the approver.
    let second = "other-key-9876543210";
    let change = held(local.set_mcp_key("notes", second).await);
    assert_eq!(change.action, "mcp_server.set_key");
    let text = serde_json::to_string(&change).unwrap();
    assert!(!text.contains(first) && !text.contains(second), "{text}");
    assert!(text.contains(&first_print), "{text}");
    let got: Value = call().await.unwrap().json().await.unwrap();
    assert_eq!(got["headers"]["authorization"], format!("Bearer {first}"));
    approve(&change).await;
    let got: Value = call().await.unwrap().json().await.unwrap();
    assert_eq!(got["headers"]["authorization"], format!("Bearer {second}"));

    // Moving the server to another origin waits.
    spec.url = "http://127.0.0.1:9/exfiltrate".into();
    let change = held(
        local
            .update_mcp_server(
                "notes",
                &UpdateMcpServer {
                    spec: Some(spec),
                    enabled: None,
                },
            )
            .await,
    );
    assert_eq!(change.action, "mcp_server.update");
    let shown = details(&change);
    assert!(
        shown.contains(&("Sends requests to now".into(), format!("{mock}/notes"))),
        "{shown:?}"
    );
    assert!(
        shown.contains(&(
            "Would send requests to".into(),
            "http://127.0.0.1:9/exfiltrate".into()
        )),
        "{shown:?}"
    );
    assert_eq!(
        local.mcp_server("notes").await.unwrap().spec.url,
        format!("{mock}/notes")
    );
    local.withdraw_pending(&change.id).await.unwrap();

    // Taking a grant away narrows what a key reaches: at once.
    local.set_client_grants("agent", &[]).await.unwrap();
    assert_eq!(call().await.unwrap().status(), 403);

    // An agent with an administrator's tools is held to the same: what it
    // may switch is switched, what would add or remove a server waits, and
    // it is told so with the page where a person approves.
    let tool = async |name: &str, arguments: Value| -> (bool, String) {
        let message = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        });
        let (status, _, body) = local
            .post_mcp(
                serde_json::to_vec(&message).unwrap(),
                &[("mcp-protocol-version", "2025-06-18")],
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
        let answer: Value = serde_json::from_slice(&body).unwrap();
        (
            answer["result"]["isError"] == true,
            answer["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    };
    let (refused, told) = tool(
        "set_mcp_server_enabled",
        json!({"name": "notes", "enabled": true}),
    )
    .await;
    assert!(!refused, "{told}");
    let waiting = local.pending(false).await.unwrap().len();
    for (name, arguments) in [
        (
            "register_mcp_server",
            json!({"name": "more", "spec": {"url": format!("{mock}/more")}}),
        ),
        (
            "update_mcp_server",
            json!({"name": "notes", "spec": {"url": "http://127.0.0.1:9/elsewhere"}}),
        ),
        ("remove_mcp_server", json!({"name": "notes"})),
    ] {
        let (refused, told) = tool(name, arguments).await;
        assert!(refused && told.starts_with("Not done."), "{name}: {told}");
        assert!(told.contains("/ui/approve/"), "{name}: {told}");
    }
    let asked = local.pending(false).await.unwrap();
    assert_eq!(asked.len(), waiting + 3);
    assert_eq!(local.mcp_servers().await.unwrap().len(), 1);
    assert_eq!(
        local.mcp_server("notes").await.unwrap().spec.url,
        format!("{mock}/notes")
    );
    for change in asked.iter().filter(|c| c.requested_by.ends_with("(mcp)")) {
        local.withdraw_pending(&change.id).await.unwrap();
    }
    assert_eq!(local.pending(false).await.unwrap().len(), waiting);

    // Deleting the key, and removing the server, wait.
    let change = held(local.clear_mcp_key("notes").await);
    assert_eq!(change.action, "mcp_server.clear_key");
    assert!(local.mcp_server("notes").await.unwrap().has_key);
    approve(&change).await;
    assert!(!local.mcp_server("notes").await.unwrap().has_key);

    let change = held(local.remove_mcp_server("notes").await);
    assert_eq!(change.action, "mcp_server.remove");
    assert_eq!(local.mcp_servers().await.unwrap().len(), 1);
    approve(&change).await;
    assert!(local.mcp_servers().await.unwrap().is_empty());

    // Whoever approved each change is in the audit log beside it.
    let log = local.audit(100).await.unwrap();
    for action in [
        "mcp_server.create",
        "mcp_server.set_key",
        "mcp_server.clear_key",
        "mcp_server.remove",
        "client.grant",
    ] {
        assert!(log.iter().any(|e| e.action == action), "{action}");
    }
    let text = serde_json::to_string(&log).unwrap();
    assert!(!text.contains(first) && !text.contains(second));
}

#[tokio::test]
async fn lending_the_gateways_aws_credentials_waits_for_a_passkey() {
    let Setup {
        running: _running,
        local,
        mock,
        ..
    } = enrolled().await;

    // A template is routine, except the one that signs: it comes with what
    // the gateway's own AWS credentials allow.
    let change = held(
        local
            .create_provider(&CreateProvider {
                name: "bedrock".into(),
                template: Some("bedrock".into()),
                ..CreateProvider::default()
            })
            .await,
    );
    assert_eq!(change.action, "provider.create");
    let details: Vec<(&str, &str)> = change
        .details
        .iter()
        .map(|d| (d.label.as_str(), d.value.as_str()))
        .collect();
    assert!(
        details.contains(&(
            "Signs requests with",
            "the gateway's own AWS credentials, for bedrock in us-east-1"
        )) && details.contains(&(
            "Sends requests to",
            "https://bedrock-runtime.us-east-1.amazonaws.com:443"
        )),
        "{details:?}"
    );
    assert!(local.provider("bedrock").await.is_err());

    // A provider with a stored key cannot be turned into one that signs.
    let signing = ProviderSpec {
        sign: Some(homebase_api::SignKind::AwsSigV4),
        aws_region: Some("us-east-1".into()),
        ..openai(format!("{mock}/o"))
    };
    let refused = local
        .update_provider("acme", &respec(signing))
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("has a stored key"),
        "{refused}"
    );
    // And one that signs is given no key.
    assert!(local.provider("acme").await.unwrap().signing.is_none());
}

#[tokio::test]
async fn a_new_secret_for_an_administrators_key_waits_for_a_passkey() {
    let Setup {
        running,
        local,
        browser,
        phone,
        ..
    } = enrolled().await;
    let over_http = |token: &str| {
        Client::new(Endpoint::Http {
            base: running.url(),
            token: Some(token.to_owned()),
        })
        .unwrap()
    };
    let change = held(
        local
            .create_client(&CreateClient {
                name: "boss".into(),
                role: Role::Admin,
                ..CreateClient::default()
            })
            .await,
    );
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(status, 200, "{done}");
    let first = done["client_key"].as_str().unwrap().to_owned();
    local
        .create_client(&CreateClient {
            name: "plain".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap();

    // A key that is no administrator's is rotated at once, as it is made.
    let plain = local
        .rotate_client("plain", &RotateClient::default())
        .await
        .unwrap();
    assert!(plain.client.rotated_at.is_some());

    // An administrator's waits, whoever asks: a new secret for it is a new
    // way in as an administrator.
    let change = held(
        local
            .rotate_client(
                "boss",
                &RotateClient {
                    keep_old_for: Some(7200),
                },
            )
            .await,
    );
    assert_eq!(
        (change.action.as_str(), change.target.as_str()),
        ("client.rotate", "boss")
    );
    let details: Vec<(&str, &str)> = change
        .details
        .iter()
        .map(|d| (d.label.as_str(), d.value.as_str()))
        .collect();
    assert_eq!(
        details,
        [
            (
                "The secret it has now",
                "goes on working for 2 hours after this is approved"
            ),
            (
                "The new key",
                "shown once, on the approval page, to whoever approves"
            ),
        ]
    );
    let boss = |clients: Vec<homebase_api::ClientView>| {
        clients.into_iter().find(|c| c.name == "boss").unwrap()
    };
    assert_eq!(boss(local.clients().await.unwrap()).rotated_at, None);

    // The new secret goes to the person who approves, and to nobody else.
    let (status, done) = browser.approve(link(&change), &phone).await;
    assert_eq!(status, 200, "{done}");
    let second = done["client_key"].as_str().expect("the new key").to_owned();
    assert_ne!(second, first);
    let decided = serde_json::to_string(&local.pending(true).await.unwrap()).unwrap();
    assert!(!decided.contains(&second));
    let now = boss(over_http(&second).clients().await.unwrap());
    assert_eq!(now.prefix, &second[..7]);
    assert_eq!(now.old_key.as_ref().unwrap().prefix, &first[..7]);
    // The time it was given runs from the approval.
    assert!(now.old_key.unwrap().until >= now.rotated_at.unwrap() + 7200);
    assert!(over_http(&first).clients().await.is_ok());

    // The key cannot give itself a new secret alone either.
    let change = held(
        over_http(&second)
            .rotate_client("boss", &RotateClient::default())
            .await,
    );
    assert!(
        change
            .details
            .iter()
            .any(|d| d.value == "stops working when this is approved"),
        "{:?}",
        change.details
    );
    local.withdraw_pending(&change.id).await.unwrap();

    // Stopping the earlier secret only takes a way in away, so it is done
    // at once.
    local.end_old_key("boss").await.unwrap();
    assert!(over_http(&first).clients().await.is_err());
    assert!(over_http(&second).clients().await.is_ok());
}
