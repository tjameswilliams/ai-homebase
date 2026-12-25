//! Approvals, end to end: once a passkey is enrolled, a sensitive change
//! asked for over any interface waits, and only a passkey's answer to that
//! one change, with the user verified, makes it.
//!
//! The passkey here is a software authenticator written in this file: an
//! ECDSA P-256 key that signs what a browser and a security key would. The
//! gateway is given nothing a real one would not send it.

mod common;

use std::process::{Command, Stdio};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use common::{spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    AddPasskey, CreateClient, CreateProvider, PendingChange, PendingState, ProviderSpec, Role,
    SurfaceSpec, UpdateProvider,
};
use homebase_client::{Client, Endpoint, Error};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// A software passkey
// ---------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

/// A CBOR byte string.
fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = match bytes.len() {
        n if n < 24 => vec![0x40 | n as u8],
        n if n < 256 => vec![0x58, n as u8],
        n => vec![0x59, (n >> 8) as u8, n as u8],
    };
    out.extend_from_slice(bytes);
    out
}

/// A CBOR text string shorter than 24 bytes.
fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = vec![0x60 | text.len() as u8];
    out.extend_from_slice(text.as_bytes());
    out
}

const PRESENT: u8 = 0x01;
const VERIFIED: u8 = 0x04;
const ATTESTED: u8 = 0x40;

struct Passkey {
    key: EcdsaKeyPair,
    id: Vec<u8>,
    /// The address its browser believes the page is at.
    origin: String,
}

impl Passkey {
    fn new(origin: &str) -> Self {
        let rng = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref()).unwrap();
        let mut id = vec![0u8; 32];
        aws_lc_rs::rand::fill(&mut id).unwrap();
        Self {
            key,
            id,
            origin: origin.to_owned(),
        }
    }

    fn rp_id_hash(&self) -> Vec<u8> {
        let host = self.origin.split("://").nth(1).unwrap();
        sha256(host.split(':').next().unwrap().as_bytes())
    }

    fn client_data(&self, kind: &str, challenge: &str) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": challenge,
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    /// What `navigator.credentials.create` hands the page.
    fn create(&self, asked: &Value) -> Value {
        let challenge = asked["publicKey"]["challenge"].as_str().unwrap();
        let client_data = self.client_data("webauthn.create", challenge);

        // The public key, as a COSE key: EC2, ES256, P-256, x, y.
        let point = self.key.public_key().as_ref();
        assert_eq!((point.len(), point[0]), (65, 4));
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        cose.extend(cbor_bytes(&point[1..33]));
        cose.push(0x22);
        cose.extend(cbor_bytes(&point[33..]));

        let mut auth_data = self.rp_id_hash();
        auth_data.push(PRESENT | VERIFIED | ATTESTED);
        auth_data.extend([0u8; 4]); // signature counter
        auth_data.extend([0u8; 16]); // no authenticator model
        auth_data.extend((self.id.len() as u16).to_be_bytes());
        auth_data.extend(&self.id);
        auth_data.extend(cose);

        let mut attestation = vec![0xa3];
        attestation.extend(cbor_text("fmt"));
        attestation.extend(cbor_text("none"));
        attestation.extend(cbor_text("attStmt"));
        attestation.push(0xa0);
        attestation.extend(cbor_text("authData"));
        attestation.extend(cbor_bytes(&auth_data));

        json!({
            "id": b64(&self.id),
            "rawId": b64(&self.id),
            "type": "public-key",
            "response": {
                "attestationObject": b64(&attestation),
                "clientDataJSON": b64(&client_data),
                "transports": null,
            },
        })
    }

    /// What `navigator.credentials.get` hands the page.
    fn assert_with(&self, asked: &Value, flags: u8) -> Value {
        let challenge = asked["publicKey"]["challenge"].as_str().unwrap();
        let client_data = self.client_data("webauthn.get", challenge);
        let mut auth_data = self.rp_id_hash();
        auth_data.push(flags);
        auth_data.extend([0u8; 4]);
        let mut signed = auth_data.clone();
        signed.extend(sha256(&client_data));
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": b64(&self.id),
            "rawId": b64(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64(&auth_data),
                "clientDataJSON": b64(&client_data),
                "signature": b64(signature.as_ref()),
                "userHandle": null,
            },
        })
    }

    fn assert(&self, asked: &Value) -> Value {
        self.assert_with(asked, PRESENT | VERIFIED)
    }
}

// ---------------------------------------------------------------------------
// A browser, as far as these pages need one
// ---------------------------------------------------------------------------

/// The gateway is reached at its numeric address; a link it hands out names
/// the address the passkeys belong to. Both lead to the same listener.
struct Browser {
    base: String,
    http: reqwest::Client,
}

impl Browser {
    fn path(link: &str) -> &str {
        let after = link.split("://").nth(1).unwrap();
        &after[after.find('/').unwrap()..]
    }

    async fn get(&self, link: &str) -> (u16, String, reqwest::header::HeaderMap) {
        let response = self
            .http
            .get(format!("{}{}", self.base, Self::path(link)))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        (status, response.text().await.unwrap(), headers)
    }

    async fn post(&self, link: &str, step: &str, body: &Value) -> (u16, Value) {
        let response = self
            .http
            .post(format!("{}{}/{step}", self.base, Self::path(link)))
            .json(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Approve a change as the page's script does.
    async fn approve(&self, link: &str, passkey: &Passkey) -> (u16, Value) {
        let (status, asked) = self.post(link, "begin", &json!({})).await;
        assert_eq!(status, 200, "{asked}");
        assert_eq!(asked["publicKey"]["userVerification"], "required");
        self.post(link, "finish", &passkey.assert(&asked)).await
    }

    /// Enrol a passkey as the page's script does.
    async fn enrol(&self, link: &str, passkey: &Passkey) -> (u16, Value) {
        let (status, asked) = self.post(link, "begin", &json!({})).await;
        assert_eq!(status, 200, "{asked}");
        self.post(link, "finish", &passkey.create(&asked)).await
    }
}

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
    let browser = Browser {
        base: running.url(),
        http: reqwest::Client::new(),
    };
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
    let browser = Browser {
        base: running.url(),
        http: reqwest::Client::new(),
    };
    let admin = local
        .create_client(&CreateClient {
            name: "agent".into(),
            role: Role::Admin,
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
    let phished = Passkey {
        key: EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            phone.key.to_pkcs8v1().unwrap().as_ref(),
        )
        .unwrap(),
        id: phone.id.clone(),
        origin: "http://evil.localhost:1".into(),
    };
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
        })
        .await
        .unwrap();
    assert!(!inference.key.is_empty());
    local
        .create_client(&CreateClient {
            name: "dashboard".into(),
            role: Role::Operate,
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
            })
            .await,
    );
    assert_eq!(change.action, "client.create");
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
    assert_eq!(remote.clients().await.unwrap().len(), 3);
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
