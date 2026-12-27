//! The status page and the page where a provider key is entered, driven as
//! a browser would: a cookie jar of one cookie, and the requests the pages'
//! scripts make. The passkey is the software one in `common/passkey.rs`.

mod common;

use std::process::{Command, Stdio};

use common::passkey::{Browser, PRESENT, Passkey};
use common::{spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    AddPasskey, AskPage, AuthSpec, CreateClient, CreateMcpServer, CreateProvider, McpServerSpec,
    NamedAuth, PendingState, ProviderSpec, Role, SurfaceSpec,
};
use homebase_client::{Client, Endpoint, Error};
use serde_json::{Value, json};

fn openai(base: String) -> CreateProvider {
    CreateProvider {
        spec: Some(ProviderSpec {
            openai: Some(SurfaceSpec::new(base)),
            ..ProviderSpec::default()
        }),
        ..CreateProvider::default()
    }
}

/// A browser, as far as these pages need one: it keeps the session cookie
/// it is given and sends it back.
struct Visitor {
    base: String,
    http: reqwest::Client,
    cookie: Option<String>,
    /// The `Host` the gateway is told the browser asked for, when it is not
    /// the address the test reaches it at.
    host: Option<&'static str>,
    /// The last `Set-Cookie` this browser was sent, whole.
    last_set_cookie: Option<String>,
}

impl Visitor {
    fn new(base: String) -> Self {
        Self {
            base,
            http: reqwest::Client::new(),
            cookie: None,
            host: None,
            last_set_cookie: None,
        }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut request = self.http.request(method, format!("{}{path}", self.base));
        if let Some(cookie) = &self.cookie {
            request = request.header("cookie", format!("homebase_session={cookie}"));
        }
        if let Some(host) = self.host {
            request = request.header("host", host);
        }
        request
    }

    async fn get(&self, path: &str) -> (u16, String) {
        let response = self
            .request(reqwest::Method::GET, path)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn send(&mut self, request: reqwest::RequestBuilder) -> (u16, Value) {
        let response = request.send().await.unwrap();
        if let Some(set) = response.headers().get("set-cookie") {
            let set = set.to_str().unwrap().to_owned();
            let value = set
                .strip_prefix("homebase_session=")
                .and_then(|rest| rest.split(';').next())
                .expect("only the session cookie is ever set");
            self.cookie = (!value.is_empty()).then(|| value.to_owned());
            self.last_set_cookie = Some(set);
        }
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// A POST as the pages' scripts make them: JSON, to a path.
    async fn post(&mut self, path: &str, body: &Value) -> (u16, Value) {
        let request = self.request(reqwest::Method::POST, path).json(body);
        self.send(request).await
    }

    /// Sign in with a passkey as the page's script does.
    async fn sign_in(&mut self, passkey: &Passkey) -> (u16, Value) {
        let (status, asked) = self.post("/ui/signin/begin", &json!({})).await;
        assert_eq!(status, 200, "{asked}");
        assert_eq!(asked["publicKey"]["userVerification"], "required");
        let answer = json!({ "ceremony": asked["ceremony"], "credential": passkey.assert(&asked) });
        self.post("/ui/signin/finish", &answer).await
    }
}

/// The path of a link the gateway handed out, whatever address it names.
fn path(link: &str) -> &str {
    Browser::path(link)
}

fn message(body: &Value) -> &str {
    body["error"]["message"].as_str().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_status_page_is_read_by_a_browser_signed_in_with_a_link() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let local = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    local
        .create_provider(&CreateProvider {
            name: "acme".into(),
            ..openai(format!("http://{}/m", mock.addr))
        })
        .await
        .unwrap();
    local.set_key("acme", common::UPSTREAM_KEY).await.unwrap();
    local
        .create_provider(&CreateProvider {
            name: "bare".into(),
            enabled: Some(false),
            ..openai("http://127.0.0.1:9/v1".into())
        })
        .await
        .unwrap();
    // One request through the gateway, to have something to count.
    let listed = reqwest::get(format!("{}/acme/v1/models", running.url()))
        .await
        .unwrap();
    assert_eq!(listed.status(), 200);
    listed.bytes().await.unwrap();

    // Nobody is signed in: the page says how to, and shows nothing else.
    let mut visitor = Visitor::new(running.url());
    for address in ["/ui/", "/ui"] {
        let (status, page) = visitor.get(address).await;
        assert_eq!(status, 401, "{address}");
        assert!(page.contains("Sign in to the gateway"), "{page}");
        assert!(page.contains("No passkey is enrolled"), "{page}");
        assert!(page.contains("homebase web"), "{page}");
        assert!(
            !page.contains("acme") && !page.contains("id=\"signin\""),
            "{page}"
        );
    }
    let response = reqwest::get(format!("{}/ui/", running.url()))
        .await
        .unwrap();
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(
        policy.starts_with("default-src 'none'; script-src 'nonce-"),
        "{policy}"
    );
    assert_eq!(response.headers()["cache-control"], "no-store");

    // A link is asked for by someone who may read the gateway's state.
    let link = local.web_link(&AskPage::default()).await.unwrap();
    // With no address set anywhere, a link names this machine at the port
    // the gateway is configured to listen on.
    let here = format!("http://localhost:{}", Config::default().listen.port());
    assert!(
        link.url.starts_with(&format!("{here}/ui/link/")),
        "{}",
        link.url
    );
    assert!(
        !format!("{link:?}").contains("/ui/link/"),
        "a link is not written to logs"
    );
    // Not to an address that would carry the session in the clear.
    let refused = local
        .web_link(&AskPage {
            url: Some("http://10.0.0.5:8787".into()),
        })
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("HTTPS"), "{refused}");
    // A key that may only send inference requests cannot ask; one that may
    // read can.
    let key_of = |name: &'static str, role| {
        let (local, base) = (&local, running.url());
        async move {
            let created = local
                .create_client(&CreateClient {
                    name: name.into(),
                    role,
                    ..CreateClient::default()
                })
                .await
                .unwrap();
            Client::new(Endpoint::Http {
                base,
                token: Some(created.key),
            })
            .unwrap()
        }
    };
    let app = key_of("app", Role::Inference).await;
    assert!(matches!(
        app.web_link(&AskPage::default()).await,
        Err(Error::Api { status, .. }) if status == 403
    ));
    let reader = key_of("reader", Role::Read).await;
    let readers = reader.web_link(&AskPage::default()).await.unwrap();
    // Nor may it ask for the page where a key is entered.
    assert!(matches!(
        reader.key_page("bare", &AskPage::default()).await,
        Err(Error::Api { status, .. }) if status == 403
    ));

    // Looking at the link does not spend it; neither does a request that is
    // not the page's own.
    for _ in 0..2 {
        let (status, page) = visitor.get(path(&link.url)).await;
        assert_eq!(status, 200);
        assert!(page.contains("Sign this browser in"), "{page}");
    }
    let form = visitor
        .request(reqwest::Method::POST, &format!("{}/use", path(&link.url)))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("a=b");
    assert_eq!(visitor.send(form).await.0, 400);
    assert!(visitor.cookie.is_none());

    // Using it signs this browser in, once.
    let (status, done) = visitor
        .post(&format!("{}/use", path(&link.url)), &json!({}))
        .await;
    assert_eq!(status, 200, "{done}");
    let cookie = visitor.last_set_cookie.clone().unwrap();
    assert!(
        cookie.ends_with("; Path=/ui; Max-Age=43200; HttpOnly; SameSite=Lax"),
        "{cookie}"
    );
    let mut second = Visitor::new(running.url());
    let (status, refused) = second
        .post(&format!("{}/use", path(&link.url)), &json!({}))
        .await;
    assert_eq!(status, 404, "{refused}");
    assert!(second.cookie.is_none());
    assert_eq!(visitor.get(path(&link.url)).await.0, 404);

    // The page: what the gateway holds, and nothing that changes it.
    let (status, page) = visitor.get("/ui/").await;
    assert_eq!(status, 200, "{page}");
    assert!(
        !page.contains("MCP servers"),
        "none is registered, so the page has nothing to say of them:\n{page}"
    );
    for expected in [
        "Gateway status",
        "signed in with a link from local-socket",
        "<strong>acme</strong>",
        "<strong>bare</strong><span class=\"tag\">off</span>",
        &format!(
            "stored, ends in {}",
            &common::UPSTREAM_KEY[common::UPSTREAM_KEY.len() - 4..]
        ),
        "<dd>none</dd>",
        "<dd>1 request</dd>",
        "<p>1 request</p>",
        "Approvals are off: no passkey is enrolled",
        "off: every request needs a client key",
        "<dd>2 (1 switched on)</dd>",
    ] {
        assert!(
            page.contains(expected),
            "{expected:?} is missing from:\n{page}"
        );
    }
    assert!(
        !page.contains("<button class=\"small\""),
        "a link only reads:\n{page}"
    );
    assert!(!page.contains(common::UPSTREAM_KEY));

    // A proxied MCP server gets a card of its own: where it is, the state
    // of its key and which client keys reach it.
    const MCP_KEY: &str = "mcp-upstream-key-do-not-leak-52aa";
    for (name, enabled) in [("notes", None), ("spare", Some(false))] {
        let mut spec = McpServerSpec::new(format!("http://{}/echo", mock.addr));
        if name == "spare" {
            spec.auth = Some(AuthSpec::Named(NamedAuth::None));
        }
        local
            .create_mcp_server(&CreateMcpServer {
                name: name.into(),
                spec,
                enabled,
            })
            .await
            .unwrap();
    }
    local.set_mcp_key("notes", MCP_KEY).await.unwrap();
    local
        .set_client_grants("app", &["notes".to_owned()])
        .await
        .unwrap();
    let (status, page) = visitor.get("/ui/").await;
    assert_eq!(status, 200, "{page}");
    for expected in [
        "<h2>MCP servers</h2>",
        "<strong>notes</strong><span class=\"dim grow\">",
        &format!("http://{}/echo", mock.addr),
        "/mcp/notes</dd>",
        &format!("stored, ends in {}", &MCP_KEY[MCP_KEY.len() - 4..]),
        "<div><dt>Reached by</dt><dd>app</dd></div>",
        "<strong>spare</strong><span class=\"tag\">off</span>",
        "<dd>none: this server is sent no key</dd>",
        "no client key: grant it with <code>homebase client grant</code>",
        "<div><dt>MCP servers</dt><dd>2 (1 switched on)</dd></div>",
    ] {
        assert!(
            page.contains(expected),
            "{expected:?} is missing from:\n{page}"
        );
    }
    assert!(!page.contains(MCP_KEY));
    assert!(
        !page.contains("<button class=\"small\""),
        "an MCP server's key is entered at a terminal:\n{page}"
    );
    // Everyone's key reaches a server granted to all.
    local
        .set_client_grants("reader", &["*".to_owned()])
        .await
        .unwrap();
    let (_, page) = visitor.get("/ui/").await;
    assert!(
        page.contains("<dd>app, reader</dd>") && page.contains("<dd>reader</dd>"),
        "{page}"
    );

    let (status, refused) = visitor
        .post("/ui/key-link", &json!({"provider": "bare"}))
        .await;
    assert_eq!(status, 403, "{refused}");
    assert!(
        message(&refused).contains("takes a sign-in with a passkey"),
        "{refused}"
    );
    // With no passkey enrolled there is none to sign in with.
    let (status, refused) = visitor.post("/ui/signin/begin", &json!({})).await;
    assert_eq!(status, 409, "{refused}");

    // Nothing is shown for a cookie the gateway did not hand out.
    let mut stranger = Visitor::new(running.url());
    stranger.cookie = Some("0".repeat(64));
    assert_eq!(stranger.get("/ui/").await.0, 401);
    let (status, refused) = stranger
        .post("/ui/key-link", &json!({"provider": "bare"}))
        .await;
    assert_eq!(status, 403);
    assert!(message(&refused).contains("not signed in"), "{refused}");

    // Signing out ends the session, in the browser and in the gateway.
    let was = visitor.cookie.clone();
    assert_eq!(visitor.post("/ui/signout", &json!({})).await.0, 200);
    assert!(
        visitor
            .last_set_cookie
            .as_ref()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert!(visitor.cookie.is_none());
    visitor.cookie = was;
    assert_eq!(visitor.get("/ui/").await.0, 401);

    // Reached by name, as through Tailscale Serve, the cookie is one a
    // browser only sends back over HTTPS.
    let mut remote = Visitor::new(running.url());
    remote.host = Some("gateway.example.ts.net");
    let (status, _) = remote
        .post(&format!("{}/use", path(&readers.url)), &json!({}))
        .await;
    assert_eq!(status, 200);
    assert!(
        remote
            .last_set_cookie
            .as_ref()
            .unwrap()
            .ends_with("; SameSite=Lax; Secure")
    );
    let (status, page) = remote.get("/ui/").await;
    assert_eq!(status, 200);
    assert!(
        page.contains("signed in with a link from client:reader"),
        "{page}"
    );

    // Who asked for a link and who signed in are on record.
    let log = local.audit(50).await.unwrap();
    let said: Vec<(&str, &str)> = log
        .iter()
        .filter(|entry| entry.action.starts_with("web."))
        .map(|entry| (entry.action.as_str(), entry.actor.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            ("web.signin", "client:reader"),
            ("web.signin", "local-socket"),
            ("web.link", "client:reader"),
            ("web.link", "local-socket"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_signs_in_and_keys_are_entered_on_a_page() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let local = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let origin = format!("http://localhost:{}", running.addr.port());
    let upstream = format!("http://{}", mock.addr);
    local
        .create_provider(&CreateProvider {
            name: "acme".into(),
            ..openai(format!("{upstream}/m"))
        })
        .await
        .unwrap();
    local.set_key("acme", "first-key-0123456789").await.unwrap();
    local
        .create_provider(&CreateProvider {
            name: "bare".into(),
            ..openai(format!("{upstream}/o"))
        })
        .await
        .unwrap();
    let browser = Browser::new(running.url());
    let phone = Passkey::new(&origin);
    let enrolment = local
        .add_passkey(&AddPasskey {
            name: "phone".into(),
            url: Some(origin.clone()),
        })
        .await
        .unwrap();
    assert_eq!(browser.enrol(&enrolment.url, &phone).await.0, 200);

    // Now the page offers the passkey, at the address it belongs to.
    let mut visitor = Visitor::new(running.url());
    let (status, page) = visitor.get("/ui/").await;
    assert_eq!(status, 401);
    assert!(page.contains("id=\"signin\""), "{page}");
    assert!(
        page.contains(&format!("data-origin=\"{origin}\"")),
        "{page}"
    );

    // What does not sign in: a passkey that is not enrolled, one that did
    // not check who was using it, one answering a page somewhere else, and
    // an answer to a challenge that was never given.
    let begin = |visitor: &mut Visitor| {
        let request = visitor
            .request(reqwest::Method::POST, "/ui/signin/begin")
            .json(&json!({}));
        async move {
            let asked: Value = request.send().await.unwrap().json().await.unwrap();
            asked
        }
    };
    let stranger = Passkey::new(&origin);
    for (answer, why) in [
        (
            Box::new(|asked: &Value| stranger.assert(asked)) as Box<dyn Fn(&Value) -> Value>,
            "not accepted",
        ),
        (
            Box::new(|asked: &Value| phone.assert_with(asked, PRESENT)),
            "not accepted",
        ),
        (
            Box::new(|asked: &Value| phone.at("http://evil.localhost:1").assert(asked)),
            "not accepted",
        ),
    ] {
        let asked = begin(&mut visitor).await;
        let body = json!({ "ceremony": asked["ceremony"], "credential": answer(&asked) });
        let (status, refused) = visitor.post("/ui/signin/finish", &body).await;
        assert_eq!(status, 403, "{refused}");
        assert!(message(&refused).contains(why), "{refused}");
        assert!(visitor.cookie.is_none());
        // A challenge is answered once, rightly or not.
        let good = json!({ "ceremony": asked["ceremony"], "credential": phone.assert(&asked) });
        assert_eq!(visitor.post("/ui/signin/finish", &good).await.0, 409);
    }
    let asked = begin(&mut visitor).await;
    let unasked = json!({ "ceremony": "0".repeat(32), "credential": phone.assert(&asked) });
    assert_eq!(visitor.post("/ui/signin/finish", &unasked).await.0, 409);
    assert!(visitor.cookie.is_none());

    // The enrolled passkey signs in.
    let (status, done) = visitor.sign_in(&phone).await;
    assert_eq!(status, 200, "{done}");
    assert!(visitor.cookie.is_some());
    let removal = match local.remove_provider("acme").await {
        Err(Error::ApprovalNeeded(change)) => *change,
        other => panic!("expected the removal to wait, got {other:?}"),
    };
    let (status, page) = visitor.get("/ui/").await;
    assert_eq!(status, 200, "{page}");
    for expected in [
        "signed in with the passkey \u{201c}phone\u{201d}",
        &format!(
            "<a href=\"{origin}/ui/approve/{}\">Remove the provider &quot;acme&quot;</a>",
            removal.id
        ),
        "asked for by local-socket",
        "<button class=\"small\" data-provider=\"acme\">Replace key</button>",
        "<button class=\"small\" data-provider=\"bare\">Enter key</button>",
        &format!("on: 1 passkey enrolled at {origin}"),
    ] {
        assert!(
            page.contains(expected),
            "{expected:?} is missing from:\n{page}"
        );
    }
    assert!(!page.contains("Nothing is waiting"), "{page}");

    // A first key: asked for from the page, entered on its own page.
    let (status, goto) = visitor
        .post("/ui/key-link", &json!({"provider": "bare"}))
        .await;
    assert_eq!(status, 200, "{goto}");
    let key_page = goto["path"].as_str().unwrap().to_owned();
    assert!(key_page.starts_with("/ui/key/"), "{key_page}");
    // The page needs no session: the link is the permission.
    let anyone = Visitor::new(running.url());
    let (status, page) = anyone.get(&key_page).await;
    assert_eq!(status, 200, "{page}");
    for expected in [
        "Enter the key for \u{201c}bare\u{201d}",
        &format!("<strong>{upstream}</strong>"),
        "<dd>no key</dd>",
        "<dd>passkey:phone</dd>",
        "type=\"password\"",
    ] {
        assert!(
            page.contains(expected),
            "{expected:?} is missing from:\n{page}"
        );
    }
    let store = format!("{key_page}/store");
    // A key that is refused leaves the link usable, and is not echoed.
    let mut typist = Visitor::new(running.url());
    let (status, refused) = typist.post(&store, &json!({"key": "  "})).await;
    assert_eq!(status, 400, "{refused}");
    let (status, refused) = typist
        .post(&store, &json!({"key": "sk-secret-000", "extra": true}))
        .await;
    assert_eq!(status, 400);
    assert!(!refused.to_string().contains("sk-secret"), "{refused}");
    assert_eq!(anyone.get(&key_page).await.0, 200);
    let (status, done) = typist
        .post(&store, &json!({"key": "second-key-abcdefgh9876"}))
        .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done, json!({"state": "stored", "hint": "9876"}));
    let bare = local.provider("bare").await.unwrap();
    assert_eq!(bare.key.as_ref().unwrap().hint, "9876");
    assert_eq!(
        bare.key.as_ref().unwrap().origins,
        std::slice::from_ref(&upstream)
    );
    // The link is spent.
    assert_eq!(
        typist
            .post(&store, &json!({"key": "third-key-abcdefgh0000"}))
            .await
            .0,
        404
    );
    assert_eq!(anyone.get(&key_page).await.0, 404);
    let log = local.audit(5).await.unwrap();
    let stored = log.iter().find(|e| e.action == "provider.set_key").unwrap();
    assert_eq!(stored.actor, "key page (passkey:phone)");
    assert!(!format!("{log:?}").contains("second-key"));

    // A key that replaces one waits for a passkey, here as everywhere.
    let before = local
        .provider("acme")
        .await
        .unwrap()
        .key
        .unwrap()
        .fingerprint;
    let link = local.key_page("acme", &AskPage::default()).await.unwrap();
    assert!(
        link.url.starts_with(&format!("{origin}/ui/key/")),
        "{}",
        link.url
    );
    let (status, page) = anyone.get(path(&link.url)).await;
    assert_eq!(status, 200);
    assert!(
        page.contains("A new one replaces it, once that is approved with a passkey."),
        "{page}"
    );
    assert!(page.contains("ending in 6789"), "{page}");
    assert!(page.contains("<dd>local-socket</dd>"), "{page}");
    let (status, done) = typist
        .post(
            &format!("{}/store", path(&link.url)),
            &json!({"key": "replacement-key-55554444"}),
        )
        .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["state"], "waiting");
    let approve = done["approve_url"].as_str().unwrap().to_owned();
    assert!(
        approve.starts_with(&format!("{origin}/ui/approve/")),
        "{approve}"
    );
    assert_eq!(
        anyone.get(path(&link.url)).await.0,
        404,
        "the link is spent"
    );
    let unchanged = local.provider("acme").await.unwrap().key.unwrap();
    assert_eq!(unchanged.fingerprint, before);
    let (status, approved) = browser.approve(&approve, &phone).await;
    assert_eq!(
        (status, approved["state"].as_str()),
        (200, Some("approved")),
        "{approved}"
    );
    let replaced = local.provider("acme").await.unwrap().key.unwrap();
    assert_ne!(replaced.fingerprint, before);
    assert_eq!(replaced.hint, "4444");

    // There is no page for a provider that does not exist.
    assert!(matches!(
        local.key_page("nobody", &AskPage::default()).await,
        Err(Error::Api { status, .. }) if status == 404
    ));
    let (status, _) = visitor
        .post("/ui/key-link", &json!({"provider": "nobody"}))
        .await;
    assert_eq!(status, 404);

    // The session ends with the passkey that started it.
    let asked = match local.remove_passkey("phone").await {
        Err(Error::ApprovalNeeded(change)) => *change,
        other => panic!("expected the removal to wait, got {other:?}"),
    };
    assert_eq!(visitor.get("/ui/").await.0, 200);
    let (status, _) = browser
        .approve(asked.approve_url.as_deref().unwrap(), &phone)
        .await;
    assert_eq!(status, 200);
    let (status, page) = visitor.get("/ui/").await;
    assert_eq!(status, 401, "{page}");
    assert!(page.contains("No passkey is enrolled"), "{page}");
    // What was decided along the way is still on record.
    let decided = local.pending(true).await.unwrap();
    assert!(
        decided.iter().all(|c| c.state != PendingState::Failed),
        "{decided:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_command_line_prints_links_to_the_pages() {
    let running = spawn_with_socket(Config::default()).await;
    let local = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    local
        .create_provider(&CreateProvider {
            name: "acme".into(),
            ..openai("http://127.0.0.1:9/v1".into())
        })
        .await
        .unwrap();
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
    // With no address set anywhere, a link names this machine at the port
    // the gateway is configured to listen on.
    let here = format!("http://localhost:{}", Config::default().listen.port());

    // The link is all that goes to standard output.
    let output = run(&["web"]).await.unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    let link = text(&output.stdout).trim().to_owned();
    assert!(link.starts_with(&format!("{here}/ui/link/")), "{link}");
    assert!(!link.contains(char::is_whitespace), "{link}");
    assert!(
        text(&output.stderr).contains("works once"),
        "{}",
        text(&output.stderr)
    );
    let mut visitor = Visitor::new(running.url());
    assert_eq!(
        visitor
            .post(&format!("{}/use", path(&link)), &json!({}))
            .await
            .0,
        200
    );
    let (status, page) = visitor.get("/ui/").await;
    assert_eq!(status, 200);
    assert!(page.contains("<strong>acme</strong>"), "{page}");

    // The address can be named, and one that would not be safe is refused.
    let output = run(&["--json", "web", "--at", "https://gateway.example.ts.net/"])
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        json["url"]
            .as_str()
            .unwrap()
            .starts_with("https://gateway.example.ts.net/ui/link/"),
        "{json}"
    );
    assert!(json["expires_at"].as_i64().unwrap() > 0);
    let output = run(&["web", "--at", "http://10.0.0.5:8787"]).await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        text(&output.stderr).contains("HTTPS"),
        "{}",
        text(&output.stderr)
    );

    // The page for a key, and a first key entered on it with no passkey
    // anywhere: stored at once, as at a terminal.
    let output = run(&["provider", "key-page", "acme"]).await.unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    let link = text(&output.stdout).trim().to_owned();
    assert!(link.starts_with(&format!("{here}/ui/key/")), "{link}");
    let (status, page) = visitor.get(path(&link)).await;
    assert_eq!(status, 200);
    assert!(
        page.contains("<strong>http://127.0.0.1:9</strong>"),
        "{page}"
    );
    assert!(page.contains("<dd>local-socket</dd>"), "{page}");
    let (status, done) = visitor
        .post(
            &format!("{}/store", path(&link)),
            &json!({"key": "a-first-key-1234567890"}),
        )
        .await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("stored")),
        "{done}"
    );
    assert!(local.provider("acme").await.unwrap().has_key);
    // With no passkey, a second key replaces the first at once too, and
    // the page said so.
    let output = run(&["provider", "key-page", "acme"]).await.unwrap();
    let link = text(&output.stdout).trim().to_owned();
    let (_, page) = visitor.get(path(&link)).await;
    assert!(page.contains("A new one replaces it."), "{page}");
    let (status, done) = visitor
        .post(
            &format!("{}/store", path(&link)),
            &json!({"key": "another-key-0987654321"}),
        )
        .await;
    assert_eq!(
        (status, done["hint"].as_str()),
        (200, Some("4321")),
        "{done}"
    );

    let output = run(&["provider", "key-page", "nobody"]).await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}
