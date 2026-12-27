//! The desktop window against a running gateway: the program's own app
//! object and its session, drawn without a window by the interface
//! library's test harness. The test reads the window through the tree a
//! screen reader gets, clicks and types in it, and checks at the gateway
//! that what the window asked for was done.

mod common;

use std::time::Duration;

use common::passkey::{Browser, Passkey};
use common::{UPSTREAM_KEY, spawn_mock, spawn_with_socket};
use egui::accesskit::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT as _, Queryable as _};
use homebase::Config;
use homebase_api::{
    AddPasskey, CreateClient, CreateProvider, ProviderSpec, Role as KeyRole, SurfaceSpec,
};
use homebase_client::{Client, Endpoint};
use homebase_desktop::app::App;
use homebase_desktop::connect::{self, Asked, Form, Memory, Start};
use homebase_desktop::remember::{self, Keys as _, MemoryKeys, Remembered};

type Window = Harness<'static, App>;

/// Everything the window says.
fn said(window: &Window) -> Vec<String> {
    window
        .root()
        .query_all_by(|_| true)
        .filter_map(|node| {
            // A button has a label; plain text is the value of its node.
            let node = node.accesskit_node();
            node.label().or_else(|| node.value())
        })
        // Text that wraps is reported a line at a time.
        .map(|words| words.replace(" \n", " ").replace('\n', " "))
        .collect()
}

fn says(words: &[String], expected: &str) -> bool {
    words.iter().any(|w| w.contains(expected))
}

/// Draw until nothing more is asked for. News from the gateway may ask
/// again at any moment, so running out of frames is not an error.
fn draw(window: &mut Window) {
    let _ = window.try_run();
}

/// Keep drawing, as the window does each time the session wakes it, until
/// it says `expected`.
#[track_caller]
fn until(window: &mut Window, expected: &str) -> impl Future<Output = ()> {
    let caller = std::panic::Location::caller();
    async move {
        for _ in 0..500 {
            draw(window);
            if says(&said(window), expected) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "{caller}: the window never said {expected:?}. It says:\n{}",
            said(window).join("\n")
        );
    }
}

/// Click a button of that name (the one drawn last, which is the one in a
/// dialog when there are two), or failing that the text itself.
#[track_caller]
fn press(window: &mut Window, label: &str) {
    match window
        .query_all_by_role_and_label(Role::Button, label)
        .last()
    {
        Some(button) => button.click(),
        None => window.get_by_label(label).click(),
    }
    draw(window);
}

/// Put `text` in place of what the text box named `label` holds.
#[track_caller]
fn replace(window: &mut Window, label: &str, text: &str) {
    window
        .query_all_by(|node| {
            matches!(node.role(), Role::TextInput | Role::PasswordInput)
                && node.label().as_deref() == Some(label)
        })
        .next()
        .unwrap_or_else(|| panic!("no text box named {label}"))
        .focus();
    draw(window);
    window.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    draw(window);
    window.get_by(|node| node.is_focused()).type_text(text);
    draw(window);
}

/// Type `text` into the text box named `label`.
#[track_caller]
fn fill(window: &mut Window, label: &str, text: &str) {
    window
        .query_all_by(|node| {
            matches!(node.role(), Role::TextInput | Role::PasswordInput)
                && node.label().as_deref() == Some(label)
        })
        .next()
        .unwrap_or_else(|| panic!("no text box named {label}"))
        .focus();
    draw(window);
    window.get_by(|node| node.is_focused()).type_text(text);
    draw(window);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_is_managed_from_the_window() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let socket = || Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let local = socket();
    let mut window: Window = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_eframe(|creation| App::new(&creation.egui_ctx, socket()));
    until(&mut window, "No providers yet.").await;

    // Add a provider by giving its address.
    press(&mut window, "Add a provider");
    press(&mut window, "Something else");
    fill(&mut window, "Name", "m");
    fill(
        &mut window,
        "OpenAI base URL",
        &format!("http://{}/m", mock.addr),
    );
    press(&mut window, "Add the provider");
    until(&mut window, "switched on").await;
    let providers = local.providers().await.unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].name, "m");
    assert!(!providers[0].has_key);

    // Without a key the provider refuses the check.
    press(&mut window, "Check");
    until(&mut window, "HTTP 401").await;

    // The key is stored without the window ever saying it.
    press(&mut window, "Store a key");
    fill(&mut window, "Key", UPSTREAM_KEY);
    assert!(says(
        &said(&window),
        &format!("{} characters", UPSTREAM_KEY.len())
    ));
    press(&mut window, "Store the key");
    until(&mut window, "ends in ").await;
    assert!(local.providers().await.unwrap()[0].has_key);
    press(&mut window, "Check");
    until(&mut window, "HTTP 200").await;
    press(&mut window, "List its models");
    until(&mut window, "listed ").await;
    let words = said(&window);
    assert!(
        !words.iter().any(|w| w.contains(UPSTREAM_KEY)),
        "the window says the key: {words:?}"
    );

    // A request through the gateway appears by itself.
    let response = reqwest::get(format!("{}/m/v1/models", running.url()))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    press(&mut window, "Activity");
    until(&mut window, "GET /v1/models").await;

    // A client key is made, shown once, and works.
    press(&mut window, "Client keys");
    until(&mut window, "No client keys yet.").await;
    press(&mut window, "New client key");
    fill(&mut window, "Name", "laptop");
    press(&mut window, "Create the key");
    until(&mut window, "This is the only time it is shown").await;
    let words = said(&window);
    let at = words
        .iter()
        .position(|w| w.starts_with("Created the client key laptop, with the role inference."))
        .expect("the dialog says what was made");
    // The key is the next thing said (each text is listed twice: as a
    // label, and as the run of text in it).
    let key = words[at..]
        .iter()
        .find(|w| !w.starts_with("Created"))
        .expect("the dialog shows the key")
        .clone();
    let models = |key: Option<String>| {
        let request = reqwest::Client::new().get(format!("{}/m/v1/models", running.url()));
        async move {
            match key {
                Some(key) => request.bearer_auth(key),
                None => request,
            }
            .send()
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(models(Some(key.clone())).await, 200);
    // Now that a key exists, the gateway asks for one.
    assert_eq!(models(None).await, 401);
    press(&mut window, "Done");
    assert!(!says(&said(&window), &key), "the key is still shown");
    until(&mut window, "laptop").await;

    // It is removed after a yes, and stops working.
    press(&mut window, "Remove laptop");
    assert!(says(&said(&window), "Remove the client key laptop?"));
    press(&mut window, "Remove");
    until(&mut window, "No client keys yet.").await;
    assert!(local.clients().await.unwrap().is_empty());

    // Switch the provider off and on again.
    press(&mut window, "Providers");
    press(&mut window, "Disable");
    until(&mut window, "switched off").await;
    assert!(!local.providers().await.unwrap()[0].enabled);
    press(&mut window, "Enable");
    until(&mut window, "switched on").await;

    // Its key is deleted, and then the provider is removed, each after a yes.
    press(&mut window, "Delete the key");
    assert!(says(&said(&window), "Delete the stored API key of m?"));
    press(&mut window, "Delete the key");
    until(&mut window, "none stored").await;
    assert!(!local.providers().await.unwrap()[0].has_key);
    press(&mut window, "Remove");
    press(&mut window, "Remove");
    until(&mut window, "No providers yet.").await;
    assert!(local.providers().await.unwrap().is_empty());

    // All of it is in the audit log, as the window promises.
    press(&mut window, "Audit log");
    for action in [
        "provider.create",
        "provider.set_key",
        "client.create",
        "client.remove",
        "provider.clear_key",
        "provider.remove",
    ] {
        until(&mut window, action).await;
    }
}

/// With a passkey enrolled, a change asked for in the window is kept: the
/// window goes to it, opens the page it is approved on, and sees it made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_waits_is_followed_from_the_window() {
    let running = spawn_with_socket(Config::default()).await;
    let socket = || Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let local = socket();
    local
        .create_provider(&CreateProvider {
            name: "m".into(),
            template: None,
            spec: Some(ProviderSpec {
                openai: Some(SurfaceSpec::new("http://127.0.0.1:9/v1")),
                ..ProviderSpec::default()
            }),
            enabled: None,
        })
        .await
        .unwrap();
    let origin = format!("http://localhost:{}", running.addr.port());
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

    let mut window: Window = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_eframe(|creation| App::new(&creation.egui_ctx, socket()));
    until(&mut window, "switched on").await;

    // Removing the provider is asked for and not done: the window goes to
    // the change and says where it is approved.
    press(&mut window, "Remove");
    press(&mut window, "Remove");
    until(&mut window, "waits for approval with a passkey").await;
    let words = said(&window);
    for expected in [
        "Approvals (1)",
        "Remove the provider \"m\"",
        "Take back this change",
    ] {
        assert!(says(&words, expected), "{expected:?} is not in {words:?}");
    }
    assert_eq!(local.providers().await.unwrap().len(), 1);
    let link = local.pending(false).await.unwrap()[0]
        .approve_url
        .clone()
        .unwrap();
    assert!(says(&words, &link), "the link is not shown: {words:?}");

    // The button hands the link to the reader's browser.
    window
        .get_by_role_and_label(Role::Button, "Open the approval page")
        .click();
    window.step();
    let opened: Vec<String> = window
        .output()
        .platform_output
        .commands
        .iter()
        .filter_map(|command| match command {
            egui::OutputCommand::OpenUrl(open) => Some(open.url.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(opened.as_slice(), std::slice::from_ref(&link));

    // Approved there with the passkey, it is made, and the window sees both.
    let (status, done) = browser.approve(&link, &phone).await;
    assert_eq!(
        (status, done["state"].as_str()),
        (200, Some("approved")),
        "{done}"
    );
    until(&mut window, "approved by passkey:phone").await;
    assert!(!says(&said(&window), "Approvals ("));
    press(&mut window, "Providers");
    until(&mut window, "No providers yet.").await;

    // A change someone else asks for appears by itself, and is taken back
    // from the window.
    let asked = local
        .create_client(&CreateClient {
            name: "agent".into(),
            role: KeyRole::Admin,
            ..CreateClient::default()
        })
        .await;
    assert!(matches!(
        asked,
        Err(homebase_client::Error::ApprovalNeeded(_))
    ));
    until(&mut window, "Approvals (1)").await;
    press(&mut window, "Approvals (1)");
    // The reader's place is kept on the change that was decided; the new
    // one is a row to click.
    until(&mut window, "agent").await;
    window
        .query_all_by(|node| node.value().is_some_and(|words| words.contains("agent")))
        .next()
        .unwrap()
        .click();
    draw(&mut window);
    until(&mut window, "Take back this change").await;
    press(&mut window, "Take back this change");
    assert!(says(&said(&window), "Take back this change?"));
    press(&mut window, "Take it back");
    until(&mut window, "taken back").await;
    assert!(
        local
            .pending(true)
            .await
            .unwrap()
            .iter()
            .all(|change| change.state != homebase_api::PendingState::Pending)
    );
    assert!(local.clients().await.unwrap().is_empty());
}

/// A keychain that is not there, as on a Linux machine without a keyring
/// service.
struct NoKeychain;

impl remember::Keys for NoKeychain {
    fn get(&self, _: &str) -> Result<Option<homebase_app_state::SecretText>, String> {
        Err("no keychain here".into())
    }
    fn keep(&self, _: &str, _: &str) -> Result<(), String> {
        Err("no keychain here".into())
    }
    fn forget(&self, _: &str) -> Result<(), String> {
        Err("no keychain here".into())
    }
}

/// Started with nothing to go by, the window asks for a gateway, says why
/// one does not let it in, and remembers the one that does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_is_asked_for_and_remembered() {
    let running = spawn_with_socket(Config::default()).await;
    let local = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let key_of = |name: &'static str, role: KeyRole| {
        let local = &local;
        async move {
            let create = CreateClient {
                name: name.into(),
                role,
                ..CreateClient::default()
            };
            local.create_client(&create).await.unwrap().key
        }
    };
    let weak = key_of("caller", KeyRole::Inference).await;
    let good = key_of("window", KeyRole::Admin).await;

    let folder = tempfile::tempdir().unwrap();
    let keys = std::sync::Arc::new(MemoryKeys::default());
    let memory = Memory {
        file: Some(folder.path().join("gateway.json")),
        keys: keys.clone(),
    };
    let open = |start: Start| -> Window {
        let memory = memory.clone();
        Harness::builder()
            .with_size(egui::vec2(1120.0, 720.0))
            .build_eframe(move |creation| App::start(&creation.egui_ctx, start, memory))
    };
    let nothing_here = || {
        let mut form = Form::here(&folder.path().join("no-gateway.sock"));
        form.why = Some("No gateway was found on this machine.".into());
        Start::Ask(form)
    };

    let mut window = open(nothing_here());
    until(&mut window, "No gateway was found on this machine.").await;
    // The socket it would have used is not there, and it says so.
    press(&mut window, "Connect");
    until(&mut window, "could not reach the gateway").await;

    // A gateway on another machine, by its address. Without a key:
    press(&mut window, "On another machine");
    fill(&mut window, "Address", &format!("{}/", running.url()));
    press(&mut window, "Connect");
    until(&mut window, "This gateway asks for a client key").await;
    // With a key that is not one of its keys:
    fill(&mut window, "Client key", "hb_not-a-key");
    press(&mut window, "Connect");
    until(&mut window, "the gateway client key was not recognised").await;
    // With one that may only call providers:
    replace(&mut window, "Client key", &weak);
    press(&mut window, "Connect");
    until(&mut window, "This window needs one with the role read").await;
    assert!(keys.get(&running.url()).unwrap().is_none());
    assert_eq!(remember::load(memory.file.as_ref().unwrap()), None);

    // With one that may look, the gateway is shown, and remembered.
    replace(&mut window, "Client key", &good);
    press(&mut window, "Connect");
    until(&mut window, "No providers yet.").await;
    let words = said(&window);
    assert!(says(&words, &running.url()), "{words:?}");
    assert!(!says(&words, &good), "the window says the key: {words:?}");
    assert_eq!(
        remember::load(memory.file.as_ref().unwrap()),
        Some(Remembered::Address {
            url: running.url(),
            keep_key: true
        })
    );
    assert_eq!(keys.get(&running.url()).unwrap().unwrap().expose(), good);
    let file = std::fs::read_to_string(memory.file.as_ref().unwrap()).unwrap();
    assert!(!file.contains(&good), "the key is in the file");

    // What the window does there is done as that key.
    press(&mut window, "Client keys");
    until(&mut window, "caller").await;
    drop(window);

    // The next time it opens it goes there by itself, with the kept key.
    let none = |_: &str| None;
    let remembered = remember::load(memory.file.as_ref().unwrap());
    let mut window = open(connect::start(&Asked::default(), &none, remembered));
    until(&mut window, "No providers yet.").await;

    // The reader can go elsewhere, or think better of it.
    press(&mut window, "Change gateway");
    until(&mut window, "Connect to a gateway").await;
    let words = said(&window);
    assert!(says(&words, &running.url()), "{words:?}");
    press(&mut window, "Cancel");
    until(&mut window, "No providers yet.").await;

    // Connecting again without keeping the key takes the kept one away;
    // the gateway is still remembered, and next time the key is asked for.
    press(&mut window, "Change gateway");
    fill(&mut window, "Client key", &good);
    press(&mut window, "Keep the key in this computer's keychain");
    press(&mut window, "Connect");
    until(&mut window, "No providers yet.").await;
    assert!(keys.get(&running.url()).unwrap().is_none());
    drop(window);
    let remembered = remember::load(memory.file.as_ref().unwrap());
    assert_eq!(
        remembered,
        Some(Remembered::Address {
            url: running.url(),
            keep_key: false
        })
    );
    let mut window = open(connect::start(&Asked::default(), &none, remembered));
    until(&mut window, "This gateway asks for a client key").await;
    let words = said(&window);
    assert!(says(&words, &running.url()), "{words:?}");

    // A machine whose keychain does not work: the key cannot be kept, and
    // the reader gets in without keeping it.
    let broken = Memory {
        file: None,
        keys: std::sync::Arc::new(NoKeychain),
    };
    let mut elsewhere = Harness::builder()
        .with_size(egui::vec2(1120.0, 720.0))
        .build_eframe(|creation| {
            App::start(
                &creation.egui_ctx,
                Start::Try(Form::elsewhere(&running.url())),
                broken,
            )
        });
    until(
        &mut elsewhere,
        "the keychain could not be read for a kept one",
    )
    .await;
    fill(&mut elsewhere, "Client key", &good);
    press(&mut elsewhere, "Connect");
    until(
        &mut elsewhere,
        "the keychain did not take it: no keychain here",
    )
    .await;
    press(&mut elsewhere, "Keep the key in this computer's keychain");
    press(&mut elsewhere, "Connect");
    until(&mut elsewhere, "No providers yet.").await;
    drop(elsewhere);

    // A gateway on this machine is reached by its socket, and remembered
    // in place of the address.
    press(&mut window, "On this machine");
    replace(
        &mut window,
        "Admin socket",
        running.socket.as_ref().unwrap().to_str().unwrap(),
    );
    press(&mut window, "Connect");
    until(&mut window, "No providers yet.").await;
    assert_eq!(
        remember::load(memory.file.as_ref().unwrap()),
        Some(Remembered::Socket {
            path: running.socket.clone().unwrap()
        })
    );
}
