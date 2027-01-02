//! The real binary, end to end: start the daemon, manage it with the CLI over
//! its admin socket, stop it, start it again and find everything still there.

mod common;

use std::io::Write;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::{UPSTREAM_KEY, spawn_mock};

const BIN: &str = env!("CARGO_BIN_EXE_homebase");

struct Daemon {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Daemon {
    fn socket(dir: &Path) -> PathBuf {
        dir.join("h.sock")
    }

    fn start(dir: &Path, port: u16, env: &[(&str, &str)]) -> Self {
        let mut command = base_command(dir);
        command
            .args(["serve", "--state-dir"])
            .arg(dir.join("state"))
            .args(["--listen", &format!("127.0.0.1:{port}"), "--socket"])
            .arg(Self::socket(dir))
            .stderr(Stdio::from(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join("daemon.log"))
                    .unwrap(),
            ));
        for (name, value) in env {
            command.env(name, value);
        }
        let child = command.spawn().unwrap();
        let daemon = Self {
            child,
            dir: dir.to_owned(),
            port,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::os::unix::net::UnixStream::connect(Self::socket(dir)).is_err() {
            assert!(
                Instant::now() < deadline,
                "the daemon did not start:\n{}",
                daemon.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("daemon.log")).unwrap_or_default()
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Ask the daemon to stop, as a service manager would, and wait for it.
    fn stop(mut self) -> std::process::ExitStatus {
        // SAFETY: sending a signal to a child process this test started.
        unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "the daemon did not stop:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The binary, isolated from this machine's own homebase settings.
fn base_command(dir: &Path) -> Command {
    let mut command = Command::new(BIN);
    command.current_dir(dir).stdin(Stdio::null());
    for name in [
        "HOMEBASE_CONFIG",
        "HOMEBASE_SOCKET",
        "HOMEBASE_URL",
        "HOMEBASE_TOKEN",
        "HOMEBASE_MASTER_KEY_FILE",
        "HOMEBASE_LOG",
        "HOMEBASE_LOG_FORMAT",
        "HOMEBASE_MASTER_KEY_KMS_KEY",
        "AWS_PROFILE",
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_KMS",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_ROLE_ARN",
        "NOTIFY_SOCKET",
        "WATCHDOG_USEC",
        "CREDENTIALS_DIRECTORY",
        "STATE_DIRECTORY",
        "RUNTIME_DIRECTORY",
    ] {
        command.env_remove(name);
    }
    command.env("HOMEBASE_STATE_DIR", dir.join("state"));
    command
}

fn cli(dir: &Path, args: &[&str]) -> Output {
    base_command(dir)
        .arg("--socket")
        .arg(Daemon::socket(dir))
        .args(args)
        .output()
        .unwrap()
}

fn cli_with_stdin(dir: &Path, args: &[&str], input: &str) -> Output {
    let mut child = base_command(dir)
        .arg("--socket")
        .arg(Daemon::socket(dir))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn ok(output: Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "command failed\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_writes_its_log_as_json_when_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let port = free_port();
    let daemon = Daemon::start(dir, port, &[("HOMEBASE_LOG_FORMAT", "json")]);

    // Something for the log to say: a request the gateway answers itself.
    let answer = reqwest::get(format!("{}/nowhere/v1/models", daemon.url()))
        .await
        .unwrap();
    assert_eq!(answer.status(), 404);
    // The same thing is counted, and the command prints the count.
    let page = ok(cli(dir, &["metrics"]));
    assert!(
        page.contains("homebase_own_answers_total{kind=\"unknown_provider\",status=\"404\"} 1\n"),
        "{page}"
    );

    // A second gateway on the same socket fails to start, and says so as
    // the log is written, once.
    let second = base_command(dir)
        .args(["serve", "--log-format", "json", "--state-dir"])
        .arg(dir.join("other"))
        .args(["--listen", "127.0.0.1:0", "--socket"])
        .arg(Daemon::socket(dir))
        .output()
        .unwrap();
    assert!(!second.status.success());
    let said = String::from_utf8(second.stderr).unwrap();
    let lines: Vec<serde_json::Value> = said
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect();
    let failure = lines.last().unwrap();
    assert_eq!(failure["level"], "ERROR");
    assert_eq!(failure["message"], "homebase stopped with an error");
    assert!(
        failure["error"]
            .as_str()
            .unwrap()
            .contains("already serving"),
        "{failure}"
    );

    // The command line wins over the environment, and a failure is then
    // said in words, as it always was.
    let third = base_command(dir)
        .env("HOMEBASE_LOG_FORMAT", "json")
        .args(["serve", "--log-format", "text", "--state-dir"])
        .arg(dir.join("other"))
        .args(["--listen", "127.0.0.1:0", "--socket"])
        .arg(Daemon::socket(dir))
        .output()
        .unwrap();
    assert!(!third.status.success());
    let said = String::from_utf8(third.stderr).unwrap();
    assert!(
        said.starts_with("error: ") && said.contains("already serving"),
        "{said}"
    );
    // A format that is not one is refused before anything starts.
    let wrong = base_command(dir)
        .env("HOMEBASE_LOG_FORMAT", "xml")
        .args(["serve", "--state-dir"])
        .arg(dir.join("other"))
        .output()
        .unwrap();
    assert!(!wrong.status.success());
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("use text or json"),
        "{}",
        String::from_utf8_lossy(&wrong.stderr)
    );

    let log = daemon.log();
    assert!(daemon.stop().success());
    // Every line is one JSON object, with what it says at the top.
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect();
    let line = |message: &str| {
        lines
            .iter()
            .find(|line| line["message"] == message)
            .unwrap_or_else(|| panic!("no line says {message:?} in:\n{log}"))
    };
    let serving = line("homebase is serving");
    assert_eq!(serving["level"], "INFO");
    assert_eq!(serving["target"], "homebase");
    assert!(serving["timestamp"].is_string());
    assert_eq!(serving["listen"], format!("127.0.0.1:{port}"));
    assert_eq!(serving["providers"], 0);
    let refused = line("answered without a provider");
    assert_eq!(refused["kind"], "unknown_provider");
    assert_eq!(refused["status"], 404);
    assert_eq!(refused["asked"], "nowhere");
    assert_eq!(refused["remote"], "127.0.0.1");
}

/// A stand-in for AWS KMS: it wraps a key by writing the name of the KMS
/// key in front of it and turning every bit over, unwraps what it wrapped
/// under the same name and context, and remembers what it was asked.
#[derive(Clone, Default)]
struct Kms {
    /// The operation, the request and the `Authorization` it came with.
    asked: std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value, String)>>>,
    /// Refuse everything, as KMS does for a role its key policy leaves out.
    deny: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Kms {
    fn operations(&self) -> Vec<String> {
        let asked = self.asked.lock().unwrap();
        asked
            .iter()
            .map(|(operation, ..)| operation.clone())
            .collect()
    }

    async fn start(&self) -> std::net::SocketAddr {
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        fn wrap(key_id: &str, plain: &[u8]) -> Vec<u8> {
            let mut wrapped = format!("{key_id}|").into_bytes();
            wrapped.extend(plain.iter().map(|byte| !byte));
            wrapped
        }
        fn error(kind: &str, message: &str) -> axum::response::Response {
            (
                StatusCode::BAD_REQUEST,
                [("content-type", "application/x-amz-json-1.1")],
                serde_json::json!({"__type": kind, "message": message}).to_string(),
            )
                .into_response()
        }
        async fn answer(
            State(kms): State<Kms>,
            headers: HeaderMap,
            body: String,
        ) -> axum::response::Response {
            let header = |name: &str| {
                headers
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };
            let operation = header("x-amz-target")
                .trim_start_matches("TrentService.")
                .to_owned();
            let asked: serde_json::Value = serde_json::from_str(&body).unwrap();
            kms.asked.lock().unwrap().push((
                operation.clone(),
                asked.clone(),
                header("authorization"),
            ));
            if kms.deny.load(std::sync::atomic::Ordering::Relaxed) {
                return error(
                    "AccessDeniedException",
                    "User: arn:aws:sts::111122223333:assumed-role/gateway/i-0abc is not authorized to perform this operation",
                );
            }
            let key_id = asked["KeyId"].as_str().unwrap_or_default();
            if asked["EncryptionContext"] != serde_json::json!({"homebase": "master-key"}) {
                return error("InvalidCiphertextException", "");
            }
            let bytes = |name: &str| STANDARD.decode(asked[name].as_str().unwrap()).unwrap();
            let answer = match operation.as_str() {
                "GenerateDataKey" => {
                    assert_eq!(asked["KeySpec"], "AES_256");
                    let plain = [0x5a_u8; 32];
                    serde_json::json!({
                        "KeyId": key_id,
                        "Plaintext": STANDARD.encode(plain),
                        "CiphertextBlob": STANDARD.encode(wrap(key_id, &plain)),
                    })
                }
                "Encrypt" => serde_json::json!({
                    "KeyId": key_id,
                    "CiphertextBlob": STANDARD.encode(wrap(key_id, &bytes("Plaintext"))),
                }),
                "Decrypt" => {
                    let wrapped = bytes("CiphertextBlob");
                    let prefix = format!("{key_id}|").into_bytes();
                    let Some(turned) = wrapped.strip_prefix(&prefix[..]) else {
                        return error(
                            "IncorrectKeyException",
                            "The key ID in the request does not identify a CMK that can perform this operation.",
                        );
                    };
                    let plain: Vec<u8> = turned.iter().map(|byte| !byte).collect();
                    serde_json::json!({"KeyId": key_id, "Plaintext": STANDARD.encode(plain)})
                }
                other => return error("UnknownOperationException", other),
            };
            (
                [("content-type", "application/x-amz-json-1.1")],
                answer.to_string(),
            )
                .into_response()
        }

        let app = axum::Router::new()
            .fallback(axum::routing::post(answer))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }
}

/// What the gateway's provider sends upstream as its key: proof that the
/// stored key was opened with the right master key.
async fn key_sent_upstream(daemon: &Daemon) -> String {
    let echoed: serde_json::Value = reqwest::Client::new()
        .post(format!("{}/m/v1/chat/completions", daemon.url()))
        .json(&serde_json::json!({"model": "x"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    echoed["headers"]["authorization"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Register the provider `m` at the mock, with a key.
fn register(dir: &Path, mock: std::net::SocketAddr) {
    ok(cli(
        dir,
        &[
            "provider",
            "add",
            "m",
            "--openai-url",
            &format!("http://{mock}/m"),
        ],
    ));
    ok(cli_with_stdin(
        dir,
        &["provider", "set-key", "m"],
        &format!("{UPSTREAM_KEY}\n"),
    ));
}

/// A daemon can be reached as soon as its admin socket is there, and a
/// service manager may stop it that soon. It stops as it would later: on
/// its own, with success, and without leaving its socket behind.
#[test]
fn a_daemon_stopped_the_moment_it_can_be_reached_stops_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for round in 0..10 {
        let daemon = Daemon::start(dir, free_port(), &[]);
        let status = daemon.stop();
        assert!(status.success(), "round {round}: {status:?}");
        assert!(!Daemon::socket(dir).exists(), "round {round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_master_key_is_kept_wrapped_by_a_key_in_aws_kms() {
    let mock = spawn_mock().await;
    let kms = Kms::default();
    let endpoint = format!("http://{}", kms.start().await);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let nowhere = dir.join("no-such-file");
    let nowhere = nowhere.to_str().unwrap();
    // As on an instance with a role, except that the credentials are given
    // and KMS is the stand-in. Nothing of this machine's own AWS setup.
    let aws = |key: &'static str| {
        vec![
            ("HOMEBASE_MASTER_KEY_KMS_KEY", key),
            ("AWS_ENDPOINT_URL", endpoint.as_str()),
            ("AWS_REGION", "eu-west-1"),
            ("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE"),
            (
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            ),
            ("AWS_EC2_METADATA_DISABLED", "true"),
            ("AWS_CONFIG_FILE", nowhere),
            ("AWS_SHARED_CREDENTIALS_FILE", nowhere),
        ]
    };
    let state = dir.join("state");
    let wrapped = state.join("master.key.kms");

    // A new gateway: KMS makes the key, and only its wrapped form is kept.
    let daemon = Daemon::start(dir, free_port(), &aws("alias/homebase"));
    assert!(!state.join("master.key").exists());
    assert_eq!(mode(&wrapped), 0o600);
    let kept = std::fs::read_to_string(&wrapped).unwrap();
    assert!(
        !kept.contains(&"5a".repeat(32)),
        "the key itself was written down"
    );
    let status: serde_json::Value =
        serde_json::from_str(&ok(cli(dir, &["status", "--json"]))).unwrap();
    assert!(
        status["master_key_source"]
            .as_str()
            .unwrap()
            .starts_with("AWS KMS key alias/homebase, wrapped in "),
        "{status}"
    );
    assert_eq!(kms.operations(), ["GenerateDataKey"]);
    {
        let asked = kms.asked.lock().unwrap();
        let (_, request, signed) = &asked[0];
        assert_eq!(request["KeyId"], "alias/homebase");
        // Signed as the SDK signs, for KMS in the region that was set.
        assert!(
            signed.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
                && signed.contains("/eu-west-1/kms/aws4_request"),
            "{signed}"
        );
    }
    register(dir, mock.addr);
    let sent = format!("Bearer {UPSTREAM_KEY}");
    assert_eq!(key_sent_upstream(&daemon).await, sent);
    assert!(daemon.stop().success());

    // The next start asks KMS to unwrap it, and what was stored opens.
    let daemon = Daemon::start(dir, free_port(), &aws("alias/homebase"));
    assert_eq!(kms.operations(), ["GenerateDataKey", "Decrypt"]);
    assert_eq!(key_sent_upstream(&daemon).await, sent);
    assert!(!daemon.log().contains("still readable"), "{}", daemon.log());
    assert!(daemon.stop().success());

    // A start that KMS refuses is no start, and says who refused and why.
    let refused = |key: &'static str| {
        let mut command = base_command(dir);
        command
            .args(["serve", "--state-dir"])
            .arg(&state)
            .args(["--listen", "127.0.0.1:0", "--socket"])
            .arg(Daemon::socket(dir));
        for (name, value) in aws(key) {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    kms.deny.store(true, std::sync::atomic::Ordering::Relaxed);
    let said = refused("alias/homebase");
    assert!(
        said.contains("AWS KMS did not unwrap the master key with alias/homebase")
            && said.contains("AccessDeniedException")
            && said.contains("is not authorized"),
        "{said}"
    );
    kms.deny.store(false, std::sync::atomic::Ordering::Relaxed);
    // So is one that names another KMS key than the one that wrapped it.
    let said = refused("alias/another");
    assert!(said.contains("IncorrectKeyException"), "{said}");
    // And one whose file is not what the gateway wrote.
    std::fs::write(&wrapped, "not a wrapped key\n").unwrap();
    let said = refused("alias/homebase");
    assert!(
        said.contains("does not hold a wrapped master key"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&wrapped).unwrap(),
        "not a wrapped key\n"
    );

    // A gateway that already has a master key keeps it: KMS wraps the one
    // it has, and what was stored under it still opens.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let state = dir.join("state");
    let daemon = Daemon::start(dir, free_port(), &[]);
    register(dir, mock.addr);
    assert!(daemon.stop().success());
    let plain = std::fs::read_to_string(state.join("master.key")).unwrap();
    let before = kms.operations().len();

    let daemon = Daemon::start(dir, free_port(), &aws("alias/homebase"));
    assert_eq!(kms.operations()[before..], ["Encrypt"]);
    assert_eq!(key_sent_upstream(&daemon).await, sent);
    assert_eq!(mode(&state.join("master.key.kms")), 0o600);
    // The plain file is left for its owner to remove, and said to be there.
    assert_eq!(
        std::fs::read_to_string(state.join("master.key")).unwrap(),
        plain
    );
    assert!(
        daemon.log().contains("wrapped the master key with AWS KMS"),
        "{}",
        daemon.log()
    );
    assert!(daemon.stop().success());
    let daemon = Daemon::start(dir, free_port(), &aws("alias/homebase"));
    assert!(
        daemon.log().contains("also still readable"),
        "{}",
        daemon.log()
    );
    assert!(daemon.stop().success());

    // Without the plain file the gateway starts from KMS alone.
    std::fs::remove_file(state.join("master.key")).unwrap();
    let daemon = Daemon::start(dir, free_port(), &aws("alias/homebase"));
    assert_eq!(
        kms.operations()[before..],
        ["Encrypt", "Decrypt", "Decrypt"]
    );
    assert_eq!(key_sent_upstream(&daemon).await, sent);
    assert!(!state.join("master.key").exists());
    assert!(daemon.stop().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cli_manages_a_daemon_whose_state_survives_a_restart() {
    let mock = spawn_mock().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let daemon = Daemon::start(dir, free_port(), &[]);

    // A fresh gateway: nothing registered, state created private.
    assert!(ok(cli(dir, &["provider", "list"])).contains("No providers yet"));
    assert_eq!(mode(&dir.join("state")), 0o700);
    assert_eq!(mode(&dir.join("state/master.key")), 0o600);
    assert_eq!(mode(&dir.join("state/homebase.db")), 0o600);
    let status: serde_json::Value =
        serde_json::from_str(&ok(cli(dir, &["status", "--json"]))).unwrap();
    assert_eq!(status["open_access"], true);
    assert_eq!(status["persistent"], true);
    assert!(
        status["master_key_source"]
            .as_str()
            .unwrap()
            .starts_with("key file")
    );

    // Register a provider and give it a key on standard input.
    let base = format!("http://{}/m", mock.addr);
    let added = ok(cli(
        dir,
        &[
            "provider",
            "add",
            "m",
            "--openai-url",
            &base,
            "--first-byte-timeout",
            "45",
        ],
    ));
    assert!(added.contains(&base) && added.contains("first byte 45 s"));
    let keyed = cli_with_stdin(
        dir,
        &["provider", "set-key", "m"],
        &format!("{UPSTREAM_KEY}\n"),
    );
    let shown = ok(keyed);
    assert!(shown.contains("ends in leak") && shown.contains("fingerprint"));
    assert!(!shown.contains(UPSTREAM_KEY));

    // There is no way to pass a key on the command line.
    let flag = cli(
        dir,
        &[
            "provider",
            "set-key",
            "m",
            "--key",
            "sk-on-the-command-line",
        ],
    );
    assert!(!flag.status.success());

    let listed = ok(cli(dir, &["provider", "list"]));
    assert!(listed.contains("NAME") && listed.contains("...leak") && listed.contains("registry"));
    assert_eq!(
        ok(cli(dir, &["provider", "models", "m"])),
        "model-a\nmodel-b\n"
    );
    assert!(ok(cli(dir, &["provider", "test"])).contains("2 model(s)"));
    assert!(ok(cli(dir, &["templates"])).contains("deepseek"));

    // A template plus an override, then removal.
    ok(cli(
        dir,
        &[
            "provider",
            "add",
            "ds",
            "--template",
            "deepseek",
            "--idle-timeout",
            "0",
            "--disabled",
        ],
    ));
    let ds: serde_json::Value =
        serde_json::from_str(&ok(cli(dir, &["provider", "show", "ds", "--json"]))).unwrap();
    assert_eq!(ds["template"], "deepseek");
    assert_eq!(ds["enabled"], false);
    assert_eq!(ds["spec"]["idle_timeout_secs"], 0.0);
    assert_eq!(
        ds["spec"]["anthropic"]["base_url"],
        "https://api.deepseek.com/anthropic"
    );
    assert!(ok(cli(dir, &["provider", "remove", "ds"])).contains("removed ds"));

    // A client key is printed once, alone on standard output.
    let created = cli(dir, &["client", "add", "laptop", "--role", "admin"]);
    let client_key = ok(created).trim().to_owned();
    assert!(client_key.starts_with("hb_") && client_key.len() == 51);
    let clients = ok(cli(dir, &["client", "list"]));
    assert!(clients.contains("laptop") && clients.contains("admin"));
    assert!(clients.contains(&client_key[..7]) && !clients.contains(&client_key));

    // The same CLI works over HTTP with that key, and not without it.
    let over_http = |token: Option<&str>| {
        let mut command = base_command(dir);
        command.args(["--url", &daemon.url(), "provider", "list"]);
        if let Some(token) = token {
            command.env("HOMEBASE_TOKEN", token);
        }
        command.output().unwrap()
    };
    assert!(ok(over_http(Some(&client_key))).contains("...leak"));
    let refused = over_http(None);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("needs a client key"));

    // Generated settings and a real request through the gateway.
    let connect = ok(cli(
        dir,
        &[
            "connect",
            "m",
            "--harness",
            "curl",
            "--gateway-url",
            &daemon.url(),
        ],
    ));
    assert!(connect.contains(&format!("{}/m/v1/models", daemon.url())));
    let http = reqwest::Client::new();
    let models_url = format!("{}/m/v1/models", daemon.url());
    assert_eq!(http.get(&models_url).send().await.unwrap().status(), 401);
    assert_eq!(
        http.get(&models_url)
            .bearer_auth(&client_key)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let audit = ok(cli(dir, &["audit"]));
    assert!(audit.contains("provider.set_key") && audit.contains("local-socket"));
    assert!(!audit.contains(UPSTREAM_KEY) && !audit.contains(&client_key));

    let doctor = cli(dir, &["doctor"]);
    let report = ok(doctor);
    assert!(report.contains("[ ok ] provider m: answered"), "{report}");
    assert!(report.contains("0 failure(s)"), "{report}");
    // No key has a limit on cost, so nothing is said about prices.
    assert!(!report.contains("limit"), "{report}");

    // A limit on cost is only as good as the prices: doctor says where a
    // request would go through uncounted, and stops saying so once every
    // model has a price.
    let doctor = || ok(cli(dir, &["doctor"]));
    ok(cli(
        dir,
        &["client", "limit", "laptop", "--cost", "5", "--per", "month"],
    ));
    let report = doctor();
    assert!(
        report.contains(
            "[warn] provider m has no prices, so a limit on cost counts a request there only when m itself reports what it cost; this matters to the limit on cost of laptop; set prices with `homebase provider price m`"
        ),
        "{report}"
    );
    assert!(report.contains("0 failure(s)"), "{report}");
    ok(cli(
        dir,
        &[
            "provider", "price", "m", "model-a", "--input", "1", "--output", "2",
        ],
    ));
    let report = doctor();
    assert!(
        report.contains("[warn] provider m has no price for model-b, so a limit on cost counts a request for it only when m itself reports what it cost; this matters"),
        "{report}"
    );
    ok(cli(
        dir,
        &[
            "client",
            "limit",
            "laptop",
            "--cost",
            "1",
            "--per",
            "day",
            "--for",
            "m/model-a",
        ],
    ));
    ok(cli(
        dir,
        &["client", "unlimit", "laptop", "cost", "--per", "month"],
    ));
    let report = doctor();
    assert!(
        report.contains(
            "[ ok ] limits on cost: 1 client key(s) have one, and everything they cover has a price"
        ),
        "{report}"
    );
    ok(cli(
        dir,
        &[
            "client",
            "limit",
            "laptop",
            "--cost",
            "5",
            "--per",
            "month",
            "--currency",
            "EUR",
        ],
    ));
    let report = doctor();
    assert!(
        report.contains("[warn] provider m is priced in USD, so a limit in EUR counts nothing there; this matters"),
        "{report}"
    );
    ok(cli(dir, &["client", "unlimit", "laptop", "--all"]));
    assert!(!doctor().contains("limit"));

    // A key is given a new secret, printed once and alone on standard
    // output, and the one it had is kept working for as long as was asked.
    let turned = ok(cli(dir, &["client", "add", "turned"])).trim().to_owned();
    let rotated = cli(dir, &["client", "rotate", "turned", "--keep-old", "2h"]);
    let said = String::from_utf8_lossy(&rotated.stderr).into_owned();
    let turned_new = ok(rotated).trim().to_owned();
    assert!(turned_new.starts_with("hb_") && turned_new.len() == 51 && turned_new != turned);
    assert!(
        said.contains(&format!("({}...) goes on working until", &turned[..7]))
            && said.contains("homebase client rotate turned --end-old"),
        "{said}"
    );
    let shown = ok(cli(dir, &["client", "show", "turned"]));
    assert!(
        shown.contains(&format!("key:          {}...", &turned_new[..7]))
            && shown.contains(&format!("old key:      {}... works until", &turned[..7]))
            && shown.contains("not used since the rotation")
            && !shown.contains("rotated:      -"),
        "{shown}"
    );
    let as_json: serde_json::Value = serde_json::from_str(&ok(cli(
        dir,
        &["client", "rotate", "turned", "--keep-old", "30m", "--json"],
    )))
    .unwrap();
    let turned_last = as_json["key"].as_str().unwrap().to_owned();
    assert_eq!(as_json["client"]["old_key"]["prefix"], turned_new[..7]);
    assert!(ok(cli(dir, &["client", "rotate", "turned", "--end-old"])).contains("no longer works"));
    assert!(!ok(cli(dir, &["client", "show", "turned"])).contains("old key:"));
    assert!(
        fails(cli(dir, &["client", "rotate", "turned", "--end-old"]))
            .contains("no earlier secret that still works")
    );
    assert!(
        fails(cli(
            dir,
            &["client", "rotate", "turned", "--keep-old", "31d"]
        ))
        .contains("at most 30 days")
    );
    assert!(
        fails(cli(
            dir,
            &["client", "rotate", "turned", "--keep-old", "soon"]
        ))
        .contains("not a length of time")
    );
    assert!(
        !cli(
            dir,
            &[
                "client",
                "rotate",
                "turned",
                "--keep-old",
                "1h",
                "--end-old"
            ]
        )
        .status
        .success()
    );
    assert!(ok(cli(dir, &["client", "show", "laptop"])).contains("rotated:      -"));

    // The key is not on disk in plain text anywhere in the state directory.
    for entry in std::fs::read_dir(dir.join("state")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            for secret in [
                UPSTREAM_KEY,
                client_key.as_str(),
                turned.as_str(),
                turned_new.as_str(),
                turned_last.as_str(),
            ] {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "{} contains a key in plain text",
                    path.display()
                );
            }
        }
    }

    // Stop it the way a service manager does. It exits cleanly and removes
    // its socket; the CLI then says the gateway is unreachable.
    let port = daemon.port;
    assert!(daemon.stop().success());
    assert!(!Daemon::socket(dir).exists());
    let down = cli(dir, &["status"]);
    assert!(!down.status.success());
    assert!(String::from_utf8_lossy(&down.stderr).contains("could not reach the gateway"));
    assert!(!cli(dir, &["doctor"]).status.success());

    // Start again on the same state: provider, key and client key are back.
    let daemon = Daemon::start(dir, port, &[]);
    assert!(ok(cli(dir, &["provider", "list"])).contains("...leak"));
    let resp = http
        .get(&models_url)
        .bearer_auth(&client_key)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let listing: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(listing["data"][0]["id"], "model-b");
    assert!(!daemon.log().contains(UPSTREAM_KEY) && !daemon.log().contains(&client_key));

    // A second daemon on the same socket refuses to start.
    let second = base_command(dir)
        .args(["serve", "--state-dir"])
        .arg(dir.join("state2"))
        .args(["--listen", "127.0.0.1:0", "--socket"])
        .arg(Daemon::socket(dir))
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already serving"));
    assert!(daemon.stop().success());
}

#[test]
fn the_daemon_reports_readiness_and_answers_the_watchdog() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let recv = || {
        let mut buf = [0u8; 256];
        let n = notify.recv(&mut buf).expect("no notification arrived");
        String::from_utf8_lossy(&buf[..n]).into_owned()
    };

    let daemon = Daemon::start(
        dir,
        free_port(),
        &[
            ("NOTIFY_SOCKET", notify_path.to_str().unwrap()),
            // 400 ms, so pings are due every 200 ms.
            ("WATCHDOG_USEC", "400000"),
        ],
    );
    assert_eq!(recv(), "READY=1");
    let started = Instant::now();
    assert_eq!(recv(), "WATCHDOG=1");
    assert_eq!(recv(), "WATCHDOG=1");
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "pings were late: {:?}",
        started.elapsed()
    );

    let child = daemon.stop();
    assert!(child.success());
    let mut saw_stopping = false;
    notify
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut buf = [0u8; 256];
    while let Ok(n) = notify.recv(&mut buf) {
        saw_stopping |= &buf[..n] == b"STOPPING=1";
    }
    assert!(
        saw_stopping,
        "the daemon did not announce that it was stopping"
    );
}

#[test]
fn a_dry_run_install_changes_nothing_and_never_prints_a_key() {
    let tmp = tempfile::tempdir().unwrap();
    let output = base_command(tmp.path())
        .args(["service", "install", "--dry-run"])
        .output()
        .unwrap();
    let text = ok(output);
    assert!(
        text.lines().filter(|l| l.starts_with("would ")).count() >= 3,
        "{text}"
    );
    assert!(!text.lines().any(|l| l.starts_with("-> ")));
    if cfg!(target_os = "macos") {
        assert!(text.contains("Library/LaunchAgents/homebase.gateway.plist"));
        assert!(text.contains("launchctl bootstrap gui/"));
    } else {
        assert!(text.contains("/etc/systemd/system/homebase.service"));
        assert!(text.contains("systemctl restart homebase.service"));
    }
    // No 64-character hexadecimal run: a generated master key is never shown
    // by a dry run.
    let longest_hex = text
        .split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    assert!(longest_hex < 64);

    // Removing the service's copy of the master key is for systemd, and is
    // never attempted by anyone who cannot see whether the copy exists.
    let refused = base_command(tmp.path())
        .args(["service", "remove-key", "--dry-run"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    if cfg!(target_os = "macos") {
        assert!(!refused.status.success());
        assert!(said.contains("systemd service on Linux"), "{said}");
    } else if !root {
        assert!(!refused.status.success());
        assert!(
            said.contains("sudo homebase service remove-key --dry-run"),
            "{said}"
        );
    }

    // Without --dry-run and without root, a system install refuses to start.
    if cfg!(target_os = "linux") {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            let refused = base_command(tmp.path())
                .args(["service", "install"])
                .output()
                .unwrap();
            assert!(!refused.status.success());
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_launchd_job_is_a_valid_property_list() {
    let tmp = tempfile::tempdir().unwrap();
    let plist = ok(base_command(tmp.path())
        .args(["service", "print"])
        .output()
        .unwrap());
    let path = tmp.path().join("job.plist");
    std::fs::write(&path, &plist).unwrap();
    let lint = Command::new("plutil")
        .arg("-lint")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        lint.status.success(),
        "{}",
        String::from_utf8_lossy(&lint.stdout)
    );
    assert!(plist.contains("<string>serve</string>"));
    assert!(plist.contains("<key>KeepAlive</key>"));
}

/// A stand-in `tailscale` command: answers the two queries from files and
/// records every change it is asked to make.
fn fake_tailscale(dir: &Path, version: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("fakebin");
    std::fs::create_dir_all(&bin).unwrap();
    let status = serde_json::json!({
        "Version": version,
        "BackendState": "Running",
        "CertDomains": ["box.example.ts.net"],
        "Self": { "DNSName": "box.example.ts.net." },
    });
    std::fs::write(dir.join("ts-status.json"), status.to_string()).unwrap();
    // Port 443 already belongs to another application.
    let busy = r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"box.example.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8300"}}}}}"#;
    std::fs::write(dir.join("ts-serve.json"), busy).unwrap();
    let script = format!(
        r#"#!/bin/sh
D="{dir}"
case "$*" in
  "status --json") cat "$D/ts-status.json" ;;
  "serve status --json") cat "$D/ts-serve.json" ;;
  "serve --bg --https="*)
    echo "$*" >> "$D/ts-calls"
    port=$(echo "$3" | cut -d= -f2)
    printf '{{"TCP":{{"443":{{"HTTPS":true}},"%s":{{"HTTPS":true}}}},"Web":{{"box.example.ts.net:443":{{"Handlers":{{"/":{{"Proxy":"http://127.0.0.1:8300"}}}}}},"box.example.ts.net:%s":{{"Handlers":{{"/":{{"Proxy":"%s"}}}}}}}}}}' "$port" "$port" "$4" > "$D/ts-serve.json" ;;
  "serve --https="*" off")
    echo "$*" >> "$D/ts-calls"
    printf '%s' '{busy}' > "$D/ts-serve.json" ;;
  *) echo "unexpected: $*" >&2; exit 2 ;;
esac
"#,
        dir = dir.display(),
        busy = busy,
    );
    let path = bin.join("tailscale");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

#[test]
fn tailnet_setup_forwards_serve_to_the_gateway_and_refuses_when_unsafe() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let port = free_port();
    let daemon = Daemon::start(dir, port, &[]);
    let bin = fake_tailscale(dir, "1.104.6-t3b273a64c");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let tailnet = |args: &[&str]| {
        base_command(dir)
            .env("PATH", &path)
            .arg("--socket")
            .arg(Daemon::socket(dir))
            .arg("tailnet")
            .args(args)
            .output()
            .unwrap()
    };
    let calls = || std::fs::read_to_string(dir.join("ts-calls")).unwrap_or_default();
    let stderr = |output: &Output| String::from_utf8_lossy(&output.stderr).into_owned();
    let port_text = port.to_string();
    let url = format!("https://box.example.ts.net:{port}");

    // With no client key the tailnet would have nothing to authenticate with.
    let refused = tailnet(&["setup", "--no-check"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("no client key exists"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(calls(), "");
    assert!(ok(tailnet(&["status"])).contains("Exposed:    no"));

    ok(cli(dir, &["client", "add", "laptop"]));

    // A dry run changes nothing.
    let dry = ok(tailnet(&["setup", "--dry-run"]));
    assert!(dry.contains(&format!(
        "would run: {}/tailscale serve --bg --https={port} http://127.0.0.1:{port}",
        bin.display()
    )));
    assert_eq!(calls(), "");

    // A port in use by something else is left alone.
    let taken = tailnet(&["setup", "--https-port", "443", "--no-check"]);
    assert!(!taken.status.success());
    assert!(stderr(&taken).contains("already uses HTTPS port 443"));
    assert_eq!(calls(), "");

    // The real thing: one Serve command, and the gateway learns its address.
    let done = ok(tailnet(&["setup", "--no-check"]));
    assert!(done.contains(&url), "{done}");
    assert_eq!(
        calls(),
        format!("serve --bg --https={port} http://127.0.0.1:{port}\n")
    );
    let status = ok(tailnet(&["status"]));
    assert!(status.contains(&format!("Exposed:    {url}")), "{status}");
    assert!(
        status.contains(&format!("Clients are told: {url}")),
        "{status}"
    );

    // Running it again is harmless.
    let again = ok(tailnet(&["setup", "--no-check"]));
    assert!(again.contains("already forwards"));
    assert_eq!(calls().lines().count(), 1);

    // Remove undoes both halves.
    let removed = ok(tailnet(&["remove"]));
    assert!(removed.contains("no longer reaches the gateway"));
    assert_eq!(
        calls().lines().last().unwrap(),
        format!("serve --https={port_text} off")
    );
    let status = ok(tailnet(&["status"]));
    assert!(status.contains("Exposed:    no"));
    assert!(status.contains("(this machine only)"));
    assert!(!tailnet(&["remove"]).status.success());

    // An old Tailscale is refused before anything is changed.
    fake_tailscale(dir, "1.102.4");
    let old = tailnet(&["setup", "--no-check"]);
    assert!(!old.status.success());
    assert!(stderr(&old).contains("older than 1.104.4"));
    assert_eq!(calls().lines().count(), 2);
    assert!(daemon.stop().success());
}

fn fails(output: Output) -> String {
    assert!(
        !output.status.success(),
        "command succeeded\nstdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The line of a printed table that starts with `name`.
fn row<'a>(table: &'a str, name: &str) -> &'a str {
    table
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .unwrap_or_else(|| panic!("no row {name:?} in:\n{table}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn usage_balances_and_prices_from_the_command_line() {
    let mock = spawn_mock().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let daemon = Daemon::start(dir, free_port(), &[]);
    let base = format!("http://{}/metered", mock.addr);
    let balance_url = format!("http://{}/m/balance", mock.addr);

    // Nothing yet.
    assert!(ok(cli(dir, &["usage"])).contains("None went through the gateway"));
    assert!(ok(cli(dir, &["balance"])).contains("No providers yet"));
    assert!(ok(cli(dir, &["usage", "--requests"])).contains("The request log is empty"));

    // A provider that reports its balance, and one that does not.
    let added = ok(cli(
        dir,
        &[
            "provider",
            "add",
            "m",
            "--openai-url",
            &base,
            "--balance",
            "deepseek",
            "--balance-url",
            &balance_url,
        ],
    ));
    assert!(
        added.contains(&format!("balance:  read from {balance_url} (deepseek)")),
        "{added}"
    );
    ok(cli(
        dir,
        &[
            "provider",
            "add",
            "other",
            "--raw-url",
            "https://other.example",
        ],
    ));
    assert!(
        ok(cli(dir, &["provider", "show", "other"]))
            .contains("balance:  not reported by the provider")
    );
    // Without a key nothing is asked, and the command says why and fails.
    let refused = cli(dir, &["balance", "refresh", "m"]);
    assert!(String::from_utf8_lossy(&refused.stdout).contains("no key is stored"));
    assert!(fails(refused).contains("could not be read"));
    ok(cli_with_stdin(
        dir,
        &["provider", "set-key", "m"],
        &format!("{UPSTREAM_KEY}\n"),
    ));

    let refreshed = ok(cli(dir, &["balance", "refresh"]));
    assert!(row(&refreshed, "m").contains("7.50 USD"), "{refreshed}");
    assert!(
        row(&refreshed, "m").contains("from provider"),
        "{refreshed}"
    );
    assert!(!refreshed.contains("other"), "{refreshed}");
    let listed = ok(cli(dir, &["balance"]));
    assert!(row(&listed, "m").contains("7.50 USD"), "{listed}");
    assert!(row(&listed, "other").contains("not known"), "{listed}");
    assert!(
        fails(cli(dir, &["balance", "refresh", "other"]))
            .contains("has no balance address to read")
    );

    // A starting balance makes an estimate, and is labelled as one.
    let set = ok(cli(dir, &["balance", "set", "other", "25", "usd"]));
    assert!(row(&set, "other").contains("~25.00 USD est."), "{set}");
    assert!(row(&set, "other").contains("estimate"), "{set}");
    assert!(
        fails(cli(dir, &["balance", "set", "m", "5", "USD"]))
            .contains("has its own balance setting")
    );
    assert!(fails(cli(dir, &["balance", "set", "other", "lots", "USD"])).contains("invalid value"));
    let json: serde_json::Value =
        serde_json::from_str(&ok(cli(dir, &["balance", "--json"]))).unwrap();
    assert_eq!(json[0]["provider"], "m");
    assert_eq!(json[0]["source"], "provider_api");
    assert_eq!(json[0]["amounts"][0]["amount"], "7.5");
    assert_eq!(json[1]["source"], "estimated");
    assert_eq!(json[1]["estimate"]["anchor"]["amount"], "25");
    let cleared = ok(cli(dir, &["balance", "clear", "other"]));
    assert!(row(&cleared, "other").contains("not known"), "{cleared}");
    assert!(fails(cli(dir, &["balance", "clear", "other"])).contains("has no starting balance"));

    // Two metered requests.
    let http = reqwest::Client::new();
    for _ in 0..2 {
        let answer = http
            .post(format!("{}/m/v1/chat/completions", daemon.url()))
            .json(&serde_json::json!({"model": "model-a"}))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);
        answer.bytes().await.unwrap();
    }
    let mut usage = String::new();
    for _ in 0..200 {
        usage = ok(cli(dir, &["usage"]));
        if usage.contains("TOTAL") && row(&usage, "TOTAL").split_whitespace().nth(1) == Some("2") {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let cells: Vec<&str> = row(&usage, "m").split_whitespace().collect();
    // Provider, model, requests, failed, input, cached, output, cost.
    assert_eq!(
        cells,
        ["m", "model-a", "2", "0", "400", "2.0k", "680", "-"],
        "{usage}"
    );
    assert!(
        usage.contains("2 request(s) have no price configured"),
        "{usage}"
    );

    // Prices: per million tokens, kept exactly, and applied to what is logged.
    let priced = ok(cli(
        dir,
        &[
            "provider",
            "price",
            "m",
            "model-a",
            "--input",
            "1000",
            "--output",
            "2000",
            "--cache-read",
            "100",
        ],
    ));
    assert!(
        priced.contains("in USD: tokens and characters per million"),
        "{priced}"
    );
    let cells: Vec<&str> = row(&priced, "model-a").split_whitespace().collect();
    assert_eq!(cells, ["model-a", "1000", "2000", "100", "-"]);
    // A later change keeps what it does not mention.
    let priced = ok(cli(
        dir,
        &[
            "provider",
            "price",
            "m",
            "model-a",
            "--cache-write",
            "1250.5",
        ],
    ));
    let cells: Vec<&str> = row(&priced, "model-a").split_whitespace().collect();
    assert_eq!(cells, ["model-a", "1000", "2000", "100", "1250.5"]);
    assert!(ok(cli(dir, &["provider", "show", "m"])).contains("prices:   1 model(s), in USD"));
    // Speech, audio and images have prices of their own, shown once set.
    assert!(!priced.contains("CHARACTERS"), "{priced}");
    let priced = ok(cli(
        dir,
        &[
            "provider",
            "price",
            "m",
            "voice-1",
            "--characters",
            "15",
            "--audio-minute",
            "0.006",
            "--image",
            "0.04",
        ],
    ));
    assert!(
        priced.contains("CACHE WRITE  CHARACTERS  AUDIO MINUTE  IMAGE"),
        "{priced}"
    );
    let cells: Vec<&str> = row(&priced, "voice-1").split_whitespace().collect();
    assert_eq!(
        cells,
        ["voice-1", "-", "-", "-", "-", "15", "0.006", "0.04"]
    );
    let cells: Vec<&str> = row(&priced, "model-a").split_whitespace().collect();
    assert_eq!(
        cells,
        ["model-a", "1000", "2000", "100", "1250.5", "-", "-", "-"]
    );
    ok(cli(dir, &["provider", "price", "m", "voice-1", "--remove"]));
    assert!(
        fails(cli(dir, &["provider", "price", "m", "--input", "1"])).contains("name the model")
    );
    assert!(
        fails(cli(dir, &["provider", "price", "m", "gone", "--remove"])).contains("no price for")
    );

    let usage = ok(cli(dir, &["usage", "--by", "provider"]));
    // Each request: (200 x 1000 + 340 x 2000 + 1000 x 100) / 1,000,000 = 0.98.
    let cells: Vec<&str> = row(&usage, "m").split_whitespace().collect();
    assert_eq!(
        cells,
        ["m", "2", "0", "400", "2.0k", "680", "1.96", "USD"],
        "{usage}"
    );
    assert!(!usage.contains("no price configured"), "{usage}");
    assert!(usage.contains("It is an estimate, not a bill"), "{usage}");
    let json: serde_json::Value =
        serde_json::from_str(&ok(cli(dir, &["usage", "--by", "model,client", "--json"]))).unwrap();
    assert_eq!(json["rows"][0]["model"], "model-a");
    assert_eq!(json["rows"][0]["client"], "-");
    assert_eq!(json["total"]["cost"][0]["amount"], "1.96");
    assert_eq!(json["total"]["cache_read_tokens"], 2000);

    // Periods and filters.
    assert!(ok(cli(dir, &["usage", "--provider", "other"])).contains("None went through"));
    assert!(
        ok(cli(
            dir,
            &["usage", "--since", "2020-01-01", "--until", "2020-02-01"]
        ))
        .contains("None went through")
    );
    assert!(
        row(
            &ok(cli(dir, &["usage", "--since", "today", "--by", "day"])),
            "TOTAL"
        )
        .contains("1.96 USD")
    );
    assert!(fails(cli(dir, &["usage", "--since", "yesterday"])).contains("is not a time"));
    assert!(fails(cli(dir, &["usage", "--by", "colour"])).contains("invalid value"));

    // The log itself.
    let log = ok(cli(dir, &["usage", "--requests", "1"]));
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(log.contains("POST /v1/chat/completions"), "{log}");
    assert!(
        log.contains("model-a") && log.contains("200 in, 340 out, 1.0k cached"),
        "{log}"
    );

    // The estimate for a provider with a starting balance uses those prices.
    ok(cli(dir, &["provider", "update", "m", "--no-balance"]));
    assert!(row(&ok(cli(dir, &["balance"])), "m").contains("not known"));
    let estimated = ok(cli(
        dir,
        &["balance", "set", "m", "10", "USD", "--at", "1h"],
    ));
    assert!(
        row(&estimated, "m").contains("~8.04 USD est."),
        "{estimated}"
    );
    assert!(
        row(&estimated, "m").contains("less 1.96 metered over 2 request(s)"),
        "{estimated}"
    );

    // All of it is still there after a restart: the log is written out on
    // the way down.
    let port = daemon.port;
    assert!(daemon.stop().success());
    let daemon = Daemon::start(dir, port, &[]);
    let cells_after = ok(cli(dir, &["usage", "--by", "provider"]));
    assert!(row(&cells_after, "m").contains("1.96 USD"), "{cells_after}");
    assert!(row(&ok(cli(dir, &["balance"])), "m").contains("~8.04 USD est."));

    // Speech is counted in characters, which get a column once there are any.
    assert!(!cells_after.contains("CHARS"), "{cells_after}");
    let answer = http
        .post(format!("{}/m/v1/audio/speech", daemon.url()))
        .json(&serde_json::json!({"model": "voice-1", "input": "hello there"}))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200);
    answer.bytes().await.unwrap();
    let mut usage = String::new();
    for _ in 0..200 {
        usage = ok(cli(dir, &["usage", "--by", "provider"]));
        if usage.contains("CHARS") {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(usage.contains("OUTPUT  CHARS  COST"), "{usage}");
    let cells: Vec<&str> = row(&usage, "m").split_whitespace().collect();
    assert_eq!(
        cells,
        ["m", "3", "0", "400", "2.0k", "680", "11", "1.96", "USD"],
        "{usage}"
    );
    assert!(
        usage.contains("1 request(s) have no price configured for what their model used"),
        "{usage}"
    );
    let log = ok(cli(dir, &["usage", "--requests", "1"]));
    assert!(log.contains("POST /v1/audio/speech"), "{log}");
    assert!(log.contains("voice-1") && log.contains("11 chars"), "{log}");

    assert!(!daemon.log().contains(UPSTREAM_KEY));
    assert!(daemon.stop().success());
}

/// An MCP client that starts `homebase mcp stdio` as its server, the way a
/// harness on the same machine does.
async fn stdio_agent(
    dir: &Path,
    role: Option<&str>,
    lifecycle: rmcp::ClientLifecycleMode,
) -> rmcp::service::RunningService<rmcp::RoleClient, rmcp::model::ClientConfig> {
    use rmcp::ClientServiceExt;
    let mut command = tokio::process::Command::from(base_command(dir));
    command
        .arg("--socket")
        .arg(Daemon::socket(dir))
        .args(["mcp", "stdio"]);
    if let Some(role) = role {
        command.args(["--role", role]);
    }
    let (transport, _stderr) = rmcp::transport::TokioChildProcess::builder(command)
        .spawn()
        .unwrap();
    rmcp::model::ClientConfig::default()
        .serve_with_lifecycle(transport, lifecycle)
        .await
        .expect("the MCP client should start over stdio")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_on_this_machine_reaches_the_mcp_server_over_stdio() {
    use rmcp::ClientLifecycleMode;
    use rmcp::model::{CallToolRequestParams, ProtocolVersion};

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let daemon = Daemon::start(dir, free_port(), &[]);
    ok(cli(
        dir,
        &["provider", "add", "deepseek", "--template", "deepseek"],
    ));
    let current = || ClientLifecycleMode::Discover {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
    };
    let arguments = |value: serde_json::Value| value.as_object().cloned().unwrap();

    // Without --role the agent may only read, in either protocol style.
    for lifecycle in [ClientLifecycleMode::Initialize, current()] {
        let agent = stdio_agent(dir, None, lifecycle).await;
        assert_eq!(agent.list_all_tools().await.unwrap().len(), 12);
        let listed = agent
            .call_tool(CallToolRequestParams::new("list_providers"))
            .await
            .unwrap();
        let providers = listed.structured_content.unwrap();
        assert_eq!(providers["providers"][0]["name"], "deepseek");
        let refused = agent
            .call_tool(
                CallToolRequestParams::new("remove_provider")
                    .with_arguments(arguments(serde_json::json!({"name": "deepseek"}))),
            )
            .await
            .unwrap();
        assert_eq!(refused.is_error, Some(true));
        agent.cancel().await.unwrap();
    }
    assert!(ok(cli(dir, &["provider", "list"])).contains("deepseek"));

    // With --role it may do more, and what it does is on record as its own.
    let operator = stdio_agent(dir, Some("operate"), current()).await;
    assert_eq!(operator.list_all_tools().await.unwrap().len(), 17);
    operator.cancel().await.unwrap();
    let boss = stdio_agent(dir, Some("admin"), ClientLifecycleMode::Initialize).await;
    assert_eq!(boss.list_all_tools().await.unwrap().len(), 25);
    // Several calls at once come back to the right callers.
    let calls = (0..8).map(|_| boss.call_tool(CallToolRequestParams::new("get_status")));
    for answer in futures_util::future::join_all(calls).await {
        assert_eq!(
            answer.unwrap().structured_content.unwrap()["your_role"],
            "admin"
        );
    }
    let removed = boss
        .call_tool(
            CallToolRequestParams::new("remove_provider")
                .with_arguments(arguments(serde_json::json!({"name": "deepseek"}))),
        )
        .await
        .unwrap();
    assert_ne!(removed.is_error, Some(true), "{:?}", removed.content);
    boss.cancel().await.unwrap();
    assert!(!ok(cli(dir, &["provider", "list"])).contains("deepseek"));
    assert!(ok(cli(dir, &["audit"])).contains("local-socket (mcp)"));
    assert!(fails(cli(dir, &["mcp", "stdio", "--role", "inference"])).contains("--role"));

    // The settings to paste name this gateway's address and never a key.
    let settings = ok(cli(dir, &["mcp", "connect"]));
    assert!(
        settings.contains(&format!("{}/mcp", daemon.url())),
        "{settings}"
    );
    assert!(settings.contains("claude mcp add --transport http homebase"));
    assert!(settings.contains("homebase mcp stdio --role read"));
    assert!(settings.contains(&format!("opencode auth login {}\n", daemon.url())));
    assert!(settings.contains("<client key>") && !settings.contains("hb_"));
    let elsewhere = ok(cli(
        dir,
        &[
            "mcp",
            "connect",
            "--gateway-url",
            "https://gw.example.ts.net:8787/",
        ],
    ));
    assert!(
        elsewhere.contains("https://gw.example.ts.net:8787/mcp"),
        "{elsewhere}"
    );

    // With the gateway gone, a request is answered with the reason instead
    // of being left waiting, and the process ends when its input does.
    daemon.stop();
    let orphan = cli_with_stdin(
        dir,
        &["mcp", "stdio"],
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
    );
    assert!(orphan.status.success());
    let answers = String::from_utf8_lossy(&orphan.stdout);
    let lines: Vec<&str> = answers.lines().collect();
    assert_eq!(lines.len(), 1, "one answer for the one request: {answers}");
    let answer: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(answer["id"], 7);
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("could not reach the gateway"),
        "{answer}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_servers_and_grants_from_the_command_line() {
    let mock = spawn_mock().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let daemon = Daemon::start(dir, free_port(), &[]);
    let url = format!("http://{}/notes/mcp", mock.addr);
    let secret = "notes-key-0123456789";

    assert!(ok(cli(dir, &["mcp", "list"])).contains("No MCP servers yet"));
    let added = ok(cli(
        dir,
        &["mcp", "add", "notes", &url, "--auth-header", "x-notes-key"],
    ));
    assert!(added.contains("x-notes-key: <key>"), "{added}");
    assert!(added.contains("/mcp/notes on the gateway"), "{added}");
    assert!(
        added.contains("homebase client grant <client> notes"),
        "{added}"
    );

    // The key is read from standard input and never printed.
    let keyed = cli_with_stdin(dir, &["mcp", "set-key", "notes"], &format!("{secret}\n"));
    let shown = ok(keyed);
    assert!(shown.contains("ends in 6789"), "{shown}");
    assert!(!shown.contains(secret));
    assert!(fails(cli_with_stdin(dir, &["mcp", "set-key", "nothing"], "x\n")).contains("nothing"));
    let listed = ok(cli(dir, &["mcp", "list"]));
    let line = row(&listed, "notes");
    assert!(line.contains("enabled") && line.contains(&url) && line.contains("...6789"));
    assert!(ok(cli(dir, &["status"])).contains("MCP servers:  1 (1 enabled)"));

    // A key made with `--mcp` is printed alone on standard output, and may
    // reach what it was given.
    let made = cli(dir, &["client", "add", "agent", "--mcp", "notes"]);
    let said = String::from_utf8_lossy(&made.stderr).into_owned();
    let key = ok(made).trim().to_owned();
    assert!(
        key.starts_with("hb_") && !key.contains(char::is_whitespace),
        "{key}"
    );
    assert!(said.contains("It may reach: notes"), "{said}");
    // The restarted daemon listens where the first one did.
    let gateway = daemon.url();
    let call = |key: String| {
        reqwest::Client::new()
            .post(format!("{gateway}/mcp/notes"))
            .header("authorization", format!("Bearer {key}"))
            .body("{}")
            .send()
    };
    let got: serde_json::Value = call(key.clone()).await.unwrap().json().await.unwrap();
    assert_eq!(got["path"], "/notes/mcp");
    assert_eq!(got["headers"]["x-notes-key"], secret);
    assert!(got["headers"].get("authorization").is_none());

    // A key made without it reaches nothing until granted.
    let plain = ok(cli(dir, &["client", "add", "plain"])).trim().to_owned();
    assert_eq!(call(plain.clone()).await.unwrap().status(), 403);
    assert!(fails(cli(dir, &["client", "grant", "plain", "nothing"])).contains("nothing"));
    assert!(fails(cli(dir, &["client", "grant", "nobody", "notes"])).contains("nobody"));
    let granted = ok(cli(dir, &["client", "grant", "plain", "all"]));
    assert_eq!(granted.trim(), "plain may reach: all");
    assert_eq!(call(plain.clone()).await.unwrap().status(), 200);
    let clients = ok(cli(dir, &["client", "list"]));
    assert!(row(&clients, "plain").ends_with("all"), "{clients}");
    assert!(row(&clients, "agent").ends_with("notes"), "{clients}");

    // Revoking says so when there was nothing to take.
    assert!(fails(cli(dir, &["client", "revoke", "plain", "notes"])).contains("was not granted"));
    let revoked = ok(cli(dir, &["client", "revoke", "plain", "all"]));
    assert_eq!(revoked.trim(), "plain may reach: -");
    assert_eq!(call(plain.clone()).await.unwrap().status(), 403);

    // Some tools of a server: the key calls those and no others.
    let some = ok(cli(
        dir,
        &["client", "grant", "plain", "notes/search*", "notes/get*"],
    ));
    assert_eq!(some.trim(), "plain may reach: notes/get*, notes/search*");
    let tool = |name: &str| {
        reqwest::Client::new()
            .post(format!("{gateway}/mcp/notes"))
            .header("authorization", format!("Bearer {plain}"))
            .header("content-type", "application/json")
            .body(format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}"}}}}"#
            ))
            .send()
    };
    let sent = tool("search_notes").await.unwrap();
    assert!(sent.headers().get("x-homebase-error").is_none());
    let got: serde_json::Value = sent.json().await.unwrap();
    assert_eq!(got["path"], "/notes/mcp");
    let refused = tool("delete_note").await.unwrap();
    assert_eq!(
        refused.headers()["x-homebase-error"],
        "mcp_tool_not_granted"
    );
    let clients = ok(cli(dir, &["client", "list"]));
    assert!(
        row(&clients, "plain").ends_with("notes/get*, notes/search*"),
        "{clients}"
    );
    // One grant is taken as it was written; the whole server replaces the
    // grants of some of its tools; and a server's name takes all of them.
    let fewer = ok(cli(dir, &["client", "revoke", "plain", "notes/get*"]));
    assert_eq!(fewer.trim(), "plain may reach: notes/search*");
    assert!(
        fails(cli(dir, &["client", "revoke", "plain", "notes/get*"])).contains("was not granted")
    );
    assert!(fails(cli(dir, &["client", "grant", "plain", "notes/"])).contains("no tool after it"));
    let whole = ok(cli(dir, &["client", "grant", "plain", "notes/*"]));
    assert_eq!(whole.trim(), "plain may reach: notes");
    assert_eq!(
        tool("delete_note")
            .await
            .unwrap()
            .headers()
            .get("x-homebase-error"),
        None
    );
    ok(cli(dir, &["client", "revoke", "plain", "notes"]));
    ok(cli(
        dir,
        &["client", "grant", "plain", "notes/a", "notes/b"],
    ));
    let none = ok(cli(dir, &["client", "revoke", "plain", "notes"]));
    assert_eq!(none.trim(), "plain may reach: -");
    assert_eq!(call(plain).await.unwrap().status(), 403);

    // The settings for an agent point at the gateway and name a variable.
    let settings = ok(cli(
        dir,
        &[
            "mcp",
            "connect",
            "notes",
            "--gateway-url",
            "https://gw.example",
        ],
    ));
    assert!(
        settings.contains("https://gw.example/mcp/notes"),
        "{settings}"
    );
    assert!(settings.contains("HOMEBASE_CLIENT_KEY") && !settings.contains(&key));
    // With no name, the same command still means the gateway's own server.
    let own = ok(cli(
        dir,
        &["mcp", "connect", "--gateway-url", "https://gw.example"],
    ));
    assert!(
        own.contains("https://gw.example/mcp") && !own.contains("/mcp/notes"),
        "{own}"
    );

    // Off, on, moved, and gone; all of it survives a restart in between.
    ok(cli(dir, &["mcp", "disable", "notes"]));
    assert_eq!(call(key.clone()).await.unwrap().status(), 503);
    ok(cli(dir, &["mcp", "enable", "notes"]));
    // The mock answers, but not as an MCP server: the check says so, in a
    // table, and the command fails.
    let tested = cli(dir, &["mcp", "test"]);
    let table = String::from_utf8_lossy(&tested.stdout).into_owned();
    assert!(row(&table, "notes").contains("FAILED"), "{table}");
    assert!(fails(tested).contains("failed its test"));
    assert!(fails(cli(dir, &["mcp", "update", "notes"])).contains("nothing to change"));
    let moved = ok(cli(
        dir,
        &[
            "mcp",
            "update",
            "notes",
            "--idle-timeout",
            "30",
            "--auth-header",
            "bearer",
        ],
    ));
    assert!(
        moved.contains("idle 30 s") && moved.contains("Authorization: Bearer <key>"),
        "{moved}"
    );

    let port = daemon.port;
    assert!(daemon.stop().success());
    let daemon = Daemon::start(dir, port, &[]);
    let got: serde_json::Value = call(key.clone()).await.unwrap().json().await.unwrap();
    assert_eq!(got["headers"]["authorization"], format!("Bearer {secret}"));
    let view: serde_json::Value =
        serde_json::from_str(&ok(cli(dir, &["mcp", "show", "notes", "--json"]))).unwrap();
    assert_eq!(view["spec"]["url"], url);
    assert_eq!(view["has_key"], true);
    assert!(!view.to_string().contains(secret));

    // The key is not in any file in plain text.
    for file in std::fs::read_dir(dir.join("state")).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }

    ok(cli(dir, &["mcp", "clear-key", "notes"]));
    assert_eq!(
        ok(cli(dir, &["mcp", "remove", "notes"])).trim(),
        "removed notes"
    );
    assert_eq!(call(key).await.unwrap().status(), 403);
    assert!(row(&ok(cli(dir, &["client", "list"])), "agent").ends_with('-'));
    drop(daemon);
}

/// A stand-in for Bedrock's runtime that checks the signature of every
/// request for itself: it works the signature out again from the request
/// as it arrived, with its own few lines and not with the crate the
/// gateway signs with, and refuses what does not match, as AWS does.
#[derive(Clone)]
struct Bedrock {
    access_key: &'static str,
    secret: &'static str,
    token: Option<&'static str>,
    seen: std::sync::Arc<std::sync::Mutex<Vec<Signed>>>,
}

/// One request as the stand-in received it.
#[derive(Clone, Debug)]
struct Signed {
    method: String,
    path: String,
    /// The headers the signature covers, or why it was refused.
    verdict: Result<String, String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Signed {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| value.as_str())
    }
}

mod sigv4_by_hand {
    use aws_lc_rs::{digest, hmac};

    pub fn sha256_hex(data: &[u8]) -> String {
        hex::encode(digest::digest(&digest::SHA256, data))
    }

    fn mac(key: &[u8], data: &str) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
            .as_ref()
            .to_vec()
    }

    /// Percent-encode everything but the unreserved characters.
    fn encode(text: &[u8]) -> String {
        let mut out = String::new();
        for &byte in text {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                out.push(byte as char);
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
        out
    }

    fn decode(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'%' && at + 2 < bytes.len() {
                let pair = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap();
                out.push(u8::from_str_radix(pair, 16).unwrap());
                at += 3;
            } else {
                out.push(bytes[at]);
                at += 1;
            }
        }
        out
    }

    /// The signature a request should carry, by the published steps: a
    /// path whose every segment is encoded once more than it was sent, a
    /// query in order, the named headers, and the body's hash.
    #[allow(clippy::too_many_arguments)]
    pub fn expected(
        secret: &str,
        method: &str,
        path: &str,
        query: &str,
        header: &dyn Fn(&str) -> Option<String>,
        signed_headers: &str,
        scope: &str,
        body: &[u8],
    ) -> Result<String, String> {
        let canonical_path = path
            .split('/')
            .map(|segment| encode(segment.as_bytes()))
            .collect::<Vec<_>>()
            .join("/");
        let mut pairs: Vec<(String, String)> = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                (encode(&decode(name)), encode(&decode(value)))
            })
            .collect();
        pairs.sort();
        let canonical_query = pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        let mut canonical_headers = String::new();
        for name in signed_headers.split(';') {
            let value = header(name).ok_or(format!("the signed header {name} did not arrive"))?;
            canonical_headers.push_str(&format!("{name}:{}\n", value.trim()));
        }
        let request = format!(
            "{method}\n{canonical_path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{}",
            sha256_hex(body)
        );
        let date = header("x-amz-date").ok_or("no x-amz-date")?;
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
            sha256_hex(request.as_bytes())
        );
        let mut key = format!("AWS4{secret}").into_bytes();
        for part in scope.split('/') {
            key = mac(&key, part);
        }
        Ok(hex::encode(mac(&key, &to_sign)))
    }
}

impl Bedrock {
    fn new(access_key: &'static str, secret: &'static str, token: Option<&'static str>) -> Self {
        Self {
            access_key,
            secret,
            token,
            seen: Default::default(),
        }
    }

    fn seen(&self) -> Vec<Signed> {
        self.seen.lock().unwrap().clone()
    }

    /// What arrived since the last look, which empties it.
    fn take(&self) -> Vec<Signed> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }

    fn judge(&self, method: &str, uri: &axum::http::Uri, got: &Signed) -> Result<String, String> {
        let authorization = got.header("authorization").ok_or("no Authorization")?;
        let rest = authorization
            .strip_prefix("AWS4-HMAC-SHA256 ")
            .ok_or("Authorization is not an AWS signature")?;
        let mut credential = None;
        let mut signed_headers = None;
        let mut signature = None;
        for part in rest.split(", ") {
            match part.split_once('=') {
                Some(("Credential", value)) => credential = Some(value),
                Some(("SignedHeaders", value)) => signed_headers = Some(value),
                Some(("Signature", value)) => signature = Some(value),
                _ => return Err(format!("unknown part of the signature: {part}")),
            }
        }
        let (credential, signed_headers, signature) = (
            credential.ok_or("no Credential")?,
            signed_headers.ok_or("no SignedHeaders")?,
            signature.ok_or("no Signature")?,
        );
        let (access_key, scope) = credential.split_once('/').ok_or("no scope")?;
        if access_key != self.access_key {
            return Err(format!("unknown access key {access_key}"));
        }
        let date = got.header("x-amz-date").ok_or("no x-amz-date")?;
        if scope != format!("{}/us-east-1/bedrock/aws4_request", &date[..8]) {
            return Err(format!("signed for {scope}"));
        }
        let covered: Vec<&str> = signed_headers.split(';').collect();
        for needed in ["host", "x-amz-date"] {
            if !covered.contains(&needed) {
                return Err(format!("{needed} is not covered by the signature"));
            }
        }
        match (self.token, got.header("x-amz-security-token")) {
            (Some(token), Some(sent)) if token == sent => {
                if !covered.contains(&"x-amz-security-token") {
                    return Err("the session token is not covered by the signature".into());
                }
            }
            (None, None) => {}
            _ => return Err("the session token is not the one of these credentials".into()),
        }
        // Every x-amz- header has to be covered.
        for (name, _) in &got.headers {
            if name.starts_with("x-amz-") && !covered.contains(&name.as_str()) {
                return Err(format!("{name} is not covered by the signature"));
            }
        }
        let expected = sigv4_by_hand::expected(
            self.secret,
            method,
            uri.path(),
            uri.query().unwrap_or(""),
            &|name| {
                let values: Vec<&str> = got
                    .headers
                    .iter()
                    .filter(|(known, _)| known == name)
                    .map(|(_, value)| value.as_str())
                    .collect();
                (!values.is_empty()).then(|| values.join(","))
            },
            signed_headers,
            scope,
            &got.body,
        )?;
        if expected != signature {
            return Err("the signature does not match the request that arrived".into());
        }
        Ok(signed_headers.to_owned())
    }

    async fn start(&self) -> std::net::SocketAddr {
        use axum::extract::State;
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        use axum::response::IntoResponse;

        async fn answer(
            State(bedrock): State<Bedrock>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> axum::response::Response {
            let mut got = Signed {
                method: method.to_string(),
                path: uri
                    .path_and_query()
                    .map(|pq| pq.as_str().to_owned())
                    .unwrap_or_default(),
                verdict: Err(String::new()),
                headers: headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.as_str().to_owned(),
                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                        )
                    })
                    .collect(),
                body: body.to_vec(),
            };
            got.verdict = bedrock.judge(method.as_str(), &uri, &got);
            bedrock.seen.lock().unwrap().push(got.clone());
            if got.verdict.is_err() {
                return (
                    StatusCode::FORBIDDEN,
                    [
                        ("content-type", "application/json"),
                        ("x-amzn-errortype", "InvalidSignatureException"),
                    ],
                    r#"{"message":"The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method."}"#,
                )
                    .into_response();
            }
            let asked: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let json =
                |text: String| ([("content-type", "application/json")], text).into_response();
            let path = uri.path();
            if method == Method::GET && path.ends_with("/models") {
                // Bedrock's runtime has no model listing.
                return (
                    StatusCode::NOT_FOUND,
                    [("content-type", "application/json")],
                    r#"{"message":"UnknownOperationException"}"#,
                )
                    .into_response();
            }
            if path.ends_with("/chat/completions") {
                let model = asked["model"].as_str().unwrap_or("?").to_owned();
                let usage = serde_json::json!({"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10});
                if asked["stream"] == true {
                    let said = serde_json::json!({"id": "c", "object": "chat.completion.chunk", "model": model, "choices": [{"index": 0, "delta": {"content": "hi"}}]});
                    let used = serde_json::json!({"id": "c", "object": "chat.completion.chunk", "model": model, "choices": [], "usage": usage});
                    return (
                        [("content-type", "text/event-stream")],
                        format!("data: {said}\n\ndata: {used}\n\ndata: [DONE]\n\n"),
                    )
                        .into_response();
                }
                return json(
                    serde_json::json!({"id": "c", "object": "chat.completion", "model": model, "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}], "usage": usage})
                        .to_string(),
                );
            }
            if path.ends_with("/anthropic/v1/messages") {
                return json(
                    serde_json::json!({"id": "m", "type": "message", "role": "assistant", "model": asked["model"], "content": [{"type": "text", "text": "hi"}], "stop_reason": "end_turn", "usage": {"input_tokens": 5, "output_tokens": 2}})
                        .to_string(),
                );
            }
            json(r#"{"ok":true}"#.to_owned())
        }

        let app = axum::Router::new()
            .fallback(answer)
            // Larger than anything the gateway will hold to sign.
            .layer(axum::extract::DefaultBodyLimit::max(80 * 1024 * 1024))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_that_signs_sends_no_key_and_a_signature_aws_would_accept() {
    const ACCESS_KEY: &str = "ASIAEXAMPLEROLE";
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const TOKEN: &str = "IQoJb3JpZ2luX2VjEXAMPLE//////////wEaCXVzLWVhc3QtMSJHMEUCIQD";
    let bedrock = Bedrock::new(ACCESS_KEY, SECRET, Some(TOKEN));
    let at = bedrock.start().await;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let nowhere = dir.join("no-such-file");
    let nowhere = nowhere.to_str().unwrap();
    // As on an instance with a role, except that the role's credentials
    // are handed over in the environment. Nothing of this machine's own.
    let nothing_of_ours = [
        ("AWS_EC2_METADATA_DISABLED", "true"),
        ("AWS_CONFIG_FILE", nowhere),
        ("AWS_SHARED_CREDENTIALS_FILE", nowhere),
    ];
    let role = |secret: &'static str| {
        let mut env = nothing_of_ours.to_vec();
        env.extend([
            ("AWS_ACCESS_KEY_ID", ACCESS_KEY),
            ("AWS_SECRET_ACCESS_KEY", secret),
            ("AWS_SESSION_TOKEN", TOKEN),
        ]);
        env
    };
    let add = |dir: &Path| {
        ok(cli(
            dir,
            &[
                "provider",
                "add",
                "b",
                "--openai-url",
                &format!("http://{at}/openai/v1"),
                "--anthropic-url",
                &format!("http://{at}/anthropic"),
                "--sign",
                "aws-sigv4",
                "--aws-region",
                "us-east-1",
            ],
        ))
    };
    let daemon = Daemon::start(dir, free_port(), &role(SECRET));
    add(dir);
    // Bedrock's own paths, through a surface that forwards any path.
    ok(cli(
        dir,
        &[
            "provider",
            "add",
            "r",
            "--raw-url",
            &format!("http://{at}"),
            "--sign",
            "aws-sigv4",
            "--aws-region",
            "us-east-1",
        ],
    ));

    // It is shown as a provider that signs, and takes no key.
    let listed = ok(cli(dir, &["provider", "list"]));
    assert!(
        listed
            .lines()
            .any(|line| line.starts_with("b ") && line.contains("signs")),
        "{listed}"
    );
    let shown = ok(cli(dir, &["provider", "show", "b"]));
    assert!(
        shown.contains("none; requests are signed with AWS credentials, for bedrock in us-east-1"),
        "{shown}"
    );
    let refused = cli_with_stdin(dir, &["provider", "set-key", "b"], "sk-not-wanted\n");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("signs its requests with AWS credentials and takes no key"),
        "{refused:?}"
    );
    // From the template it is at us-east-1, or at the Region asked for.
    ok(cli(
        dir,
        &[
            "provider",
            "add",
            "eu",
            "--template",
            "bedrock",
            "--aws-region",
            "eu-west-1",
        ],
    ));
    let shown = ok(cli(dir, &["provider", "show", "eu"]));
    assert!(
        shown.contains("https://bedrock-runtime.eu-west-1.amazonaws.com/openai/v1")
            && shown.contains("https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic")
            && shown.contains("for bedrock in eu-west-1"),
        "{shown}"
    );
    ok(cli(dir, &["provider", "remove", "eu"]));
    // Nor may it point anywhere but AWS or this machine.
    let moved = cli(
        dir,
        &[
            "provider",
            "update",
            "b",
            "--openai-url",
            "https://api.example.com/v1",
        ],
    );
    assert!(!moved.status.success());
    assert!(
        String::from_utf8_lossy(&moved.stderr).contains("can only point at AWS"),
        "{moved:?}"
    );

    let key = ok(cli(dir, &["client", "add", "laptop"])).trim().to_owned();
    let http = reqwest::Client::new();
    let base = daemon.url();

    // A request goes on with the same bytes, signed, and with nothing of
    // the client's sign-in on it.
    let body = r#"{"model": "gpt-ok",  "messages": [{"role": "user", "content": "héllo"}]}"#;
    let answer = http
        .post(format!("{base}/b/v1/chat/completions"))
        .bearer_auth(&key)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200, "{:?}", bedrock.seen());
    let said: serde_json::Value = answer.json().await.unwrap();
    assert_eq!(said["usage"]["total_tokens"], 10);
    let got = bedrock.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].path, "/openai/v1/chat/completions");
    assert_eq!(
        got[0].verdict.as_deref(),
        Ok("host;x-amz-date;x-amz-security-token")
    );
    assert_eq!(got[0].body, body.as_bytes());
    assert!(got[0].header("x-api-key").is_none());
    assert!(!format!("{:?}", got[0].headers).contains(&key));
    assert_eq!(got[0].header("content-type"), Some("application/json"));

    // A streamed answer comes back as it was sent, and what it used is
    // counted, as for any provider.
    let answer = http
        .post(format!("{base}/b/v1/chat/completions"))
        .bearer_auth(&key)
        .json(&serde_json::json!({"model": "gpt-ok", "stream": true, "stream_options": {"include_usage": true}, "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.headers()["content-type"], "text/event-stream");
    let text = answer.text().await.unwrap();
    assert!(text.ends_with("data: [DONE]\n\n"), "{text}");

    // The Anthropic format, with the client key where its clients put it.
    let answer = http
        .post(format!("{base}/b/v1/messages"))
        .header("x-api-key", &key)
        .header("anthropic-version", "2023-06-01")
        .json(
            &serde_json::json!({"model": "us.anthropic.claude-x", "max_tokens": 5, "messages": []}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200, "{:?}", bedrock.seen());
    let got = bedrock.take();
    assert_eq!(got.last().unwrap().path, "/anthropic/v1/messages");
    assert!(got.iter().all(|request| request.verdict.is_ok()), "{got:?}");
    assert!(got.last().unwrap().header("x-api-key").is_none());
    assert_eq!(
        got.last().unwrap().header("anthropic-version"),
        Some("2023-06-01")
    );

    // What a client's own AWS SDK signed with is replaced, and any other
    // x-amz- header it sent is covered by the gateway's signature.
    let answer = http
        .post(format!("{base}/b/v1/chat/completions"))
        .header("x-api-key", &key)
        .header("authorization", "AWS4-HMAC-SHA256 Credential=AKIATHEIRS/20200101/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=00")
        .header("x-amz-date", "20200101T000000Z")
        .header("x-amz-security-token", "theirs")
        .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
        .header("x-amz-user-agent", "aws-sdk-js/3.0")
        .json(&serde_json::json!({"model": "gpt-ok", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200, "{:?}", bedrock.seen());
    let got = bedrock.take();
    assert_eq!(
        got[0].verdict.as_deref(),
        Ok("host;x-amz-date;x-amz-security-token;x-amz-user-agent")
    );
    assert_eq!(got[0].header("x-amz-security-token"), Some(TOKEN));
    assert!(got[0].header("x-amz-content-sha256").is_none());

    // A query, and a path whose model id is percent-encoded, are signed
    // as they are sent.
    let answer = http
        .get(format!("{base}/b/v1/models?limit=5&after=a%20b&after=A"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 404);
    let answer = http
        .post(format!(
            "{base}/r/model/us.anthropic.claude-x-v1%3A0/invoke?trace=on"
        ))
        .bearer_auth(&key)
        .body(r#"{"anthropic_version":"bedrock-2023-05-31"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 200, "{:?}", bedrock.seen());
    let got = bedrock.take();
    assert_eq!(got[0].path, "/openai/v1/models?limit=5&after=a%20b&after=A");
    assert_eq!(
        got[1].path,
        "/model/us.anthropic.claude-x-v1%3A0/invoke?trace=on"
    );
    assert!(got.iter().all(|request| request.verdict.is_ok()), "{got:?}");

    // A key that may use one model: its request is read for the model and
    // signed from the same copy. What it may not use is never sent.
    let narrow = ok(cli(
        dir,
        &["client", "add", "narrow", "--allow", "b/gpt-ok"],
    ))
    .trim()
    .to_owned();
    let ask = |model: &'static str| {
        http.post(format!("{base}/b/v1/chat/completions"))
            .bearer_auth(&narrow)
            .json(&serde_json::json!({"model": model, "messages": []}))
            .send()
    };
    assert_eq!(ask("gpt-ok").await.unwrap().status(), 200);
    assert_eq!(ask("gpt-other").await.unwrap().status(), 403);
    let got = bedrock.take();
    assert_eq!(got.len(), 1);
    assert!(got[0].verdict.is_ok(), "{got:?}");

    // A body larger than the gateway holds is refused by the gateway.
    let answer = http
        .post(format!("{base}/b/v1/chat/completions"))
        .bearer_auth(&key)
        .body(vec![b' '; 64 * 1024 * 1024 + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 413);
    let said: serde_json::Value = answer.json().await.unwrap();
    assert_eq!(said["error"]["type"], "body_too_large");
    assert!(bedrock.take().is_empty());

    // The gateway's own requests are signed too. The runtime has no model
    // listing, and the test of the provider says it answers all the same.
    let tested = ok(cli(dir, &["provider", "test", "b"]));
    assert!(tested.contains("ok"), "{tested}");
    let got = bedrock.take();
    assert_eq!(got[0].method, "GET");
    assert!(got[0].verdict.is_ok(), "{got:?}");
    let report = String::from_utf8_lossy(&cli(dir, &["doctor"]).stdout).into_owned();
    assert!(
        report.contains("provider b: stores no key; its requests are signed with AWS credentials, for bedrock in us-east-1. Every client key that may reach it uses what those credentials allow"),
        "{report}"
    );
    bedrock.take();

    // The request log has them all, with what the answers used.
    let log = ok(cli(dir, &["usage", "--requests"]));
    assert!(log.contains("gpt-ok") && log.contains("413"), "{log}");
    assert!(daemon.stop().success());

    // With a secret that is not the role's, AWS refuses, and its answer
    // reaches the client as it was given.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let daemon = Daemon::start(dir, free_port(), &role("not-the-secret"));
    add(dir);
    let answer = reqwest::Client::new()
        .post(format!("{}/b/v1/chat/completions", daemon.url()))
        .json(&serde_json::json!({"model": "gpt-ok", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 403);
    assert_eq!(
        answer.headers()["x-amzn-errortype"],
        "InvalidSignatureException"
    );
    assert!(
        answer
            .text()
            .await
            .unwrap()
            .contains("does not match the signature you provided")
    );
    let tested = cli(dir, &["provider", "test", "b"]);
    let tested = format!(
        "{}{}",
        String::from_utf8_lossy(&tested.stdout),
        String::from_utf8_lossy(&tested.stderr)
    );
    assert!(
        tested.contains("AWS refused the signed request"),
        "{tested}"
    );
    assert!(daemon.stop().success());
    bedrock.take();

    // With no credentials to be found, the gateway says so itself, and
    // says why only in its log.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let daemon = Daemon::start(dir, free_port(), &nothing_of_ours);
    add(dir);
    let answer = reqwest::Client::new()
        .post(format!("{}/b/v1/chat/completions", daemon.url()))
        .json(&serde_json::json!({"model": "gpt-ok", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 502);
    let said: serde_json::Value = answer.json().await.unwrap();
    assert_eq!(said["error"]["type"], "provider_credentials_unavailable");
    assert!(
        daemon
            .log()
            .contains("no AWS credentials to sign a request with"),
        "{}",
        daemon.log()
    );
    assert!(bedrock.take().is_empty());
    let log = ok(cli(dir, &["usage", "--requests"]));
    assert!(log.contains("502"), "{log}");
    assert!(daemon.stop().success());
}
