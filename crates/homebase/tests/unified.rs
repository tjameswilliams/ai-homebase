//! The all-providers address, `/v1`: one base URL whose model list covers
//! every provider and whose requests are routed by `<provider>/<model>`.

mod common;

use std::time::{Duration, Instant};

use common::{UPSTREAM_KEY, spawn_mock, spawn_with_socket};
use futures_util::StreamExt;
use homebase::Config;
use homebase_api::{CreateClient, CreateProvider, ProviderSpec, Role, SurfaceSpec, UpdateProvider};
use homebase_client::{Client, Endpoint};
use serde_json::{Value, json};

fn openai(base: String) -> ProviderSpec {
    ProviderSpec {
        openai: Some(SurfaceSpec::new(base)),
        ..ProviderSpec::default()
    }
}

async fn add(admin: &Client, name: &str, spec: ProviderSpec, key: bool) {
    admin
        .create_provider(&CreateProvider {
            name: name.into(),
            spec: Some(spec),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    if key {
        admin.set_key(name, UPSTREAM_KEY).await.unwrap();
    }
}

fn ids(listing: &Value) -> Vec<&str> {
    listing["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn error_kind(resp: reqwest::Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let header = resp.headers()["x-homebase-error"]
        .to_str()
        .unwrap()
        .to_owned();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], header.as_str());
    (status, header)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_lists_and_reaches_every_provider() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    let http = reqwest::Client::new();
    let base = format!("{}/v1", running.url());

    // With nothing registered the list is empty, not an error.
    let empty: Value = http
        .get(format!("{base}/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(empty["data"], json!([]));

    add(&admin, "m", openai(format!("http://{}/m", mock.addr)), true).await;
    add(
        &admin,
        "n",
        openai(format!("http://{}/n", mock.addr)),
        false,
    )
    .await;
    add(
        &admin,
        "dead",
        openai("http://127.0.0.1:9/v1".into()),
        false,
    )
    .await;
    add(
        &admin,
        "off",
        openai(format!("http://{}/n", mock.addr)),
        false,
    )
    .await;
    admin
        .update_provider(
            "off",
            &UpdateProvider {
                spec: None,
                enabled: Some(false),
            },
        )
        .await
        .unwrap();
    add(
        &admin,
        "speech",
        ProviderSpec {
            raw: Some(SurfaceSpec::new(format!("http://{}/r", mock.addr))),
            ..ProviderSpec::default()
        },
        false,
    )
    .await;
    add(
        &admin,
        "claude",
        ProviderSpec {
            anthropic: Some(SurfaceSpec::new(format!("http://{}/a", mock.addr))),
            ..ProviderSpec::default()
        },
        true,
    )
    .await;

    // Every enabled provider's models, named <provider>/<model>. The
    // unreachable one is left out and named; the disabled one and the one
    // without a model list are simply not there.
    let resp = http.get(format!("{base}/models")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let skipped = resp.headers()["x-homebase-skipped"]
        .to_str()
        .unwrap()
        .to_owned();
    let listing: Value = resp.json().await.unwrap();
    assert_eq!(ids(&listing), ["m/model-a", "m/model-b", "n/org/model-x"]);
    assert!(skipped.split(',').any(|name| name == "dead"), "{skipped}");
    assert!(!skipped.contains("off") && !skipped.contains("speech"));
    // Readable as an OpenAI list and as an Anthropic one.
    assert_eq!(listing["object"], "list");
    assert_eq!(listing["has_more"], false);
    assert_eq!(listing["first_id"], "m/model-a");
    let first = &listing["data"][0];
    assert_eq!(
        (&first["object"], &first["type"], &first["owned_by"]),
        (&json!("model"), &json!("model"), &json!("m"))
    );

    // A provider registered afterwards is in the next answer, with no
    // change on the client's side.
    add(
        &admin,
        "late",
        openai(format!("http://{}/n", mock.addr)),
        false,
    )
    .await;
    let listing: Value = http
        .get(format!("{base}/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ids(&listing).contains(&"late/org/model-x"), "{listing}");
    admin.remove_provider("late").await.unwrap();
    let listing: Value = http
        .get(format!("{base}/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!ids(&listing).iter().any(|id| id.starts_with("late/")));

    // A request goes to the provider its model names. Only the model value
    // changes; everything else in the body arrives byte for byte.
    let sent = r#"{ "messages": [{"role":"user","content":"hi  there \u00e9"}],
        "model" : "m/model-a", "temperature": 0.10, "stream": false, "n": 1e0 }"#;
    let seen: Value = http
        .post(format!("{base}/chat/completions?trace=1"))
        .header("content-type", "application/json")
        .header("x-custom", "kept")
        .body(sent)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/m/chat/completions");
    assert_eq!(seen["query"], "trace=1");
    assert_eq!(
        seen["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );
    assert_eq!(seen["headers"]["x-custom"], "kept");
    let body = seen["body"].as_str().unwrap();
    assert_eq!(
        body,
        r#"{"messages":[{"role":"user","content":"hi  there \u00e9"}],"model":"model-a","temperature":0.10,"stream":false,"n":1e0}"#
    );
    assert_eq!(seen["headers"]["content-length"], body.len().to_string());

    // A model id with a slash of its own keeps it.
    let seen: Value = http
        .post(format!("{base}/chat/completions"))
        .json(&json!({"model": "n/org/model-x", "messages": []}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/n/chat/completions");
    assert!(
        seen["body"]
            .as_str()
            .unwrap()
            .contains(r#""model":"org/model-x""#)
    );
    // No key is stored for that provider, so none is sent.
    assert!(seen["headers"].get("authorization").is_none());

    // The Anthropic format works the same way.
    let seen: Value = http
        .post(format!("{base}/messages"))
        .header("anthropic-version", "2023-06-01")
        .json(&json!({"model": "claude/big-1", "max_tokens": 8, "messages": []}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/a/v1/messages");
    assert_eq!(seen["headers"]["x-api-key"], UPSTREAM_KEY);
    assert_eq!(seen["headers"]["anthropic-version"], "2023-06-01");
    assert!(
        seen["body"]
            .as_str()
            .unwrap()
            .contains(r#""model":"big-1""#)
    );

    // An upload names its model in a form field. The gateway takes the
    // provider's name out of that field and leaves every other byte alone,
    // whichever side of the file the field is on.
    let audio: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();
    let part = |name: &str, value: &str| {
        format!("--b0und\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
            .into_bytes()
    };
    let file = [
        b"--b0und\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\n".as_slice(),
        &audio,
        b"\r\n",
    ]
    .concat();
    for model_first in [true, false] {
        let form = |model: &str| {
            let mut parts = vec![file.clone(), part("model", model)];
            if model_first {
                parts.reverse();
            }
            parts.push(part("language", "en"));
            parts.push(b"--b0und--\r\n".to_vec());
            parts.concat()
        };
        let resp = http
            .post(format!("{base}/audio/transcriptions?bytes=1"))
            .header("content-type", "multipart/form-data; boundary=b0und")
            .header("x-custom", "kept")
            .body(form("m/whisper-large"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let seen: Value = resp.json().await.unwrap();
        assert_eq!(seen["path"], "/m/audio/transcriptions");
        assert_eq!(seen["query"], "bytes=1");
        assert_eq!(
            seen["headers"]["content-type"],
            "multipart/form-data; boundary=b0und"
        );
        assert_eq!(
            seen["headers"]["authorization"],
            format!("Bearer {UPSTREAM_KEY}")
        );
        assert_eq!(seen["headers"]["x-custom"], "kept");
        let expected = form("whisper-large");
        assert_eq!(
            seen["headers"]["content-length"],
            expected.len().to_string()
        );
        assert_eq!(seen["body_hex"].as_str().unwrap(), hex(&expected));
    }

    // One model's details.
    let seen: Value = http
        .get(format!("{base}/models/m/model-a"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/m/models/model-a");

    // Requests it cannot place are refused here, with a reason.
    let post = |body: &'static str, kind: &'static str| {
        http.post(format!("{base}/chat/completions"))
            .header("content-type", kind)
            .body(body)
            .send()
    };
    for (body, kind, expected) in [
        (
            r#"{"model":"zzz/model-a"}"#,
            "application/json",
            (404, "unknown_model"),
        ),
        (
            r#"{"model":"model-a"}"#,
            "application/json",
            (404, "unknown_model"),
        ),
        (
            r#"{"model":"m/"}"#,
            "application/json",
            (404, "unknown_model"),
        ),
        (
            r#"{"messages":[]}"#,
            "application/json",
            (400, "provider_not_named"),
        ),
        (
            r#"{"model":7}"#,
            "application/json",
            (400, "provider_not_named"),
        ),
        (
            r#"{"model":"m/a","model":"n/b"}"#,
            "application/json",
            (400, "provider_not_named"),
        ),
        (
            r#"["m/model-a"]"#,
            "application/json",
            (400, "invalid_request"),
        ),
        (
            r#"{"model":"m/model-a""#,
            "application/json",
            (400, "invalid_request"),
        ),
        (
            r#"{"model":"m/model-a"}"#,
            "text/plain",
            (400, "provider_not_named"),
        ),
        (
            r#"{"model":"m/model-a"}"#,
            "multipart/form-data; boundary=x",
            (400, "invalid_request"),
        ),
        (
            "--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nm/model-a\r\n--x--",
            "multipart/form-data",
            (400, "invalid_request"),
        ),
        (
            "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"model\"\r\n\r\nm/model-a\r\n--x--",
            "multipart/form-data; boundary=x",
            (400, "provider_not_named"),
        ),
        (
            "--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nzzz/model-a\r\n--x--",
            "multipart/form-data; boundary=x",
            (404, "unknown_model"),
        ),
        (
            "--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\noff/org/model-x\r\n--x--",
            "multipart/form-data; boundary=x",
            (503, "provider_disabled"),
        ),
        (
            r#"{"model":"off/org/model-x"}"#,
            "application/json",
            (503, "provider_disabled"),
        ),
        (
            r#"{"model":"dead/x"}"#,
            "application/json",
            (502, "upstream_unreachable"),
        ),
    ] {
        let got = error_kind(post(body, kind).await.unwrap()).await;
        assert_eq!((got.0, got.1.as_str()), expected, "{body} as {kind}");
    }
    assert_eq!(
        error_kind(
            http.get(format!("{base}/models/zzz/x"))
                .send()
                .await
                .unwrap()
        )
        .await,
        (404, "unknown_model".into())
    );
    // A path the provider's API does not have is refused as on its own address.
    assert_eq!(
        error_kind(
            http.post(format!("{base}/admin/keys"))
                .json(&json!({"model": "m/model-a"}))
                .send()
                .await
                .unwrap()
        )
        .await,
        (404, "path_not_allowed".into())
    );

    // Once a client key exists this address needs it like every other.
    let created = admin
        .create_client(&CreateClient {
            name: "laptop".into(),
            role: Role::Inference,
            ..CreateClient::default()
        })
        .await
        .unwrap();
    assert_eq!(
        http.get(format!("{base}/models"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let listing: Value = http
        .get(format!("{base}/models"))
        .bearer_auth(&created.key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ids(&listing), ["m/model-a", "m/model-b", "n/org/model-x"]);
    // The client's key is not what reaches the provider.
    let seen: Value = http
        .post(format!("{base}/chat/completions"))
        .bearer_auth(&created.key)
        .json(&json!({"model": "m/model-a"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        seen["headers"]["authorization"],
        format!("Bearer {UPSTREAM_KEY}")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_through_the_shared_address_is_not_held_back() {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(Config::default()).await;
    let admin = Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap();
    add(
        &admin,
        "o",
        openai(format!("http://{}/o", mock.addr)),
        false,
    )
    .await;

    let started = Instant::now();
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/completions?n=8&gap_ms=150", running.url()))
        .json(&json!({"model": "o/anything", "stream": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let mut arrivals = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        let events = chunk.windows(6).filter(|w| w == b"data: ").count();
        arrivals.extend(std::iter::repeat_n(started.elapsed(), events));
    }
    assert_eq!(arrivals.len(), 8);
    // Events arrive as they are sent: the first long before the last.
    assert!(arrivals[0] < Duration::from_millis(400), "{arrivals:?}");
    assert!(
        arrivals[7] - arrivals[0] > Duration::from_millis(900),
        "{arrivals:?}"
    );
}
