//! What an operator sees of the gateway from outside: the address each
//! request came from, in the request log, and the figures a monitoring
//! system collects.

mod common;

use std::time::Duration;

use common::{Running, UPSTREAM_KEY, spawn_mock, spawn_with_socket};
use homebase::Config;
use homebase_api::{
    CreateClient, CreateProvider, LimitMetric, LimitPeriod, LimitSpec, Price, PricingSpec,
    ProviderSpec, Role, SurfaceSpec, UpdateProvider,
};
use homebase_client::{Client, Endpoint};
use serde_json::json;

fn admin_of(running: &Running) -> Client {
    Client::new(Endpoint::Unix(running.socket.clone().unwrap())).unwrap()
}

/// A gateway with the provider `metered`, whose every chat answer reports
/// 200 input tokens, 1000 read from a cache and 340 output tokens of the
/// model `model-a`, and a client key of each of two roles.
async fn gateway(config: Config) -> (Running, Client, String, String) {
    let mock = spawn_mock().await;
    let running = spawn_with_socket(config).await;
    let admin = admin_of(&running);
    admin
        .create_provider(&CreateProvider {
            name: "metered".into(),
            spec: Some(ProviderSpec {
                openai: Some(SurfaceSpec::new(format!("http://{}/metered", mock.addr))),
                ..ProviderSpec::default()
            }),
            ..CreateProvider::default()
        })
        .await
        .unwrap();
    admin.set_key("metered", UPSTREAM_KEY).await.unwrap();
    let mut keys = Vec::new();
    for (name, role) in [("ci", Role::Inference), ("watcher", Role::Read)] {
        let made = admin
            .create_client(&CreateClient {
                name: name.into(),
                role,
                ..CreateClient::default()
            })
            .await
            .unwrap();
        keys.push(made.key);
    }
    let watcher = keys.pop().unwrap();
    let ci = keys.pop().unwrap();
    (running, admin, ci, watcher)
}

/// Send one chat request with the key, saying it was forwarded for
/// `forwarded` when that is given, and wait until it is in the request log.
/// Returns the address it was logged with.
async fn logged_from(
    running: &Running,
    admin: &Client,
    key: &str,
    forwarded: Option<&str>,
) -> Option<String> {
    let before = admin.requests(100, None).await.unwrap().len();
    let mut request = reqwest::Client::new()
        .post(format!("{}/metered/chat/completions", running.url()))
        .bearer_auth(key)
        .json(&json!({"model": "model-a"}));
    if let Some(forwarded) = forwarded {
        request = request.header("x-forwarded-for", forwarded);
    }
    let answer = request.send().await.unwrap();
    assert_eq!(answer.status(), 200);
    answer.bytes().await.unwrap();
    for _ in 0..60 {
        let log = admin.requests(100, None).await.unwrap();
        if log.len() > before {
            return log[0].summary.remote.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the request was not logged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_is_logged_with_the_address_it_came_from() {
    let (running, admin, key, _) = gateway(Config::default()).await;
    let from = |forwarded| logged_from(&running, &admin, &key, forwarded);

    // The other end of the connection, which here is this machine.
    assert_eq!(from(None).await.as_deref(), Some("127.0.0.1"));
    // A proxy on this machine, as Tailscale Serve is, is believed when it
    // says who it forwards for.
    assert_eq!(
        from(Some("100.64.0.7")).await.as_deref(),
        Some("100.64.0.7")
    );
    // What stands before the address the proxy added was written by the
    // sender, and is not believed.
    assert_eq!(
        from(Some("203.0.113.5, 100.64.0.7")).await.as_deref(),
        Some("100.64.0.7")
    );
    assert_eq!(
        from(Some("not an address")).await.as_deref(),
        Some("127.0.0.1")
    );

    // With the proxy before that one named as believed too, the address it
    // gives is the sender's.
    let (running, admin, key, _) = gateway(Config {
        trusted_proxies: vec!["100.64.0.0/10".parse().unwrap()],
        ..Config::default()
    })
    .await;
    assert_eq!(
        logged_from(&running, &admin, &key, Some("203.0.113.5, 100.64.0.7"))
            .await
            .as_deref(),
        Some("203.0.113.5")
    );
}

/// The value of the line of `page` that starts with `series` and a space.
fn value(page: &str, series: &str) -> Option<String> {
    page.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_metrics_page_counts_what_passed_and_what_was_refused() {
    let (running, admin, key, watcher) = gateway(Config::default()).await;
    let url = running.url();
    let http = reqwest::Client::new();

    // Prices, so that there is a cost: one answer is 2 USD.
    let mut pricing = PricingSpec {
        currency: "USD".into(),
        models: Default::default(),
    };
    pricing.models.insert(
        "model-a".into(),
        Price {
            input: Some("1000".parse().unwrap()),
            cache_read: Some("100".parse().unwrap()),
            output: Some("5000".parse().unwrap()),
            ..Price::default()
        },
    );
    let mut priced = admin.provider("metered").await.unwrap().spec;
    priced.pricing = Some(pricing);
    admin
        .update_provider(
            "metered",
            &UpdateProvider {
                spec: Some(priced),
                enabled: None,
            },
        )
        .await
        .unwrap();
    admin
        .set_client_limits(
            "ci",
            &[LimitSpec {
                rule: "*".into(),
                metric: LimitMetric::Requests,
                amount: "2".parse().unwrap(),
                currency: None,
                period: LimitPeriod::Hour,
            }],
        )
        .await
        .unwrap();

    // Before anything has passed the page says so, and is still a page.
    let empty = admin.metrics().await.unwrap();
    assert_eq!(
        value(&empty, "homebase_requests_open").as_deref(),
        Some("0")
    );
    assert_eq!(
        value(
            &empty,
            &format!(
                "homebase_build_info{{version=\"{}\"}}",
                env!("CARGO_PKG_VERSION")
            )
        )
        .as_deref(),
        Some("1")
    );
    assert!(!empty.contains("homebase_requests_total{"), "{empty}");

    let chat = |key: &str| {
        http.post(format!("{url}/metered/chat/completions"))
            .bearer_auth(key)
            .json(&json!({"model": "model-a"}))
            .send()
    };
    for _ in 0..2 {
        let answer = chat(&key).await.unwrap();
        assert_eq!(answer.status(), 200);
        answer.bytes().await.unwrap();
    }
    // Three that the gateway answers itself: the limit is used up, the key
    // is not one, and nothing is registered under the name.
    assert_eq!(chat(&key).await.unwrap().status(), 429);
    assert_eq!(chat("hb_not-a-key").await.unwrap().status(), 401);
    let nowhere = http
        .get(format!("{url}/nowhere/models"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap();
    assert_eq!(nowhere.status(), 404);

    let requests =
        r#"homebase_requests_total{provider="metered",surface="openai",client="ci",status="200"}"#;
    let mut page = String::new();
    for _ in 0..60 {
        page = admin.metrics().await.unwrap();
        if value(&page, requests).as_deref() == Some("2")
            && value(&page, "homebase_requests_open").as_deref() == Some("0")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let expected = [
        (requests, "2"),
        (
            r#"homebase_tokens_total{provider="metered",client="ci",model="model-a",kind="input"}"#,
            "400",
        ),
        (
            r#"homebase_tokens_total{provider="metered",client="ci",model="model-a",kind="output"}"#,
            "680",
        ),
        (
            r#"homebase_tokens_total{provider="metered",client="ci",model="model-a",kind="cache_read"}"#,
            "2000",
        ),
        (
            r#"homebase_cost_total{provider="metered",client="ci",model="model-a",currency="USD"}"#,
            "4",
        ),
        (
            r#"homebase_request_duration_seconds_count{provider="metered",surface="openai"}"#,
            "2",
        ),
        (
            r#"homebase_request_duration_seconds_bucket{provider="metered",surface="openai",le="+Inf"}"#,
            "2",
        ),
        (
            r#"homebase_own_answers_total{kind="rate_limited",status="429"}"#,
            "1",
        ),
        (
            r#"homebase_own_answers_total{kind="invalid_client_key",status="401"}"#,
            "1",
        ),
        (
            r#"homebase_own_answers_total{kind="unknown_provider",status="404"}"#,
            "1",
        ),
        (
            r#"homebase_limit_amount{client="ci",rule="*",metric="requests",period="hour",currency=""}"#,
            "2",
        ),
        (
            r#"homebase_limit_used{client="ci",rule="*",metric="requests",period="hour",currency=""}"#,
            "2",
        ),
        (
            r#"homebase_limit_uncounted{client="ci",rule="*",metric="requests",period="hour",currency=""}"#,
            "0",
        ),
        ("homebase_request_log_left_out_total", "0"),
        ("homebase_requests_open", "0"),
    ];
    for (series, figure) in expected {
        assert_eq!(
            value(&page, series).as_deref(),
            Some(figure),
            "{series}\n{page}"
        );
    }
    // Nothing was cut short, so nothing is said of it.
    assert!(
        !page.contains("homebase_requests_cut_short_total{"),
        "{page}"
    );

    // Every line is a comment or a series with a number, and every series
    // was introduced by its name and kind.
    let mut introduced = Vec::new();
    for line in page.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            introduced.push(rest.split(' ').next().unwrap().to_owned());
            continue;
        }
        if line.starts_with("# HELP ") {
            continue;
        }
        let (series, figure) = line.rsplit_once(' ').unwrap();
        assert!(figure.parse::<f64>().is_ok(), "{line}");
        let name = series.split('{').next().unwrap();
        let family = ["_bucket", "_sum", "_count"]
            .iter()
            .find_map(|suffix| name.strip_suffix(suffix))
            .filter(|family| introduced.iter().any(|known| known == family))
            .unwrap_or(name);
        assert!(introduced.iter().any(|known| known == family), "{line}");
    }

    // Over the network the page is for a key that may read, as the rest of
    // the admin API is, and it is text of the kind a collector asks for.
    let scrape = |key: Option<&str>| {
        let request = http.get(format!("{url}/api/v1/metrics"));
        match key {
            Some(key) => request.bearer_auth(key),
            None => request,
        }
        .send()
    };
    assert_eq!(scrape(None).await.unwrap().status(), 401);
    assert_eq!(scrape(Some(&key)).await.unwrap().status(), 403);
    let scraped = scrape(Some(&watcher)).await.unwrap();
    assert_eq!(scraped.status(), 200);
    assert_eq!(
        scraped.headers()["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let scraped = scraped.text().await.unwrap();
    // The two refusals just now were counted as well.
    assert_eq!(
        value(
            &scraped,
            r#"homebase_own_answers_total{kind="missing_client_key",status="401"}"#
        )
        .as_deref(),
        Some("1")
    );
    assert_eq!(
        value(
            &scraped,
            r#"homebase_own_answers_total{kind="insufficient_role",status="403"}"#
        )
        .as_deref(),
        Some("1")
    );
    // The address under the provider's own name is still the provider's.
    assert_eq!(value(&scraped, requests).as_deref(), Some("2"));
}
