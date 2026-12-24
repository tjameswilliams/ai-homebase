//! Reading a provider's prepaid balance from the provider itself.
//!
//! Each provider that reports a balance does so at its own address and in
//! its own shape, and those endpoints change more often than inference APIs
//! do. So the description of one lives in the provider's data (see
//! `BalanceSpec`), and this module only knows how to ask and how to read the
//! handful of shapes. A provider whose shape is not built in can be read with
//! the `json` kind and a few JSON pointers.
//!
//! The request is a `GET` with the provider's inference key, sent only to an
//! address that key was entered for. Nothing but the figures leaves here: an
//! answer in an unexpected shape is reported as such, never quoted.

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use axum::body::Body;
use homebase_api::{BalanceKind, BalancePart, BalanceSpec, Decimal, Money, PricingSpec};
use http::uri::Scheme;
use http::{HeaderMap, HeaderValue, Request, Uri};
use http_body_util::{BodyExt, Limited};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{Auth, resolve_auth};
use crate::gateway::ProviderEntry;
use crate::proxy;

const TIMEOUT: Duration = Duration::from_secs(15);
const BODY_LIMIT: usize = 1024 * 1024;

/// A balance description that has been checked and is ready to use.
#[derive(Debug, Clone)]
pub struct BalanceProbe {
    pub kind: BalanceKind,
    /// `None` only for [`BalanceKind::None`].
    pub uri: Option<Uri>,
    pub auth: Auth,
    currency: Option<String>,
    amount: Option<String>,
    minus: Option<String>,
    currency_at: Option<String>,
    scale: Option<Decimal>,
}

/// What a provider said its balance is.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Reading {
    pub amounts: Vec<Money>,
    #[serde(default)]
    pub parts: Vec<BalancePart>,
    #[serde(default)]
    pub available: Option<bool>,
}

/// A currency code or unit name: short, in capitals so that two spellings
/// of one currency cannot be taken for two currencies, and safe to show
/// anywhere.
pub fn check_currency(code: &str) -> Result<()> {
    let ok = (1..=12).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    if !ok {
        bail!("{code:?} is not a currency code (1 to 12 capital letters or digits, such as USD)");
    }
    Ok(())
}

pub fn check_pricing(pricing: &PricingSpec) -> Result<()> {
    check_currency(&pricing.currency)?;
    for (model, price) in &pricing.models {
        if model.is_empty() || model.len() > 200 {
            bail!("a price needs a model name of 1 to 200 characters");
        }
        let figures = [
            price.input,
            price.output,
            price.cache_read,
            price.cache_write,
        ];
        if figures.iter().flatten().any(|p| p.is_negative()) {
            bail!("the price of {model:?} is negative");
        }
    }
    Ok(())
}

fn pointer(what: &str, value: &Option<String>) -> Result<()> {
    match value {
        Some(p) if !p.is_empty() && !p.starts_with('/') => {
            bail!("{what} = {p:?} is not a JSON pointer; it must start with '/'")
        }
        _ => Ok(()),
    }
}

pub fn resolve(spec: &BalanceSpec) -> Result<BalanceProbe> {
    let json_only = [
        ("amount", spec.amount.is_some()),
        ("minus", spec.minus.is_some()),
        ("currency_at", spec.currency_at.is_some()),
        ("scale", spec.scale.is_some()),
    ];
    if spec.kind != BalanceKind::Json
        && let Some((name, _)) = json_only.iter().find(|(_, set)| *set)
    {
        bail!("{name} only applies to kind = \"json\"");
    }
    if let Some(currency) = &spec.currency {
        check_currency(currency)?;
    }

    let uri = match (&spec.url, spec.kind) {
        (None, BalanceKind::None) => None,
        (Some(_), BalanceKind::None) => bail!("kind = \"none\" takes no url"),
        (None, kind) => bail!("kind = {:?} needs a url", kind.as_str()),
        (Some(url), _) => {
            let uri: Uri = url
                .trim()
                .parse()
                .map_err(|_| anyhow!("invalid url {url:?}"))?;
            let scheme = uri
                .scheme()
                .ok_or_else(|| anyhow!("url {url:?} has no scheme"))?;
            if *scheme != Scheme::HTTP && *scheme != Scheme::HTTPS {
                bail!("url {url:?} must use http or https");
            }
            let authority = uri
                .authority()
                .ok_or_else(|| anyhow!("url {url:?} has no host"))?;
            if authority.as_str().contains('@') {
                bail!("url {url:?} must not contain credentials");
            }
            Some(uri)
        }
    };

    if spec.kind == BalanceKind::Json {
        if spec.amount.is_none() {
            bail!("kind = \"json\" needs amount, a JSON pointer to the balance");
        }
        if spec.currency.is_none() && spec.currency_at.is_none() {
            bail!("kind = \"json\" needs currency or currency_at");
        }
        pointer("amount", &spec.amount)?;
        pointer("minus", &spec.minus)?;
        pointer("currency_at", &spec.currency_at)?;
    }

    Ok(BalanceProbe {
        kind: spec.kind,
        uri,
        auth: resolve_auth(spec.auth.as_ref(), Auth::bearer())?,
        currency: spec.currency.clone(),
        amount: spec.amount.clone(),
        minus: spec.minus.clone(),
        currency_at: spec.currency_at.clone(),
        scale: spec.scale,
    })
}

/// Ask the provider. Errors are short and safe to show.
pub async fn read(entry: &ProviderEntry, probe: &BalanceProbe) -> Result<Reading, String> {
    let uri = probe
        .uri
        .clone()
        .ok_or_else(|| "this provider has no balance to read".to_owned())?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    proxy::attach_key(&mut headers, entry, &uri, &probe.auth).map_err(|e| e.to_string())?;

    let mut request = Request::new(Body::empty());
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;

    let exchange = async {
        let response = entry.clients.main.request(request).await.map_err(|e| {
            if e.is_connect() {
                "could not connect to the provider's balance address".to_owned()
            } else {
                "the connection to the provider's balance address failed".to_owned()
            }
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(match status.as_u16() {
                401 | 403 => "the provider rejected the key for its balance request".to_owned(),
                code => format!("the provider answered its balance request with HTTP {code}"),
            });
        }
        let body = Limited::new(response.into_body(), BODY_LIMIT)
            .collect()
            .await
            .map_err(|_| "the provider's balance answer was too large or was cut off".to_owned())?
            .to_bytes();
        Ok(body)
    };
    let body = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| {
            format!(
                "the provider did not answer its balance request within {} s",
                TIMEOUT.as_secs()
            )
        })??;
    parse(probe, &body)
        .ok_or_else(|| "the provider's balance answer was not in the expected shape".to_owned())
}

/// A JSON number or numeric string, exactly.
fn decimal(value: &Value) -> Option<Decimal> {
    match value {
        Value::Number(n) => n.to_string().parse().ok(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn currency(value: &Value) -> Option<String> {
    let code = value.as_str()?.trim().to_ascii_uppercase();
    check_currency(&code).ok()?;
    Some(code)
}

fn part(label: &str, amount: Decimal, currency: &str) -> BalancePart {
    BalancePart {
        label: label.to_owned(),
        money: Money {
            amount,
            currency: currency.to_owned(),
        },
    }
}

/// Read an answer in the shape `probe` describes. `None` when it is not in
/// that shape, which includes failures reported with HTTP 200.
pub fn parse(probe: &BalanceProbe, body: &[u8]) -> Option<Reading> {
    let value: Value = serde_json::from_slice(body).ok()?;
    match probe.kind {
        BalanceKind::None => None,
        BalanceKind::Deepseek => {
            let mut reading = Reading {
                available: value.get("is_available").and_then(Value::as_bool),
                ..Reading::default()
            };
            for info in value.get("balance_infos")?.as_array()? {
                let code = currency(info.get("currency")?)?;
                reading.amounts.push(Money {
                    amount: decimal(info.get("total_balance")?)?,
                    currency: code.clone(),
                });
                for (label, field) in [
                    ("granted", "granted_balance"),
                    ("topped up", "topped_up_balance"),
                ] {
                    if let Some(amount) = info.get(field).and_then(decimal) {
                        reading.parts.push(part(label, amount, &code));
                    }
                }
            }
            (!reading.amounts.is_empty()).then_some(reading)
        }
        BalanceKind::Moonshot => {
            let data = value.get("data")?;
            let amount = decimal(data.get("available_balance")?)?;
            // The international platform bills in dollars, the mainland one
            // in yuan; the answer itself does not say.
            let host = probe.uri.as_ref().and_then(Uri::host).unwrap_or_default();
            let default = if host.ends_with(".cn") { "CNY" } else { "USD" };
            let code = probe.currency.clone().unwrap_or_else(|| default.to_owned());
            let mut reading = Reading {
                // At or below zero the provider refuses requests.
                available: Some(amount > Decimal::ZERO),
                amounts: vec![Money {
                    amount,
                    currency: code.clone(),
                }],
                parts: Vec::new(),
            };
            for (label, field) in [("voucher", "voucher_balance"), ("cash", "cash_balance")] {
                if let Some(amount) = data.get(field).and_then(decimal) {
                    reading.parts.push(part(label, amount, &code));
                }
            }
            Some(reading)
        }
        BalanceKind::Openrouter => {
            let data = value.get("data")?;
            let bought = decimal(data.get("total_credits")?)?;
            let used = decimal(data.get("total_usage")?)?;
            let code = probe.currency.clone().unwrap_or_else(|| "USD".to_owned());
            Some(Reading {
                available: None,
                amounts: vec![Money {
                    amount: bought.checked_sub(used)?,
                    currency: code.clone(),
                }],
                parts: vec![part("bought", bought, &code), part("used", used, &code)],
            })
        }
        BalanceKind::Json => {
            let scale = probe.scale.unwrap_or(Decimal::from_int(1));
            let figure = |pointer: &str| decimal(value.pointer(pointer)?)?.checked_mul(scale);
            let mut amount = figure(probe.amount.as_deref()?)?;
            if let Some(minus) = &probe.minus {
                amount = amount.checked_sub(figure(minus)?)?;
            }
            let code = match &probe.currency_at {
                Some(pointer) => currency(value.pointer(pointer)?)?,
                None => probe.currency.clone()?,
            };
            Some(Reading {
                available: None,
                amounts: vec![Money {
                    amount,
                    currency: code,
                }],
                parts: Vec::new(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(kind: BalanceKind, url: &str) -> BalanceProbe {
        resolve(&BalanceSpec::of(kind, url)).unwrap()
    }

    fn shown(reading: &Reading) -> Vec<String> {
        reading
            .amounts
            .iter()
            .map(|m| format!("{} {}", m.amount, m.currency))
            .collect()
    }

    fn parts(reading: &Reading) -> Vec<String> {
        reading
            .parts
            .iter()
            .map(|p| format!("{} {} {}", p.label, p.money.amount, p.money.currency))
            .collect()
    }

    #[test]
    fn reads_deepseek() {
        let p = probe(
            BalanceKind::Deepseek,
            "https://api.deepseek.com/user/balance",
        );
        let body = br#"{"is_available":true,"balance_infos":[
            {"currency":"CNY","total_balance":"110.00","granted_balance":"10.00","topped_up_balance":"100.00"},
            {"currency":"USD","total_balance":"3.07","granted_balance":"0.00","topped_up_balance":"3.07"}]}"#;
        let reading = parse(&p, body).unwrap();
        assert_eq!(shown(&reading), ["110 CNY", "3.07 USD"]);
        assert_eq!(reading.available, Some(true));
        assert_eq!(
            parts(&reading),
            [
                "granted 10 CNY",
                "topped up 100 CNY",
                "granted 0 USD",
                "topped up 3.07 USD"
            ]
        );
        // No entries, or an error object answered with HTTP 200.
        assert_eq!(
            parse(&p, br#"{"is_available":false,"balance_infos":[]}"#),
            None
        );
        assert_eq!(parse(&p, br#"{"code":1001,"success":false}"#), None);
        assert_eq!(parse(&p, b"<html>sign in</html>"), None);
    }

    #[test]
    fn reads_moonshot_in_the_currency_of_its_platform() {
        let body = br#"{"code":0,"data":{"available_balance":49.58894,"voucher_balance":46.58893,"cash_balance":3.00001},"scode":"0x0","status":true}"#;
        let global = probe(
            BalanceKind::Moonshot,
            "https://api.moonshot.ai/v1/users/me/balance",
        );
        let reading = parse(&global, body).unwrap();
        assert_eq!(shown(&reading), ["49.58894 USD"]);
        assert_eq!(
            parts(&reading),
            ["voucher 46.58893 USD", "cash 3.00001 USD"]
        );
        assert_eq!(reading.available, Some(true));

        let mainland = probe(
            BalanceKind::Moonshot,
            "https://api.moonshot.cn/v1/users/me/balance",
        );
        assert_eq!(shown(&parse(&mainland, body).unwrap()), ["49.58894 CNY"]);

        let empty =
            br#"{"data":{"available_balance":-0.5,"voucher_balance":0,"cash_balance":-0.5}}"#;
        let reading = parse(&global, empty).unwrap();
        assert_eq!(shown(&reading), ["-0.5 USD"]);
        assert_eq!(reading.available, Some(false));
    }

    #[test]
    fn reads_openrouter_as_bought_minus_used() {
        let p = probe(
            BalanceKind::Openrouter,
            "https://openrouter.ai/api/v1/credits",
        );
        let reading = parse(
            &p,
            br#"{"data":{"total_credits":25.5,"total_usage":12.340000000000002}}"#,
        )
        .unwrap();
        assert_eq!(shown(&reading), ["13.16 USD"]);
        assert_eq!(parts(&reading), ["bought 25.5 USD", "used 12.34 USD"]);
        assert_eq!(
            parse(&p, br#"{"error":{"message":"Only management keys"}}"#),
            None
        );
    }

    #[test]
    fn reads_any_json_with_pointers() {
        // Ten-thousandths of a dollar, as Novita reports them.
        let spec = BalanceSpec {
            amount: Some("/availableBalance".into()),
            currency: Some("USD".into()),
            scale: Some("0.0001".parse().unwrap()),
            ..BalanceSpec::of(
                BalanceKind::Json,
                "https://api.example.com/balance?detail=1",
            )
        };
        let p = resolve(&spec).unwrap();
        assert_eq!(p.uri.as_ref().unwrap().query(), Some("detail=1"));
        assert_eq!(
            shown(&parse(&p, br#"{"availableBalance":"123456"}"#).unwrap()),
            ["12.3456 USD"]
        );

        // Bought minus used, with the currency named in the answer.
        let spec = BalanceSpec {
            amount: Some("/data/credits/0/total".into()),
            minus: Some("/data/used".into()),
            currency_at: Some("/data/unit".into()),
            ..BalanceSpec::of(BalanceKind::Json, "http://127.0.0.1:9/b")
        };
        let p = resolve(&spec).unwrap();
        let body = br#"{"data":{"credits":[{"total":10}],"used":"2.5","unit":"EUR"}}"#;
        assert_eq!(shown(&parse(&p, body).unwrap()), ["7.5 EUR"]);
        // A missing figure, a figure that is not a number, an unusable unit.
        assert_eq!(
            parse(&p, br#"{"data":{"credits":[],"used":1,"unit":"EUR"}}"#),
            None
        );
        assert_eq!(
            parse(
                &p,
                br#"{"data":{"credits":[{"total":true}],"used":1,"unit":"EUR"}}"#
            ),
            None
        );
        assert_eq!(
            parse(
                &p,
                br#"{"data":{"credits":[{"total":1}],"used":1,"unit":"<b>x</b>"}}"#
            ),
            None
        );
    }

    #[test]
    fn rejects_descriptions_that_cannot_work() {
        let bad = |spec: BalanceSpec| format!("{:#}", resolve(&spec).unwrap_err());
        let json = |f: &dyn Fn(&mut BalanceSpec)| {
            let mut spec = BalanceSpec::of(BalanceKind::Json, "https://x.example/b");
            f(&mut spec);
            spec
        };
        assert!(bad(BalanceSpec::of(BalanceKind::None, "https://x.example")).contains("no url"));
        let mut no_url = BalanceSpec::of(BalanceKind::Deepseek, "x");
        no_url.url = None;
        assert!(bad(no_url).contains("needs a url"));
        for url in [
            "api.example.com/b",
            "ftp://x.example/b",
            "https://u:p@x.example/b",
            "/b",
        ] {
            let message = bad(BalanceSpec::of(BalanceKind::Deepseek, url));
            assert!(message.contains("url"), "{url}: {message}");
        }
        assert!(bad(json(&|_| {})).contains("needs amount"));
        assert!(bad(json(&|s| s.amount = Some("/a".into()))).contains("currency"));
        assert!(
            bad(json(&|s| {
                s.amount = Some("a.b".into());
                s.currency = Some("USD".into());
            }))
            .contains("JSON pointer")
        );
        assert!(
            bad(json(&|s| {
                s.amount = Some("/a".into());
                s.currency = Some("US dollars!".into());
            }))
            .contains("currency code")
        );
        let mut named = BalanceSpec::of(BalanceKind::Moonshot, "https://x.example/b");
        named.scale = Some(Decimal::from_int(2));
        assert!(bad(named).contains("only applies to kind"));

        // A provider with nothing to run out of needs nothing else.
        let mut none = BalanceSpec::of(BalanceKind::None, "x");
        none.url = None;
        assert!(resolve(&none).unwrap().uri.is_none());
    }

    #[test]
    fn prices_must_be_usable() {
        use homebase_api::Price;
        let mut pricing = PricingSpec {
            currency: "USD".into(),
            ..PricingSpec::default()
        };
        pricing.models.insert(
            "m".into(),
            Price {
                input: Some("0.27".parse().unwrap()),
                ..Price::default()
            },
        );
        check_pricing(&pricing).unwrap();
        pricing.models.insert(
            "n".into(),
            Price {
                output: Some("-1".parse().unwrap()),
                ..Price::default()
            },
        );
        assert!(check_pricing(&pricing).is_err());
        pricing.models.remove("n");
        pricing.currency = "".into();
        assert!(check_pricing(&pricing).is_err());
        pricing.currency = "usd".into();
        assert!(check_pricing(&pricing).is_err());
    }
}
