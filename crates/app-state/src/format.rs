//! Text for values that every interface shows the same way.

use homebase_api::{
    ALL_MCP_SERVERS, ALL_PROVIDERS, AuthSpec, BalanceSource, BalanceView, Change, ClientView,
    Decimal, LimitSpec, McpServerView, Money, NamedAuth, ProviderSpec, ProviderView,
    RequestSummary, Source, Usage, UsageRow,
};

/// How long ago `then` was, as seen at `now` (both Unix seconds).
pub fn ago(now: i64, then: i64) -> String {
    if then <= 0 {
        return "-".to_owned();
    }
    match now - then {
        s if s < 5 => "just now".to_owned(),
        s if s < 60 => format!("{s}s ago"),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86_400),
    }
}

/// A byte count with a decimal unit.
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["kB", "MB", "GB", "TB"];
    if n < 1000 {
        return format!("{n} B");
    }
    let mut value = n as f64 / 1000.0;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// A duration given in milliseconds.
pub fn millis(ms: u64) -> String {
    match ms {
        ms if ms < 1000 => format!("{ms} ms"),
        ms if ms < 60_000 => format!("{:.1} s", ms as f64 / 1000.0),
        ms => format!("{}m {:02}s", ms / 60_000, ms % 60_000 / 1000),
    }
}

/// A duration given in seconds, for uptimes.
pub fn span(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m {:02}s", s / 60, s % 60),
        s if s < 86_400 => format!("{}h {:02}m", s / 3600, s % 3600 / 60),
        s => format!("{}d {:02}h", s / 86_400, s % 86_400 / 3600),
    }
}

/// The time of day (UTC) of a Unix timestamp in milliseconds.
pub fn clock(ts_ms: u64) -> String {
    let secs = ts_ms / 1000 % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// A Unix timestamp as `YYYY-MM-DD HH:MM` (UTC).
pub fn date_time(ts: i64) -> String {
    if ts <= 0 {
        return "-".to_owned();
    }
    let (days, secs) = (ts.div_euclid(86_400), ts.rem_euclid(86_400));
    // Days-from-civil arithmetic, so no date library is needed.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60
    )
}

/// The API formats a provider serves, for example `openai,anthropic`.
pub fn surfaces(spec: &ProviderSpec) -> String {
    spec.surfaces()
        .map(|(kind, _)| kind)
        .collect::<Vec<_>>()
        .join(",")
}

/// One word or two about a provider's key.
pub fn key_summary(provider: &ProviderView) -> String {
    match (&provider.key, provider.has_key) {
        (Some(key), _) if !key.unbound_surfaces.is_empty() => "re-enter".to_owned(),
        (Some(key), _) if key.hint.is_empty() => "set".to_owned(),
        (Some(key), _) => format!("...{}", key.hint),
        (None, true) => "config".to_owned(),
        (None, false) if provider.signing.is_some() => "signs".to_owned(),
        (None, false) => "none".to_owned(),
    }
}

/// One word or two about an MCP server's key.
pub fn mcp_key_summary(server: &McpServerView) -> String {
    match (&server.key, server.has_key) {
        (Some(key), _) if !key.unbound_surfaces.is_empty() => "re-enter".to_owned(),
        (Some(key), _) if key.hint.is_empty() => "set".to_owned(),
        (Some(key), _) => format!("...{}", key.hint),
        (None, true) => "config".to_owned(),
        (None, false) => "none".to_owned(),
    }
}

/// The header an MCP server's key is sent in.
pub fn key_header(auth: Option<&AuthSpec>) -> String {
    match auth {
        None | Some(AuthSpec::Named(NamedAuth::Bearer)) => "Authorization: Bearer".to_owned(),
        Some(AuthSpec::Named(NamedAuth::XApiKey)) => "x-api-key".to_owned(),
        Some(AuthSpec::Named(NamedAuth::Both)) => "Authorization: Bearer and x-api-key".to_owned(),
        Some(AuthSpec::Named(NamedAuth::None)) => "none: no key is sent".to_owned(),
        Some(AuthSpec::Custom {
            header,
            scheme: Some(scheme),
        }) => format!("{header}: {scheme}"),
        Some(AuthSpec::Custom { header, .. }) => header.clone(),
    }
}

/// How long until `then`, as seen at `now` (both Unix seconds), in its
/// largest whole unit: `in 41m`.
pub fn until(now: i64, then: i64) -> String {
    match then - now {
        s if s <= 0 => "now".to_owned(),
        s if s < 120 => format!("in {s}s"),
        s if s < 2 * 3600 => format!("in {}m", s / 60),
        s if s < 2 * 86_400 => format!("in {}h", s / 3600),
        s => format!("in {}d", s / 86_400),
    }
}

/// The providers and models a client key may use, as a person writes
/// them: `all`, or its rules.
pub fn scope(allow: &[String]) -> String {
    if allow.iter().any(|rule| rule == ALL_PROVIDERS) {
        "all".to_owned()
    } else {
        allow.join(", ")
    }
}

/// Whether a client key works now, in a word.
pub fn key_state(client: &ClientView, now: i64) -> &'static str {
    if client.disabled {
        "off"
    } else if client.expired(now) {
        "expired"
    } else {
        "on"
    }
}

/// A count with its thousands set apart, so that a long one can be read:
/// `2,000,000`. What follows a decimal point is left as it is.
pub fn grouped(number: &str) -> String {
    let (whole, rest) = match number.find('.') {
        Some(at) => number.split_at(at),
        None => (number, ""),
    };
    let digits = whole.trim_start_matches('-');
    let mut out = String::from(&whole[..whole.len() - digits.len()]);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out + rest
}

/// An amount under a limit, as a bare figure in what the limit counts:
/// requests, tokens, or money in the limit's currency.
pub fn limit_figure(limit: &LimitSpec, value: Decimal) -> String {
    match limit.currency {
        Some(_) => amount(value),
        None => grouped(&value.to_string()),
    }
}

/// A limit in words: `2,000,000 tokens per day at openai`.
pub fn limit(limit: &LimitSpec) -> String {
    let unit = match &limit.currency {
        Some(currency) => currency.clone(),
        None => limit.metric.to_string(),
    };
    let place = match limit.rule.as_str() {
        ALL_PROVIDERS => String::new(),
        rule => format!(" at {rule}"),
    };
    format!(
        "{} {unit} per {}{place}",
        limit_figure(limit, limit.amount),
        limit.period
    )
}

/// The MCP servers a client key may reach, as a person writes them.
pub fn grants(mcp: &[String]) -> String {
    if mcp.iter().any(|name| name == ALL_MCP_SERVERS) {
        return "all".to_owned();
    }
    mcp.join(", ")
}

pub fn source(source: Source) -> &'static str {
    match source {
        Source::Config => "config",
        Source::Stored => "registry",
    }
}

pub fn change(change: Change) -> &'static str {
    match change {
        Change::Created => "created",
        Change::Updated => "updated",
        Change::Removed => "removed",
        Change::Enabled => "enabled",
        Change::Disabled => "disabled",
        Change::KeySet => "key set",
        Change::KeyCleared => "key cleared",
    }
}

/// A token count, shortened: `950`, `12.3k`, `4.56M`.
pub fn tokens(n: u64) -> String {
    match n {
        n if n < 1000 => n.to_string(),
        n if n < 999_950 => format!("{:.1}k", n as f64 / 1e3),
        n if n < 999_995_000 => format!("{:.2}M", n as f64 / 1e6),
        n => format!("{:.2}B", n as f64 / 1e9),
    }
}

/// An amount of money. Two decimals, or four when it is under one unit, so
/// that the cost of a single request does not round to nothing.
pub fn amount(value: Decimal) -> String {
    let one = Decimal::from_int(1);
    let small = value < one && value > Decimal::ZERO.checked_sub(one).unwrap_or(Decimal::ZERO);
    value.rounded(if small && !value.is_zero() { 4 } else { 2 })
}

pub fn money(money: &Money) -> String {
    format!("{} {}", amount(money.amount), money.currency)
}

/// Several amounts, one per currency: `12.34 USD + 110.00 CNY`.
pub fn monies(all: &[Money]) -> String {
    all.iter().map(money).collect::<Vec<_>>().join(" + ")
}

/// The words that say where a balance figure comes from.
pub fn balance_source(source: BalanceSource) -> &'static str {
    match source {
        BalanceSource::ProviderApi => "from provider",
        BalanceSource::Estimated => "estimate",
        BalanceSource::NotApplicable => "no balance",
        BalanceSource::Unknown => "not known",
    }
}

/// A balance in a few words, always saying what kind of figure it is:
/// `12.34 USD`, `~41.20 USD est.`, `12.34 USD (old)`, `none`, `?`.
pub fn balance_short(balance: &BalanceView) -> String {
    match balance.source {
        BalanceSource::NotApplicable => "none".to_owned(),
        BalanceSource::Unknown => "?".to_owned(),
        BalanceSource::Estimated => format!("~{} est.", monies(&balance.amounts)),
        BalanceSource::ProviderApi if balance.amounts.is_empty() => {
            if balance.error.is_some() {
                "unreadable".to_owned()
            } else {
                "not read yet".to_owned()
            }
        }
        BalanceSource::ProviderApi if balance.stale => {
            format!("{} (old)", monies(&balance.amounts))
        }
        BalanceSource::ProviderApi => monies(&balance.amounts),
    }
}

/// What still needs saying about a balance after its figure: why it is old,
/// what an estimate leaves out, or what to do when nothing is known.
pub fn balance_note(balance: &BalanceView) -> String {
    let mut notes = Vec::new();
    if let Some(error) = &balance.error {
        notes.push(error.clone());
    }
    if balance.available == Some(false) {
        notes.push("the provider says the account cannot be used".to_owned());
    }
    if let Some(estimate) = &balance.estimate {
        notes.push(format!(
            "{} {} on {}, less {} metered over {} request(s)",
            amount(estimate.anchor.amount),
            estimate.anchor.currency,
            &date_time(estimate.anchor.at)[..10],
            amount(estimate.spent),
            estimate.requests,
        ));
        if estimate.uncosted > 0 {
            notes.push(format!(
                "{} request(s) could not be costed",
                estimate.uncosted
            ));
        }
        if let Some(problem) = &estimate.problem {
            notes.push(problem.clone());
        }
    }
    match balance.source {
        BalanceSource::Unknown => notes.push(
            "the provider reports no balance here; enter a starting balance to get an estimate"
                .to_owned(),
        ),
        BalanceSource::NotApplicable => notes.push("nothing to run out of".to_owned()),
        _ => {}
    }
    notes.join("; ")
}

/// A length of audio, shortened: `42.5s`, `3m 05s`, `1h 02m`.
pub fn audio(ms: u64) -> String {
    match ms / 1000 {
        s if s < 60 => format!("{s}.{}s", ms % 1000 / 100),
        s if s < 3600 => format!("{}m {:02}s", s / 60, s % 60),
        s => format!("{}h {:02}m", s / 3600, s % 3600 / 60),
    }
}

/// What was used that is not tokens, each count that is there in a few
/// words: `1.2k chars`, `3m 05s audio`, `2 images`.
pub fn other_counts(
    characters: Option<u64>,
    audio_ms: Option<u64>,
    images: Option<u64>,
) -> Vec<String> {
    let mut parts = Vec::new();
    if let Some(n) = characters {
        parts.push(format!("{} chars", tokens(n)));
    }
    if let Some(ms) = audio_ms {
        parts.push(format!("{} audio", audio(ms)));
    }
    if let Some(n) = images {
        parts.push(format!("{n} image{}", if n == 1 { "" } else { "s" }));
    }
    parts
}

/// The counts of a usage row that are not tokens and are not zero.
pub fn row_other_counts(row: &UsageRow) -> Vec<String> {
    let some = |n: u64| (n > 0).then_some(n);
    other_counts(some(row.characters), some(row.audio_ms), some(row.images))
}

/// What a request was, in the words of whoever made it: `POST
/// /v1/chat/completions` to a provider, `POST tools/call search` to a
/// proxied MCP server. A server has one address, so its path says nothing;
/// what the call was for is shown where it is known.
pub fn request(request: &RequestSummary) -> String {
    if request.surface != "mcp" {
        return format!("{} {}", request.method, request.path);
    }
    match (&request.rpc_method, &request.rpc_name) {
        (Some(method), Some(name)) => format!("{} {method} {name}", request.method),
        (Some(method), None) => format!("{} {method}", request.method),
        // A stream opened to listen, a session closed, or a message the
        // gateway could not read.
        (None, _) => request.method.clone(),
    }
}

/// One request's usage in a few words: `1.2k in, 340 out, 1.0k cached`.
pub fn usage(usage: &Usage) -> String {
    let mut parts = Vec::new();
    if usage.has_tokens() {
        parts.push(format!("{} in", tokens(usage.input_tokens.unwrap_or(0))));
        parts.push(format!("{} out", tokens(usage.output_tokens.unwrap_or(0))));
        let cached = usage.cache_read_tokens.unwrap_or(0);
        if cached > 0 {
            parts.push(format!("{} cached", tokens(cached)));
        }
        let written = usage.cache_write_tokens.unwrap_or(0);
        if written > 0 {
            parts.push(format!("{} to cache", tokens(written)));
        }
    }
    parts.extend(other_counts(usage.characters, usage.audio_ms, usage.images));
    if let (true, Some(cost)) = (parts.is_empty(), &usage.cost) {
        return format!("cost {}", amount(*cost));
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_named_by_its_path_or_by_what_it_called() {
        let mut r = RequestSummary {
            provider: "p".into(),
            surface: "openai".into(),
            client: "c".into(),
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            status: 200,
            bytes: 0,
            ms: 0,
            completed: true,
            usage: None,
            rpc_method: None,
            rpc_name: None,
            remote: None,
        };
        assert_eq!(request(&r), "POST /v1/chat/completions");
        r.surface = "mcp".into();
        r.path = "/".into();
        assert_eq!(request(&r), "POST");
        r.rpc_method = Some("tools/list".into());
        assert_eq!(request(&r), "POST tools/list");
        r.rpc_method = Some("tools/call".into());
        r.rpc_name = Some("search".into());
        assert_eq!(request(&r), "POST tools/call search");
        r.method = "GET".into();
        r.rpc_method = None;
        r.rpc_name = None;
        assert_eq!(request(&r), "GET");
    }

    #[test]
    fn formats_times_and_sizes() {
        assert_eq!(ago(1000, 998), "just now");
        assert_eq!(ago(1000, 958), "42s ago");
        assert_eq!(ago(100_000, 100_000 - 3 * 3600 - 5), "3h ago");
        assert_eq!(ago(1_000_000, 1_000_000 - 2 * 86_400), "2d ago");
        assert_eq!(ago(1000, 0), "-");
        assert_eq!(bytes(881), "881 B");
        assert_eq!(bytes(6586), "6.6 kB");
        assert_eq!(bytes(209_715_200), "209.7 MB");
        assert_eq!(millis(404), "404 ms");
        assert_eq!(millis(1250), "1.2 s");
        assert_eq!(millis(300_100), "5m 00s");
        assert_eq!(span(59), "59s");
        assert_eq!(span(3725), "1h 02m");
        assert_eq!(span(200_000), "2d 07h");
        assert_eq!(clock(1_798_073_923_000), "00:58:43");
        assert_eq!(date_time(951_782_400), "2000-02-29 00:00");
        assert_eq!(date_time(0), "-");
    }

    #[test]
    fn formats_tokens_and_money() {
        assert_eq!(tokens(950), "950");
        assert_eq!(tokens(12_340), "12.3k");
        assert_eq!(tokens(999_949), "999.9k");
        assert_eq!(tokens(999_950), "1.00M");
        assert_eq!(tokens(4_560_000), "4.56M");
        assert_eq!(tokens(2_500_000_000), "2.50B");
        let d = |s: &str| s.parse::<Decimal>().unwrap();
        assert_eq!(amount(d("12.345")), "12.35");
        assert_eq!(amount(d("0.00042")), "0.0004");
        assert_eq!(amount(d("-0.5")), "-0.5000");
        assert_eq!(amount(d("0")), "0.00");
        assert_eq!(amount(d("1")), "1.00");
        let usd = |s: &str| Money {
            amount: d(s),
            currency: "USD".into(),
        };
        assert_eq!(
            monies(&[
                usd("3.07"),
                Money {
                    amount: d("110"),
                    currency: "CNY".into()
                }
            ]),
            "3.07 USD + 110.00 CNY"
        );

        let mut balance = BalanceView {
            provider: "p".into(),
            source: BalanceSource::ProviderApi,
            amounts: vec![usd("12.34")],
            parts: Vec::new(),
            as_of: Some(1),
            stale: false,
            error: None,
            available: None,
            estimate: None,
        };
        assert_eq!(balance_short(&balance), "12.34 USD");
        balance.stale = true;
        assert_eq!(balance_short(&balance), "12.34 USD (old)");
        balance.amounts.clear();
        assert_eq!(balance_short(&balance), "not read yet");
        balance.error = Some("the provider rejected the key".into());
        assert_eq!(balance_short(&balance), "unreadable");
        assert_eq!(balance_note(&balance), "the provider rejected the key");
        // An estimate never looks like a provider's figure.
        balance.error = None;
        balance.source = BalanceSource::Estimated;
        balance.amounts = vec![usd("41.2")];
        assert_eq!(balance_short(&balance), "~41.20 USD est.");
        balance.source = BalanceSource::Unknown;
        assert_eq!(balance_short(&balance), "?");
        assert!(balance_note(&balance).contains("starting balance"));

        let seen = Usage {
            input_tokens: Some(200),
            output_tokens: Some(340),
            cache_read_tokens: Some(1000),
            ..Usage::default()
        };
        assert_eq!(usage(&seen), "200 in, 340 out, 1.0k cached");
        assert_eq!(usage(&Usage::default()), "");
        let spoken = Usage {
            characters: Some(4096),
            ..Usage::default()
        };
        assert_eq!(usage(&spoken), "4.1k chars");
        let heard = Usage {
            input_tokens: Some(10),
            output_tokens: Some(20),
            audio_ms: Some(185_400),
            images: Some(1),
            ..Usage::default()
        };
        assert_eq!(usage(&heard), "10 in, 20 out, 3m 05s audio, 1 image");
        assert_eq!(audio(0), "0.0s");
        assert_eq!(audio(59_999), "59.9s");
        assert_eq!(audio(60_000), "1m 00s");
        assert_eq!(audio(3_725_000), "1h 02m");
        let row = UsageRow {
            images: 2,
            ..UsageRow::default()
        };
        assert_eq!(row_other_counts(&row), ["2 images"]);
    }
}
