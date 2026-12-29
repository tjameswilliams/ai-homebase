//! `homebase usage`, `homebase balance` and `homebase provider price`.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use homebase_api::{
    BalanceKind, BalanceSource, BalanceSpec, BalanceView, Decimal, Price, PricingSpec,
    ProviderSpec, SetAnchor, UpdateProvider, UsageBy, UsageRow,
};
use homebase_app_state::format;

use crate::{Cli, connect, print_json, table, when};

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Midnight UTC at the start of a `YYYY-MM-DD` date.
fn date(text: &str) -> Option<i64> {
    let mut parts = text.split('-');
    let (y, m, d) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || y.len() != 4 || m.len() != 2 || d.len() != 2 {
        return None;
    }
    let (y, m, d): (i64, i64, i64) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil, the inverse of the arithmetic in `when`.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400)
}

/// A point in time: `24h` or `7d` before now, `today`, a `YYYY-MM-DD` date
/// (UTC), or Unix seconds.
fn moment(text: &str, now: i64) -> Result<i64> {
    let text = text.trim();
    if text == "today" {
        return Ok(now - now.rem_euclid(86_400));
    }
    if text == "now" {
        return Ok(now);
    }
    let ago = |digits: &str, unit: i64| digits.parse::<i64>().ok().map(|n| now - n * unit);
    let parsed = match text.as_bytes().last() {
        Some(b'h') => ago(&text[..text.len() - 1], 3600),
        Some(b'd') => ago(&text[..text.len() - 1], 86_400),
        Some(b'm') => ago(&text[..text.len() - 1], 60),
        _ if text.contains('-') => date(text),
        _ => text.parse().ok(),
    };
    parsed.ok_or_else(|| {
        anyhow!(
            "{text:?} is not a time; use 24h, 7d, today, a date like 2026-12-01, or Unix seconds"
        )
    })
}

/// A point in time still to come: `12h`, `30d` or `90m` from now, a
/// `YYYY-MM-DD` date (UTC, at its start), or Unix seconds.
pub(crate) fn ahead(text: &str, now: i64) -> Result<i64> {
    let text = text.trim();
    let from_now = |digits: &str, unit: i64| {
        digits
            .parse::<i64>()
            .ok()
            .filter(|n| *n > 0)
            .and_then(|n| n.checked_mul(unit))
            .and_then(|span| now.checked_add(span))
    };
    let parsed = match text.as_bytes().last() {
        Some(b'h') => from_now(&text[..text.len() - 1], 3600),
        Some(b'd') => from_now(&text[..text.len() - 1], 86_400),
        Some(b'm') => from_now(&text[..text.len() - 1], 60),
        _ if text.contains('-') => date(text),
        _ => text.parse().ok(),
    };
    parsed.ok_or_else(|| {
        anyhow!(
            "{text:?} is not a time to come; use 12h, 30d, a date like 2027-06-30, or Unix seconds"
        )
    })
}

/// A length of time as typed, in seconds: `30m`, `24h` or `7d`.
pub(crate) fn how_long(text: &str) -> Result<u64> {
    let text = text.trim();
    let of = |unit: u64| {
        text[..text.len() - 1]
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .and_then(|n| n.checked_mul(unit))
    };
    let parsed = match text.as_bytes().last() {
        Some(b'm') => of(60),
        Some(b'h') => of(3600),
        Some(b'd') => of(86_400),
        _ => None,
    };
    parsed.ok_or_else(|| anyhow!("{text:?} is not a length of time; use 30m, 24h or 7d"))
}

#[derive(Args)]
pub struct UsageArgs {
    /// Start of the period: 24h, 7d, today, a date (UTC) or Unix seconds
    #[arg(long, default_value = "24h", value_name = "WHEN")]
    since: String,
    /// End of the period, in the same forms
    #[arg(long, default_value = "now", value_name = "WHEN")]
    until: String,
    /// Only this provider
    #[arg(long, value_name = "NAME")]
    provider: Option<String>,
    /// Only the requests made with this client key
    #[arg(long, value_name = "NAME")]
    client: Option<String>,
    /// Break down by any of: provider, model, client, day
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "provider,model",
        value_name = "FIELDS"
    )]
    by: Vec<UsageBy>,
    /// List the most recent requests instead of totals
    #[arg(long, value_name = "COUNT", num_args = 0..=1, default_missing_value = "20")]
    requests: Option<u32>,
}

/// The columns of a usage table. Those for speech, audio and images are
/// there only when the report as a whole, `total`, has some.
fn usage_header(total: &UsageRow) -> Vec<&'static str> {
    let mut header = vec!["REQUESTS", "FAILED", "INPUT", "CACHED", "OUTPUT"];
    if total.characters > 0 {
        header.push("CHARS");
    }
    if total.audio_ms > 0 {
        header.push("AUDIO");
    }
    if total.images > 0 {
        header.push("IMAGES");
    }
    header.push("COST");
    header
}

fn usage_cells(row: &UsageRow, total: &UsageRow) -> Vec<String> {
    let mut cells = vec![
        row.requests.to_string(),
        row.failed.to_string(),
        format::tokens(row.input_tokens),
        format::tokens(row.cache_read_tokens + row.cache_write_tokens),
        format::tokens(row.output_tokens),
    ];
    if total.characters > 0 {
        cells.push(format::tokens(row.characters));
    }
    if total.audio_ms > 0 {
        cells.push(format::audio(row.audio_ms));
    }
    if total.images > 0 {
        cells.push(row.images.to_string());
    }
    cells.push(if row.cost.is_empty() {
        "-".to_owned()
    } else {
        format::monies(&row.cost)
    });
    cells
}

pub async fn usage(cli: &Cli, args: UsageArgs) -> Result<()> {
    let client = connect(cli)?;
    if let Some(limit) = args.requests {
        let requests = client
            .requests_of(limit, args.provider.as_deref(), args.client.as_deref())
            .await?;
        if cli.json {
            return print_json(&requests);
        }
        if requests.is_empty() {
            println!("The request log is empty.");
            return Ok(());
        }
        let rows: Vec<Vec<String>> = requests
            .iter()
            .map(|r| {
                let s = &r.summary;
                let usage = s.usage.as_ref();
                vec![
                    when(r.ts),
                    s.provider.clone(),
                    s.client.clone(),
                    s.remote.clone().unwrap_or_else(|| "-".to_owned()),
                    format::request(s),
                    if s.completed {
                        s.status.to_string()
                    } else {
                        format!("{} cut short", s.status)
                    },
                    usage.and_then(|u| u.model.clone()).unwrap_or_default(),
                    usage.map(format::usage).unwrap_or_default(),
                ]
            })
            .collect();
        table(
            &[
                "WHEN", "PROVIDER", "CLIENT", "FROM", "REQUEST", "HTTP", "MODEL", "USAGE",
            ],
            &rows,
        );
        return Ok(());
    }

    let now = unix_now();
    let since = moment(&args.since, now).context("--since")?;
    let until = match args.until.as_str() {
        "now" => now + 1,
        other => moment(other, now).context("--until")?,
    };
    let report = client
        .usage_of(
            since,
            until,
            args.provider.as_deref(),
            args.client.as_deref(),
            &args.by,
        )
        .await?;
    if cli.json {
        return print_json(&report);
    }
    println!(
        "Requests from {} to {}",
        when(report.since),
        when(report.until)
    );
    if report.total.requests == 0 {
        println!("None went through the gateway in that period.");
        return Ok(());
    }
    let mut header: Vec<&str> = Vec::new();
    for by in &report.by {
        header.push(match by {
            UsageBy::Day => "DAY",
            UsageBy::Provider => "PROVIDER",
            UsageBy::Model => "MODEL",
            UsageBy::Client => "CLIENT",
        });
    }
    let lead = header.len();
    header.extend(usage_header(&report.total));
    let mut rows = Vec::new();
    for row in &report.rows {
        let mut cells = Vec::new();
        for by in &report.by {
            let cell = match by {
                UsageBy::Day => &row.day,
                UsageBy::Provider => &row.provider,
                UsageBy::Model => &row.model,
                UsageBy::Client => &row.client,
            };
            cells.push(match cell.as_deref() {
                None | Some("") => "-".to_owned(),
                Some(text) => text.to_owned(),
            });
        }
        cells.extend(usage_cells(row, &report.total));
        rows.push(cells);
    }
    if lead > 0 {
        let mut cells = vec!["TOTAL".to_owned()];
        cells.resize(lead, String::new());
        cells.extend(usage_cells(&report.total, &report.total));
        rows.push(cells);
    } else {
        rows.push(usage_cells(&report.total, &report.total));
    }
    table(&header, &rows);

    let total = &report.total;
    println!();
    if total.unread > 0 {
        println!(
            "{} request(s) succeeded without usage the gateway could read, so what they used and cost is not counted.",
            total.unread
        );
    }
    if total.unpriced > 0 {
        println!(
            "{} request(s) have no price configured for what their model used, so they are missing from COST. Set one with: homebase provider price <name> <model> --input <per million> --output <per million> (for speech, audio and images: --characters, --audio-minute, --image)",
            total.unpriced
        );
    }
    if !total.cost.is_empty() {
        println!(
            "COST is worked out here from what was counted and configured prices (or reported per request by the provider). It is an estimate, not a bill."
        );
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum BalanceCmd {
    /// Show every provider's balance and where the figure comes from
    List,
    /// Ask a provider for its balance now (every provider that reports one, when no name is given)
    Refresh { name: Option<String> },
    /// Enter a balance read off the provider's own site; the gateway then subtracts what it meters
    Set {
        name: String,
        /// The balance, e.g. 25 or 25.50
        amount: Decimal,
        /// The currency it is in, e.g. USD
        currency: String,
        /// When the balance was that figure: a date (UTC), 2h, or Unix seconds [default: now]
        #[arg(long, value_name = "WHEN")]
        at: Option<String>,
    },
    /// Remove an entered starting balance
    Clear { name: String },
}

fn balance_rows(balances: &[BalanceView], now: i64) -> Vec<Vec<String>> {
    balances
        .iter()
        .map(|b| {
            vec![
                b.provider.clone(),
                format::balance_short(b),
                format::balance_source(b.source).to_owned(),
                match (b.source, b.as_of) {
                    (BalanceSource::ProviderApi, Some(at)) => format::ago(now, at),
                    _ => "-".to_owned(),
                },
                format::balance_note(b),
            ]
        })
        .collect()
}

fn show_balances(cli: &Cli, balances: &[BalanceView]) -> Result<()> {
    if cli.json {
        return print_json(&balances);
    }
    if balances.is_empty() {
        println!("No providers yet.");
        return Ok(());
    }
    table(
        &["PROVIDER", "BALANCE", "SOURCE", "READ", "NOTE"],
        &balance_rows(balances, unix_now()),
    );
    for balance in balances {
        if !balance.parts.is_empty() {
            let parts: Vec<String> = balance
                .parts
                .iter()
                .map(|p| format!("{} {}", p.label, format::money(&p.money)))
                .collect();
            println!("  {}: {}", balance.provider, parts.join(", "));
        }
    }
    Ok(())
}

pub async fn balance(cli: &Cli, command: Option<BalanceCmd>) -> Result<()> {
    let client = connect(cli)?;
    match command.unwrap_or(BalanceCmd::List) {
        BalanceCmd::List => show_balances(cli, &client.balances().await?),
        BalanceCmd::Refresh { name } => {
            let names = match name {
                Some(name) => vec![name],
                None => client
                    .balances()
                    .await?
                    .into_iter()
                    .filter(|b| b.source == BalanceSource::ProviderApi)
                    .map(|b| b.provider)
                    .collect(),
            };
            if names.is_empty() {
                bail!("no provider here reports its balance; see: homebase balance list");
            }
            let mut balances = Vec::new();
            for name in names {
                balances.push(client.refresh_balance(&name).await?);
            }
            show_balances(cli, &balances)?;
            if balances.iter().any(|b| b.error.is_some()) {
                bail!("at least one balance could not be read");
            }
            Ok(())
        }
        BalanceCmd::Set {
            name,
            amount,
            currency,
            at,
        } => {
            let at = at
                .map(|at| moment(&at, unix_now()))
                .transpose()
                .context("--at")?;
            let anchor = SetAnchor {
                amount,
                currency: currency.to_ascii_uppercase(),
                at,
            };
            show_balances(cli, &[client.set_anchor(&name, &anchor).await?])
        }
        BalanceCmd::Clear { name } => show_balances(cli, &[client.clear_anchor(&name).await?]),
    }
}

#[derive(Args)]
pub struct PriceArgs {
    name: String,
    /// The provider's own name for the model, or '*' for every other model
    model: Option<String>,
    /// Price of a million input tokens
    #[arg(long, value_name = "AMOUNT")]
    input: Option<Decimal>,
    /// Price of a million output tokens
    #[arg(long, value_name = "AMOUNT")]
    output: Option<Decimal>,
    /// Price of a million input tokens read from a cache [default: the input price]
    #[arg(long, value_name = "AMOUNT")]
    cache_read: Option<Decimal>,
    /// Price of a million input tokens written to a cache [default: the input price]
    #[arg(long, value_name = "AMOUNT")]
    cache_write: Option<Decimal>,
    /// Price of a million characters of text to be spoken
    #[arg(long, value_name = "AMOUNT")]
    characters: Option<Decimal>,
    /// Price of a minute of audio transcribed
    #[arg(long, value_name = "AMOUNT")]
    audio_minute: Option<Decimal>,
    /// Price of one image
    #[arg(long, value_name = "AMOUNT")]
    image: Option<Decimal>,
    /// The currency the provider's prices are in [default: USD the first time]
    #[arg(long, value_name = "CODE")]
    currency: Option<String>,
    /// Remove the model's price
    #[arg(long)]
    remove: bool,
}

impl PriceArgs {
    /// The figures given on the command line, as a price.
    fn given(&self) -> Price {
        Price {
            input: self.input,
            output: self.output,
            cache_read: self.cache_read,
            cache_write: self.cache_write,
            characters: self.characters,
            audio_minute: self.audio_minute,
            image: self.image,
        }
    }
}

fn show_prices(name: &str, pricing: Option<&PricingSpec>) {
    let Some(pricing) = pricing.filter(|p| !p.models.is_empty()) else {
        println!("No prices are configured for {name}.");
        return;
    };
    let figure = |p: Option<Decimal>| p.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
    // The columns for speech, audio and images are there when some model
    // has such a price.
    type Column = (&'static str, fn(&Price) -> Option<Decimal>);
    let other: [Column; 3] = [
        ("CHARACTERS", |p| p.characters),
        ("AUDIO MINUTE", |p| p.audio_minute),
        ("IMAGE", |p| p.image),
    ];
    let other: Vec<Column> = other
        .into_iter()
        .filter(|(_, of)| pricing.models.values().any(|price| of(price).is_some()))
        .collect();
    let rows: Vec<Vec<String>> = pricing
        .models
        .iter()
        .map(|(model, price)| {
            let mut row = vec![
                model.clone(),
                figure(price.input),
                figure(price.output),
                figure(price.cache_read),
                figure(price.cache_write),
            ];
            row.extend(other.iter().map(|(_, of)| figure(of(price))));
            row
        })
        .collect();
    println!(
        "Prices for {name}, in {}: tokens and characters per million, audio per minute, images each.",
        pricing.currency
    );
    let mut header = vec!["MODEL", "INPUT", "OUTPUT", "CACHE READ", "CACHE WRITE"];
    header.extend(other.iter().map(|(title, _)| *title));
    table(&header, &rows);
}

/// Show or change the prices used to cost what a provider's requests used.
pub async fn price(cli: &Cli, args: PriceArgs) -> Result<()> {
    let client = connect(cli)?;
    let provider = client.provider(&args.name).await?;
    let given = args.given();
    let changing = args.remove || args.currency.is_some() || given.figures().next().is_some();
    if !changing {
        if cli.json {
            return print_json(&provider.spec.pricing);
        }
        show_prices(&args.name, provider.spec.pricing.as_ref());
        return Ok(());
    }

    let mut spec: ProviderSpec = provider.spec;
    let mut pricing = spec.pricing.take().unwrap_or_else(|| PricingSpec {
        currency: "USD".to_owned(),
        ..PricingSpec::default()
    });
    if let Some(currency) = args.currency {
        pricing.currency = currency.to_ascii_uppercase();
    }
    match (&args.model, args.remove) {
        (Some(model), true) => {
            if pricing.models.remove(model).is_none() {
                bail!("{} has no price for {model:?}", args.name);
            }
        }
        (None, true) => bail!("name the model whose price to remove"),
        (Some(model), false) => {
            let price = pricing.models.entry(model.clone()).or_default();
            *price = Price {
                input: given.input.or(price.input),
                output: given.output.or(price.output),
                cache_read: given.cache_read.or(price.cache_read),
                cache_write: given.cache_write.or(price.cache_write),
                characters: given.characters.or(price.characters),
                audio_minute: given.audio_minute.or(price.audio_minute),
                image: given.image.or(price.image),
            };
        }
        (None, false) => {
            if given.figures().next().is_some() {
                bail!("name the model the price is for, or '*' for every model without its own");
            }
        }
    }
    spec.pricing = (!pricing.models.is_empty()).then_some(pricing);
    let updated = client
        .update_provider(
            &args.name,
            &UpdateProvider {
                spec: Some(spec),
                enabled: None,
            },
        )
        .await?;
    if cli.json {
        return print_json(&updated.spec.pricing);
    }
    show_prices(&args.name, updated.spec.pricing.as_ref());
    Ok(())
}

/// Options of `provider add` and `provider update` that say where a
/// provider's balance is read.
#[derive(Args, Default)]
pub struct BalanceArgs {
    /// How the provider reports its balance: deepseek, moonshot, openrouter, json, or none for a provider with nothing to run out of
    #[arg(long, value_name = "KIND")]
    balance: Option<String>,
    /// Address the balance is read from
    #[arg(long, value_name = "URL")]
    balance_url: Option<String>,
    /// json: JSON pointer to the balance in the answer, e.g. /data/balance
    #[arg(long, value_name = "POINTER")]
    balance_amount: Option<String>,
    /// json: JSON pointer to a figure to subtract, e.g. credit used
    #[arg(long, value_name = "POINTER")]
    balance_minus: Option<String>,
    /// Currency of the balance, e.g. USD
    #[arg(long, value_name = "CODE")]
    balance_currency: Option<String>,
    /// json: multiply the figure by this, e.g. 0.01 when it is in cents
    #[arg(long, value_name = "FACTOR")]
    balance_scale: Option<Decimal>,
    /// Stop reading a balance for this provider
    #[arg(long, conflicts_with = "balance")]
    no_balance: bool,
}

impl BalanceArgs {
    pub fn is_empty(&self) -> bool {
        self.balance.is_none()
            && self.balance_url.is_none()
            && self.balance_amount.is_none()
            && self.balance_minus.is_none()
            && self.balance_currency.is_none()
            && self.balance_scale.is_none()
            && !self.no_balance
    }

    pub fn apply(self, spec: &mut ProviderSpec) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        if self.no_balance {
            spec.balance = None;
            return Ok(());
        }
        let kind = match self.balance.as_deref() {
            Some("deepseek") => Some(BalanceKind::Deepseek),
            Some("moonshot") => Some(BalanceKind::Moonshot),
            Some("openrouter") => Some(BalanceKind::Openrouter),
            Some("json") => Some(BalanceKind::Json),
            Some("none") => Some(BalanceKind::None),
            Some(other) => bail!(
                "unknown balance kind {other:?}; expected deepseek, moonshot, openrouter, json or none"
            ),
            None => None,
        };
        let mut balance = match (spec.balance.take(), kind) {
            (Some(existing), None) => existing,
            (Some(existing), Some(kind)) if existing.kind == kind => existing,
            (_, Some(kind)) => BalanceSpec {
                kind,
                url: None,
                auth: None,
                currency: None,
                amount: None,
                minus: None,
                currency_at: None,
                scale: None,
            },
            (None, None) => bail!("say how the balance is reported with --balance <kind>"),
        };
        balance.url = self.balance_url.or(balance.url);
        balance.amount = self.balance_amount.or(balance.amount);
        balance.minus = self.balance_minus.or(balance.minus);
        balance.currency = self
            .balance_currency
            .map(|c| c.to_ascii_uppercase())
            .or(balance.currency);
        balance.scale = self.balance_scale.or(balance.scale);
        spec.balance = Some(balance);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_points_in_time() {
        let now = 1_798_073_923; // 2026-12-24 00:58:43Z
        assert_eq!(moment("24h", now).unwrap(), now - 86_400);
        assert_eq!(moment("7d", now).unwrap(), now - 7 * 86_400);
        assert_eq!(moment("90m", now).unwrap(), now - 5400);
        assert_eq!(moment("today", now).unwrap(), 1_798_070_400);
        assert_eq!(moment("2026-12-24", now).unwrap(), 1_798_070_400);
        assert_eq!(moment("2000-02-29", now).unwrap(), 951_782_400);
        assert_eq!(moment("1970-01-01", now).unwrap(), 0);
        assert_eq!(moment("1798000000", now).unwrap(), 1_798_000_000);
        assert_eq!(
            when(moment("2024-03-01", now).unwrap()),
            "2024-03-01 00:00:00Z"
        );
        for bad in ["yesterday", "7w", "2026-13-01", "2026-1-1", "h", ""] {
            assert!(moment(bad, now).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn balance_options_build_a_description() {
        let mut spec = ProviderSpec::default();
        BalanceArgs {
            balance: Some("json".into()),
            balance_url: Some("https://x.example/b".into()),
            balance_amount: Some("/a".into()),
            balance_currency: Some("usd".into()),
            ..BalanceArgs::default()
        }
        .apply(&mut spec)
        .unwrap();
        let balance = spec.balance.clone().unwrap();
        assert_eq!(balance.kind, BalanceKind::Json);
        assert_eq!(balance.currency.as_deref(), Some("USD"));

        // A later change keeps what is not mentioned.
        BalanceArgs {
            balance_scale: Some("0.01".parse().unwrap()),
            ..BalanceArgs::default()
        }
        .apply(&mut spec)
        .unwrap();
        let balance = spec.balance.clone().unwrap();
        assert_eq!(balance.amount.as_deref(), Some("/a"));
        assert_eq!(balance.scale.unwrap().to_string(), "0.01");

        // Another kind starts afresh; --no-balance removes it.
        BalanceArgs {
            balance: Some("none".into()),
            ..BalanceArgs::default()
        }
        .apply(&mut spec)
        .unwrap();
        assert_eq!(spec.balance.as_ref().unwrap().url, None);
        BalanceArgs {
            no_balance: true,
            ..BalanceArgs::default()
        }
        .apply(&mut spec)
        .unwrap();
        assert_eq!(spec.balance, None);

        let mut empty = ProviderSpec::default();
        let err = BalanceArgs {
            balance_url: Some("https://x.example/b".into()),
            ..BalanceArgs::default()
        }
        .apply(&mut empty);
        assert!(err.is_err());
    }
}
