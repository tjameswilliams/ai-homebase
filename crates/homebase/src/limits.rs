//! Limits on what a client key may use: so many requests, tokens or so much
//! money in a minute, an hour, a day or a calendar month.
//!
//! A limit covers what its rule names, written as a rule for what a key may
//! reach is written: everything, a provider, or some of a provider's
//! models. A request has to pass every limit that covers it.
//!
//! Requests are counted when they are let through, under one lock, so a
//! limit on requests is exact. Tokens and money are known only when an
//! answer ends, so those are counted then: a key that reaches such a limit
//! is refused from the next request on, and the requests it had under way
//! finish. How far that can overshoot is the number of requests under way
//! times the largest of them, and a limit on requests bounds it.
//!
//! The counts are kept here, in memory, and written to the database with
//! the request log. They do not depend on the log: a request the log had
//! no room for is still counted.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use axum::body::Body;
use homebase_api::{Decimal, LimitMetric, LimitPeriod, LimitSpec, LimitView, PricingSpec};
use http::header::RETRY_AFTER;
use http::{HeaderValue, Response, StatusCode};

use crate::balance::check_currency;
use crate::ledger::REPORTED_COST_CURRENCY;
use crate::proxy::gateway_error;
use crate::scope::{self, Access, Rule, Scope};

/// The most limits one key may have.
pub const LIMITS_LIMIT: usize = 50;

const DAY: i64 = 86_400;

/// One limit of one client key, checked and ready to compare with.
#[derive(Debug, Clone, PartialEq)]
pub struct Limit {
    /// What tells this limit from every other: the key and all of the
    /// limit but its amount. What was counted under a limit stays with it
    /// when its amount is changed.
    id: Arc<str>,
    client: String,
    rule: Rule,
    metric: LimitMetric,
    amount: Decimal,
    /// Empty unless the limit is on money.
    currency: String,
    period: LimitPeriod,
}

impl Limit {
    /// Check a limit as an administrator wrote it, for the key `client`.
    pub fn new(client: &str, spec: &LimitSpec) -> Result<Self> {
        let rule = Rule::parse(&spec.rule)?;
        if spec.amount <= Decimal::ZERO {
            bail!("a limit has to be more than zero; to stop a key, switch it off");
        }
        let currency = match (spec.metric, spec.currency.as_deref()) {
            (LimitMetric::Cost, Some(code)) => {
                let code = code.trim().to_ascii_uppercase();
                check_currency(&code)?;
                code
            }
            (LimitMetric::Cost, None) => {
                bail!("a limit on cost needs a currency, such as USD")
            }
            (metric, Some(_)) => bail!("a limit on {metric} takes no currency"),
            (_, None) => String::new(),
        };
        if spec.metric != LimitMetric::Cost && spec.amount.to_string().contains('.') {
            bail!("a limit on {} is a whole number", spec.metric);
        }
        let id = format!(
            "{client}\u{1f}{rule}\u{1f}{}\u{1f}{}\u{1f}{currency}",
            spec.metric, spec.period
        );
        Ok(Self {
            id: id.into(),
            client: client.to_owned(),
            rule,
            metric: spec.metric,
            amount: spec.amount,
            currency,
            period: spec.period,
        })
    }

    /// The limit as the API shows it, its rule in its shortest form.
    pub fn spec(&self) -> LimitSpec {
        LimitSpec {
            rule: self.rule.to_string(),
            metric: self.metric,
            amount: self.amount,
            currency: (!self.currency.is_empty()).then(|| self.currency.clone()),
            period: self.period,
        }
    }

    pub fn id(&self) -> &Arc<str> {
        &self.id
    }

    /// The provider the rule names, if it names one.
    pub fn provider(&self) -> Option<&str> {
        self.rule.provider.as_deref()
    }

    /// True when the limit covers a request to `provider` that names
    /// `models`. A limit on some models covers a request that names one of
    /// them, and no request that names none.
    fn covers(&self, provider: &str, models: &[String]) -> bool {
        if models.is_empty() {
            return self.rule.covers(provider, None);
        }
        models
            .iter()
            .any(|model| self.rule.covers(provider, Some(model)))
    }

    /// The limit in words: `2000000 tokens per day at openai`.
    fn in_words(&self) -> String {
        let what = match self.metric {
            LimitMetric::Requests => format!("{} requests", self.amount),
            LimitMetric::Tokens => format!("{} tokens", self.amount),
            LimitMetric::Cost => format!("{} {}", self.amount, self.currency),
        };
        let place = match self.rule.provider {
            None => String::new(),
            Some(_) => format!(" at {}", self.rule),
        };
        format!("{what} per {}{place}", self.period)
    }
}

/// Days since 1970-01-01 of a date in the civil calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The year and month of a day counted from 1970-01-01.
fn civil_month(days: i64) -> (i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month)
}

/// The start of the period that holds `now`, in Unix seconds, UTC.
pub fn period_start(period: LimitPeriod, now: i64) -> i64 {
    match period {
        LimitPeriod::Minute => now - now.rem_euclid(60),
        LimitPeriod::Hour => now - now.rem_euclid(3600),
        LimitPeriod::Day => now - now.rem_euclid(DAY),
        LimitPeriod::Month => {
            let (year, month) = civil_month(now.div_euclid(DAY));
            days_from_civil(year, month, 1) * DAY
        }
    }
}

/// When the period that starts at `start` ends and the next begins.
pub fn period_end(period: LimitPeriod, start: i64) -> i64 {
    match period {
        LimitPeriod::Minute => start + 60,
        LimitPeriod::Hour => start + 3600,
        LimitPeriod::Day => start + DAY,
        LimitPeriod::Month => {
            let (year, month) = civil_month(start.div_euclid(DAY));
            let (year, month) = if month == 12 {
                (year + 1, 1)
            } else {
                (year, month + 1)
            };
            days_from_civil(year, month, 1) * DAY
        }
    }
}

/// What a key's limits at one provider ask of a request there, before it
/// can be let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Asks {
    /// A limit is on some models only, so the request has to say which
    /// model it is for.
    pub model: bool,
    /// A limit is on tokens or money, so the answer has to say what was
    /// used.
    pub usage: bool,
}

/// What `limits` ask of a request to `provider`.
pub fn asks(limits: &[Arc<Limit>], provider: &str) -> Asks {
    let mut asks = Asks::default();
    for limit in limits {
        if limit.provider().is_none_or(|name| name == provider) {
            asks.model |= limit.rule.model.is_some();
            asks.usage |= limit.metric != LimitMetric::Requests;
        }
    }
    asks
}

/// The limits an answer is counted under once it ends: those on tokens and
/// money that covered the request when it was let through.
#[derive(Debug)]
pub struct Charge {
    limits: Vec<Arc<Limit>>,
}

impl Charge {
    /// The limits on tokens and money, of `limits`, that cover what
    /// `model` used at `provider`: what one model's part of a WebSocket
    /// session is counted under when the session ends.
    pub fn of(limits: &[Arc<Limit>], provider: &str, model: Option<&str>) -> Option<Charge> {
        let limits: Vec<Arc<Limit>> = limits
            .iter()
            .filter(|limit| limit.metric != LimitMetric::Requests)
            .filter(|limit| limit.rule.covers(provider, model))
            .cloned()
            .collect();
        (!limits.is_empty()).then_some(Charge { limits })
    }
}

/// The limit of `covering` that is used up at `now` and starts again
/// last, which says when to come back.
fn used_up(
    counted: &mut HashMap<Arc<str>, Counter>,
    covering: &[&Arc<Limit>],
    now: i64,
) -> Option<Over> {
    let mut over: Option<Over> = None;
    for limit in covering {
        let counter = counted
            .entry(limit.id.clone())
            .or_insert_with(|| Counter::new(limit, now));
        counter.roll(now);
        if counter.used >= limit.amount {
            let resets_at = period_end(limit.period, counter.starts_at);
            if over.as_ref().is_none_or(|o| resets_at > o.resets_at) {
                over = Some(Over {
                    limit: (*limit).clone(),
                    resets_at,
                    now,
                });
            }
        }
    }
    over
}

/// What an ended request used, as far as it is known.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Measured {
    /// The request was answered, so it used something.
    pub answered: bool,
    /// The tokens the answer reported. `None` when it reported no usage.
    pub tokens: Option<u64>,
    /// What it cost and in which currency, where that is known.
    pub cost: Option<(Decimal, String)>,
}

/// A request refused because a limit is used up.
#[derive(Debug)]
pub struct Over {
    limit: Arc<Limit>,
    resets_at: i64,
    now: i64,
}

impl Over {
    /// The name of the refusal: a limit that starts again within the hour
    /// is a rate, a longer one a budget.
    pub fn kind(&self) -> &'static str {
        match self.limit.period {
            LimitPeriod::Minute | LimitPeriod::Hour => "rate_limited",
            LimitPeriod::Day | LimitPeriod::Month => "limit_reached",
        }
    }

    pub fn limit(&self) -> &Limit {
        &self.limit
    }

    /// Seconds until the limit starts again.
    pub fn retry_after(&self) -> i64 {
        (self.resets_at - self.now).max(1)
    }

    /// The refusal in words.
    pub fn message(&self) -> String {
        format!(
            "this client key has reached its limit of {}; the count starts again in {} seconds",
            self.limit.in_words(),
            self.retry_after()
        )
    }

    pub fn answer(&self) -> Response<Body> {
        let mut answer = gateway_error(StatusCode::TOO_MANY_REQUESTS, self.kind(), &self.message());
        answer
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(self.retry_after()));
        answer
    }
}

/// What has been counted under one limit, as it is written to the database.
#[derive(Debug, Clone, PartialEq)]
pub struct Counted {
    pub client: String,
    pub rule: String,
    pub metric: LimitMetric,
    pub period: LimitPeriod,
    /// Empty unless the limit is on money.
    pub currency: String,
    pub starts_at: i64,
    pub used: Decimal,
    pub unmetered: u64,
}

impl Counted {
    /// The identity of the limit this was counted under.
    pub fn id(&self) -> String {
        format!(
            "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.client, self.rule, self.metric, self.period, self.currency
        )
    }
}

struct Counter {
    limit: Arc<Limit>,
    starts_at: i64,
    used: Decimal,
    unmetered: u64,
    /// Changed since it was last written.
    dirty: bool,
}

impl Counter {
    fn new(limit: &Arc<Limit>, now: i64) -> Self {
        Self {
            limit: limit.clone(),
            starts_at: period_start(limit.period, now),
            used: Decimal::ZERO,
            unmetered: 0,
            dirty: false,
        }
    }

    /// Start again from nothing if the period it counted has ended.
    fn roll(&mut self, now: i64) {
        let start = period_start(self.limit.period, now);
        if start != self.starts_at {
            self.starts_at = start;
            self.used = Decimal::ZERO;
            self.unmetered = 0;
            self.dirty = true;
        }
    }

    fn add(&mut self, amount: Decimal) {
        self.used = self.used.checked_add(amount).unwrap_or(self.used);
        self.dirty = true;
    }
}

/// The counts for every limit that has been used.
#[derive(Default)]
pub struct Counters {
    counted: Mutex<HashMap<Arc<str>, Counter>>,
}

impl Counters {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Arc<str>, Counter>> {
        self.counted.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Let a request to `provider` through if no limit that covers it is
    /// used up, and count it under those on requests. `limits` are the
    /// key's own; `models` the models the request names, where it was read.
    pub fn admit(
        &self,
        limits: &[Arc<Limit>],
        provider: &str,
        models: &[String],
        now: i64,
    ) -> Result<Option<Arc<Charge>>, Over> {
        let covering: Vec<&Arc<Limit>> = limits
            .iter()
            .filter(|limit| limit.covers(provider, models))
            .collect();
        if covering.is_empty() {
            return Ok(None);
        }
        let mut counted = self.lock();
        if let Some(over) = used_up(&mut counted, &covering, now) {
            return Err(over);
        }
        for limit in &covering {
            if limit.metric == LimitMetric::Requests
                && let Some(counter) = counted.get_mut(&limit.id)
            {
                counter.add(Decimal::from_int(1));
            }
        }
        let later: Vec<Arc<Limit>> = covering
            .into_iter()
            .filter(|limit| limit.metric != LimitMetric::Requests)
            .cloned()
            .collect();
        Ok((!later.is_empty()).then(|| Arc::new(Charge { limits: later })))
    }

    /// Say whether a request to `provider` could be let through, without
    /// counting one. A WebSocket session whose messages are each counted as
    /// they are read is opened on this.
    pub fn check(
        &self,
        limits: &[Arc<Limit>],
        provider: &str,
        models: &[String],
        now: i64,
    ) -> Result<(), Over> {
        let covering: Vec<&Arc<Limit>> = limits
            .iter()
            .filter(|limit| limit.covers(provider, models))
            .collect();
        match used_up(&mut self.lock(), &covering, now) {
            Some(over) => Err(over),
            None => Ok(()),
        }
    }

    /// Count what an ended request used under the limits it was let
    /// through under. What cannot be counted is noted as unmetered.
    pub fn charge(&self, charge: &Charge, measured: &Measured, now: i64) {
        let mut counted = self.lock();
        for limit in &charge.limits {
            let used = match limit.metric {
                LimitMetric::Requests => continue,
                LimitMetric::Tokens => measured
                    .tokens
                    .map(|tokens| Decimal::from_int(i64::try_from(tokens).unwrap_or(i64::MAX))),
                LimitMetric::Cost => measured
                    .cost
                    .as_ref()
                    .filter(|(_, currency)| *currency == limit.currency)
                    .map(|(amount, _)| *amount),
            };
            if used.is_none() && !measured.answered {
                continue;
            }
            let counter = counted
                .entry(limit.id.clone())
                .or_insert_with(|| Counter::new(limit, now));
            counter.roll(now);
            match used {
                Some(used) => counter.add(used),
                None => {
                    counter.unmetered += 1;
                    counter.dirty = true;
                }
            }
        }
    }

    /// Where the key stands against `limit` at `now`.
    pub fn view(&self, limit: &Limit, now: i64) -> LimitView {
        let start = period_start(limit.period, now);
        let counted = self.lock();
        let (used, unmetered) = match counted.get(&limit.id) {
            Some(counter) if counter.starts_at == start => (counter.used, counter.unmetered),
            _ => (Decimal::ZERO, 0),
        };
        let left = limit
            .amount
            .checked_sub(used)
            .filter(|left| !left.is_negative())
            .unwrap_or(Decimal::ZERO);
        LimitView {
            limit: limit.spec(),
            used,
            left,
            period_start: start,
            resets_at: period_end(limit.period, start),
            unmetered,
        }
    }

    /// Take up a count saved by an earlier run, for a limit that still
    /// exists.
    pub fn restore(&self, limit: &Arc<Limit>, saved: &Counted) {
        self.lock().insert(
            limit.id.clone(),
            Counter {
                limit: limit.clone(),
                starts_at: saved.starts_at,
                used: saved.used,
                unmetered: saved.unmetered,
                dirty: false,
            },
        );
    }

    /// Forget the counts of limits that no longer exist. A limit that is
    /// set again later starts from nothing.
    pub fn keep(&self, live: &HashSet<Arc<str>>) {
        self.lock().retain(|id, _| live.contains(id));
    }

    /// The counts that changed since they were last taken, to be written.
    pub fn take_changed(&self) -> Vec<Counted> {
        self.lock()
            .values_mut()
            .filter(|counter| counter.dirty)
            .map(|counter| {
                counter.dirty = false;
                Counted {
                    client: counter.limit.client.clone(),
                    rule: counter.limit.rule.to_string(),
                    metric: counter.limit.metric,
                    period: counter.limit.period,
                    currency: counter.limit.currency.clone(),
                    starts_at: counter.starts_at,
                    used: counter.used,
                    unmetered: counter.unmetered,
                }
            })
            .collect()
    }
}

/// A provider as a limit on cost sees it.
#[derive(Debug, Clone, Copy)]
pub struct Priced<'a> {
    pub name: &'a str,
    pub pricing: Option<&'a PricingSpec>,
    /// The models the provider lists, where that is known.
    pub models: Option<&'a [String]>,
}

/// Somewhere a limit on cost lets requests through without counting them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gap {
    pub provider: String,
    /// What is missing and what follows from it, as a clause that starts
    /// with the provider: `provider m has no prices, so ...`.
    pub reason: String,
}

/// Where `limit`, on a key allowed `allow`, cannot count what a request
/// costs: for each of `providers` that both the limit and the key's rules
/// cover, whether something there has no price in the limit's currency.
/// Nothing for a limit that is not on cost.
///
/// A provider's own figure for a request is counted without any price, so
/// a gap means requests are counted only where the provider gives one, or
/// not at all where that figure would be in another currency.
pub fn unpriced(allow: &[String], limit: &LimitSpec, providers: &[Priced<'_>]) -> Vec<Gap> {
    let (Some(currency), Ok(rule), Ok(scope)) = (
        limit
            .currency
            .as_deref()
            .filter(|_| limit.metric == LimitMetric::Cost),
        Rule::parse(&limit.rule),
        Scope::parse(allow),
    ) else {
        return Vec::new();
    };
    let mut gaps = Vec::new();
    for provider in providers {
        let name = provider.name;
        if rule.provider.as_deref().is_some_and(|named| named != name) {
            continue;
        }
        let access = scope.access(name);
        // A model a request of this key could name under this limit.
        let in_play = |model: &str| {
            rule.model
                .as_ref()
                .is_none_or(|pattern| pattern.matches(model))
                && match access {
                    Access::Refused => false,
                    Access::Every => true,
                    Access::Matching(patterns) => scope::allows(patterns, model),
                }
        };
        let reason = match (access, provider.pricing) {
            (Access::Refused, _) => continue,
            (_, None) if currency == REPORTED_COST_CURRENCY => format!(
                "provider {name} has no prices, so a limit on cost counts a request there only when {name} itself reports what it cost"
            ),
            (_, None) => format!(
                "provider {name} has no prices, so a limit in {currency} counts nothing there"
            ),
            (_, Some(pricing)) if pricing.currency != currency => format!(
                "provider {name} is priced in {}, so a limit in {currency} counts nothing there",
                pricing.currency
            ),
            (_, Some(pricing)) if pricing.models.contains_key("*") => continue,
            (access, Some(pricing)) => {
                // The models to look up: the one the limit names, or those
                // the provider lists, or failing that the ones the key's
                // rules name outright.
                let literal = |pattern: &scope::Pattern| {
                    (!pattern.as_str().contains('*')).then(|| pattern.as_str().to_owned())
                };
                let named: Option<Vec<String>> = match (&rule.model, provider.models, access) {
                    (Some(pattern), _, _) if literal(pattern).is_some() => {
                        Some(literal(pattern).into_iter().collect())
                    }
                    (_, Some(models), _) => Some(models.to_vec()),
                    (_, None, Access::Matching(patterns)) => patterns.iter().map(literal).collect(),
                    (_, None, _) => None,
                };
                let Some(named) = named else {
                    gaps.push(Gap {
                        provider: name.to_owned(),
                        reason: format!(
                            "provider {name} has prices for some models only, and its models could not be listed to check them against"
                        ),
                    });
                    continue;
                };
                let mut missing: Vec<&str> = named
                    .iter()
                    .map(String::as_str)
                    .filter(|model| in_play(model) && !pricing.models.contains_key(*model))
                    .collect();
                missing.sort_unstable();
                missing.dedup();
                let (shown, more) = missing.split_at(missing.len().min(3));
                let list = match (shown, more.len()) {
                    ([], _) => continue,
                    (shown, 0) => shown.join(", "),
                    (shown, more) => format!("{} and {more} more", shown.join(", ")),
                };
                format!(
                    "provider {name} has no price for {list}, so a limit on cost counts a request for {} only when {name} itself reports what it cost",
                    if missing.len() == 1 { "it" } else { "them" }
                )
            }
        };
        gaps.push(Gap {
            provider: name.to_owned(),
            reason,
        });
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(rule: &str, metric: LimitMetric, amount: &str, period: LimitPeriod) -> LimitSpec {
        LimitSpec {
            rule: rule.to_owned(),
            metric,
            amount: amount.parse().unwrap(),
            currency: (metric == LimitMetric::Cost).then(|| "USD".to_owned()),
            period,
        }
    }

    fn limit(rule: &str, metric: LimitMetric, amount: &str, period: LimitPeriod) -> Arc<Limit> {
        Arc::new(Limit::new("ci", &spec(rule, metric, amount, period)).unwrap())
    }

    /// 2026-12-27 23:10:21 UTC.
    const NOW: i64 = 1_798_413_021;

    #[test]
    fn periods_are_fixed_and_in_utc() {
        use LimitPeriod::*;
        assert_eq!(period_start(Minute, NOW), NOW - 21);
        assert_eq!(period_start(Hour, NOW), NOW - 21 - 600);
        // Midnight on the 27th, and the first of December.
        let day = period_start(Day, NOW);
        assert_eq!(day % 86_400, 0);
        assert_eq!(NOW - day, 23 * 3600 + 10 * 60 + 21);
        let month = period_start(Month, NOW);
        assert_eq!(day - month, 26 * 86_400);
        assert_eq!(period_end(Day, day), day + 86_400);
        // December has 31 days, and the next period is in another year.
        assert_eq!(period_end(Month, month), month + 31 * 86_400);
        assert_eq!(
            period_start(Month, month + 31 * 86_400),
            month + 31 * 86_400
        );
        // February of a leap year, and of the year after it.
        let feb_2028 = days_from_civil(2028, 2, 1) * 86_400;
        assert_eq!(period_end(Month, feb_2028), feb_2028 + 29 * 86_400);
        let feb_2029 = days_from_civil(2029, 2, 1) * 86_400;
        assert_eq!(period_end(Month, feb_2029), feb_2029 + 28 * 86_400);
        assert_eq!(period_start(Month, feb_2029 + 86_399), feb_2029);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_month(0), (1970, 1));
        assert_eq!(civil_month(days_from_civil(2026, 12, 31)), (2026, 12));
        assert_eq!(civil_month(days_from_civil(2027, 1, 1)), (2027, 1));
    }

    #[test]
    fn a_limit_is_checked_when_it_is_written() {
        use LimitMetric::*;
        use LimitPeriod::*;
        let read = |spec: &LimitSpec| Limit::new("ci", spec);
        let budget = read(&LimitSpec {
            currency: Some(" usd ".into()),
            ..spec("openai/*", Cost, "12.50", Month)
        })
        .unwrap();
        // The rule is kept in its shortest form, the currency in capitals.
        assert_eq!(
            budget.spec(),
            LimitSpec {
                rule: "openai".into(),
                ..spec("", Cost, "12.5", Month)
            }
        );
        assert_eq!(budget.in_words(), "12.5 USD per month at openai");
        assert_eq!(
            limit("*", Requests, "60", Minute).in_words(),
            "60 requests per minute"
        );

        for bad in [
            spec("*", Tokens, "0", Day),
            spec("*", Tokens, "-5", Day),
            spec("*", Tokens, "1.5", Day),
            spec("*", Requests, "0.5", Minute),
            spec("*/gpt-5", Tokens, "5", Day),
            spec("open ai", Tokens, "5", Day),
            LimitSpec {
                currency: None,
                ..spec("*", Cost, "5", Month)
            },
            LimitSpec {
                currency: Some("dollars!".into()),
                ..spec("*", Cost, "5", Month)
            },
            LimitSpec {
                currency: Some("USD".into()),
                ..spec("*", Tokens, "5", Day)
            },
        ] {
            assert!(read(&bad).is_err(), "{bad:?}");
        }

        // The amount is not part of what tells one limit from another.
        assert_eq!(
            limit("openai", Tokens, "5", Day).id(),
            limit("openai/*", Tokens, "900", Day).id()
        );
        assert_ne!(
            limit("openai", Tokens, "5", Day).id(),
            limit("openai", Tokens, "5", Hour).id()
        );
        assert_ne!(
            limit("openai", Tokens, "5", Day).id(),
            Limit::new("other", &spec("openai", Tokens, "5", Day))
                .unwrap()
                .id()
        );
    }

    #[test]
    fn limits_say_what_they_ask_of_a_request() {
        use LimitMetric::*;
        use LimitPeriod::*;
        let limits = [
            limit("openai/gpt-5*", Requests, "10", Day),
            limit("local", Tokens, "10", Day),
        ];
        assert_eq!(
            asks(&limits, "openai"),
            Asks {
                model: true,
                usage: false
            }
        );
        assert_eq!(
            asks(&limits, "local"),
            Asks {
                model: false,
                usage: true
            }
        );
        assert_eq!(asks(&limits, "elsewhere"), Asks::default());
        assert_eq!(
            asks(&[limit("*", Cost, "1", Month)], "anywhere"),
            Asks {
                model: false,
                usage: true
            }
        );
    }

    #[test]
    fn a_limit_on_cost_is_checked_against_the_prices() {
        use homebase_api::Price;
        let pricing = |currency: &str, models: &[&str]| PricingSpec {
            currency: currency.into(),
            models: models
                .iter()
                .map(|model| ((*model).to_owned(), Price::default()))
                .collect(),
        };
        let cost = |rule: &str, currency: &str| LimitSpec {
            currency: Some(currency.into()),
            ..spec(rule, LimitMetric::Cost, "5", LimitPeriod::Month)
        };
        let all = vec!["*".to_owned()];
        let listed = names(&["gpt-5", "gpt-5-mini", "gpt-4o", "o3", "o4"]);
        let some = pricing("USD", &["gpt-5", "gpt-5-mini"]);
        let every = pricing("USD", &["*"]);
        let euros = pricing("EUR", &["*"]);
        let providers = [
            Priced {
                name: "openai",
                pricing: Some(&some),
                models: Some(&listed),
            },
            Priced {
                name: "local",
                pricing: None,
                models: None,
            },
            Priced {
                name: "priced",
                pricing: Some(&every),
                models: None,
            },
            Priced {
                name: "euro",
                pricing: Some(&euros),
                models: None,
            },
        ];
        let reasons = |allow: &[String], limit: &LimitSpec| -> Vec<String> {
            unpriced(allow, limit, &providers)
                .into_iter()
                .map(|gap| gap.reason)
                .collect()
        };

        // A limit on everything meets every gap there is.
        assert_eq!(
            reasons(&all, &cost("*", "USD")),
            [
                "provider openai has no price for gpt-4o, o3, o4, so a limit on cost counts a request for them only when openai itself reports what it cost",
                "provider local has no prices, so a limit on cost counts a request there only when local itself reports what it cost",
                "provider euro is priced in EUR, so a limit in USD counts nothing there",
            ]
        );
        // In another currency a provider's own figure is no help either.
        assert_eq!(
            reasons(&all, &cost("*", "EUR")),
            [
                "provider openai is priced in USD, so a limit in EUR counts nothing there",
                "provider local has no prices, so a limit in EUR counts nothing there",
                "provider priced is priced in USD, so a limit in EUR counts nothing there",
            ]
        );
        // Only what the limit covers, and only what the key may use.
        assert!(reasons(&all, &cost("priced", "USD")).is_empty());
        assert!(reasons(&all, &cost("openai/gpt-5*", "USD")).is_empty());
        assert!(reasons(&all, &cost("openai/gpt-5-mini", "USD")).is_empty());
        assert_eq!(reasons(&all, &cost("openai/o*", "USD")).len(), 1);
        assert_eq!(
            reasons(&all, &cost("openai/gpt-4o", "USD")),
            [
                "provider openai has no price for gpt-4o, so a limit on cost counts a request for it only when openai itself reports what it cost"
            ]
        );
        let narrow = vec!["openai/gpt-5*".to_owned(), "priced".to_owned()];
        assert!(reasons(&narrow, &cost("*", "USD")).is_empty());
        let wider = vec!["openai/gpt-*".to_owned()];
        assert_eq!(
            unpriced(&wider, &cost("*", "USD"), &providers),
            [Gap {
                provider: "openai".into(),
                reason: "provider openai has no price for gpt-4o, so a limit on cost counts a request for it only when openai itself reports what it cost".into(),
            }]
        );
        // A limit on anything but cost needs no prices.
        assert!(reasons(&all, &spec("*", LimitMetric::Tokens, "5", LimitPeriod::Day)).is_empty());

        // Without a listing, the models the key's rules name are looked
        // up; where they name none outright, the check says it could not
        // be made.
        let unlisted = [Priced {
            name: "openai",
            pricing: Some(&some),
            models: None,
        }];
        let named = vec!["openai/gpt-5".to_owned(), "openai/gpt-4o".to_owned()];
        let found = unpriced(&named, &cost("*", "USD"), &unlisted);
        assert!(
            found[0].reason.contains("no price for gpt-4o, so"),
            "{found:?}"
        );
        let found = unpriced(&all, &cost("*", "USD"), &unlisted);
        assert!(found[0].reason.contains("could not be listed"), "{found:?}");
        // Many unpriced models are counted, not all spelled out.
        let many = names(&["a", "b", "c", "d", "e", "gpt-5"]);
        let long = [Priced {
            name: "openai",
            pricing: Some(&some),
            models: Some(&many),
        }];
        let found = unpriced(&all, &cost("*", "USD"), &long);
        assert!(
            found[0]
                .reason
                .contains("no price for a, b, c and 2 more, so"),
            "{found:?}"
        );
    }

    fn names(models: &[&str]) -> Vec<String> {
        models.iter().map(|m| (*m).to_owned()).collect()
    }

    #[test]
    fn a_limit_on_requests_is_exact() {
        use LimitMetric::*;
        use LimitPeriod::*;
        let counters = Counters::default();
        let limits = [
            limit("*", Requests, "3", Minute),
            limit("openai", Requests, "2", Hour),
        ];
        let try_at = |provider: &str, now: i64| counters.admit(&limits, provider, &[], now);
        assert!(try_at("openai", NOW).unwrap().is_none());
        assert!(try_at("openai", NOW).is_ok());
        // The provider's own limit is used up; the wider one is not.
        let over = try_at("openai", NOW).unwrap_err();
        assert_eq!(over.limit().spec().rule, "openai");
        assert_eq!(over.kind(), "rate_limited");
        assert_eq!(over.retry_after(), 3600 - 21 - 600);
        // A refused request is not counted: one is still left elsewhere.
        assert!(try_at("local", NOW).is_ok());
        let over = try_at("local", NOW).unwrap_err();
        assert_eq!(over.limit().spec().rule, "*");
        assert_eq!(over.retry_after(), 39);
        // With both used up, the answer says when the later one ends.
        assert_eq!(try_at("openai", NOW).unwrap_err().retry_after(), 2979);

        // The next minute starts from nothing; the hour has not ended.
        assert!(try_at("local", NOW + 39).is_ok());
        assert!(try_at("openai", NOW + 39).is_err());

        let view = counters.view(&limits[0], NOW + 39);
        assert_eq!(view.used, Decimal::from_int(1));
        assert_eq!(view.left, Decimal::from_int(2));
        assert_eq!(view.period_start, NOW + 39);
        assert_eq!(view.resets_at, NOW + 99);
        // A period nothing happened in reads as empty.
        let later = counters.view(&limits[0], NOW + 600);
        assert_eq!(later.used, Decimal::ZERO);
        assert_eq!(later.left, Decimal::from_int(3));

        let answer = try_at("openai", NOW + 40).unwrap_err().answer();
        assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(answer.headers()["x-homebase-error"], "rate_limited");
        assert_eq!(answer.headers()[RETRY_AFTER], "2939");
        // The next hour starts from nothing too.
        assert!(try_at("openai", NOW + 2979).is_ok());
    }

    #[test]
    fn a_limit_on_some_models_covers_the_requests_that_name_them() {
        use LimitMetric::*;
        use LimitPeriod::*;
        let counters = Counters::default();
        let limits = [limit("openai/gpt-5*", Requests, "1", Day)];
        let ask = |provider: &str, models: &[&str]| {
            counters.admit(&limits, provider, &names(models), NOW)
        };
        // Another model, another provider, and a request for no model.
        assert!(ask("openai", &["gpt-4o"]).is_ok());
        assert!(ask("local", &["gpt-5"]).is_ok());
        assert!(ask("openai", &[]).is_ok());
        assert!(ask("openai", &["gpt-5-mini"]).is_ok());
        assert_eq!(
            ask("openai", &["gpt-5"]).unwrap_err().kind(),
            "limit_reached"
        );
        // A request that may fall back on a limited model is under its limit.
        assert!(ask("openai", &["gpt-4o", "gpt-5"]).is_err());
        assert!(ask("openai", &["gpt-4o"]).is_ok());
    }

    #[test]
    fn tokens_and_money_are_counted_when_an_answer_ends() {
        use LimitMetric::*;
        use LimitPeriod::*;
        let counters = Counters::default();
        let tokens = limit("*", Tokens, "100", Day);
        let money = limit("openai", Cost, "0.5", Month);
        let requests = limit("*", Requests, "1000", Day);
        let limits = [tokens.clone(), money.clone(), requests.clone()];
        let used = |tokens: Option<u64>, cost: Option<(&str, &str)>| Measured {
            answered: true,
            tokens,
            cost: cost.map(|(amount, currency)| (amount.parse().unwrap(), currency.to_owned())),
        };
        let admit = |now| counters.admit(&limits, "openai", &[], now);

        // Two requests are let through before either has ended.
        let first = admit(NOW).unwrap().unwrap();
        let second = admit(NOW).unwrap().unwrap();
        counters.charge(&first, &used(Some(90), Some(("0.2", "USD"))), NOW);
        // Still under both, so a third goes; then the second ends.
        let third = admit(NOW).unwrap().unwrap();
        counters.charge(&second, &used(Some(40), Some(("0.2", "USD"))), NOW);
        // Tokens are over. What was under way still finishes and is counted.
        let over = admit(NOW).unwrap_err();
        assert_eq!(over.limit().spec().metric, Tokens);
        counters.charge(&third, &used(Some(5), Some(("0.2", "USD"))), NOW);
        assert_eq!(counters.view(&tokens, NOW).used, Decimal::from_int(135));
        assert_eq!(counters.view(&tokens, NOW).left, Decimal::ZERO);
        assert_eq!(counters.view(&money, NOW).used, "0.6".parse().unwrap());
        // Three were let through; the refused one was not counted.
        assert_eq!(counters.view(&requests, NOW).used, Decimal::from_int(3));

        // Tomorrow the tokens start again; the month's money has not.
        let over = admit(NOW + 86_400).unwrap_err();
        assert_eq!(over.limit().spec().metric, Cost);
        assert_eq!(over.kind(), "limit_reached");
        // Elsewhere only the limits on everything apply.
        let elsewhere = counters
            .admit(&limits, "local", &[], NOW + 86_400)
            .unwrap()
            .unwrap();
        assert_eq!(elsewhere.limits.len(), 1);

        // An answer that could not be read, a cost in another currency and
        // a cost nothing prices are noted, not counted as nothing.
        counters.charge(&elsewhere, &used(None, None), NOW + 86_400);
        assert_eq!(counters.view(&tokens, NOW + 86_400).unmetered, 1);
        let both = Charge {
            limits: vec![tokens.clone(), money.clone()],
        };
        counters.charge(&both, &used(Some(1), Some(("9", "EUR"))), NOW + 86_400);
        counters.charge(&both, &used(Some(1), None), NOW + 86_400);
        let view = counters.view(&money, NOW + 86_400);
        assert_eq!((view.used, view.unmetered), ("0.6".parse().unwrap(), 2));
        // A request that failed used nothing, and is not noted either.
        counters.charge(&both, &Measured::default(), NOW + 86_400);
        assert_eq!(counters.view(&money, NOW + 86_400).unmetered, 2);
        assert_eq!(
            counters.view(&tokens, NOW + 86_400).used,
            Decimal::from_int(2)
        );
    }

    #[test]
    fn counts_are_saved_restored_and_forgotten_with_their_limits() {
        use LimitMetric::*;
        use LimitPeriod::*;
        let counters = Counters::default();
        let kept = limit("openai", Requests, "5", Day);
        let gone = limit("local", Requests, "5", Day);
        let limits = [kept.clone(), gone.clone()];
        counters.admit(&limits, "openai", &[], NOW).unwrap();
        counters.admit(&limits, "local", &[], NOW).unwrap();

        let mut saved = counters.take_changed();
        saved.sort_by(|a, b| a.rule.cmp(&b.rule));
        assert_eq!(saved.len(), 2);
        assert_eq!(saved[1].id(), kept.id().as_ref());
        assert_eq!(saved[1].used, Decimal::from_int(1));
        assert_eq!(saved[1].starts_at, period_start(Day, NOW));
        // Nothing changed since.
        assert!(counters.take_changed().is_empty());

        // Another run takes the count up, under a limit raised meanwhile.
        let after = Counters::default();
        let raised = limit("openai", Requests, "9", Day);
        after.restore(&raised, &saved[1]);
        assert!(after.take_changed().is_empty());
        let view = after.view(&raised, NOW);
        assert_eq!(
            (view.used, view.left),
            (Decimal::from_int(1), Decimal::from_int(8))
        );
        // A count from a period that has ended is not carried into the next.
        assert_eq!(after.view(&raised, NOW + 86_400).used, Decimal::ZERO);
        after
            .admit(std::slice::from_ref(&raised), "openai", &[], NOW + 86_400)
            .unwrap();
        assert_eq!(after.view(&raised, NOW + 86_400).used, Decimal::from_int(1));

        // A limit that is removed takes its count with it.
        counters.keep(&HashSet::from([kept.id().clone()]));
        assert_eq!(counters.view(&gone, NOW).used, Decimal::ZERO);
        assert_eq!(counters.view(&kept, NOW).used, Decimal::from_int(1));
    }
}
