//! What passed through the gateway and what is left to spend: the request
//! log, usage reports, and each provider's balance.
//!
//! Every balance is shown with where it came from. A figure read from the
//! provider and an estimate worked out here are different things, and
//! nothing in this module lets one pass for the other.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use homebase_api::{
    Anchor, BalanceSource, BalanceView, Decimal, EstimateView, EventKind, Money, PricingSpec,
    RequestRecord, RequestSummary, SetAnchor, Usage, UsageBy, UsageReport, UsageRow,
};

use crate::balance::{self, Reading};
use crate::gateway::{Gateway, OpError, ProviderEntry};
use crate::limits::{Charge, Measured};
use crate::store::{Audit, UsageFilter, UsageGroup, now};

type Op<T> = Result<T, OpError>;

/// Finished requests are written together, this often.
const FLUSH_EVERY: Duration = Duration::from_secs(1);
/// The most finished requests held in memory waiting to be written. Past
/// this, new ones are counted but not logged: the log must never be a reason
/// to hold up or refuse traffic.
const PENDING_LIMIT: usize = 20_000;
/// How often old log entries are removed.
const PRUNE_EVERY: Duration = Duration::from_secs(3600);
/// How often the balance poller looks for a provider that is due.
const POLL_TICK: Duration = Duration::from_secs(10);
/// A provider's balance is read again this long after the last read...
const READ_WHEN_IDLE: Duration = Duration::from_secs(15 * 60);
/// ...or this long after it, when requests have gone through since.
const READ_WHEN_ACTIVE: Duration = Duration::from_secs(60);
/// A reading older than this is marked stale.
const STALE_AFTER_SECS: i64 = 45 * 60;
/// The currency assumed for a cost the provider reported itself, when no
/// prices or starting balance say otherwise.
pub(crate) const REPORTED_COST_CURRENCY: &str = "USD";
const NO_KEY: &str = "no key is stored for this provider, so its balance cannot be read";

/// True when the balance address wants a key and none is stored. Such a
/// provider is never asked: the gateway does not call providers anonymously.
fn lacks_key(entry: &ProviderEntry) -> bool {
    entry.provider.api_key.is_none()
        && entry
            .provider
            .balance
            .as_ref()
            .is_some_and(|probe| !probe.auth.0.is_empty())
}

/// What is remembered about one provider's own balance figure.
#[derive(Default, Clone)]
struct Held {
    reading: Option<Reading>,
    as_of: Option<i64>,
    /// Why the latest attempt failed, if it did.
    error: Option<String>,
    /// When the provider was last asked, in this run of the daemon.
    asked: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Ledger {
    pending: Mutex<Vec<(i64, RequestSummary)>>,
    not_logged: AtomicU64,
    held: Mutex<HashMap<String, Held>>,
    /// Providers that have served requests since their balance was last read.
    active: Mutex<HashSet<String>>,
    /// Wakes the balance poller before its next tick.
    wake: tokio::sync::Notify,
}

impl Ledger {
    pub(crate) fn left_out(&self) -> u64 {
        self.not_logged.load(Ordering::Relaxed)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a group of requests cost, and how many of them could not be costed.
struct Costed {
    money: Option<Money>,
    unpriced: u64,
}

fn cost_of(group: &UsageGroup, pricing: Option<&PricingSpec>, reported_in: &str) -> Costed {
    if group.cost_reported {
        return Costed {
            money: Some(Money {
                amount: Decimal::from_nanos(group.cost_nanos),
                currency: pricing
                    .map(|p| p.currency.clone())
                    .unwrap_or_else(|| reported_in.to_owned()),
            }),
            unpriced: 0,
        };
    }
    if group.metered == 0 {
        return Costed {
            money: None,
            unpriced: 0,
        };
    }
    let usage = Usage {
        input_tokens: Some(group.input_tokens),
        output_tokens: Some(group.output_tokens),
        cache_read_tokens: Some(group.cache_read_tokens),
        cache_write_tokens: Some(group.cache_write_tokens),
        characters: Some(group.characters),
        audio_ms: Some(group.audio_ms),
        images: Some(group.images),
        ..Usage::default()
    };
    let priced = pricing.and_then(|pricing| {
        let amount = pricing.price_of(&group.model)?.cost_of(&usage)?;
        Some(Money {
            amount,
            currency: pricing.currency.clone(),
        })
    });
    Costed {
        unpriced: if priced.is_some() { 0 } else { group.metered },
        money: priced,
    }
}

fn add_money(total: &mut Vec<Money>, money: Money) {
    match total.iter_mut().find(|m| m.currency == money.currency) {
        Some(existing) => {
            existing.amount = existing
                .amount
                .checked_add(money.amount)
                .unwrap_or(existing.amount)
        }
        None => {
            total.push(money);
            total.sort_by(|a, b| a.currency.cmp(&b.currency));
        }
    }
}

fn add_group(row: &mut UsageRow, group: &UsageGroup, costed: Costed) {
    row.requests += group.requests;
    row.failed += group.failed;
    row.metered += group.metered;
    row.unread += group.unread;
    row.input_tokens += group.input_tokens;
    row.output_tokens += group.output_tokens;
    row.cache_read_tokens += group.cache_read_tokens;
    row.cache_write_tokens += group.cache_write_tokens;
    row.reasoning_tokens += group.reasoning_tokens;
    row.characters += group.characters;
    row.audio_ms += group.audio_ms;
    row.images += group.images;
    row.bytes += group.bytes;
    row.unpriced += costed.unpriced;
    if let Some(money) = costed.money {
        add_money(&mut row.cost, money);
    }
}

impl Gateway {
    // -- the request log ----------------------------------------------------

    /// What an ended request used, as far as a limit can count it: the
    /// tokens its answer reported, and what it cost by the provider's own
    /// figure or, failing that, by the prices set for the provider.
    fn measured(&self, summary: &RequestSummary) -> Measured {
        // As the usage report has it: answered, and of a kind that uses
        // something.
        let answered = (summary.method == "POST" || summary.status == 101) && summary.status < 400;
        let Some(usage) = &summary.usage else {
            return Measured {
                answered,
                ..Measured::default()
            };
        };
        let tokens = [
            usage.input_tokens,
            usage.output_tokens,
            usage.cache_read_tokens,
            usage.cache_write_tokens,
        ]
        .into_iter()
        .flatten()
        .fold(0u64, u64::saturating_add);
        let snapshot = self.snapshot();
        let pricing = snapshot
            .providers
            .get(&summary.provider)
            .and_then(|entry| entry.provider.pricing.as_ref());
        let cost = match (usage.cost, pricing) {
            (Some(amount), Some(pricing)) => Some((amount, pricing.currency.clone())),
            (Some(amount), None) => Some((amount, REPORTED_COST_CURRENCY.to_owned())),
            (None, Some(pricing)) => pricing
                .price_of(usage.model.as_deref().unwrap_or(""))
                .and_then(|price| price.cost_of(usage))
                .map(|amount| (amount, pricing.currency.clone())),
            (None, None) => None,
        };
        Measured {
            answered,
            tokens: Some(tokens),
            cost,
        }
    }

    /// Report a proxied request that has ended: count it under the limits
    /// it was let through under, announce it, and queue it for the log.
    /// Never blocks and never fails.
    pub(crate) fn finished(&self, summary: RequestSummary, charge: Option<&Charge>) {
        self.report(summary, charge, false);
    }

    /// Report what one more model used in a session that has already been
    /// reported: logged and counted as [`Gateway::finished`] does, but not
    /// as one more request.
    pub(crate) fn finished_part(&self, summary: RequestSummary, charge: Option<&Charge>) {
        self.report(summary, charge, true);
    }

    fn report(&self, summary: RequestSummary, charge: Option<&Charge>, part: bool) {
        // Counted here, before the log: a request the log has no room for
        // is counted all the same.
        let measured = self.measured(&summary);
        if let Some(charge) = charge {
            self.limits.charge(charge, &measured, now());
        }
        self.metrics.request(&summary, measured.cost.as_ref(), part);
        // The one line that says everything known about a request.
        let usage = summary.usage.as_ref();
        tracing::info!(
            provider = %summary.provider,
            surface = %summary.surface,
            client = %summary.client,
            remote = summary.remote.as_deref().unwrap_or("-"),
            method = %summary.method,
            path = %summary.path,
            status = summary.status,
            bytes = summary.bytes,
            ms = summary.ms,
            completed = summary.completed,
            model = usage.and_then(|usage| usage.model.as_deref()),
            input_tokens = usage.and_then(|usage| usage.input_tokens),
            output_tokens = usage.and_then(|usage| usage.output_tokens),
            cache_read_tokens = usage.and_then(|usage| usage.cache_read_tokens),
            cache_write_tokens = usage.and_then(|usage| usage.cache_write_tokens),
            cost = measured.cost.as_ref().map(|(amount, _)| amount.to_string()),
            currency = measured.cost.as_ref().map(|(_, currency)| currency.as_str()),
            rpc_method = summary.rpc_method.as_deref(),
            rpc_name = summary.rpc_name.as_deref(),
            "{}",
            if part { "session used another model" } else { "request finished" }
        );
        // A call to an MCP server is logged under the server's name, which
        // is not a provider's and has no balance to read.
        if summary.surface != crate::route::SurfaceKind::Mcp.as_str() {
            lock(&self.ledger.active).insert(summary.provider.clone());
        }
        {
            let mut pending = lock(&self.ledger.pending);
            if pending.len() < PENDING_LIMIT {
                pending.push((now(), summary.clone()));
            } else if self.ledger.not_logged.fetch_add(1, Ordering::Relaxed) == 0 {
                tracing::warn!(
                    "the request log is not being written fast enough; requests are being left out of it"
                );
            }
        }
        self.events.emit(EventKind::RequestFinished(summary));
    }

    /// Write the finished requests that are waiting. Called on a timer, and
    /// before anything reads the log.
    pub fn flush_requests(&self) {
        let waiting = std::mem::take(&mut *lock(&self.ledger.pending));
        if waiting.is_empty() {
            return;
        }
        if let Err(e) = self.store.log_requests(&waiting) {
            tracing::error!(
                error = format!("{e:#}"),
                lost = waiting.len(),
                "could not write the request log"
            );
        }
    }

    fn prune_requests(&self) {
        let days = self.config.request_log_days;
        if days == 0 {
            return;
        }
        match self.store.prune_requests(now() - i64::from(days) * 86_400) {
            Ok(0) => {}
            Ok(removed) => {
                tracing::info!(removed, days, "removed old entries from the request log")
            }
            Err(e) => tracing::error!(error = format!("{e:#}"), "could not prune the request log"),
        }
    }

    /// The most recent requests, newest first.
    pub fn requests(&self, limit: u32, provider: Option<&str>) -> Op<Vec<RequestRecord>> {
        self.requests_of(limit, provider, None)
    }

    /// The most recent requests, newest first: all of them, or those made
    /// with one client key.
    pub fn requests_of(
        &self,
        limit: u32,
        provider: Option<&str>,
        client: Option<&str>,
    ) -> Op<Vec<RequestRecord>> {
        self.flush_requests();
        Ok(self
            .store
            .recent_requests(limit.min(1000), provider, client)?)
    }

    /// Totals for the requests between `since` and `until`, broken down by
    /// `by`. Costs use each provider's configured prices.
    pub fn usage(
        &self,
        since: i64,
        until: i64,
        provider: Option<&str>,
        by: &[UsageBy],
    ) -> Op<UsageReport> {
        self.usage_of(since, until, provider, None, by)
    }

    /// As [`Gateway::usage`], for every client key or for one.
    pub fn usage_of(
        &self,
        since: i64,
        until: i64,
        provider: Option<&str>,
        client: Option<&str>,
        by: &[UsageBy],
    ) -> Op<UsageReport> {
        if until < since {
            return Err(OpError::Invalid("the period ends before it starts".into()));
        }
        let mut by: Vec<UsageBy> = by.to_vec();
        by.sort();
        by.dedup();
        let wants = |dimension| by.contains(&dimension);

        self.flush_requests();
        let groups = self.store.usage(UsageFilter {
            since,
            until,
            provider,
            client,
            by_client: wants(UsageBy::Client),
            by_day: wants(UsageBy::Day),
        })?;
        let snapshot = self.snapshot();
        let mut rows: BTreeMap<[Option<String>; 4], UsageRow> = BTreeMap::new();
        let mut total = UsageRow::default();
        for group in &groups {
            let pricing = snapshot
                .providers
                .get(&group.provider)
                .and_then(|entry| entry.provider.pricing.as_ref());
            let costed = |()| cost_of(group, pricing, REPORTED_COST_CURRENCY);
            add_group(&mut total, group, costed(()));
            if by.is_empty() {
                continue;
            }
            let key = [
                wants(UsageBy::Day).then(|| group.day.clone().unwrap_or_default()),
                wants(UsageBy::Provider).then(|| group.provider.clone()),
                wants(UsageBy::Model).then(|| group.model.clone()),
                wants(UsageBy::Client).then(|| group.client.clone().unwrap_or_default()),
            ];
            let row = rows.entry(key.clone()).or_insert_with(|| {
                let [day, provider, model, client] = key;
                UsageRow {
                    day,
                    provider,
                    model,
                    client,
                    ..UsageRow::default()
                }
            });
            add_group(row, group, costed(()));
        }
        Ok(UsageReport {
            since,
            until,
            by,
            rows: rows.into_values().collect(),
            total,
        })
    }

    // -- balances -----------------------------------------------------------

    /// Bring back the readings saved by an earlier run. They are shown as
    /// they are until the provider has been asked again.
    pub(crate) fn load_readings(&self) -> anyhow::Result<()> {
        let mut held = lock(&self.ledger.held);
        for (provider, text, as_of) in self.store.balance_readings()? {
            if let Ok(reading) = serde_json::from_str::<Reading>(&text) {
                held.insert(
                    provider,
                    Held {
                        reading: Some(reading),
                        as_of: Some(as_of),
                        ..Held::default()
                    },
                );
            }
        }
        Ok(())
    }

    /// Have the poller look for due balances now: a provider has changed,
    /// and a key that was just entered should show its balance promptly.
    pub(crate) fn poll_soon(&self) {
        self.ledger.wake.notify_one();
    }

    /// Forget a provider's reading: its key or its addresses changed, so the
    /// figure may belong to another account.
    pub(crate) fn forget_reading(&self, name: &str, gone: bool) {
        lock(&self.ledger.held).remove(name);
        if gone {
            lock(&self.ledger.active).remove(name);
            if let Err(e) = self.store.forget_balance(name) {
                tracing::error!(
                    error = format!("{e:#}"),
                    "could not remove a provider's balance records"
                );
            }
        }
    }

    fn estimate(
        &self,
        name: &str,
        entry: &ProviderEntry,
        anchor: Anchor,
    ) -> Op<(Decimal, EstimateView)> {
        self.flush_requests();
        let until = now() + 1;
        let groups = self.store.usage(UsageFilter {
            since: anchor.at,
            until: until.max(anchor.at),
            provider: Some(name),
            client: None,
            by_client: false,
            by_day: false,
        })?;
        let pricing = entry.provider.pricing.as_ref();
        let problem = pricing
            .filter(|pricing| pricing.currency != anchor.currency)
            .map(|pricing| {
                format!(
                    "the prices are in {} but the starting balance is in {}, so nothing has been subtracted for priced requests",
                    pricing.currency, anchor.currency
                )
            });
        let mut spent = Decimal::ZERO;
        let (mut requests, mut uncosted) = (0, 0);
        for group in &groups {
            requests += group.requests;
            uncosted += group.unread;
            let costed = cost_of(group, pricing, &anchor.currency);
            uncosted += costed.unpriced;
            match costed.money {
                Some(money) if money.currency == anchor.currency => {
                    spent = spent.checked_add(money.amount).unwrap_or(spent);
                }
                // Priced in another currency: it cannot be subtracted.
                Some(_) => uncosted += group.metered.max(1),
                None => {}
            }
        }
        let left = anchor.amount.checked_sub(spent).unwrap_or(anchor.amount);
        Ok((
            left,
            EstimateView {
                anchor,
                spent,
                requests,
                uncosted,
                problem,
            },
        ))
    }

    fn balance_of(
        &self,
        name: &str,
        entry: &ProviderEntry,
        anchor: Option<Anchor>,
    ) -> Op<BalanceView> {
        let mut view = BalanceView {
            provider: name.to_owned(),
            source: BalanceSource::Unknown,
            amounts: Vec::new(),
            parts: Vec::new(),
            as_of: None,
            stale: false,
            error: None,
            available: None,
            estimate: None,
        };
        match &entry.provider.balance {
            Some(probe) if probe.uri.is_none() => view.source = BalanceSource::NotApplicable,
            Some(_) => {
                view.source = BalanceSource::ProviderApi;
                let held = lock(&self.ledger.held)
                    .get(name)
                    .cloned()
                    .unwrap_or_default();
                if let Some(reading) = held.reading {
                    view.amounts = reading.amounts;
                    view.parts = reading.parts;
                    view.available = reading.available;
                }
                view.as_of = held.as_of;
                view.error = if lacks_key(entry) {
                    Some(NO_KEY.to_owned())
                } else {
                    held.error
                };
                view.stale = view.error.is_some()
                    || held.as_of.is_none_or(|at| now() - at > STALE_AFTER_SECS);
            }
            None => {
                if let Some(anchor) = anchor {
                    let currency = anchor.currency.clone();
                    let (left, estimate) = self.estimate(name, entry, anchor)?;
                    view.source = BalanceSource::Estimated;
                    view.amounts = vec![Money {
                        amount: left,
                        currency,
                    }];
                    view.as_of = Some(now());
                    view.estimate = Some(estimate);
                }
            }
        }
        Ok(view)
    }

    /// The balance of every registered provider, each with its source.
    pub fn balances(&self) -> Op<Vec<BalanceView>> {
        let snapshot = self.snapshot();
        let mut anchors: HashMap<String, Anchor> = self.store.anchors()?.into_iter().collect();
        snapshot
            .providers
            .iter()
            .map(|(name, entry)| self.balance_of(name, entry, anchors.remove(name)))
            .collect()
    }

    pub fn balance(&self, name: &str) -> Op<BalanceView> {
        let snapshot = self.snapshot();
        let entry = snapshot
            .providers
            .get(name)
            .ok_or_else(|| no_provider(name))?;
        let anchor = self
            .store
            .anchors()?
            .into_iter()
            .find(|(provider, _)| provider == name)
            .map(|(_, anchor)| anchor);
        self.balance_of(name, entry, anchor)
    }

    async fn read_balance(&self, name: &str, entry: &ProviderEntry) {
        let Some(probe) = entry.provider.balance.as_ref().filter(|p| p.uri.is_some()) else {
            return;
        };
        if lacks_key(entry) {
            return;
        }
        lock(&self.ledger.active).remove(name);
        let outcome = balance::read(entry, probe).await;
        let changed = {
            let mut held = lock(&self.ledger.held);
            let slot = held.entry(name.to_owned()).or_default();
            slot.asked = Some(Instant::now());
            match outcome {
                Ok(reading) => {
                    let at = now();
                    if let Ok(text) = serde_json::to_string(&reading)
                        && let Err(e) = self.store.save_balance_reading(name, &text, at)
                    {
                        tracing::error!(
                            provider = name,
                            error = format!("{e:#}"),
                            "could not save a balance reading"
                        );
                    }
                    let changed = slot.reading.as_ref() != Some(&reading) || slot.error.is_some();
                    slot.reading = Some(reading);
                    slot.as_of = Some(at);
                    slot.error = None;
                    changed
                }
                Err(message) => {
                    let changed = slot.error.as_ref() != Some(&message);
                    if changed {
                        tracing::warn!(provider = name, reason = %message, "could not read the provider's balance");
                    }
                    slot.error = Some(message);
                    changed
                }
            }
        };
        if changed {
            self.events.emit(EventKind::BalanceChanged {
                provider: name.to_owned(),
            });
        }
    }

    /// Ask the provider for its balance now.
    pub async fn refresh_balance(&self, actor: &str, name: &str) -> Op<BalanceView> {
        let snapshot = self.snapshot();
        let entry = snapshot
            .providers
            .get(name)
            .ok_or_else(|| no_provider(name))?;
        if !entry
            .provider
            .balance
            .as_ref()
            .is_some_and(|p| p.uri.is_some())
        {
            return Err(OpError::Invalid(format!(
                "provider {name:?} has no balance address to read; a starting balance can be entered for it instead"
            )));
        }
        self.read_balance(name, entry).await;
        let view = self.balance(name)?;
        self.store.audit(Audit {
            actor,
            action: "balance.refresh",
            target: name,
            detail: serde_json::json!({ "ok": view.error.is_none() }),
        })?;
        Ok(view)
    }

    /// Record a balance read off the provider's own site. From then on the
    /// gateway subtracts the cost of what it meters.
    pub fn set_anchor(&self, actor: &str, name: &str, req: SetAnchor) -> Op<BalanceView> {
        let snapshot = self.snapshot();
        let entry = snapshot
            .providers
            .get(name)
            .ok_or_else(|| no_provider(name))?;
        if entry.provider.balance.is_some() {
            return Err(OpError::Invalid(format!(
                "provider {name:?} has its own balance setting, so a starting balance would not be used"
            )));
        }
        let currency = req.currency.trim().to_ascii_uppercase();
        balance::check_currency(&currency).map_err(|e| OpError::Invalid(format!("{e:#}")))?;
        let at = req.at.unwrap_or_else(now);
        if at > now() + 60 {
            return Err(OpError::Invalid(
                "the starting balance is dated in the future".into(),
            ));
        }
        let anchor = Anchor {
            amount: req.amount,
            currency,
            at,
        };
        self.store.set_anchor(
            Audit {
                actor,
                action: "balance.set_anchor",
                target: name,
                detail: serde_json::json!({
                    "amount": anchor.amount, "currency": anchor.currency, "at": anchor.at
                }),
            },
            name,
            &anchor,
        )?;
        self.events.emit(EventKind::BalanceChanged {
            provider: name.to_owned(),
        });
        self.balance(name)
    }

    pub fn clear_anchor(&self, actor: &str, name: &str) -> Op<BalanceView> {
        if !self.snapshot().providers.contains_key(name) {
            return Err(no_provider(name));
        }
        let removed = self.store.clear_anchor(
            Audit {
                actor,
                action: "balance.clear_anchor",
                target: name,
                detail: serde_json::Value::Null,
            },
            name,
        )?;
        if !removed {
            return Err(OpError::NotFound(format!(
                "provider {name:?} has no starting balance"
            )));
        }
        self.events.emit(EventKind::BalanceChanged {
            provider: name.to_owned(),
        });
        self.balance(name)
    }

    // -- background work ----------------------------------------------------

    /// Providers whose balance should be read now.
    fn due(&self) -> Vec<(String, Arc<ProviderEntry>)> {
        let snapshot = self.snapshot();
        let held = lock(&self.ledger.held);
        let active = lock(&self.ledger.active);
        snapshot
            .providers
            .iter()
            .filter(|(_, entry)| {
                entry.enabled
                    && !lacks_key(entry)
                    && entry
                        .provider
                        .balance
                        .as_ref()
                        .is_some_and(|p| p.uri.is_some())
            })
            .filter(|(name, _)| match held.get(*name).and_then(|h| h.asked) {
                None => true,
                Some(asked) => {
                    let age = asked.elapsed();
                    age >= READ_WHEN_IDLE || (age >= READ_WHEN_ACTIVE && active.contains(*name))
                }
            })
            .map(|(name, entry)| (name.clone(), entry.clone()))
            .collect()
    }

    /// Keep the request log written and the balances fresh until the daemon
    /// starts shutting down.
    pub async fn run_background(self: Arc<Self>) {
        let mut closing = self.closing();
        let poller = {
            let gateway = self.clone();
            let mut closing = self.closing();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(POLL_TICK);
                loop {
                    tokio::select! {
                        _ = closing.wait_for(|closing| *closing) => break,
                        _ = tick.tick() => {}
                        _ = gateway.ledger.wake.notified() => {}
                    }
                    let due = gateway.due();
                    let reads = due
                        .iter()
                        .map(|(name, entry)| gateway.read_balance(name, entry));
                    futures_util::future::join_all(reads).await;
                }
            })
        };

        self.prune_requests();
        let mut flush = tokio::time::interval(FLUSH_EVERY);
        let mut last_prune = Instant::now();
        loop {
            tokio::select! {
                _ = closing.wait_for(|closing| *closing) => break,
                _ = flush.tick() => {}
            }
            self.flush_requests();
            self.flush_limits();
            self.flush_old_key_use();
            if last_prune.elapsed() >= PRUNE_EVERY {
                last_prune = Instant::now();
                self.prune_requests();
            }
        }
        poller.abort();
        self.flush_requests();
        self.flush_limits();
        self.flush_old_key_use();
    }
}

fn no_provider(name: &str) -> OpError {
    OpError::NotFound(format!("there is no provider {name:?}"))
}
