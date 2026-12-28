//! Figures for a monitoring system to collect, in the Prometheus text
//! format: what has passed through since the gateway started, and where
//! each client key stands against its limits.
//!
//! Counted in memory and never written down: a counter starts from nothing
//! when the gateway does, which is what a collector expects of one. The
//! request log and `homebase usage` are where totals that outlast a restart
//! live.

use std::collections::BTreeMap;
use std::fmt::{Display, Write as _};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use homebase_api::{Decimal, RequestSummary};

use crate::gateway::Gateway;
use crate::store::now;

/// What a collector is told the page is.
pub(crate) const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// How many models one counter keeps apart. A provider names the model in
/// its answer, so this is a bound on what a provider can make the gateway
/// remember; what is beyond it is counted under the model `other`.
const MODELS_KEPT: usize = 2_000;

/// Upper bounds, in seconds, of the groups a request's duration is counted
/// in. A streamed answer lasts as long as it is read, and a session as long
/// as it is open, so the scale is long.
const DURATION_BOUNDS: [f64; 13] = [
    0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0,
];

#[derive(Default)]
struct Durations {
    /// How many fell in each group, not counting the groups below it.
    groups: [u64; DURATION_BOUNDS.len()],
    count: u64,
    ms: u64,
}

type Route = (String, String, String);

#[derive(Default)]
struct Counted {
    /// By provider, surface, client and status.
    requests: BTreeMap<(String, String, String, u16), u64>,
    /// Requests whose answer did not arrive whole, by provider, surface and
    /// client.
    cut_short: BTreeMap<Route, u64>,
    /// Bytes of answers passed back, by provider, surface and client.
    bytes: BTreeMap<Route, u64>,
    /// By provider and surface.
    durations: BTreeMap<(String, String), Durations>,
    /// By provider, client, model and kind of token.
    tokens: BTreeMap<(String, String, String, &'static str), u64>,
    /// By provider, client, model and currency.
    cost: BTreeMap<(String, String, String, String), Decimal>,
    /// Answers the gateway gave itself, by kind and status.
    own_answers: BTreeMap<(&'static str, u16), u64>,
}

pub(crate) struct Metrics {
    started: i64,
    open: AtomicI64,
    counted: Mutex<Counted>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: now(),
            open: AtomicI64::new(0),
            counted: Mutex::default(),
        }
    }
}

/// A request that has been sent on and has not ended. Counted while this is
/// held.
pub(crate) struct Open(Arc<Metrics>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Metrics {
    fn counted(&self) -> std::sync::MutexGuard<'_, Counted> {
        self.counted.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn open(self: &Arc<Self>) -> Open {
        self.open.fetch_add(1, Ordering::Relaxed);
        Open(self.clone())
    }

    /// An answer the gateway gave itself.
    pub(crate) fn own_answer(&self, kind: &'static str, status: u16) {
        *self
            .counted()
            .own_answers
            .entry((kind, status))
            .or_default() += 1;
    }

    /// A request that has ended. `part` is one more model's share of a
    /// session that was already counted: its usage is added and nothing
    /// else.
    pub(crate) fn request(
        &self,
        summary: &RequestSummary,
        cost: Option<&(Decimal, String)>,
        part: bool,
    ) {
        let mut counted = self.counted();
        let route = || {
            (
                summary.provider.clone(),
                summary.surface.clone(),
                summary.client.clone(),
            )
        };
        if !part {
            let (provider, surface, client) = route();
            *counted
                .requests
                .entry((provider, surface, client, summary.status))
                .or_default() += 1;
            if !summary.completed {
                *counted.cut_short.entry(route()).or_default() += 1;
            }
            let bytes = counted.bytes.entry(route()).or_default();
            *bytes = bytes.saturating_add(summary.bytes);
            let durations = counted
                .durations
                .entry((summary.provider.clone(), summary.surface.clone()))
                .or_default();
            let seconds = summary.ms as f64 / 1000.0;
            if let Some(group) = DURATION_BOUNDS.iter().position(|bound| seconds <= *bound) {
                durations.groups[group] += 1;
            }
            durations.count += 1;
            durations.ms = durations.ms.saturating_add(summary.ms);
        }
        let Some(usage) = &summary.usage else {
            return;
        };
        let model = usage.model.clone().unwrap_or_default();
        let kinds = [
            ("input", usage.input_tokens),
            ("output", usage.output_tokens),
            ("cache_read", usage.cache_read_tokens),
            ("cache_write", usage.cache_write_tokens),
        ];
        for (kind, tokens) in kinds {
            let Some(tokens) = tokens.filter(|tokens| *tokens > 0) else {
                continue;
            };
            let mut key = (
                summary.provider.clone(),
                summary.client.clone(),
                model.clone(),
                kind,
            );
            if counted.tokens.len() >= MODELS_KEPT * kinds.len()
                && !counted.tokens.contains_key(&key)
            {
                key.2 = "other".to_owned();
            }
            let total = counted.tokens.entry(key).or_default();
            *total = total.saturating_add(tokens);
        }
        if let Some((amount, currency)) = cost {
            let mut key = (
                summary.provider.clone(),
                summary.client.clone(),
                model,
                currency.clone(),
            );
            if counted.cost.len() >= MODELS_KEPT && !counted.cost.contains_key(&key) {
                key.2 = "other".to_owned();
            }
            let total = counted.cost.entry(key).or_insert(Decimal::ZERO);
            // A sum too large to hold stays where it is.
            *total = total.checked_add(*amount).unwrap_or(*total);
        }
    }
}

/// The page being written.
#[derive(Default)]
struct Page(String);

impl Page {
    /// Start a figure: its name, what kind it is and what it means.
    fn figure(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    fn value(&mut self, name: &str, labels: &[(&str, &str)], value: impl Display) {
        self.0.push_str(name);
        if !labels.is_empty() {
            self.0.push('{');
            for (index, (label, text)) in labels.iter().enumerate() {
                if index > 0 {
                    self.0.push(',');
                }
                let _ = write!(self.0, "{label}=\"");
                for c in text.chars() {
                    match c {
                        '\\' => self.0.push_str("\\\\"),
                        '"' => self.0.push_str("\\\""),
                        '\n' => self.0.push_str("\\n"),
                        c => self.0.push(c),
                    }
                }
                self.0.push('"');
            }
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }
}

/// One figure of a limit, as it is written on the page.
type Figure = fn(&homebase_api::LimitView) -> String;

/// A bound of a duration group as a collector expects it written.
fn bound(seconds: f64) -> String {
    format!("{seconds}")
}

impl Gateway {
    /// Everything the gateway counts, as a monitoring system reads it.
    pub fn metrics_text(&self) -> String {
        let mut page = Page::default();
        let metrics = &self.metrics;

        page.figure(
            "homebase_build_info",
            "gauge",
            "Always 1; the version is in the label.",
        );
        page.value(
            "homebase_build_info",
            &[("version", env!("CARGO_PKG_VERSION"))],
            1,
        );
        page.figure(
            "homebase_start_time_seconds",
            "gauge",
            "When the gateway started, in Unix seconds. Every counter here starts from nothing then.",
        );
        page.value("homebase_start_time_seconds", &[], metrics.started);
        page.figure(
            "homebase_requests_open",
            "gauge",
            "Requests sent on to a provider or an MCP server that have not ended, sessions included.",
        );
        page.value(
            "homebase_requests_open",
            &[],
            metrics.open.load(Ordering::Relaxed).max(0),
        );

        let counted = metrics.counted();
        page.figure(
            "homebase_requests_total",
            "counter",
            "Requests sent on that have ended, by the status the client was given. For the surface mcp the provider is the MCP server.",
        );
        for ((provider, surface, client, status), count) in &counted.requests {
            page.value(
                "homebase_requests_total",
                &[
                    ("provider", provider),
                    ("surface", surface),
                    ("client", client),
                    ("status", &status.to_string()),
                ],
                count,
            );
        }
        page.figure(
            "homebase_requests_cut_short_total",
            "counter",
            "Of those, the ones whose answer did not arrive whole: the client left, or the provider failed part way.",
        );
        for ((provider, surface, client), count) in &counted.cut_short {
            page.value(
                "homebase_requests_cut_short_total",
                &[
                    ("provider", provider),
                    ("surface", surface),
                    ("client", client),
                ],
                count,
            );
        }
        page.figure(
            "homebase_response_bytes_total",
            "counter",
            "Bytes of answers passed back to clients; for a session, the bytes both ways.",
        );
        for ((provider, surface, client), bytes) in &counted.bytes {
            page.value(
                "homebase_response_bytes_total",
                &[
                    ("provider", provider),
                    ("surface", surface),
                    ("client", client),
                ],
                bytes,
            );
        }
        page.figure(
            "homebase_request_duration_seconds",
            "histogram",
            "How long a request took from being sent on to its last byte; for a session, how long it was open.",
        );
        for ((provider, surface), durations) in &counted.durations {
            let labels = [
                ("provider", provider.as_str()),
                ("surface", surface.as_str()),
            ];
            let mut within = 0;
            for (group, upper) in durations.groups.iter().zip(DURATION_BOUNDS) {
                within += group;
                let upper = bound(upper);
                page.value(
                    "homebase_request_duration_seconds_bucket",
                    &[labels[0], labels[1], ("le", &upper)],
                    within,
                );
            }
            page.value(
                "homebase_request_duration_seconds_bucket",
                &[labels[0], labels[1], ("le", "+Inf")],
                durations.count,
            );
            page.value(
                "homebase_request_duration_seconds_sum",
                &labels,
                durations.ms as f64 / 1000.0,
            );
            page.value(
                "homebase_request_duration_seconds_count",
                &labels,
                durations.count,
            );
        }
        page.figure(
            "homebase_tokens_total",
            "counter",
            "Tokens the providers' answers reported, by kind: input, output, cache_read, cache_write. The kinds do not overlap.",
        );
        for ((provider, client, model, kind), tokens) in &counted.tokens {
            page.value(
                "homebase_tokens_total",
                &[
                    ("provider", provider),
                    ("client", client),
                    ("model", model),
                    ("kind", kind),
                ],
                tokens,
            );
        }
        page.figure(
            "homebase_cost_total",
            "counter",
            "What requests cost, by the provider's own figure or the prices set for the provider. Requests that neither covers are not in it.",
        );
        for ((provider, client, model, currency), amount) in &counted.cost {
            page.value(
                "homebase_cost_total",
                &[
                    ("provider", provider),
                    ("client", client),
                    ("model", model),
                    ("currency", currency),
                ],
                amount,
            );
        }
        page.figure(
            "homebase_own_answers_total",
            "counter",
            "Answers the gateway gave itself on the network listener, by kind: refusals of a key, a scope or a limit, and failures to reach a provider.",
        );
        for ((kind, status), count) in &counted.own_answers {
            page.value(
                "homebase_own_answers_total",
                &[("kind", kind), ("status", &status.to_string())],
                count,
            );
        }
        drop(counted);

        page.figure(
            "homebase_request_log_left_out_total",
            "counter",
            "Finished requests left out of the request log because it was not being written fast enough.",
        );
        page.value(
            "homebase_request_log_left_out_total",
            &[],
            self.ledger.left_out(),
        );

        // Where each key stands against its limits, as `homebase client
        // limits` shows it.
        let snapshot = self.snapshot();
        let now = now();
        let standing: Vec<_> = snapshot
            .clients
            .iter()
            .flat_map(|client| {
                client
                    .limits
                    .iter()
                    .map(move |limit| (client.name.as_str(), self.limits.view(limit, now)))
            })
            .collect();
        let figures: [(&str, &str, Figure); 3] = [
            (
                "homebase_limit_amount",
                "What a client key may use in one period under a limit: requests, tokens or money.",
                |view| view.limit.amount.to_string(),
            ),
            (
                "homebase_limit_used",
                "What has been counted under the limit in its current period.",
                |view| view.used.to_string(),
            ),
            (
                "homebase_limit_uncounted",
                "Answers under the limit in its current period that could not be counted: their usage could not be read or priced.",
                |view| view.unmetered.to_string(),
            ),
        ];
        for (name, help, figure) in figures {
            page.figure(name, "gauge", help);
            for (client, view) in &standing {
                page.value(
                    name,
                    &[
                        ("client", client),
                        ("rule", &view.limit.rule),
                        ("metric", view.limit.metric.as_str()),
                        ("period", view.limit.period.as_str()),
                        ("currency", view.limit.currency.as_deref().unwrap_or("")),
                    ],
                    figure(view),
                );
            }
        }
        page.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebase_api::Usage;

    fn request(provider: &str, client: &str, status: u16, ms: u64) -> RequestSummary {
        RequestSummary {
            provider: provider.into(),
            surface: "openai".into(),
            client: client.into(),
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            status,
            bytes: 100,
            ms,
            completed: true,
            usage: None,
            rpc_method: None,
            rpc_name: None,
            remote: None,
        }
    }

    #[test]
    fn a_label_is_written_so_that_it_cannot_end_itself() {
        let mut page = Page::default();
        page.value("x", &[("a", "say \"hi\"\\\nthere"), ("b", "")], 3);
        assert_eq!(page.0, "x{a=\"say \\\"hi\\\"\\\\\\nthere\",b=\"\"} 3\n");
        let mut page = Page::default();
        page.value("y", &[], 0.5);
        assert_eq!(page.0, "y 0.5\n");
    }

    #[test]
    fn what_passes_is_counted_once_and_a_part_of_a_session_adds_only_what_it_used() {
        let metrics = Metrics::default();
        let mut first = request("openai", "ci", 200, 40);
        first.usage = Some(Usage {
            model: Some("gpt-5".into()),
            input_tokens: Some(10),
            output_tokens: Some(5),
            cache_read_tokens: Some(0),
            ..Usage::default()
        });
        let cost = ("0.25".parse().unwrap(), "USD".to_owned());
        metrics.request(&first, Some(&cost), false);
        metrics.request(&first, Some(&cost), false);
        let mut cut = request("openai", "ci", 200, 2_000);
        cut.completed = false;
        metrics.request(&cut, None, false);
        metrics.request(&request("openai", "ci", 502, 700_000), None, false);
        // One more model's share of a session.
        let mut part = request("openai", "ci", 101, 9_000);
        part.usage = Some(Usage {
            model: Some("gpt-5-mini".into()),
            output_tokens: Some(7),
            ..Usage::default()
        });
        metrics.request(&part, None, true);
        metrics.own_answer("limit_reached", 429);
        metrics.own_answer("limit_reached", 429);

        let counted = metrics.counted();
        let route = ("openai".to_owned(), "openai".to_owned(), "ci".to_owned());
        assert_eq!(
            counted.requests,
            BTreeMap::from([
                ((route.0.clone(), route.1.clone(), route.2.clone(), 200), 3),
                ((route.0.clone(), route.1.clone(), route.2.clone(), 502), 1),
            ])
        );
        assert_eq!(counted.cut_short[&route], 1);
        assert_eq!(counted.bytes[&route], 400);
        let durations = &counted.durations[&("openai".to_owned(), "openai".to_owned())];
        // 0.04 s twice, 2 s once, and one longer than every bound.
        assert_eq!(durations.groups[0], 2);
        assert_eq!(durations.groups[5], 1);
        assert_eq!(durations.groups.iter().sum::<u64>(), 3);
        assert_eq!((durations.count, durations.ms), (4, 702_080));
        let tokens = |model: &str, kind: &'static str| {
            counted
                .tokens
                .get(&("openai".to_owned(), "ci".to_owned(), model.to_owned(), kind))
                .copied()
        };
        assert_eq!(tokens("gpt-5", "input"), Some(20));
        assert_eq!(tokens("gpt-5", "output"), Some(10));
        // Nothing is kept for a kind of which there was none.
        assert_eq!(tokens("gpt-5", "cache_read"), None);
        assert_eq!(tokens("gpt-5-mini", "output"), Some(7));
        assert_eq!(
            counted
                .cost
                .values()
                .map(Decimal::to_string)
                .collect::<Vec<_>>(),
            ["0.5"]
        );
        assert_eq!(counted.own_answers[&("limit_reached", 429)], 2);
    }

    #[test]
    fn a_request_is_open_while_it_is_held() {
        let metrics = Arc::new(Metrics::default());
        let (a, b) = (metrics.open(), metrics.open());
        assert_eq!(metrics.open.load(Ordering::Relaxed), 2);
        drop(a);
        assert_eq!(metrics.open.load(Ordering::Relaxed), 1);
        drop(b);
        assert_eq!(metrics.open.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn models_beyond_what_is_kept_are_counted_together() {
        let metrics = Metrics::default();
        for n in 0..MODELS_KEPT * 4 + 50 {
            let mut one = request("openai", "ci", 200, 1);
            one.usage = Some(Usage {
                model: Some(format!("model-{n}")),
                output_tokens: Some(1),
                ..Usage::default()
            });
            metrics.request(&one, None, false);
        }
        let counted = metrics.counted();
        assert_eq!(counted.tokens.len(), MODELS_KEPT * 4 + 1);
        let other = (
            "openai".to_owned(),
            "ci".to_owned(),
            "other".to_owned(),
            "output",
        );
        assert_eq!(counted.tokens[&other], 50);
    }
}
