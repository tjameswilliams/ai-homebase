//! What a client key may send inference to.
//!
//! A scope is a list of rules. Each is `<provider>`, for every model of
//! that provider, or `<provider>/<pattern>`, for the models whose names
//! match; `*` alone is every provider and every model, including providers
//! registered later. Rules only allow: what no rule names is refused.
//!
//! A pattern is a model name in which `*` stands for any run of characters,
//! and is compared with the model as the request names it. Providers answer
//! to aliases and dated names, so `gpt-5` alone does not cover a dated
//! variant of it, and `gpt-5*` does.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use homebase_api::ALL_PROVIDERS;

use crate::config::{validate_mcp_server_name, validate_provider_name};

/// What a list of rules is about: it decides which names a rule may hold
/// and the words of a complaint about one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Providers and their models.
    Inference,
    /// Proxied MCP servers and their tools.
    Mcp,
}

impl Kind {
    /// What the part of a rule after the `/` names.
    fn part(self) -> &'static str {
        match self {
            Kind::Inference => "model",
            Kind::Mcp => "tool",
        }
    }
}

/// The longest pattern a rule may carry.
const PATTERN_LIMIT: usize = 200;
/// The most rules one key may have.
const RULES_LIMIT: usize = 200;

/// A model name in which `*` matches any run of characters, an empty one
/// included.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pattern(String);

impl Pattern {
    fn parse(text: &str, kind: Kind) -> Result<Self> {
        let part = kind.part();
        if text.is_empty() {
            let rule = match kind {
                Kind::Inference => "rule",
                Kind::Mcp => "grant",
            };
            bail!("a {rule} ends in '/' with no {part} after it");
        }
        if text.len() > PATTERN_LIMIT {
            bail!("a {part} pattern is longer than {PATTERN_LIMIT} characters");
        }
        if text.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!("the {part} pattern {text:?} contains a space or a control character");
        }
        Ok(Self(text.to_owned()))
    }

    /// True when the pattern is a name and nothing else.
    fn is_a_name(&self) -> bool {
        !self.0.contains('*')
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when the pattern names every model.
    fn is_any(&self) -> bool {
        !self.0.is_empty() && self.0.bytes().all(|b| b == b'*')
    }

    pub fn matches(&self, model: &str) -> bool {
        let mut pieces = self.0.split('*');
        // Without a `*` the pattern is the name itself.
        let first = pieces.next().unwrap_or("");
        let Some(mut rest) = model.strip_prefix(first) else {
            return false;
        };
        let mut last = None;
        for piece in pieces {
            if let Some(piece) = last.replace(piece) {
                // A piece between two `*`: the earliest place it fits leaves
                // the most room for what follows.
                match rest.find(piece) {
                    Some(at) => rest = &rest[at + piece.len()..],
                    None => return false,
                }
            }
        }
        match last {
            // No `*` at all: nothing may be left over.
            None => rest.is_empty(),
            Some(end) => rest.ends_with(end),
        }
    }
}

/// One rule, read: what it names, with nothing where it does not narrow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// `None` for every provider.
    pub provider: Option<String>,
    /// `None` for every model of the provider.
    pub model: Option<Pattern>,
}

impl Rule {
    /// Read `*`, `<provider>` or `<provider>/<model pattern>`.
    pub fn parse(rule: &str) -> Result<Self> {
        Self::parse_as(rule, Kind::Inference)
    }

    fn parse_as(rule: &str, kind: Kind) -> Result<Self> {
        if rule == ALL_PROVIDERS {
            return Ok(Self {
                provider: None,
                model: None,
            });
        }
        let (provider, pattern) = match rule.split_once('/') {
            Some((provider, pattern)) => (provider, Some(Pattern::parse(pattern, kind)?)),
            None => (rule, None),
        };
        if provider == ALL_PROVIDERS {
            match kind {
                Kind::Inference => bail!(
                    "{rule:?} names no provider; a rule is '*', a provider, or <provider>/<model pattern>"
                ),
                Kind::Mcp => bail!(
                    "{rule:?} names no MCP server; a grant is 'all', a server, or <server>/<tool pattern>"
                ),
            }
        }
        match kind {
            Kind::Inference => validate_provider_name(provider)?,
            Kind::Mcp => validate_mcp_server_name(provider)?,
        }
        Ok(Self {
            provider: Some(provider.to_owned()),
            // A pattern of nothing but `*` is every model.
            model: pattern.filter(|pattern| !pattern.is_any()),
        })
    }

    /// True when the rule covers a request to `provider` for `model`. A
    /// rule for some models covers only a request that names one of them.
    pub fn covers(&self, provider: &str, model: Option<&str>) -> bool {
        self.provider.as_deref().is_none_or(|name| name == provider)
            && self
                .model
                .as_ref()
                .is_none_or(|pattern| model.is_some_and(|model| pattern.matches(model)))
    }
}

/// The rule in its shortest written form.
impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.provider, &self.model) {
            (None, _) => f.write_str(ALL_PROVIDERS),
            (Some(provider), None) => f.write_str(provider),
            (Some(provider), Some(model)) => write!(f, "{provider}/{}", model.as_str()),
        }
    }
}

/// True when one of `patterns` matches `model`.
pub fn allows(patterns: &[Pattern], model: &str) -> bool {
    patterns.iter().any(|pattern| pattern.matches(model))
}

/// What a key may reach at one provider.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Models {
    Every,
    Matching(Vec<Pattern>),
}

/// What a key may reach at a provider, as the proxy needs to know it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access<'a> {
    /// Nothing there.
    Refused,
    /// Every model: no request needs reading to decide.
    Every,
    /// Only models that match: a request has to say which it is for.
    Matching(&'a [Pattern]),
}

/// A client key's scope. The default reaches nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scope {
    everything: bool,
    providers: BTreeMap<String, Models>,
}

impl Scope {
    /// Every provider and every model: what a key had before scopes existed.
    pub fn everything() -> Self {
        Self {
            everything: true,
            providers: BTreeMap::new(),
        }
    }

    /// Read rules as an administrator wrote them. A rule made redundant by a
    /// wider one is dropped, so the result reads back in its shortest form.
    pub fn parse<S: AsRef<str>>(rules: &[S]) -> Result<Self> {
        Self::parse_as(rules, Kind::Inference)
    }

    /// Read the proxied MCP servers a client key was granted, in the same
    /// form: `*` for every server, `<server>` for all of one, and
    /// `<server>/<pattern>` for its tools whose names match. Here the
    /// scope's providers are servers and its models are tools.
    pub fn parse_grants<S: AsRef<str>>(grants: &[S]) -> Result<Self> {
        Self::parse_as(grants, Kind::Mcp)
    }

    fn parse_as<S: AsRef<str>>(rules: &[S], kind: Kind) -> Result<Self> {
        if rules.len() > RULES_LIMIT {
            match kind {
                Kind::Inference => bail!("a client key may have at most {RULES_LIMIT} rules"),
                Kind::Mcp => bail!("a client key may have at most {RULES_LIMIT} grants"),
            }
        }
        let mut scope = Self::default();
        for rule in rules {
            let Rule { provider, model } = Rule::parse_as(rule.as_ref(), kind)?;
            let Some(provider) = provider else {
                scope.everything = true;
                continue;
            };
            let models = scope
                .providers
                .entry(provider)
                .or_insert_with(|| Models::Matching(Vec::new()));
            match (model, &mut *models) {
                (Some(pattern), Models::Matching(patterns)) => {
                    if !patterns.contains(&pattern) {
                        patterns.push(pattern);
                    }
                }
                (_, models) => *models = Models::Every,
            }
        }
        if scope.everything {
            scope.providers.clear();
        }
        for models in scope.providers.values_mut() {
            if let Models::Matching(patterns) = models {
                patterns.sort();
            }
        }
        Ok(scope)
    }

    /// The rules of this scope, sorted, as [`Scope::parse`] reads them.
    pub fn rules(&self) -> Vec<String> {
        if self.everything {
            return vec![ALL_PROVIDERS.to_owned()];
        }
        let mut rules = Vec::new();
        for (provider, models) in &self.providers {
            match models {
                Models::Every => rules.push(provider.clone()),
                Models::Matching(patterns) => {
                    rules.extend(
                        patterns
                            .iter()
                            .map(|p| format!("{provider}/{}", p.as_str())),
                    );
                }
            }
        }
        rules
    }

    pub fn is_everything(&self) -> bool {
        self.everything
    }

    /// The providers the rules name. Empty for a scope of everything.
    pub fn named_providers(&self) -> impl Iterator<Item = &str> {
        self.providers.keys().map(String::as_str)
    }

    pub fn access(&self, provider: &str) -> Access<'_> {
        if self.everything {
            return Access::Every;
        }
        match self.providers.get(provider) {
            None => Access::Refused,
            Some(Models::Every) => Access::Every,
            Some(Models::Matching(patterns)) => Access::Matching(patterns),
        }
    }

    /// True when this scope lets through everything `other` does, as far
    /// as that can be told without knowing every name: a pattern counts as
    /// covered by the same pattern, or, where it is a plain name, by a
    /// pattern that matches the name. When this is false, `other` may be
    /// wider.
    pub fn covers(&self, other: &Scope) -> bool {
        if other.everything {
            return self.everything;
        }
        other
            .providers
            .iter()
            .all(|(provider, models)| match (self.access(provider), models) {
                (Access::Every, _) => true,
                (Access::Refused, _) | (Access::Matching(_), Models::Every) => false,
                (Access::Matching(mine), Models::Matching(theirs)) => theirs
                    .iter()
                    .all(|p| mine.contains(p) || (p.is_a_name() && allows(mine, p.as_str()))),
            })
    }

    /// Whether the key may be shown that `model` exists at `provider`.
    pub fn reaches(&self, provider: &str, model: &str) -> bool {
        match self.access(provider) {
            Access::Refused => false,
            Access::Every => true,
            Access::Matching(patterns) => allows(patterns, model),
        }
    }
}

/// A rule as the two columns it is stored in: the provider, and the model
/// pattern, each `*` where the rule does not narrow it.
pub fn rule_columns(rule: &str) -> (&str, &str) {
    if rule == ALL_PROVIDERS {
        return (ALL_PROVIDERS, "*");
    }
    rule.split_once('/').unwrap_or((rule, "*"))
}

/// The rule two stored columns stand for.
pub fn rule_of(provider: &str, model: &str) -> String {
    match (provider, model) {
        (ALL_PROVIDERS, _) => ALL_PROVIDERS.to_owned(),
        (provider, "*") => provider.to_owned(),
        (provider, model) => format!("{provider}/{model}"),
    }
}

/// The word for a scope in a sentence or a table.
pub fn in_words(rules: &[String]) -> String {
    if rules.iter().any(|rule| rule == ALL_PROVIDERS) {
        "everything".to_owned()
    } else if rules.is_empty() {
        "nothing".to_owned()
    } else {
        rules.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(text: &str) -> Pattern {
        Pattern::parse(text, Kind::Inference).unwrap()
    }

    #[test]
    fn a_pattern_is_a_name_with_stars_for_any_run_of_characters() {
        assert!(pattern("gpt-5").matches("gpt-5"));
        assert!(!pattern("gpt-5").matches("gpt-5-mini"));
        assert!(!pattern("gpt-5").matches("x-gpt-5"));
        assert!(!pattern("gpt-5").matches(""));

        assert!(pattern("gpt-5*").matches("gpt-5"));
        assert!(pattern("gpt-5*").matches("gpt-5-mini-2026-08-07"));
        assert!(!pattern("gpt-5*").matches("gpt-4"));

        assert!(pattern("*-mini").matches("gpt-5-mini"));
        assert!(!pattern("*-mini").matches("gpt-5-mini-high"));

        assert!(pattern("claude-*-5*").matches("claude-sonnet-5"));
        assert!(pattern("claude-*-5*").matches("claude-opus-5-6"));
        assert!(!pattern("claude-*-5*").matches("claude-5"));
        // The end is matched against what the middle pieces left over.
        assert!(pattern("a*b*b").matches("abb"));
        assert!(pattern("a*b*b").matches("a-b-b-b"));
        assert!(!pattern("a*b*b").matches("ab"));
        assert!(pattern("a*a").matches("aa"));
        assert!(!pattern("a*a").matches("a"));

        assert!(pattern("*").matches(""));
        assert!(pattern("*").matches("anything/at:all"));
        assert!(pattern("anthropic/*").matches("anthropic/claude-sonnet-5"));
        // Names are compared as written.
        assert!(!pattern("GPT-5").matches("gpt-5"));
        assert!(pattern("ünï*").matches("ünïcode"));
    }

    #[test]
    fn rules_are_read_into_their_shortest_form() {
        let scope =
            Scope::parse(&["openai/gpt-5*", "anthropic", "openai/gpt-5*", "openai/o4"]).unwrap();
        assert_eq!(scope.rules(), ["anthropic", "openai/gpt-5*", "openai/o4"]);
        assert_eq!(
            scope.named_providers().collect::<Vec<_>>(),
            ["anthropic", "openai"]
        );

        // The whole provider makes its narrower rules redundant, whichever
        // comes first; so does a pattern of nothing but stars.
        for rules in [
            ["openai", "openai/gpt-5*"],
            ["openai/gpt-5*", "openai"],
            ["openai/gpt-5*", "openai/*"],
            ["openai/**", "openai/gpt-5*"],
        ] {
            assert_eq!(
                Scope::parse(&rules).unwrap().rules(),
                ["openai"],
                "{rules:?}"
            );
        }
        // And everything makes every other rule redundant.
        let all = Scope::parse(&["openai/gpt-5*", "*", "anthropic"]).unwrap();
        assert!(all.is_everything());
        assert_eq!(all.rules(), ["*"]);
        assert_eq!(all, Scope::everything());

        let none = Scope::parse::<&str>(&[]).unwrap();
        assert!(none.rules().is_empty());
        assert_eq!(none, Scope::default());

        // The split is at the first slash: the rest is the model.
        let routed = Scope::parse(&["openrouter/anthropic/*"]).unwrap();
        assert_eq!(routed.rules(), ["openrouter/anthropic/*"]);
        assert!(routed.reaches("openrouter", "anthropic/claude-sonnet-5"));
        assert!(!routed.reaches("openrouter", "openai/gpt-5"));
    }

    #[test]
    fn rules_that_cannot_mean_anything_are_refused() {
        for rule in [
            "",
            "openai/",
            "*/gpt-5",
            "Open AI",
            "v1",
            "mcp/x",
            "openai/gpt 5",
            "openai/gpt\n5",
        ] {
            assert!(Scope::parse(&[rule]).is_err(), "{rule:?}");
        }
        let long = format!("openai/{}", "x".repeat(PATTERN_LIMIT + 1));
        assert!(Scope::parse(&[long]).is_err());
        let many: Vec<String> = (0..=RULES_LIMIT).map(|i| format!("openai/m{i}")).collect();
        assert!(Scope::parse(&many).is_err());
    }

    #[test]
    fn access_is_refused_unless_a_rule_gives_it() {
        let scope = Scope::parse(&["openai/gpt-5*", "openai/o4", "anthropic"]).unwrap();
        assert_eq!(scope.access("deepseek"), Access::Refused);
        assert_eq!(scope.access("anthropic"), Access::Every);
        let Access::Matching(patterns) = scope.access("openai") else {
            panic!("openai is limited to some models");
        };
        assert!(allows(patterns, "gpt-5-mini"));
        assert!(allows(patterns, "o4"));
        assert!(!allows(patterns, "o4-mini"));

        assert!(scope.reaches("anthropic", "whatever"));
        assert!(scope.reaches("openai", "gpt-5"));
        assert!(!scope.reaches("openai", "gpt-4"));
        assert!(!scope.reaches("deepseek", "gpt-5"));

        assert_eq!(Scope::everything().access("anything"), Access::Every);
        assert_eq!(Scope::default().access("openai"), Access::Refused);
    }

    #[test]
    fn rules_round_trip_through_their_two_columns() {
        for rule in ["*", "openai", "openai/gpt-5*", "openrouter/anthropic/*"] {
            let (provider, model) = rule_columns(rule);
            assert_eq!(rule_of(provider, model), rule);
        }
        assert_eq!(rule_columns("openai"), ("openai", "*"));
        assert_eq!(rule_columns("openrouter/a/b"), ("openrouter", "a/b"));
    }

    #[test]
    fn a_scope_is_put_in_words() {
        assert_eq!(in_words(&["*".to_owned()]), "everything");
        assert_eq!(in_words(&[]), "nothing");
        assert_eq!(
            in_words(&["anthropic".to_owned(), "openai/gpt-5*".to_owned()]),
            "anthropic, openai/gpt-5*"
        );
    }
}
