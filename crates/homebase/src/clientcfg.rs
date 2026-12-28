//! Ready-to-paste settings that point a harness at a provider through the
//! gateway. The snippets never contain a key: they read it from the
//! `HOMEBASE_CLIENT_KEY` environment variable.

use homebase_api::{ClientConfig, ProviderView, Snippet};

const KEY_VAR: &str = "HOMEBASE_CLIENT_KEY";

pub fn build(
    provider: &ProviderView,
    gateway_url: &str,
    model: Option<&str>,
    open_access: bool,
) -> ClientConfig {
    let name = &provider.name;
    let model = model.unwrap_or("<model-id>");
    let mut snippets = Vec::new();
    let mut notes = Vec::new();

    if provider.spec.anthropic.is_some() {
        snippets.push(Snippet {
            harness: "claude-code".into(),
            title: "Claude Code (environment variables)".into(),
            language: "sh".into(),
            content: format!(
                "export ANTHROPIC_BASE_URL=\"{gateway_url}/{name}\"\n\
                 export ANTHROPIC_AUTH_TOKEN=\"${KEY_VAR}\"\n\
                 export ANTHROPIC_MODEL=\"{model}\"\n"
            ),
        });
        notes.push(
            "Claude Code lists only model IDs that contain 'claude' or 'anthropic'; for any other model, set ANTHROPIC_MODEL as shown."
                .into(),
        );
    }
    if provider.spec.openai.is_some() {
        snippets.push(Snippet {
            harness: "codex".into(),
            title: "Codex (~/.codex/config.toml)".into(),
            language: "toml".into(),
            content: format!(
                "model_provider = \"homebase-{name}\"\n\
                 model = \"{model}\"\n\
                 \n\
                 [model_providers.homebase-{name}]\n\
                 name = \"{name} via homebase\"\n\
                 base_url = \"{gateway_url}/{name}/v1\"\n\
                 env_key = \"{KEY_VAR}\"\n\
                 wire_api = \"responses\"\n"
            ),
        });
        snippets.push(Snippet {
            harness: "openai".into(),
            title: "OpenAI-compatible clients (environment variables)".into(),
            language: "sh".into(),
            content: format!(
                "export OPENAI_BASE_URL=\"{gateway_url}/{name}/v1\"\n\
                 export OPENAI_API_KEY=\"${KEY_VAR}\"\n"
            ),
        });
        notes.push(
            "Codex speaks only the Responses format, so it works with providers that serve /responses."
                .into(),
        );
    }
    if provider.spec.openai.is_some() || provider.spec.anthropic.is_some() {
        snippets.push(Snippet {
            harness: "curl".into(),
            title: "Check the connection".into(),
            language: "sh".into(),
            content: format!(
                "curl -sS \"{gateway_url}/{name}/v1/models\" -H \"Authorization: Bearer ${KEY_VAR}\"\n"
            ),
        });
    }
    if provider.spec.raw.is_some() {
        notes.push(format!(
            "This provider's own API is reachable under {gateway_url}/{name}/ with the client key as a Bearer token."
        ));
    }

    notes.push(if open_access {
        format!(
            "No client key exists yet, so this gateway accepts loopback requests with any value in {KEY_VAR}."
        )
    } else {
        format!("Set {KEY_VAR} to a client key created with: homebase client add <name>")
    });
    if model == "<model-id>" {
        notes.push(format!(
            "Replace <model-id> with one of: homebase provider models {name}"
        ));
    }
    if !provider.enabled {
        notes.push("This provider is currently disabled.".into());
    }

    ClientConfig {
        provider: name.clone(),
        gateway_url: gateway_url.to_owned(),
        snippets,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebase_api::{ProviderSpec, Source, SurfaceSpec};

    fn view(openai: bool, anthropic: bool) -> ProviderView {
        ProviderView {
            name: "deepseek".into(),
            source: Source::Stored,
            template: None,
            enabled: true,
            spec: ProviderSpec {
                openai: openai.then(|| SurfaceSpec::new("https://a")),
                anthropic: anthropic.then(|| SurfaceSpec::new("https://a/anthropic")),
                ..ProviderSpec::default()
            },
            has_key: true,
            key: None,
            signing: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn snippets_match_the_surfaces_a_provider_has() {
        let both = build(&view(true, true), "https://gw.example", Some("m-1"), false);
        let harnesses: Vec<&str> = both.snippets.iter().map(|s| s.harness.as_str()).collect();
        assert_eq!(harnesses, ["claude-code", "codex", "openai", "curl"]);

        let claude = &both.snippets[0].content;
        assert!(claude.contains("ANTHROPIC_BASE_URL=\"https://gw.example/deepseek\""));
        assert!(claude.contains("ANTHROPIC_AUTH_TOKEN=\"$HOMEBASE_CLIENT_KEY\""));
        assert!(claude.contains("ANTHROPIC_MODEL=\"m-1\""));

        // The Codex snippet is valid TOML with the keys Codex reads.
        let codex: toml::Table = toml::from_str(&both.snippets[1].content).unwrap();
        assert_eq!(codex["model_provider"].as_str(), Some("homebase-deepseek"));
        let provider = &codex["model_providers"]["homebase-deepseek"];
        assert_eq!(
            provider["base_url"].as_str(),
            Some("https://gw.example/deepseek/v1")
        );
        assert_eq!(provider["wire_api"].as_str(), Some("responses"));
        assert_eq!(provider["env_key"].as_str(), Some("HOMEBASE_CLIENT_KEY"));

        let anthropic_only = build(&view(false, true), "http://127.0.0.1:8787", None, true);
        let harnesses: Vec<&str> = anthropic_only
            .snippets
            .iter()
            .map(|s| s.harness.as_str())
            .collect();
        assert_eq!(harnesses, ["claude-code", "curl"]);
        assert!(
            anthropic_only
                .notes
                .iter()
                .any(|n| n.contains("<model-id>"))
        );
        assert!(
            anthropic_only
                .notes
                .iter()
                .any(|n| n.contains("No client key exists"))
        );
    }
}
