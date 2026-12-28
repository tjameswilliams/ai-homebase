//! Built-in provider templates. Each is a data file under `templates/`;
//! adding a provider is a contribution to that folder, not a code change.

use anyhow::{Context, Result};
use homebase_api::{ProviderSpec, TemplateView};
use serde::Deserialize;

use crate::config::resolve_provider;

const BUILT_IN: &[(&str, &str)] = &[
    ("anthropic", include_str!("../templates/anthropic.toml")),
    ("bedrock", include_str!("../templates/bedrock.toml")),
    ("deepseek", include_str!("../templates/deepseek.toml")),
    ("moonshot", include_str!("../templates/moonshot.toml")),
    ("openai", include_str!("../templates/openai.toml")),
    ("openrouter", include_str!("../templates/openrouter.toml")),
    ("zai", include_str!("../templates/zai.toml")),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateFile {
    display_name: String,
    docs_url: Option<String>,
    key_url: Option<String>,
    #[serde(default = "yes")]
    needs_key: bool,
    #[serde(default)]
    notes: Vec<String>,
    spec: ProviderSpec,
}

fn yes() -> bool {
    true
}

pub fn parse(id: &str, text: &str) -> Result<TemplateView> {
    let file: TemplateFile =
        toml::from_str(text).with_context(|| format!("parsing template {id:?}"))?;
    resolve_provider(&file.spec, None).with_context(|| format!("template {id:?}"))?;
    Ok(TemplateView {
        id: id.to_owned(),
        display_name: file.display_name,
        docs_url: file.docs_url,
        key_url: file.key_url,
        needs_key: file.needs_key,
        notes: file.notes,
        spec: file.spec,
    })
}

pub fn built_in() -> Result<Vec<TemplateView>> {
    BUILT_IN.iter().map(|(id, text)| parse(id, text)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_template_is_valid_and_uses_https() {
        let templates = built_in().unwrap();
        assert_eq!(templates.len(), BUILT_IN.len());
        for t in &templates {
            for (kind, surface) in t.spec.surfaces() {
                assert!(
                    surface.base_url.starts_with("https://"),
                    "{}: {kind} base URL is not https",
                    t.id
                );
            }
        }
        // A balance address is always somewhere the key already goes.
        for t in &templates {
            let Some(balance) = &t.spec.balance else {
                continue;
            };
            let url = balance.url.as_deref().unwrap();
            let surface = t.spec.openai.as_ref().unwrap();
            let origin = |u: &str| crate::config::BaseUrl::parse(u).unwrap().origin();
            assert_eq!(origin(url), origin(&surface.base_url), "{}", t.id);
        }
        for id in ["deepseek", "moonshot", "openrouter"] {
            let t = templates.iter().find(|t| t.id == id).unwrap();
            assert_eq!(t.spec.balance.as_ref().unwrap().kind.as_str(), id);
        }
        let zai = templates.iter().find(|t| t.id == "zai").unwrap();
        assert_eq!(
            zai.spec
                .openai
                .as_ref()
                .unwrap()
                .responses_base_url
                .as_deref(),
            Some("https://api.z.ai/api/v1")
        );
    }
}
