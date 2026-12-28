//! Mapping a request path to an upstream URL.
//!
//! A request arrives as `/<provider>/<tail>`. The tail decides which of the
//! provider's surfaces handles it, and each surface forwards only the paths
//! that belong to its API. A provider's own management endpoints are therefore
//! unreachable through the gateway unless an administrator allows them with
//! `extra_paths` or registers a `raw` surface.

use http::Uri;

use crate::config::{Auth, Provider, Surface};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    OpenAi,
    Anthropic,
    Raw,
    /// Not a provider's surface: a proxied MCP server, reached under
    /// `/mcp/<name>`. It appears here so its calls can be told apart in the
    /// request log.
    Mcp,
}

impl SurfaceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SurfaceKind::OpenAi => "openai",
            SurfaceKind::Anthropic => "anthropic",
            SurfaceKind::Raw => "raw",
            SurfaceKind::Mcp => "mcp",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RouteError {
    #[error("the path contains a '.' or '..' segment")]
    DotSegment,
    #[error("this provider does not expose that path through the gateway")]
    NotAllowed,
    #[error("could not build the upstream URL: {0}")]
    Uri(#[from] http::Error),
}

#[derive(Debug)]
pub struct Route<'a> {
    pub kind: SurfaceKind,
    pub uri: Uri,
    pub auth: &'a Auth,
}

/// Paths of the OpenAI-compatible API, relative to the versioned base.
const OPENAI_PATHS: &[&str] = &[
    "chat/completions",
    "completions",
    "responses",
    "embeddings",
    "models",
    "audio",
    "images",
    "moderations",
    "realtime",
    "rerank",
];

/// Paths of the Anthropic-compatible API, relative to `/v1`.
const ANTHROPIC_PATHS: &[&str] = &["messages", "models"];

/// `path` equals `prefix` or continues it at a segment boundary.
fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.as_bytes()[prefix.len()] == b'/')
}

fn has_dot_segment(tail: &str) -> bool {
    tail.split('/').any(|seg| {
        // Catch percent-encoded dots as well; an upstream may decode them.
        let seg = seg.to_ascii_lowercase().replace("%2e", ".");
        seg == "." || seg == ".."
    })
}

fn extra(surface: &Surface, rel: &str) -> bool {
    surface.extra_paths.iter().any(|p| under(rel, p))
}

/// Resolve `tail` (the path after `/<provider>/`, without a leading slash) to
/// an upstream URL on one of the provider's surfaces.
pub fn resolve<'a>(
    provider: &'a Provider,
    tail: &str,
    query: Option<&str>,
) -> Result<Route<'a>, RouteError> {
    if has_dot_segment(tail) {
        return Err(RouteError::DotSegment);
    }

    // Clients disagree on whether a base URL ends in `/v1`, so the versioned
    // surfaces accept the path with or without it.
    let rel = match tail.strip_prefix("v1") {
        Some("") => "",
        Some(rest) if rest.starts_with('/') => &rest[1..],
        _ => tail,
    };

    // `messages` belongs to the Anthropic surface whenever there is one.
    if let Some(a) = &provider.anthropic
        && under(rel, "messages")
    {
        return anthropic(a, rel, query);
    }

    if let Some(o) = &provider.openai
        && (OPENAI_PATHS.iter().any(|p| under(rel, p)) || extra(&o.surface, rel))
    {
        let base = match &o.responses_base {
            Some(b) if under(rel, "responses") => b,
            _ => &o.surface.base,
        };
        return Ok(Route {
            kind: SurfaceKind::OpenAi,
            uri: base.join(rel, query)?,
            auth: &o.surface.auth,
        });
    }

    // `models` reaches the Anthropic surface only when no OpenAI surface took it.
    if let Some(a) = &provider.anthropic
        && (ANTHROPIC_PATHS.iter().any(|p| under(rel, p)) || extra(a, rel))
    {
        return anthropic(a, rel, query);
    }

    // A raw surface forwards the tail exactly as it arrived.
    if let Some(r) = &provider.raw {
        return Ok(Route {
            kind: SurfaceKind::Raw,
            uri: r.base.join(tail, query)?,
            auth: &r.auth,
        });
    }

    Err(RouteError::NotAllowed)
}

/// Anthropic base URLs are documented without the version, and clients append
/// `/v1/messages` themselves.
fn anthropic<'a>(
    surface: &'a Surface,
    rel: &str,
    query: Option<&str>,
) -> Result<Route<'a>, RouteError> {
    let mut path = String::with_capacity(rel.len() + 3);
    path.push_str("v1/");
    path.push_str(rel);
    Ok(Route {
        kind: SurfaceKind::Anthropic,
        uri: surface.base.join(&path, query)?,
        auth: &surface.auth,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BaseUrl, OpenAiSurface, Timeouts};

    fn surface(base: &str, auth: Auth) -> Surface {
        Surface {
            base: BaseUrl::parse(base).unwrap(),
            auth,
            extra_paths: Vec::new(),
        }
    }

    /// Shaped like Z.ai: three different base paths.
    fn three_bases() -> Provider {
        Provider {
            sign: None,
            api_key: None,
            openai: Some(OpenAiSurface {
                surface: surface("https://api.z.ai/api/paas/v4", Auth::bearer()),
                responses_base: Some(BaseUrl::parse("https://api.z.ai/api/v1").unwrap()),
            }),
            anthropic: Some(surface("https://api.z.ai/api/anthropic", Auth::x_api_key())),
            raw: None,
            timeouts: Timeouts::default(),
            balance: None,
            pricing: None,
        }
    }

    fn uri(p: &Provider, tail: &str, q: Option<&str>) -> (SurfaceKind, String) {
        let r = resolve(p, tail, q).unwrap();
        (r.kind, r.uri.to_string())
    }

    #[test]
    fn each_format_goes_to_its_own_base() {
        let p = three_bases();
        assert_eq!(
            uri(&p, "v1/chat/completions", None),
            (
                SurfaceKind::OpenAi,
                "https://api.z.ai/api/paas/v4/chat/completions".into()
            )
        );
        assert_eq!(
            uri(&p, "v1/responses", None),
            (
                SurfaceKind::OpenAi,
                "https://api.z.ai/api/v1/responses".into()
            )
        );
        assert_eq!(
            uri(&p, "v1/responses/resp_123/cancel", None),
            (
                SurfaceKind::OpenAi,
                "https://api.z.ai/api/v1/responses/resp_123/cancel".into()
            )
        );
        assert_eq!(
            uri(&p, "v1/messages", Some("beta=true")),
            (
                SurfaceKind::Anthropic,
                "https://api.z.ai/api/anthropic/v1/messages?beta=true".into()
            )
        );
        assert_eq!(
            uri(&p, "v1/messages/count_tokens", None),
            (
                SurfaceKind::Anthropic,
                "https://api.z.ai/api/anthropic/v1/messages/count_tokens".into()
            )
        );
    }

    #[test]
    fn the_v1_prefix_is_optional() {
        let p = three_bases();
        assert_eq!(
            uri(&p, "chat/completions", None),
            uri(&p, "v1/chat/completions", None)
        );
        assert_eq!(uri(&p, "messages", None), uri(&p, "v1/messages", None));
        // "v1x/..." is not a version prefix.
        assert!(matches!(
            resolve(&p, "v1x/models", None),
            Err(RouteError::NotAllowed)
        ));
    }

    #[test]
    fn models_prefers_openai_then_falls_back_to_anthropic() {
        let mut p = three_bases();
        assert_eq!(
            uri(&p, "v1/models", None),
            (
                SurfaceKind::OpenAi,
                "https://api.z.ai/api/paas/v4/models".into()
            )
        );
        p.openai = None;
        assert_eq!(
            uri(&p, "v1/models", Some("limit=1000")),
            (
                SurfaceKind::Anthropic,
                "https://api.z.ai/api/anthropic/v1/models?limit=1000".into()
            )
        );
    }

    #[test]
    fn unknown_paths_are_refused() {
        let p = three_bases();
        for tail in [
            "",
            "v1",
            "api/load/some-model",
            "v1/files",
            "v1/modelsx",
            "admin",
        ] {
            assert!(
                matches!(resolve(&p, tail, None), Err(RouteError::NotAllowed)),
                "{tail:?} should not be forwarded"
            );
        }
    }

    #[test]
    fn dot_segments_cannot_escape_the_allow_list() {
        let p = three_bases();
        for tail in [
            "v1/models/../../admin",
            "v1/models/%2e%2e/admin",
            "v1/models/%2E%2E",
            "./v1/models",
        ] {
            assert!(
                matches!(resolve(&p, tail, None), Err(RouteError::DotSegment)),
                "{tail:?}"
            );
        }
    }

    #[test]
    fn extra_paths_open_specific_prefixes() {
        let mut p = three_bases();
        p.openai.as_mut().unwrap().surface.extra_paths = vec!["files".into()];
        assert_eq!(
            uri(&p, "v1/files/abc", None),
            (
                SurfaceKind::OpenAi,
                "https://api.z.ai/api/paas/v4/files/abc".into()
            )
        );
        assert!(resolve(&p, "v1/filesystem", None).is_err());
    }

    #[test]
    fn raw_forwards_the_tail_untouched() {
        let p = Provider {
            sign: None,
            api_key: None,
            openai: None,
            anthropic: None,
            raw: Some(surface("https://api.example.com", Auth::none())),
            timeouts: Timeouts::default(),
            balance: None,
            pricing: None,
        };
        assert_eq!(
            uri(
                &p,
                "v1/text-to-speech/voice123/stream",
                Some("output_format=mp3")
            ),
            (
                SurfaceKind::Raw,
                "https://api.example.com/v1/text-to-speech/voice123/stream?output_format=mp3"
                    .into()
            )
        );
        assert_eq!(
            uri(&p, "", None),
            (SurfaceKind::Raw, "https://api.example.com/".into())
        );
    }
}
