//! Signing a provider's requests with AWS Signature Version 4.
//!
//! A provider with `sign = "aws-sigv4"` has no stored key. Each request to
//! it is signed with the credentials the AWS SDK finds where the gateway
//! runs: the role of an instance, of an ECS task or of an EKS pod, the
//! environment, or a profile. The gateway stores none of them.
//!
//! A signature covers the method, the path and query, the host, the time,
//! and a hash of the body. So a request has to be held to its end before
//! its first byte is sent: [`crate::proxy`] does the holding, and this
//! module signs what it is given. Nothing of the request is rewritten.
//!
//! The session token of a role travels in a header of the signed request,
//! so a request is signed only for an address at AWS, or on this machine,
//! which is what the tests use. This is to a signing provider what the
//! binding of a stored key to its address is to the others.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Result, bail};
use aws_config::{BehaviorVersion, Region};
use aws_credential_types::Credentials;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign as sign_v4};
use aws_sigv4::sign::v4;
use aws_smithy_runtime_api::client::identity::Identity;
use homebase_api::{ProviderSpec, SignKind, SigningView};
use http::header::{AUTHORIZATION, HeaderName};
use http::{HeaderMap, HeaderValue, Method, Uri};

use crate::config::BaseUrl;

/// The service name Bedrock's runtime is signed for.
const DEFAULT_SERVICE: &str = "bedrock";
/// The domains AWS serves its regional endpoints under.
const AWS_DOMAINS: &[&str] = &[".amazonaws.com", ".api.aws", ".amazonaws.com.cn"];
/// How long to wait for credentials, wherever they come from.
const PATIENCE: Duration = Duration::from_secs(15);
/// Credentials are asked for again this long before they expire. The
/// metadata service of an instance has new ones at least five minutes
/// before the old expire, so new ones are there by then.
const AHEAD: Duration = Duration::from_secs(120);
/// How long credentials that name no expiry are used before they are read
/// again, so that a key changed in a profile is picked up.
const UNDATED: Duration = Duration::from_secs(900);
/// What a client's own AWS SDK put on its request. The gateway's
/// signature replaces all of it.
const REPLACED: &[&str] = &[
    "authorization",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
];

/// What a provider's requests are signed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsSign {
    pub region: String,
    pub service: String,
}

impl AwsSign {
    pub fn view(&self) -> SigningView {
        SigningView {
            kind: SignKind::AwsSigV4,
            region: self.region.clone(),
            service: self.service.clone(),
        }
    }
}

fn is_loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare == "localhost" || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether a signed request may be sent to `host`: an address at AWS, or
/// this machine.
pub fn signable(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    is_loopback(&host) || AWS_DOMAINS.iter().any(|domain| host.ends_with(domain))
}

fn looks_like_a_region(label: &str) -> bool {
    let parts: Vec<&str> = label.split('-').collect();
    parts.len() >= 3
        && parts[..parts.len() - 1]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase()))
        && parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && !parts[parts.len() - 1].is_empty()
}

/// The Region in the name of a regional AWS endpoint, such as
/// `bedrock-runtime.us-east-1.amazonaws.com`, or of an interface endpoint in
/// a VPC, `vpce-….bedrock-runtime.us-east-1.vpce.amazonaws.com`.
pub fn region_of_host(host: &str) -> Option<&str> {
    let domain = AWS_DOMAINS
        .iter()
        .find(|domain| host.len() > domain.len() && host.ends_with(**domain))?;
    let mut labels: Vec<&str> = host[..host.len() - domain.len()].split('.').collect();
    if labels.last() == Some(&"vpce") {
        labels.pop();
    }
    let region = *labels.last()?;
    (labels.len() >= 2 && looks_like_a_region(region)).then_some(region)
}

fn name_like(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Work out what a provider signs for, from its description and the
/// addresses of its surfaces, refusing a description that cannot be signed
/// for or that also sends a key.
pub fn resolve(spec: &ProviderSpec, bases: &[&BaseUrl], has_key: bool) -> Result<Option<AwsSign>> {
    let Some(SignKind::AwsSigV4) = spec.sign else {
        if spec.aws_region.is_some() || spec.aws_service.is_some() {
            bail!("aws_region and aws_service only apply with sign = \"aws-sigv4\"");
        }
        return Ok(None);
    };
    if has_key {
        bail!(
            "a provider that signs its requests sends no key: remove the key or the sign setting"
        );
    }
    if spec.balance.is_some() {
        bail!(
            "a provider that signs its requests has no balance to read: remove the balance setting"
        );
    }
    for base in bases {
        let host = base.host();
        if !signable(host) {
            bail!(
                "a provider that signs with AWS credentials can only point at AWS ({}), not at {host}",
                AWS_DOMAINS
                    .iter()
                    .map(|domain| format!("*{domain}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !base.is_https() && !is_loopback(host) {
            bail!("a provider that signs with AWS credentials must use https for {host}");
        }
    }
    let region = match &spec.aws_region {
        Some(region) => {
            if !name_like(region) {
                bail!("aws_region {region:?} is not the name of an AWS Region, such as us-east-1");
            }
            region.clone()
        }
        None => {
            let mut found: Vec<&str> = bases
                .iter()
                .filter_map(|base| region_of_host(base.host()))
                .collect();
            found.dedup();
            match found[..] {
                [region]
                    if bases
                        .iter()
                        .all(|base| region_of_host(base.host()).is_some()) =>
                {
                    region.to_owned()
                }
                [] | [_] => bail!(
                    "the AWS Region to sign for is not in every address of the provider: set aws_region"
                ),
                _ => bail!(
                    "the provider's addresses are in different AWS Regions ({}): one provider signs for one Region",
                    found.join(", ")
                ),
            }
        }
    };
    let service = match &spec.aws_service {
        Some(service) if !name_like(service) => {
            bail!("aws_service {service:?} is not the name of an AWS service, such as bedrock")
        }
        Some(service) => service.clone(),
        None => DEFAULT_SERVICE.to_owned(),
    };
    Ok(Some(AwsSign { region, service }))
}

/// Whether going from `old` to `new` turns signing on, or changes what is
/// signed for: lending the gateway's AWS credentials somewhere new.
pub fn lends(old: &ProviderSpec, new: &ProviderSpec) -> bool {
    new.sign.is_some()
        && (old.sign, &old.aws_region, &old.aws_service)
            != (new.sign, &new.aws_region, &new.aws_service)
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

struct Held {
    credentials: Credentials,
    since: Instant,
}

impl Held {
    fn fresh(&self) -> bool {
        match self.credentials.expiry() {
            Some(expiry) => expiry
                .duration_since(SystemTime::now())
                .is_ok_and(|left| left > AHEAD),
            None => self.since.elapsed() < UNDATED,
        }
    }

    fn usable(&self) -> bool {
        self.credentials
            .expiry()
            .is_none_or(|expiry| expiry > SystemTime::now())
    }
}

#[derive(Default)]
struct ForRegion {
    provider: tokio::sync::OnceCell<Option<SharedCredentialsProvider>>,
    /// Held across the asking, so that requests that arrive together ask
    /// once and not each for itself.
    held: tokio::sync::Mutex<Option<Held>>,
}

/// The AWS credentials of the place the gateway runs in, asked for when a
/// request needs them, kept until shortly before they expire, and never
/// written anywhere.
#[derive(Default)]
pub struct Keyring {
    regions: Mutex<HashMap<String, Arc<ForRegion>>>,
}

impl Keyring {
    /// Credentials to sign a request for `region` with. The error says why
    /// there are none, for the log and for an administrator; it is not for
    /// whoever sent the request.
    pub async fn credentials(&self, region: &str) -> Result<Credentials, String> {
        let slot = self
            .regions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(region.to_owned())
            .or_default()
            .clone();
        let mut held = slot.held.lock().await;
        if let Some(held) = held.as_ref().filter(|held| held.fresh()) {
            return Ok(held.credentials.clone());
        }
        let provider = slot
            .provider
            .get_or_init(|| async {
                aws_config::defaults(BehaviorVersion::latest())
                    .region(Region::new(region.to_owned()))
                    .load()
                    .await
                    .credentials_provider()
            })
            .await;
        let asked = match provider {
            None => Err("the AWS SDK has no way of finding credentials here".to_owned()),
            Some(provider) => {
                match tokio::time::timeout(PATIENCE, provider.provide_credentials()).await {
                    Ok(Ok(credentials)) => Ok(credentials),
                    Ok(Err(e)) => Err(format!("{}", aws_sdk_kms::error::DisplayErrorContext(&e))),
                    Err(_) => Err(format!(
                        "no credentials came within {} s",
                        PATIENCE.as_secs()
                    )),
                }
            }
        };
        match asked {
            Ok(credentials) => {
                *held = Some(Held {
                    credentials: credentials.clone(),
                    since: Instant::now(),
                });
                Ok(credentials)
            }
            // What is held still works for a little while: use it, and say
            // that new ones could not be had.
            Err(why) => match held.as_ref().filter(|held| held.usable()) {
                Some(held) => {
                    tracing::warn!(region, error = %why, "could not refresh the AWS credentials; signing with the ones held, which expire soon");
                    Ok(held.credentials.clone())
                }
                None => Err(why),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("the gateway signs requests only for addresses at AWS, and this provider's is not one")]
    NotAws,
    #[error("the header {0} must be covered by the signature, and its value is not text")]
    NotText(String),
    #[error("the request could not be signed: {0}")]
    Failed(String),
}

/// Sign a request that is about to be sent exactly as given: `method` to
/// `uri` with `headers` and `body`. Whatever AWS sign-in the client put on
/// it is removed, and the signature is put in its place.
///
/// The signature covers the host and every `x-amz-` header, which is what
/// AWS requires, and no other header: one that a hop on the way may touch
/// would break it.
pub fn sign(
    method: &Method,
    uri: &Uri,
    headers: &mut HeaderMap,
    body: &[u8],
    credentials: &Credentials,
    to: &AwsSign,
    at: SystemTime,
) -> Result<(), SignError> {
    if !uri.host().is_some_and(signable) {
        return Err(SignError::NotAws);
    }
    for name in REPLACED {
        headers.remove(*name);
    }
    let mut covered = Vec::new();
    for (name, value) in headers.iter() {
        if name.as_str().starts_with("x-amz-") {
            let value = value
                .to_str()
                .map_err(|_| SignError::NotText(name.to_string()))?;
            covered.push((name.as_str(), value));
        }
    }
    let identity: Identity = credentials.clone().into();
    let failed = |e: &dyn std::fmt::Display| SignError::Failed(e.to_string());
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(&to.region)
        .name(&to.service)
        .time(at)
        .settings(SigningSettings::default())
        .build()
        .map_err(|e| failed(&e))?
        .into();
    let request = SignableRequest::new(
        method.as_str(),
        uri.to_string(),
        covered.into_iter(),
        SignableBody::Bytes(body),
    )
    .map_err(|e| failed(&e))?;
    let (instructions, _signature) = sign_v4(request, &params)
        .map_err(|e| failed(&e))?
        .into_parts();
    let (added, _query) = instructions.into_parts();
    for header in added {
        let name = HeaderName::from_bytes(header.name().as_bytes()).map_err(|e| failed(&e))?;
        let mut value = HeaderValue::from_str(header.value()).map_err(|e| failed(&e))?;
        value.set_sensitive(name == AUTHORIZATION || name == "x-amz-security-token");
        headers.insert(name, value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebase_api::SurfaceSpec;

    fn spec(urls: &[&str]) -> ProviderSpec {
        ProviderSpec {
            openai: urls.first().map(|url| SurfaceSpec::new(*url)),
            anthropic: urls.get(1).map(|url| SurfaceSpec::new(*url)),
            sign: Some(SignKind::AwsSigV4),
            ..ProviderSpec::default()
        }
    }

    fn resolved(spec: &ProviderSpec) -> Result<Option<AwsSign>> {
        let bases: Vec<BaseUrl> = spec
            .surfaces()
            .map(|(_, surface)| BaseUrl::parse(&surface.base_url).unwrap())
            .collect();
        resolve(spec, &bases.iter().collect::<Vec<_>>(), false)
    }

    #[test]
    fn the_region_is_read_from_a_regional_address() {
        for (host, region) in [
            ("bedrock-runtime.us-east-1.amazonaws.com", Some("us-east-1")),
            (
                "bedrock-runtime-fips.us-gov-west-1.amazonaws.com",
                Some("us-gov-west-1"),
            ),
            ("bedrock-mantle.eu-central-2.api.aws", Some("eu-central-2")),
            (
                "bedrock-runtime.cn-north-1.amazonaws.com.cn",
                Some("cn-north-1"),
            ),
            (
                "vpce-0a1b2c-abcdefgh.bedrock-runtime.ap-southeast-4.vpce.amazonaws.com",
                Some("ap-southeast-4"),
            ),
            // A global endpoint, a bare domain and somewhere else name none.
            ("bedrock.amazonaws.com", None),
            ("amazonaws.com", None),
            ("us-east-1.amazonaws.com", None),
            ("bedrock-runtime.us-east-1.example.com", None),
            ("127.0.0.1", None),
        ] {
            assert_eq!(region_of_host(host), region, "{host}");
        }
    }

    #[test]
    fn a_request_is_signed_only_for_aws_or_this_machine() {
        for host in [
            "bedrock-runtime.us-east-1.amazonaws.com",
            "BEDROCK-RUNTIME.us-east-1.amazonaws.com",
            "bedrock-mantle.us-east-1.api.aws",
            "bedrock-runtime.cn-north-1.amazonaws.com.cn",
            "127.0.0.1",
            "[::1]",
            "localhost",
        ] {
            assert!(signable(host), "{host}");
        }
        for host in [
            "amazonaws.com.example.net",
            "evil-amazonaws.com",
            "api.aws.example",
            "192.168.1.10",
            "example.com",
        ] {
            assert!(!signable(host), "{host}");
        }
    }

    #[test]
    fn what_a_provider_signs_for_comes_from_its_description() {
        let runtime = "https://bedrock-runtime.us-east-1.amazonaws.com";
        let one = spec(&[
            &format!("{runtime}/openai/v1"),
            &format!("{runtime}/anthropic"),
        ]);
        assert_eq!(
            resolved(&one).unwrap(),
            Some(AwsSign {
                region: "us-east-1".into(),
                service: "bedrock".into()
            })
        );
        // Said outright, they win over what the address shows.
        let said = ProviderSpec {
            aws_region: Some("eu-west-1".into()),
            aws_service: Some("bedrock-mantle".into()),
            ..one.clone()
        };
        assert_eq!(
            resolved(&said).unwrap(),
            Some(AwsSign {
                region: "eu-west-1".into(),
                service: "bedrock-mantle".into()
            })
        );
        // A provider that does not sign signs for nothing, and may not
        // carry the settings of one that does.
        let plain = ProviderSpec {
            sign: None,
            ..one.clone()
        };
        assert_eq!(resolved(&plain).unwrap(), None);
        let stray = ProviderSpec {
            sign: None,
            aws_region: Some("us-east-1".into()),
            ..one.clone()
        };
        assert!(resolved(&stray).is_err());

        let refused = |spec: &ProviderSpec, why: &str| {
            let said = format!("{:#}", resolved(spec).unwrap_err());
            assert!(said.contains(why), "{said}");
        };
        refused(
            &spec(&["https://api.example.com/v1"]),
            "can only point at AWS",
        );
        refused(
            &spec(&["http://bedrock-runtime.us-east-1.amazonaws.com/openai/v1"]),
            "must use https",
        );
        refused(&spec(&["http://127.0.0.1:9/openai/v1"]), "set aws_region");
        refused(
            &spec(&[
                &format!("{runtime}/openai/v1"),
                "https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic",
            ]),
            "different AWS Regions",
        );
        refused(
            &ProviderSpec {
                aws_region: Some("US East".into()),
                ..one.clone()
            },
            "not the name of an AWS Region",
        );
        // Nor may it also send a key.
        let bases = [BaseUrl::parse(runtime).unwrap()];
        let both = resolve(&one, &[&bases[0]], true).unwrap_err();
        assert!(format!("{both:#}").contains("sends no key"), "{both:#}");

        // On this machine the Region has to be said.
        let local = ProviderSpec {
            aws_region: Some("us-east-1".into()),
            ..spec(&["http://127.0.0.1:9/openai/v1"])
        };
        assert_eq!(resolved(&local).unwrap().unwrap().region, "us-east-1");
    }

    #[test]
    fn turning_signing_on_or_moving_it_lends_the_credentials_anew() {
        let off = ProviderSpec::default();
        let on = spec(&[]);
        let moved = ProviderSpec {
            aws_region: Some("eu-west-1".into()),
            ..on.clone()
        };
        assert!(lends(&off, &on));
        assert!(lends(&on, &moved));
        assert!(!lends(&on, &on));
        assert!(!lends(&on, &off));
    }

    fn example() -> Credentials {
        Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            None,
            "test",
        )
    }

    /// 2015-08-30T12:36:00Z, the time of AWS's published examples.
    fn then() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_440_938_160)
    }

    #[test]
    fn a_request_is_signed_as_aws_publishes() {
        // "get-vanilla" from AWS's Signature Version 4 test suite.
        let mut headers = HeaderMap::new();
        sign(
            &Method::GET,
            &"https://example.amazonaws.com/".parse().unwrap(),
            &mut headers,
            b"",
            &example(),
            &AwsSign {
                region: "us-east-1".into(),
                service: "service".into(),
            },
            then(),
        )
        .unwrap();
        assert_eq!(headers["x-amz-date"], "20150830T123600Z");
        assert_eq!(
            headers[AUTHORIZATION],
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert!(headers[AUTHORIZATION].is_sensitive());
        assert!(!headers.contains_key("x-amz-security-token"));
    }

    #[test]
    fn the_clients_own_aws_sign_in_is_replaced_and_its_amz_headers_are_covered() {
        let bedrock = AwsSign {
            region: "us-east-1".into(),
            service: "bedrock".into(),
        };
        let uri: Uri = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions"
            .parse()
            .unwrap();
        let role = Credentials::new("ASIAROLE", "secret", Some("the-token".into()), None, "test");
        let mut headers = HeaderMap::new();
        for (name, value) in [
            (
                "authorization",
                "AWS4-HMAC-SHA256 Credential=THEIRS/20200101/x/y/aws4_request",
            ),
            ("x-amz-date", "20200101T000000Z"),
            ("x-amz-security-token", "theirs"),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
            ("x-amz-user-agent", "aws-sdk-js/3"),
            ("x-amzn-bedrock-trace", "ENABLED"),
            ("content-type", "application/json"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        sign(
            &Method::POST,
            &uri,
            &mut headers,
            b"{}",
            &role,
            &bedrock,
            then(),
        )
        .unwrap();
        let signature = headers[AUTHORIZATION].to_str().unwrap();
        assert!(
            signature.starts_with(
                "AWS4-HMAC-SHA256 Credential=ASIAROLE/20150830/us-east-1/bedrock/aws4_request, \
                 SignedHeaders=host;x-amz-date;x-amz-security-token;x-amz-user-agent, "
            ),
            "{signature}"
        );
        assert_eq!(headers["x-amz-date"], "20150830T123600Z");
        assert_eq!(headers["x-amz-security-token"], "the-token");
        assert!(headers["x-amz-security-token"].is_sensitive());
        assert!(!headers.contains_key("x-amz-content-sha256"));
        // What is not AWS's is left as it was, and outside the signature.
        assert_eq!(headers["x-amzn-bedrock-trace"], "ENABLED");
        assert_eq!(headers["content-type"], "application/json");

        // The body is part of what is signed, and so is the path.
        let signed = |uri: &Uri, body: &[u8]| {
            let mut headers = HeaderMap::new();
            headers.insert("x-amz-user-agent", HeaderValue::from_static("aws-sdk-js/3"));
            sign(
                &Method::POST,
                uri,
                &mut headers,
                body,
                &role,
                &bedrock,
                then(),
            )
            .unwrap();
            let text = headers[AUTHORIZATION].to_str().unwrap().to_owned();
            text.rsplit_once("Signature=").unwrap().1.to_owned()
        };
        let this = signature.rsplit_once("Signature=").unwrap().1;
        assert_eq!(signed(&uri, b"{}"), this);
        assert_ne!(signed(&uri, b"{ }"), this);
        let elsewhere: Uri = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/responses"
            .parse()
            .unwrap();
        assert_ne!(signed(&elsewhere, b"{}"), this);
    }

    #[test]
    fn credentials_are_asked_for_again_before_they_expire() {
        let expiring = |left: Duration| Held {
            credentials: Credentials::new("A", "s", None, Some(SystemTime::now() + left), "test"),
            since: Instant::now(),
        };
        let hour = expiring(Duration::from_secs(3600));
        assert!(hour.fresh() && hour.usable());
        // Close to the end they are still good to sign with, but new ones
        // are asked for.
        let minute = expiring(Duration::from_secs(60));
        assert!(!minute.fresh() && minute.usable());
        let gone = Held {
            credentials: Credentials::new(
                "A",
                "s",
                None,
                Some(SystemTime::now() - Duration::from_secs(1)),
                "test",
            ),
            since: Instant::now(),
        };
        assert!(!gone.fresh() && !gone.usable());
        // Ones with no end are read again after a while.
        let undated = Held {
            credentials: example(),
            since: Instant::now(),
        };
        assert!(undated.fresh() && undated.usable());
    }

    #[test]
    fn nothing_is_signed_for_an_address_that_is_not_aws() {
        let mut headers = HeaderMap::new();
        let refused = sign(
            &Method::GET,
            &"https://api.example.com/v1/models".parse().unwrap(),
            &mut headers,
            b"",
            &example(),
            &AwsSign {
                region: "us-east-1".into(),
                service: "bedrock".into(),
            },
            then(),
        );
        assert!(matches!(refused, Err(SignError::NotAws)));
        assert!(headers.is_empty());
    }
}
