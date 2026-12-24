//! Reaching the gateway from other machines on a tailnet, with Tailscale
//! Serve: `tailscaled` terminates HTTPS on the machine's tailnet name and
//! forwards to the gateway's loopback listener, so the gateway itself never
//! listens on a network interface.
//!
//! Everything here is decided from what the `tailscale` command reports, so
//! it can be tested without a tailnet. Running the commands is the caller's
//! job.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::service::{Plan, Step};

/// The first tailscaled release with all five 2026 Serve security fixes.
pub const MINIMUM_VERSION: [u32; 3] = [1, 104, 4];

/// `1.104.6-t3b273a64c` as `[1, 104, 6]`.
pub fn parse_version(text: &str) -> Option<[u32; 3]> {
    let mut parts = text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>().ok());
    Some([parts.next()??, parts.next()??, parts.next()??])
}

/// Where the `tailscale` command is: on `PATH`, else inside the macOS app.
pub fn find_tailscale(path_var: Option<&str>) -> Option<PathBuf> {
    let on_path = path_var
        .into_iter()
        .flat_map(|paths| paths.split(':'))
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(dir).join("tailscale"));
    let app = PathBuf::from("/Applications/Tailscale.app/Contents/MacOS/Tailscale");
    on_path.chain([app]).find(|candidate| candidate.is_file())
}

/// What `tailscale status --json` says about this machine.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// `Running` when connected.
    pub backend_state: String,
    pub version_text: String,
    pub version: Option<[u32; 3]>,
    /// This machine's name on the tailnet, without the trailing dot.
    pub dns_name: Option<String>,
    /// Whether the tailnet issues HTTPS certificates for that name.
    pub https_enabled: bool,
}

impl Node {
    pub fn parse(status_json: &str) -> Result<Self> {
        let status: Value =
            serde_json::from_str(status_json).context("reading `tailscale status --json`")?;
        let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
        let dns_name = text(&status["Self"]["DNSName"])
            .trim_end_matches('.')
            .to_owned();
        let dns_name = (!dns_name.is_empty()).then_some(dns_name);
        let https_enabled = match (&dns_name, status["CertDomains"].as_array()) {
            (Some(name), Some(domains)) => domains.iter().any(|d| d.as_str() == Some(name)),
            _ => false,
        };
        let version_text = text(&status["Version"]);
        Ok(Self {
            backend_state: text(&status["BackendState"]),
            version: parse_version(&version_text),
            version_text,
            dns_name,
            https_enabled,
        })
    }

    pub fn running(&self) -> bool {
        self.backend_state == "Running"
    }

    pub fn version_is_safe(&self) -> bool {
        self.version.is_some_and(|v| v >= MINIMUM_VERSION)
    }
}

/// What a Serve HTTPS port on this machine is doing.
#[derive(Debug, Clone, PartialEq)]
pub enum PortUse {
    Free,
    /// It forwards everything to this gateway and nothing else.
    Gateway,
    /// Something else is there; the text describes it.
    Other(String),
}

/// The Serve configuration, as `tailscale serve status --json` prints it.
#[derive(Debug, Clone)]
pub struct ServeConfig(Value);

impl ServeConfig {
    pub fn parse(json: &str) -> Result<Self> {
        let json = json.trim();
        if json.is_empty() {
            return Ok(Self(Value::Object(Default::default())));
        }
        let value: Value =
            serde_json::from_str(json).context("reading `tailscale serve status --json`")?;
        Ok(Self(value))
    }

    pub fn port_use(&self, dns_name: &str, port: u16, target: &str) -> PortUse {
        let tcp = &self.0["TCP"][port.to_string()];
        if tcp.is_null() {
            return PortUse::Free;
        }
        let handlers = &self.0["Web"][format!("{dns_name}:{port}")]["Handlers"];
        match handlers.as_object() {
            Some(map)
                if map.len() == 1 && map.get("/").map(|h| &h["Proxy"]) == Some(&target.into()) =>
            {
                PortUse::Gateway
            }
            Some(map) if !map.is_empty() => PortUse::Other(
                map.iter()
                    .map(|(path, handler)| {
                        let to = ["Proxy", "Path", "Text"]
                            .iter()
                            .find_map(|kind| handler[*kind].as_str())
                            .unwrap_or("another handler");
                        format!("{path} -> {to}")
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            _ => PortUse::Other(match tcp["TCPForward"].as_str() {
                Some(to) => format!("a TCP forward to {to}"),
                None => "another Serve entry".to_owned(),
            }),
        }
    }

    /// Whether the port is also published to the internet with Funnel.
    pub fn funnel(&self, dns_name: &str, port: u16) -> bool {
        self.0["AllowFunnel"][format!("{dns_name}:{port}")] == Value::Bool(true)
    }

    /// Every HTTPS port that forwards to this gateway.
    pub fn gateway_ports(&self, dns_name: &str, target: &str) -> Vec<u16> {
        let mut ports: Vec<u16> = self.0["TCP"]
            .as_object()
            .into_iter()
            .flat_map(|tcp| tcp.keys())
            .filter_map(|port| port.parse().ok())
            .filter(|port| self.port_use(dns_name, *port, target) == PortUse::Gateway)
            .collect();
        ports.sort_unstable();
        ports
    }
}

/// The loopback address Serve should forward to.
pub fn target(listen: SocketAddr) -> String {
    format!("http://127.0.0.1:{}", listen.port())
}

/// The address clients use once Serve is forwarding.
pub fn public_url(dns_name: &str, https_port: u16) -> String {
    match https_port {
        443 => format!("https://{dns_name}"),
        port => format!("https://{dns_name}:{port}"),
    }
}

/// Everything `setup` and `remove` decide from.
pub struct Facts<'a> {
    pub tailscale: &'a Path,
    pub node: &'a Node,
    pub serve: &'a ServeConfig,
    /// The gateway's own listener.
    pub listen: SocketAddr,
    /// How many client keys the gateway has.
    pub client_keys: usize,
    pub https_port: u16,
}

#[derive(Debug)]
pub struct Setup {
    pub plan: Plan,
    pub url: String,
    /// Serve already forwards this port to the gateway.
    pub already_serving: bool,
}

/// Checks shared by `setup` and `remove`; returns this machine's tailnet name.
fn usable<'a>(facts: &'a Facts<'_>) -> Result<&'a str> {
    let node = facts.node;
    if !node.running() {
        bail!(
            "Tailscale is not connected (state: {}); run `tailscale up` first",
            if node.backend_state.is_empty() {
                "unknown"
            } else {
                &node.backend_state
            }
        );
    }
    if !node.version_is_safe() {
        bail!(
            "Tailscale {} is older than {}.{}.{}, which fixed several security bugs in Serve; update Tailscale first",
            if node.version_text.is_empty() {
                "(unknown version)"
            } else {
                &node.version_text
            },
            MINIMUM_VERSION[0],
            MINIMUM_VERSION[1],
            MINIMUM_VERSION[2]
        );
    }
    node.dns_name
        .as_deref()
        .context("this machine has no tailnet name; enable MagicDNS for the tailnet")
}

/// Plan `tailscale serve` so that tailnet clients reach the gateway over
/// HTTPS. Refuses whenever doing so would leave the gateway open.
pub fn setup(facts: &Facts<'_>) -> Result<Setup> {
    let dns_name = usable(facts)?;
    if !facts.node.https_enabled {
        bail!(
            "the tailnet does not issue HTTPS certificates for {dns_name}; enable HTTPS in the Tailscale admin console (DNS page), then run this again"
        );
    }
    if !facts.listen.ip().is_loopback() {
        bail!(
            "the gateway listens on {}, which is not a loopback address; Serve forwards to loopback, so set `listen = \"127.0.0.1:{}\"` first",
            facts.listen,
            facts.listen.port()
        );
    }
    // Serve hands tailnet requests to the gateway from loopback. The gateway
    // refuses to treat forwarded requests as local, but a key requirement that
    // does not rest on a header is the control to rely on.
    if facts.client_keys == 0 {
        bail!(
            "no client key exists yet, so there is nothing a tailnet client could authenticate with; create one first: homebase client add <name>"
        );
    }
    let port = facts.https_port;
    let target = target(facts.listen);
    if facts.serve.funnel(dns_name, port) {
        bail!(
            "port {port} is published to the internet with Tailscale Funnel; the gateway does not accept Funnel traffic. Turn it off (tailscale funnel --https={port} off) or choose another --https-port"
        );
    }
    let mut steps = Vec::new();
    let already_serving = match facts.serve.port_use(dns_name, port, &target) {
        PortUse::Gateway => true,
        PortUse::Free => {
            steps.push(Step::run(
                &facts.tailscale.display().to_string(),
                &["serve", "--bg", &format!("--https={port}"), &target],
            ));
            false
        }
        PortUse::Other(what) => bail!(
            "Serve already uses HTTPS port {port} on this machine for something else ({what}); choose another with --https-port"
        ),
    };
    Ok(Setup {
        plan: Plan {
            steps,
            new_master_key: None,
            notes: Vec::new(),
        },
        url: public_url(dns_name, port),
        already_serving,
    })
}

/// Plan the removal of what `setup` added. Returns the URL that stops working.
pub fn remove(facts: &Facts<'_>) -> Result<Setup> {
    let dns_name = facts
        .node
        .dns_name
        .as_deref()
        .context("this machine has no tailnet name")?;
    let port = facts.https_port;
    match facts.serve.port_use(dns_name, port, &target(facts.listen)) {
        PortUse::Gateway => Ok(Setup {
            plan: Plan {
                steps: vec![Step::run(
                    &facts.tailscale.display().to_string(),
                    &["serve", &format!("--https={port}"), "off"],
                )],
                new_master_key: None,
                notes: Vec::new(),
            },
            url: public_url(dns_name, port),
            already_serving: true,
        }),
        PortUse::Free => bail!("Serve is not forwarding HTTPS port {port} on this machine"),
        PortUse::Other(what) => bail!(
            "HTTPS port {port} is serving something other than this gateway ({what}); leaving it alone"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "box.example.ts.net";

    fn status(state: &str, version: &str, certs: bool) -> String {
        serde_json::json!({
            "Version": version,
            "BackendState": state,
            "CertDomains": if certs { serde_json::json!([NAME]) } else { Value::Null },
            "Self": { "DNSName": format!("{NAME}."), "HostName": "box" },
        })
        .to_string()
    }

    /// The shape `tailscale serve status --json` printed on a real machine
    /// that already served another application on 443.
    const BUSY: &str = r#"{
      "TCP": { "443": { "HTTPS": true } },
      "Web": { "box.example.ts.net:443": { "Handlers": { "/": { "Proxy": "http://127.0.0.1:8300" } } } }
    }"#;

    fn serving(port: u16, target: &str, funnel: bool) -> String {
        serde_json::json!({
            "TCP": { port.to_string(): { "HTTPS": true }, "443": { "HTTPS": true } },
            "Web": {
                format!("{NAME}:{port}"): { "Handlers": { "/": { "Proxy": target } } },
                format!("{NAME}:443"): { "Handlers": { "/": { "Proxy": "http://127.0.0.1:8300" } } },
            },
            "AllowFunnel": { format!("{NAME}:{port}"): funnel },
        })
        .to_string()
    }

    struct Case {
        node: Node,
        serve: ServeConfig,
        listen: SocketAddr,
        client_keys: usize,
        https_port: u16,
    }

    impl Case {
        fn good() -> Self {
            Self {
                node: Node::parse(&status("Running", "1.104.6-t3b273a64c-gdf9d2ed85", true))
                    .unwrap(),
                serve: ServeConfig::parse(BUSY).unwrap(),
                listen: "127.0.0.1:8787".parse().unwrap(),
                client_keys: 1,
                https_port: 8787,
            }
        }

        fn facts(&self) -> Facts<'_> {
            Facts {
                tailscale: Path::new("/usr/bin/tailscale"),
                node: &self.node,
                serve: &self.serve,
                listen: self.listen,
                client_keys: self.client_keys,
                https_port: self.https_port,
            }
        }

        fn refusal(&self) -> String {
            format!("{:#}", setup(&self.facts()).unwrap_err())
        }
    }

    fn commands(plan: &Plan) -> Vec<String> {
        plan.steps.iter().map(Step::describe).collect()
    }

    #[test]
    fn reads_the_node_status() {
        let node = Node::parse(&status("Running", "1.104.6-t3b273a64c-gdf9d2ed85", true)).unwrap();
        assert!(node.running() && node.version_is_safe() && node.https_enabled);
        assert_eq!(node.version, Some([1, 104, 6]));
        assert_eq!(node.dns_name.as_deref(), Some(NAME));

        let old = Node::parse(&status("Running", "1.102.4", false)).unwrap();
        assert!(!old.version_is_safe() && !old.https_enabled);
        let stopped =
            Node::parse(r#"{"BackendState":"NeedsLogin","Self":{"DNSName":""}}"#).unwrap();
        assert!(!stopped.running() && stopped.dns_name.is_none() && !stopped.version_is_safe());
        assert!(Node::parse("not json").is_err());
    }

    #[test]
    fn compares_versions_numerically() {
        assert_eq!(parse_version("1.104.6"), Some([1, 104, 6]));
        assert!(parse_version("1.104.4").unwrap() >= MINIMUM_VERSION);
        assert!(parse_version("1.98.12").unwrap() < MINIMUM_VERSION);
        assert_eq!(parse_version("nonsense"), None);
    }

    #[test]
    fn reads_what_each_serve_port_is_doing() {
        let target = "http://127.0.0.1:8787";
        let busy = ServeConfig::parse(BUSY).unwrap();
        assert_eq!(busy.port_use(NAME, 8787, target), PortUse::Free);
        assert_eq!(
            busy.port_use(NAME, 443, target),
            PortUse::Other("/ -> http://127.0.0.1:8300".into())
        );
        assert!(busy.gateway_ports(NAME, target).is_empty());
        assert!(!busy.funnel(NAME, 443));

        let ours = ServeConfig::parse(&serving(8787, target, false)).unwrap();
        assert_eq!(ours.port_use(NAME, 8787, target), PortUse::Gateway);
        assert_eq!(ours.gateway_ports(NAME, target), [8787]);
        // The same port forwarding somewhere else is not ours.
        assert!(matches!(
            ours.port_use(NAME, 8787, "http://127.0.0.1:9999"),
            PortUse::Other(_)
        ));

        // A second path on our port means the port is not only the gateway.
        let shared = ServeConfig::parse(
            r#"{"TCP":{"8787":{"HTTPS":true}},"Web":{"box.example.ts.net:8787":{"Handlers":{
                "/":{"Proxy":"http://127.0.0.1:8787"},"/files":{"Path":"/srv/files"}}}}}"#,
        )
        .unwrap();
        assert!(matches!(
            shared.port_use(NAME, 8787, target),
            PortUse::Other(_)
        ));

        let forward =
            ServeConfig::parse(r#"{"TCP":{"8787":{"TCPForward":"127.0.0.1:22"}}}"#).unwrap();
        assert_eq!(
            forward.port_use(NAME, 8787, target),
            PortUse::Other("a TCP forward to 127.0.0.1:22".into())
        );

        // No Serve configuration at all prints as an empty object, or nothing.
        for empty in ["{}", "", "\n"] {
            assert_eq!(
                ServeConfig::parse(empty)
                    .unwrap()
                    .port_use(NAME, 443, target),
                PortUse::Free
            );
        }
    }

    #[test]
    fn setup_forwards_a_free_port_to_the_loopback_listener() {
        let case = Case::good();
        let setup = setup(&case.facts()).unwrap();
        assert_eq!(setup.url, "https://box.example.ts.net:8787");
        assert!(!setup.already_serving);
        assert_eq!(
            commands(&setup.plan),
            ["run: /usr/bin/tailscale serve --bg --https=8787 http://127.0.0.1:8787"]
        );
        // Port 443 reads as a plain HTTPS name.
        assert_eq!(public_url(NAME, 443), "https://box.example.ts.net");
    }

    #[test]
    fn setup_is_a_no_op_when_already_serving() {
        let mut case = Case::good();
        case.serve = ServeConfig::parse(&serving(8787, "http://127.0.0.1:8787", false)).unwrap();
        let setup = setup(&case.facts()).unwrap();
        assert!(setup.already_serving && setup.plan.steps.is_empty());
    }

    #[test]
    fn setup_refuses_anything_that_would_be_unsafe_or_broken() {
        let mut case = Case::good();
        case.client_keys = 0;
        assert!(case.refusal().contains("no client key exists"));

        let mut case = Case::good();
        case.node = Node::parse(&status("Running", "1.102.4", true)).unwrap();
        assert!(case.refusal().contains("older than 1.104.4"));

        let mut case = Case::good();
        case.node = Node::parse(&status("Stopped", "1.104.6", true)).unwrap();
        assert!(case.refusal().contains("not connected"));

        let mut case = Case::good();
        case.node = Node::parse(&status("Running", "1.104.6", false)).unwrap();
        assert!(case.refusal().contains("HTTPS certificates"));

        let mut case = Case::good();
        case.listen = "0.0.0.0:8787".parse().unwrap();
        assert!(case.refusal().contains("not a loopback address"));

        let mut case = Case::good();
        case.https_port = 443;
        assert!(
            case.refusal()
                .contains("something else (/ -> http://127.0.0.1:8300)")
        );

        let mut case = Case::good();
        case.serve = ServeConfig::parse(&serving(8787, "http://127.0.0.1:8787", true)).unwrap();
        assert!(case.refusal().contains("Funnel"));
    }

    #[test]
    fn remove_only_touches_a_port_that_serves_this_gateway() {
        let mut case = Case::good();
        assert!(format!("{:#}", remove(&case.facts()).unwrap_err()).contains("not forwarding"));
        case.https_port = 443;
        assert!(format!("{:#}", remove(&case.facts()).unwrap_err()).contains("leaving it alone"));

        let mut case = Case::good();
        case.serve = ServeConfig::parse(&serving(8787, "http://127.0.0.1:8787", false)).unwrap();
        let removal = remove(&case.facts()).unwrap();
        assert_eq!(
            commands(&removal.plan),
            ["run: /usr/bin/tailscale serve --https=8787 off"]
        );
        assert_eq!(removal.url, "https://box.example.ts.net:8787");
    }

    #[test]
    fn finds_the_command_on_the_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tailscale"), "").unwrap();
        let path = format!("/nonexistent:{}", dir.path().display());
        assert_eq!(
            find_tailscale(Some(&path)),
            Some(dir.path().join("tailscale"))
        );
    }
}
