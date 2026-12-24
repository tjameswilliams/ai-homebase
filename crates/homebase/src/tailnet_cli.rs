//! `homebase tailnet`: make the gateway reachable from the rest of a tailnet
//! through Tailscale Serve, and take that away again.

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use homebase::service;
use homebase::tailnet::{self, Facts, Node, ServeConfig};
use homebase_client::{Client, Endpoint};

use super::{Cli, TailnetArgs, TailnetCmd, connect, env};

/// Run a `tailscale` query and return what it printed.
fn query(tailscale: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new(tailscale)
        .args(args)
        .output()
        .with_context(|| format!("running {} {}", tailscale.display(), args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "`tailscale {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// What both Tailscale and the gateway report, gathered once.
struct Gathered {
    tailscale: std::path::PathBuf,
    node: Node,
    serve: ServeConfig,
    client: Client,
    listen: SocketAddr,
    client_keys: usize,
}

impl Gathered {
    async fn collect(cli: &Cli) -> Result<Self> {
        let tailscale = tailnet::find_tailscale(env("PATH").as_deref()).context(
            "the `tailscale` command was not found; install Tailscale (https://tailscale.com/download) and connect this machine first",
        )?;
        let node = Node::parse(&query(&tailscale, &["status", "--json"])?)?;
        let serve = ServeConfig::parse(&query(&tailscale, &["serve", "status", "--json"])?)?;
        let client = connect(cli)?;
        let status = client.status().await?;
        let listen = status
            .listen
            .parse()
            .with_context(|| format!("the gateway reported its address as {:?}", status.listen))?;
        Ok(Self {
            tailscale,
            node,
            serve,
            client,
            listen,
            client_keys: status.clients,
        })
    }

    fn facts(&self, https_port: u16) -> Facts<'_> {
        Facts {
            tailscale: &self.tailscale,
            node: &self.node,
            serve: &self.serve,
            listen: self.listen,
            client_keys: self.client_keys,
            https_port,
        }
    }

    /// The HTTPS ports already forwarding to this gateway.
    fn serving_ports(&self) -> Vec<u16> {
        match &self.node.dns_name {
            Some(name) => self
                .serve
                .gateway_ports(name, &tailnet::target(self.listen)),
            None => Vec::new(),
        }
    }
}

/// Serve is changed by root or by the user Tailscale names as its operator.
fn explain_serve_failure(error: anyhow::Error) -> anyhow::Error {
    let text = format!("{error:#}");
    if text.contains("ccess denied") || text.contains("ermission denied") {
        error.context(
            "Tailscale refused the change: run this command with sudo, or as the user Tailscale has as its operator",
        )
    } else {
        error
    }
}

/// Ask for the health check at the new address until it answers. The first
/// request makes Tailscale fetch the HTTPS certificate, which can take a while.
async fn wait_until_reachable(url: &str) -> Result<Duration> {
    let probe = Client::new(Endpoint::Http {
        base: url.to_owned(),
        token: None,
    })?;
    let started = Instant::now();
    loop {
        if probe.healthy().await {
            return Ok(started.elapsed());
        }
        if started.elapsed() > Duration::from_secs(60) {
            bail!("no answer after 60 seconds");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn setup(cli: &Cli, args: &TailnetArgs) -> Result<()> {
    let gathered = Gathered::collect(cli).await?;
    let port = args.https_port.unwrap_or(gathered.listen.port());
    let setup = tailnet::setup(&gathered.facts(port))?;
    let url = &setup.url;

    if setup.already_serving {
        println!("Tailscale Serve already forwards {url} to the gateway.");
    }
    service::execute(&setup.plan, args.dry_run, &mut std::io::stdout())
        .map_err(explain_serve_failure)?;
    if args.dry_run {
        println!("would tell the gateway that clients reach it at {url}");
        println!("would check that {url}/healthz answers");
        return Ok(());
    }

    // So that `homebase connect` prints the address tailnet clients need.
    match gathered.client.set_public_url(Some(url)).await {
        Ok(_) => println!("-> the gateway now gives {url} as its address in client settings"),
        Err(e) => println!("note: could not record the address in the gateway: {e}"),
    }

    if !args.no_check {
        print!("-> checking {url}/healthz ... ");
        std::io::Write::flush(&mut std::io::stdout()).ok();
        match wait_until_reachable(url).await {
            Ok(took) => println!("answered after {:.1} s", took.as_secs_f64()),
            Err(e) => println!(
                "{e}.\n   Serve is configured; from another tailnet machine try: curl {url}/healthz"
            ),
        }
    }
    println!("\nThe gateway is reachable from your tailnet at:\n\n    {url}\n");
    println!(
        "Every request needs a client key ({} exist). Print settings for a harness with:\n    homebase connect <provider>",
        gathered.client_keys
    );
    println!(
        "Your tailnet's access rules must allow the client machines to reach this one on port {port}."
    );
    println!("To undo this: homebase tailnet remove");
    Ok(())
}

async fn remove(cli: &Cli, args: &TailnetArgs) -> Result<()> {
    let gathered = Gathered::collect(cli).await?;
    let port = match (args.https_port, gathered.serving_ports().as_slice()) {
        (Some(port), _) => port,
        (None, [only]) => *only,
        (None, []) => bail!("Tailscale Serve is not forwarding anything to this gateway"),
        (None, several) => bail!(
            "Serve forwards several ports to this gateway ({}); name one with --https-port",
            several
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let removal = tailnet::remove(&gathered.facts(port))?;
    service::execute(&removal.plan, args.dry_run, &mut std::io::stdout())
        .map_err(explain_serve_failure)?;

    // Forget the address only if it is the one being removed.
    let recorded = gathered.client.settings().await.ok();
    let ours = recorded.as_ref().is_some_and(|s| {
        !s.public_url_from_config && s.public_url.as_deref() == Some(&removal.url)
    });
    if args.dry_run {
        if ours {
            println!(
                "would clear {} as the gateway's address in client settings",
                removal.url
            );
        }
        return Ok(());
    }
    if ours {
        match gathered.client.set_public_url(None).await {
            Ok(_) => println!("-> cleared the gateway's address in client settings"),
            Err(e) => println!("note: could not clear the address in the gateway: {e}"),
        }
    }
    println!("{} no longer reaches the gateway.", removal.url);
    Ok(())
}

async fn status(cli: &Cli) -> Result<()> {
    let Some(tailscale) = tailnet::find_tailscale(env("PATH").as_deref()) else {
        println!("Tailscale:  not installed");
        return Ok(());
    };
    let node = Node::parse(&query(&tailscale, &["status", "--json"])?)?;
    println!(
        "Tailscale:  {} ({})",
        if node.version_text.is_empty() {
            "unknown version"
        } else {
            &node.version_text
        },
        if node.version_is_safe() {
            "ok"
        } else {
            "too old for Serve: update to 1.104.4 or later"
        }
    );
    println!(
        "State:      {}",
        if node.running() {
            "connected"
        } else {
            &node.backend_state
        }
    );
    let Some(name) = &node.dns_name else {
        println!("Name:       none (MagicDNS is off)");
        return Ok(());
    };
    println!("Name:       {name}");
    println!(
        "HTTPS:      {}",
        if node.https_enabled {
            "certificates available"
        } else {
            "not enabled for this tailnet"
        }
    );

    // The rest needs the gateway and the Serve configuration.
    let gathered = match Gathered::collect(cli).await {
        Ok(gathered) => gathered,
        Err(e) => {
            println!("Gateway:    {e:#}");
            return Ok(());
        }
    };
    let ports = gathered.serving_ports();
    if ports.is_empty() {
        println!("Exposed:    no (run `homebase tailnet setup`)");
    }
    for port in &ports {
        println!(
            "Exposed:    {}{}",
            tailnet::public_url(name, *port),
            if gathered.serve.funnel(name, *port) {
                "  WARNING: also published to the internet with Funnel"
            } else {
                ""
            }
        );
    }
    if let Ok(settings) = gathered.client.settings().await {
        println!(
            "Clients are told: {}",
            settings
                .public_url
                .unwrap_or_else(|| format!("http://{} (this machine only)", gathered.listen))
        );
    }
    println!("Client keys: {}", gathered.client_keys);
    if !ports.is_empty() && gathered.client_keys == 0 {
        println!(
            "WARNING: Serve is forwarding but no client key exists; create one with `homebase client add <name>`"
        );
    }
    Ok(())
}

pub async fn run(cli: &Cli, command: &TailnetCmd) -> Result<()> {
    match command {
        TailnetCmd::Status => status(cli).await,
        TailnetCmd::Setup(args) => setup(cli, args).await,
        TailnetCmd::Remove(args) => remove(cli, args).await,
    }
}
