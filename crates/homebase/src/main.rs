mod doctor;
mod ledger_cli;
mod mcp_cli;
mod tailnet_cli;

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use homebase::config::LogFormat;
use homebase::gateway::{Gateway, StateLocation};
use homebase::{Config, lifecycle, paths, server, service};
use homebase_api::{
    AddPasskey, AskPage, AuthSpec, Awaiting, CreateClient, CreateProvider, EventKind, LimitMetric,
    LimitPeriod, LimitSpec, LimitView, PendingChange, PendingState, ProviderSpec, ProviderView,
    Role, Source, SurfaceSpec, UpdateClient, UpdateProvider,
};
use homebase_client::{Client, Endpoint};

/// What a command exits with when its change was kept for approval: not
/// done, and not an error.
const APPROVAL_NEEDED: u8 = 3;

#[derive(Parser)]
#[command(
    name = "homebase",
    version,
    about = "A passthrough gateway for inference providers",
    after_help = "With no command, homebase runs the gateway (the same as `homebase serve`).\n\
                  Client commands talk to a running gateway over its admin socket, or over\n\
                  HTTP when --url (or HOMEBASE_URL) is set, with the key in HOMEBASE_TOKEN."
)]
struct Cli {
    /// Config file [default: ./homebase.toml if it exists]
    #[arg(
        long,
        short,
        global = true,
        env = "HOMEBASE_CONFIG",
        value_name = "PATH"
    )]
    config: Option<PathBuf>,
    /// Admin socket of the gateway [env: HOMEBASE_SOCKET]
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Reach the gateway over HTTP(S) instead of the socket
    #[arg(long, global = true, env = "HOMEBASE_URL", value_name = "URL")]
    url: Option<String>,
    /// Print JSON instead of text
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
// Parsed once per run; the size of a variant does not matter.
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Run the gateway
    Serve(ServeArgs),
    /// Validate the config file and exit
    Check,
    /// Show the running gateway's status
    Status,
    /// Manage providers
    #[command(subcommand)]
    Provider(ProviderCmd),
    /// List the built-in provider templates
    Templates,
    /// Manage the keys clients use to call the gateway
    #[command(subcommand)]
    Client(ClientCmd),
    /// Print a link that signs a browser in to the gateway's status page
    ///
    /// The page shows providers, balances, usage and the changes waiting
    /// for approval, and changes nothing. The link works once, for fifteen
    /// minutes; the browser then stays signed in for twelve hours. Once a
    /// passkey is enrolled the page can be opened without a link, by
    /// signing in with the passkey.
    Web {
        /// The address the gateway is opened at in a browser [default: where
        /// its passkeys belong, else the address clients use, else localhost]
        #[arg(long, value_name = "URL")]
        at: Option<String>,
    },
    /// Changes waiting for approval with a passkey
    #[command(subcommand)]
    Pending(PendingCmd),
    /// The passkeys that approve sensitive changes
    #[command(subcommand)]
    Passkey(PasskeyCmd),
    /// Print settings that point a harness at a provider through the gateway
    Connect {
        provider: String,
        /// Only this harness: claude-code, codex, openai or curl
        #[arg(long)]
        harness: Option<String>,
        /// The address clients use to reach the gateway
        #[arg(long, value_name = "URL")]
        gateway_url: Option<String>,
    },
    /// Show what went through the gateway: requests, tokens and estimated cost
    Usage(ledger_cli::UsageArgs),
    /// Show each provider's prepaid balance, or enter a starting balance
    Balance {
        #[command(subcommand)]
        command: Option<ledger_cli::BalanceCmd>,
    },
    /// Follow the live event feed
    Events,
    /// Print what the gateway counts, as a monitoring system collects it
    /// from /api/v1/metrics
    Metrics,
    /// Show the audit log, newest first
    Audit {
        #[arg(long, default_value_t = 30)]
        limit: u32,
    },
    /// Install the gateway as a service that starts with the computer
    #[command(subcommand)]
    Service(ServiceCmd),
    /// Make the gateway reachable from your tailnet with Tailscale Serve
    #[command(subcommand)]
    Tailnet(TailnetCmd),
    /// Connect agents to the gateway's MCP server
    #[command(subcommand)]
    Mcp(mcp_cli::McpCmd),
    /// Manage the gateway from a full-screen terminal interface
    Tui,
    /// Check this installation for problems
    Doctor,
}

#[derive(Subcommand)]
enum TailnetCmd {
    /// Show whether the gateway is reachable from the tailnet, and where
    Status,
    /// Forward an HTTPS port on this machine's tailnet name to the gateway
    Setup(TailnetArgs),
    /// Stop forwarding
    Remove(TailnetArgs),
}

#[derive(Args)]
struct TailnetArgs {
    /// HTTPS port on the tailnet name [default: the gateway's own port]
    #[arg(long, value_name = "PORT")]
    https_port: Option<u16>,
    /// Show what would be done without changing anything
    #[arg(long)]
    dry_run: bool,
    /// Do not wait for the new address to answer
    #[arg(long)]
    no_check: bool,
}

#[derive(Args, Default)]
struct ServeArgs {
    /// Where the registry database lives
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Address to listen on, overriding the config file
    #[arg(long, value_name = "ADDR")]
    listen: Option<std::net::SocketAddr>,
    /// How to write the log: text, or json for a log collector. Overrides
    /// HOMEBASE_LOG_FORMAT and `log_format` in the config file
    #[arg(long, value_name = "FORMAT")]
    log_format: Option<LogFormat>,
}

#[derive(Subcommand)]
enum ProviderCmd {
    /// List providers
    List,
    /// Show one provider
    Show { name: String },
    /// Register a provider from a template or from base URLs
    Add {
        name: String,
        /// Start from a built-in template (see `homebase templates`)
        #[arg(long)]
        template: Option<String>,
        #[command(flatten)]
        spec: SpecArgs,
        /// Register it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Change a provider's URLs, timeouts or balance address
    Update {
        name: String,
        #[command(flatten)]
        spec: SpecArgs,
    },
    /// Store the provider's API key (prompted, or read from standard input)
    SetKey { name: String },
    /// Print a link to a page where the provider's API key is entered
    ///
    /// For entering the key in a browser instead of this terminal: on
    /// another device, or when an agent is driving the terminal. The key
    /// goes from the page to the gateway and is never shown here. The link
    /// works once, for fifteen minutes.
    KeyPage {
        name: String,
        /// The address the gateway is opened at in a browser [default: where
        /// its passkeys belong, else the address clients use, else localhost]
        #[arg(long, value_name = "URL")]
        at: Option<String>,
    },
    /// Delete the stored API key
    ClearKey { name: String },
    /// Switch a provider on
    Enable { name: String },
    /// Switch a provider off without removing it
    Disable { name: String },
    /// Remove a provider and its key
    Remove { name: String },
    /// List the models the provider offers
    Models {
        name: String,
        /// Ask the provider again instead of using the cached list
        #[arg(long)]
        refresh: bool,
    },
    /// Check that a provider answers (all providers when no name is given)
    Test { name: Option<String> },
    /// Show or set the prices used to estimate what a provider's usage costs
    Price(ledger_cli::PriceArgs),
}

#[derive(Args, Default)]
struct SpecArgs {
    /// Base URL of the OpenAI-compatible API, e.g. https://api.example.com/v1
    #[arg(long, value_name = "URL")]
    openai_url: Option<String>,
    /// Base URL of the Responses format, when it differs from --openai-url
    #[arg(long, value_name = "URL")]
    responses_url: Option<String>,
    /// Base URL of the Anthropic-compatible API (clients append /v1/messages)
    #[arg(long, value_name = "URL")]
    anthropic_url: Option<String>,
    /// Base URL of a service with its own API; every path under it is forwarded
    #[arg(long, value_name = "URL")]
    raw_url: Option<String>,
    /// Header that carries the key on the raw surface, e.g. xi-api-key
    #[arg(long, value_name = "HEADER")]
    raw_auth_header: Option<String>,
    /// Longest wait for a connection
    #[arg(long, value_name = "SECONDS")]
    connect_timeout: Option<f64>,
    /// Longest wait for the first byte; raise it for providers that load models on demand
    #[arg(long, value_name = "SECONDS")]
    first_byte_timeout: Option<f64>,
    /// Longest silence mid-stream; 0 disables it
    #[arg(long, value_name = "SECONDS")]
    idle_timeout: Option<f64>,
    /// Sign each request in place of a stored key. The one way there is:
    /// aws-sigv4, with the AWS credentials found where the gateway runs
    #[arg(long, value_name = "HOW")]
    sign: Option<homebase_api::SignKind>,
    /// The AWS Region to sign for. An address that names a Region is moved
    /// to this one
    #[arg(long, value_name = "REGION")]
    aws_region: Option<String>,
    /// The AWS service name to sign for, when it is not bedrock
    #[arg(long, value_name = "NAME")]
    aws_service: Option<String>,
    #[command(flatten)]
    balance: ledger_cli::BalanceArgs,
}

/// `url` with the AWS Region in its host changed to `region`, when its host
/// names one.
fn in_region(url: &str, region: &str) -> Option<String> {
    let base = homebase::config::BaseUrl::parse(url).ok()?;
    let old = homebase::sigv4::region_of_host(base.host())?;
    Some(url.replacen(&format!(".{old}."), &format!(".{region}."), 1))
}

impl SpecArgs {
    fn is_empty(&self) -> bool {
        self.openai_url.is_none()
            && self.responses_url.is_none()
            && self.anthropic_url.is_none()
            && self.raw_url.is_none()
            && self.raw_auth_header.is_none()
            && self.connect_timeout.is_none()
            && self.first_byte_timeout.is_none()
            && self.idle_timeout.is_none()
            && self.sign.is_none()
            && self.aws_region.is_none()
            && self.aws_service.is_none()
            && self.balance.is_empty()
    }

    /// Lay these options over an existing description.
    fn apply(self, mut spec: ProviderSpec) -> Result<ProviderSpec> {
        fn set_base(slot: &mut Option<SurfaceSpec>, url: Option<String>) {
            if let Some(url) = url {
                match slot {
                    Some(surface) => surface.base_url = url,
                    None => *slot = Some(SurfaceSpec::new(url)),
                }
            }
        }
        set_base(&mut spec.openai, self.openai_url);
        set_base(&mut spec.anthropic, self.anthropic_url);
        set_base(&mut spec.raw, self.raw_url);
        if let Some(url) = self.responses_url {
            spec.openai
                .as_mut()
                .ok_or_else(|| anyhow!("--responses-url needs --openai-url"))?
                .responses_base_url = Some(url);
        }
        if let Some(header) = self.raw_auth_header {
            spec.raw
                .as_mut()
                .ok_or_else(|| anyhow!("--raw-auth-header needs --raw-url"))?
                .auth = Some(AuthSpec::Custom {
                header,
                scheme: None,
            });
        }
        spec.connect_timeout_secs = self.connect_timeout.or(spec.connect_timeout_secs);
        spec.first_byte_timeout_secs = self.first_byte_timeout.or(spec.first_byte_timeout_secs);
        spec.idle_timeout_secs = self.idle_timeout.or(spec.idle_timeout_secs);
        spec.sign = self.sign.or(spec.sign);
        spec.aws_service = self.aws_service.or(spec.aws_service);
        if let Some(region) = self.aws_region {
            // An address that names its Region is moved there. Only one
            // that names none needs the Region said beside it.
            let mut unnamed = false;
            let mut urls: Vec<&mut String> = Vec::new();
            for surface in [&mut spec.openai, &mut spec.anthropic, &mut spec.raw]
                .into_iter()
                .flatten()
            {
                urls.push(&mut surface.base_url);
                urls.extend(surface.responses_base_url.as_mut());
            }
            for url in urls {
                match in_region(url, &region) {
                    Some(moved) => *url = moved,
                    None => unnamed = true,
                }
            }
            spec.aws_region = unnamed.then_some(region);
        }
        self.balance.apply(&mut spec)?;
        Ok(spec)
    }
}

#[derive(Subcommand)]
enum ClientCmd {
    /// List client keys (the keys themselves are never shown again)
    List,
    /// Create a client key and print it once
    Add {
        name: String,
        /// inference, read, operate or admin
        #[arg(long, default_value = "inference")]
        role: Role,
        /// Proxied MCP servers the key may reach, or `all`. <server>/<tool>
        /// grants only the tools of a server whose names match, where * in
        /// the tool stands for any run of characters.
        #[arg(long, value_name = "SERVER", value_delimiter = ',')]
        mcp: Vec<String>,
        /// What the key may send inference to: a provider, or
        /// <provider>/<model>, where * in the model stands for any run of
        /// characters. Repeat it, or separate rules with commas. Without
        /// it the key reaches every provider and model.
        #[arg(long, value_name = "RULE", value_delimiter = ',')]
        allow: Vec<String>,
        /// When the key stops working: 12h, 30d, a date (UTC) or Unix seconds
        #[arg(long, value_name = "WHEN")]
        expires: Option<String>,
        /// Whose key it is, or what it is for
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
    /// Show one client key: what it may reach, its state and when it was used
    Show { name: String },
    /// Revoke a client key
    Remove { name: String },
    /// Give a client key a new secret and print it once
    ///
    /// Everything else about the key stays: its role, what it may use, its
    /// limits and what was counted under them, its MCP servers and its
    /// usage. The secret it had stops working at once, unless --keep-old
    /// gives the clients that hold it time to change over. Only one earlier
    /// secret is kept: rotating again stops the one from the time before.
    Rotate {
        name: String,
        /// How long the secret being replaced goes on working: 30m, 24h,
        /// 7d; at most 30d
        #[arg(long, value_name = "HOW LONG", conflicts_with = "end_old")]
        keep_old: Option<String>,
        /// Issue nothing new: stop the secret that an earlier --keep-old
        /// kept working
        #[arg(long)]
        end_old: bool,
    },
    /// Show or change the providers and models a client key may use
    ///
    /// A rule is a provider, for every model there, or <provider>/<model>,
    /// where * in the model stands for any run of characters: openai/gpt-5*.
    /// `all` is every provider and model, including providers added later.
    /// A key reaches only what a rule names. With a rule for some of a
    /// provider's models, the gateway reads each request the key sends to
    /// that provider before forwarding it, to find the model.
    Scope {
        client: String,
        /// Add rules
        #[arg(long, value_name = "RULE", value_delimiter = ',')]
        add: Vec<String>,
        /// Take rules away, written as `homebase client scope <client>` shows them
        #[arg(long, value_name = "RULE", value_delimiter = ',')]
        remove: Vec<String>,
    },
    /// Switch a client key off: it is refused until it is enabled again
    Disable { name: String },
    /// Switch a client key back on
    Enable { name: String },
    /// Set when a client key stops working
    Expire {
        name: String,
        /// 12h, 30d, a date (UTC), Unix seconds, or `never`
        when: String,
    },
    /// Set a client key's note, or remove it by giving none
    Note { name: String, text: Option<String> },
    /// Show a client key's limits and what is used under each
    Limits { name: String },
    /// Limit what a client key may use in a minute, an hour, a day or a month
    ///
    /// Give one of --requests, --tokens or --cost, and --per. A limit on
    /// requests is exact. Tokens and cost are counted when an answer ends,
    /// so requests under way when such a limit is reached still finish.
    /// Setting a limit that the key already has changes its amount and
    /// keeps what was counted. With --for <provider>/<model>, the gateway
    /// reads each request the key sends to that provider, to find the model.
    Limit {
        name: String,
        /// The most requests in one period
        #[arg(long, value_name = "COUNT")]
        requests: Option<u64>,
        /// The most tokens in one period: input, output and cache, summed
        #[arg(long, value_name = "COUNT")]
        tokens: Option<u64>,
        /// The most money in one period, by the provider's own figure for a
        /// request or else by the prices set with `homebase provider price`
        #[arg(long, value_name = "AMOUNT")]
        cost: Option<homebase_api::Decimal>,
        /// The currency of --cost
        #[arg(long, value_name = "CODE", default_value = "USD")]
        currency: String,
        /// minute, hour, day or month, each fixed and in UTC
        #[arg(long, value_name = "PERIOD")]
        per: LimitPeriod,
        /// What the limit covers: a provider, or <provider>/<model> as in
        /// `homebase client scope`. Without it, everything.
        #[arg(long = "for", value_name = "RULE")]
        rule: Option<String>,
    },
    /// Remove a limit from a client key, or every limit with --all
    Unlimit {
        name: String,
        /// requests, tokens or cost
        #[arg(required_unless_present = "all")]
        metric: Option<LimitMetric>,
        #[arg(long, value_name = "PERIOD", required_unless_present = "all")]
        per: Option<LimitPeriod>,
        /// What the limit covers, as it was set
        #[arg(long = "for", value_name = "RULE")]
        rule: Option<String>,
        /// The currency of a limit on cost
        #[arg(long, value_name = "CODE", default_value = "USD")]
        currency: String,
        /// Remove every limit the key has
        #[arg(long, conflicts_with_all = ["metric", "per", "rule"])]
        all: bool,
    },
    /// Let a client key reach proxied MCP servers (see `homebase mcp list`)
    ///
    /// Calls made with the key then use the server's stored key. `all`
    /// means every server, including ones added later.
    ///
    /// <server>/<tool> grants only the tools of a server whose names
    /// match, where * in the tool stands for any run of characters:
    /// `notes/search*`. The gateway then reads each message the key posts
    /// to that server, and sends on a tool call only for a tool that was
    /// granted. The key can still list the server's tools. Granting the
    /// whole server afterwards replaces the grants of some of its tools.
    Grant {
        client: String,
        /// A server, <server>/<tool>, or `all`
        #[arg(required = true, value_name = "SERVER")]
        servers: Vec<String>,
    },
    /// Stop a client key reaching proxied MCP servers
    ///
    /// A server's name takes away everything the key was granted there,
    /// the whole server or some of its tools. <server>/<tool> takes away
    /// that one grant, as it was written.
    Revoke {
        client: String,
        /// A server, <server>/<tool>, or `all`
        #[arg(required = true, value_name = "SERVER")]
        servers: Vec<String>,
    },
}

#[derive(Subcommand)]
enum PendingCmd {
    /// List the changes that are waiting
    List {
        /// Also the ones approved, denied, expired or failed in the last month
        #[arg(long)]
        all: bool,
    },
    /// Show one change and where it is approved
    Show { id: String },
    /// Take back a change that is waiting
    Withdraw { id: String },
}

#[derive(Subcommand)]
enum PasskeyCmd {
    /// List the enrolled passkeys
    List,
    /// Enrol a passkey: prints a link to open in a browser, good for fifteen minutes
    ///
    /// The first passkey can only be asked for on the machine the gateway
    /// runs on, over its admin socket. From then on sensitive changes wait
    /// for approval, and so does enrolling another passkey.
    Add {
        /// A name for it, such as the device it lives on
        name: String,
        /// The address the gateway is opened at in a browser, which the
        /// passkeys will belong to [default: the gateway's public URL]
        #[arg(long, value_name = "URL")]
        at: Option<String>,
    },
    /// Remove a passkey, by its name or the start of its id
    Remove { which: String },
    /// Remove every passkey when all are lost, turning approvals off
    ///
    /// This does not go through the gateway, which would ask for a passkey:
    /// it writes to the gateway's database, so it has to be run on the
    /// gateway's machine by someone who may write that file. Changes waiting
    /// for a passkey are given up. For a system install on Linux:
    /// sudo homebase passkey reset
    Reset {
        /// Where the gateway's database lives [default: as for `serve`]
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        /// Do not ask before removing them
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Print the service definition without installing it
    Print(ServiceArgs),
    /// Install and start the service
    Install(ServiceArgs),
    /// Stop and remove the service, leaving the registry and keys in place
    Uninstall(ServiceArgs),
    /// Linux: remove the service's own copy of the master key, once AWS KMS
    /// holds the key wrapped and the gateway runs on what KMS unwrapped
    RemoveKey(ServiceArgs),
}

#[derive(Args)]
struct ServiceArgs {
    /// macOS: start at boot (a LaunchDaemon, needs sudo) instead of at login
    #[arg(long)]
    system: bool,
    /// Show what would be done without changing anything
    #[arg(long)]
    dry_run: bool,
}

// ---------------------------------------------------------------------------

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The config file to use, if any: the one named, else `./homebase.toml`.
fn config_path(cli: &Cli) -> Option<PathBuf> {
    cli.config.clone().or_else(|| {
        let local = PathBuf::from("homebase.toml");
        local.exists().then_some(local)
    })
}

/// The config file a client command reads its settings from: the same as the
/// daemon's, else the one a system install wrote.
fn settings_path(cli: &Cli) -> Option<PathBuf> {
    config_path(cli).or_else(|| {
        let system = PathBuf::from(service::SYSTEM_CONFIG);
        system.exists().then_some(system)
    })
}

fn connect(cli: &Cli) -> Result<Client> {
    let endpoint = match &cli.url {
        Some(url) => Endpoint::Http {
            base: url.clone(),
            token: env("HOMEBASE_TOKEN"),
        },
        None => {
            let settings = match settings_path(cli) {
                Some(path) => Config::load_settings(&path)?,
                None => Config::default(),
            };
            Endpoint::Unix(paths::client_socket(cli.socket.clone(), &settings, &env)?)
        }
    };
    Ok(Client::new(endpoint)?)
}

/// Resolves when the daemon is asked to stop. The signals are listened for
/// from the moment this is called, not from when what it returns is first
/// awaited: call it before the daemon can be reached, so that a stop which
/// comes the moment it can be is one it hears, and not one that kills it.
fn shutdown_signal() -> impl Future<Output = ()> + Send + 'static {
    use tokio::signal::unix::{Signal, SignalKind, signal};

    async fn heard(signal: Option<Signal>) {
        match signal {
            Some(mut signal) => {
                signal.recv().await;
            }
            None => std::future::pending().await,
        }
    }
    let interrupt = signal(SignalKind::interrupt()).ok();
    let terminate = signal(SignalKind::terminate()).ok();
    async move {
        tokio::select! {
            _ = heard(interrupt) => {}
            _ = heard(terminate) => {}
        }
        tracing::info!("shutdown requested; letting in-flight streams finish");
        lifecycle::stopping();
    }
}

/// A failure that has already been written to the log, as the log is
/// written, and is not to be said again in other words.
#[derive(Debug)]
struct Logged;

impl std::fmt::Display for Logged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the gateway stopped with an error, which is in its log")
    }
}

impl std::error::Error for Logged {}

/// Start writing the log to stderr, as lines of words or as one JSON object
/// on each line.
fn start_log(format: LogFormat) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("HOMEBASE_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let log = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    match format {
        LogFormat::Text => log
            // No colour codes in a log file or the journal.
            .with_ansi(std::io::stderr().is_terminal())
            .init(),
        // What an event says beside its message, each under its own name
        // at the top of the object, where a collector finds it.
        LogFormat::Json => log
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .with_span_list(false)
            .init(),
    }
}

async fn serve(cli: &Cli, args: &ServeArgs) -> Result<()> {
    // The config file is read before the log starts, because it may say how
    // the log is written. Reading it writes nothing to the log.
    let config = match config_path(cli) {
        Some(path) => Config::load(&path),
        None => Ok(Config::default()),
    };
    let from_env = match env("HOMEBASE_LOG_FORMAT") {
        Some(text) if !text.trim().is_empty() => Some(
            text.parse::<LogFormat>()
                .map_err(|why| anyhow!("HOMEBASE_LOG_FORMAT: {why}"))?,
        ),
        _ => None,
    };
    let format = args
        .log_format
        .or(from_env)
        .or(config.as_ref().ok().and_then(|config| config.log_format))
        .unwrap_or_default();
    start_log(format);
    match serving(cli, args, config).await {
        // A collector that reads JSON is told of the failure in JSON.
        Err(e) if format == LogFormat::Json => {
            tracing::error!(error = format!("{e:#}"), "homebase stopped with an error");
            Err(Logged.into())
        }
        result => result,
    }
}

async fn serving(cli: &Cli, args: &ServeArgs, config: Result<Config>) -> Result<()> {
    // Everything the daemon creates (database, socket, key file) is private
    // to its user, whatever umask it was started with.
    // SAFETY: umask only changes this process's file-creation mask.
    unsafe { libc::umask(0o077) };

    let mut config = config?;
    if let Some(listen) = args.listen {
        config.listen = listen;
    }
    let state_dir = paths::state_dir(args.state_dir.clone(), &config, &env)?;
    let socket_path = paths::daemon_socket(cli.socket.clone(), &config, &state_dir, &env);
    let listen = config.listen;

    let gateway = Gateway::open(config, StateLocation::Dir(state_dir.clone()))?;
    // Before the socket, which is when the daemon can first be reached.
    let shutdown = shutdown_signal();
    let admin_socket = server::bind_admin_socket(&socket_path)?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    let listen = listener.local_addr()?;

    let status = gateway.status();
    tracing::info!(
        %listen,
        admin_socket = %socket_path.display(),
        state_dir = %state_dir.display(),
        providers = status.providers,
        client_keys = status.clients,
        master_key = %status.master_key_source,
        "homebase is serving"
    );
    if status.open_access {
        tracing::warn!(
            "no client key exists, so loopback requests need none; create one with: homebase client add <name>"
        );
    }
    lifecycle::ready(listen);

    let result = server::serve(listener, Some(admin_socket), gateway, shutdown).await;
    let _ = std::fs::remove_file(&socket_path);
    result
}

fn check(cli: &Cli) -> Result<()> {
    let Some(path) = config_path(cli) else {
        println!("no config file (the gateway runs on defaults and its database)");
        return Ok(());
    };
    let config = Config::load(&path)?;
    println!(
        "{}: ok ({} provider(s), {} MCP server(s), {} client key(s), listen {})",
        path.display(),
        config.providers.len(),
        config.mcp_servers.len(),
        config.clients.len(),
        config.listen
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn print_json<T: serde::Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Print rows as aligned columns under a header.
fn table(header: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = header.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let mut out = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<width$}  ", width = widths[i]));
            }
        }
        println!("{}", out.trim_end());
    };
    line(header.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}

fn key_summary(p: &ProviderView) -> String {
    match (&p.key, p.has_key) {
        (Some(key), _) if !key.unbound_surfaces.is_empty() => "re-enter (URL moved)".to_owned(),
        (Some(key), _) if key.hint.is_empty() => "set".to_owned(),
        (Some(key), _) => format!("...{}", key.hint),
        (None, true) => "from config".to_owned(),
        (None, false) if p.signing.is_some() => "signs".to_owned(),
        (None, false) => "none".to_owned(),
    }
}

fn surfaces(spec: &ProviderSpec) -> String {
    spec.surfaces()
        .map(|(kind, _)| kind)
        .collect::<Vec<_>>()
        .join(",")
}

fn show_provider(p: &ProviderView) {
    println!("{}", p.name);
    println!(
        "  state:    {}",
        if p.enabled { "enabled" } else { "disabled" }
    );
    println!(
        "  source:   {}",
        match (p.source, &p.template) {
            (Source::Config, _) => "config file (read-only here)".to_owned(),
            (Source::Stored, Some(t)) => format!("registry, from template {t}"),
            (Source::Stored, None) => "registry".to_owned(),
        }
    );
    for (kind, surface) in p.spec.surfaces() {
        println!("  {kind}: {}", surface.base_url);
        if let Some(url) = &surface.responses_base_url {
            println!("    responses: {url}");
        }
        if !surface.extra_paths.is_empty() {
            println!("    extra paths: {}", surface.extra_paths.join(", "));
        }
    }
    let timeout = |v: Option<f64>, default: &str| match v {
        Some(v) => format!("{v} s"),
        None => format!("{default} (default)"),
    };
    println!(
        "  timeouts: connect {}, first byte {}, idle {}",
        timeout(p.spec.connect_timeout_secs, "10 s"),
        timeout(p.spec.first_byte_timeout_secs, "300 s"),
        timeout(p.spec.idle_timeout_secs, "300 s"),
    );
    match &p.key {
        Some(key) => {
            println!(
                "  key:      {} (fingerprint {})",
                if key.hint.is_empty() {
                    "set".to_owned()
                } else {
                    format!("ends in {}", key.hint)
                },
                key.fingerprint
            );
            println!("    may be sent to: {}", key.origins.join(", "));
            if !key.unbound_surfaces.is_empty() {
                println!(
                    "    NOT sent to: {} (its URL moved to another address after the key was entered; run `homebase provider set-key {}` to allow it)",
                    key.unbound_surfaces.join(", "),
                    p.name
                );
            }
        }
        None if p.has_key => println!("  key:      from the config file"),
        None => match &p.signing {
            Some(signing) => println!("  key:      none; requests are {}", signing.in_words()),
            None => println!("  key:      none"),
        },
    }
    match &p.spec.balance {
        Some(balance) => match &balance.url {
            Some(url) => println!("  balance:  read from {url} ({})", balance.kind.as_str()),
            None => println!("  balance:  none to run out of"),
        },
        None => println!("  balance:  not reported by the provider (see `homebase balance`)"),
    }
    if let Some(pricing) = &p.spec.pricing {
        println!(
            "  prices:   {} model(s), in {} (see `homebase provider price {}`)",
            pricing.models.len(),
            pricing.currency,
            p.name
        );
    }
}

/// A Unix timestamp as `YYYY-MM-DD HH:MM:SSZ`.
fn when(ts: i64) -> String {
    // Days-from-civil arithmetic, so no date library is needed for one format.
    let (days, secs) = (ts.div_euclid(86_400), ts.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Read a secret without echoing it, or from standard input when piped.
fn read_secret(prompt: &str) -> Result<String> {
    let secret = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).context("reading the key")?
    } else {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .context("reading the key from standard input")?;
        text
    };
    let secret = secret.trim().to_owned();
    if secret.is_empty() {
        bail!("no key was entered");
    }
    Ok(secret)
}

// ---------------------------------------------------------------------------
// Client commands
// ---------------------------------------------------------------------------

async fn provider(cli: &Cli, command: ProviderCmd) -> Result<()> {
    let client = connect(cli)?;
    let show = |p: &ProviderView| {
        if cli.json {
            print_json(p)
        } else {
            show_provider(p);
            Ok(())
        }
    };
    let set_enabled = |enabled: bool| UpdateProvider {
        spec: None,
        enabled: Some(enabled),
    };
    match command {
        ProviderCmd::List => {
            let providers = client.providers().await?;
            if cli.json {
                return print_json(&providers);
            }
            if providers.is_empty() {
                println!(
                    "No providers yet. Add one with: homebase provider add <name> --template <id>"
                );
                return Ok(());
            }
            let rows: Vec<Vec<String>> = providers
                .iter()
                .map(|p| {
                    vec![
                        p.name.clone(),
                        if p.enabled { "enabled" } else { "disabled" }.to_owned(),
                        surfaces(&p.spec),
                        key_summary(p),
                        match p.source {
                            Source::Config => "config",
                            Source::Stored => "registry",
                        }
                        .to_owned(),
                    ]
                })
                .collect();
            table(&["NAME", "STATE", "SURFACES", "KEY", "SOURCE"], &rows);
        }
        ProviderCmd::Show { name } => show(&client.provider(&name).await?)?,
        ProviderCmd::Add {
            name,
            template,
            spec,
            disabled,
        } => {
            if template.is_none() && spec.is_empty() {
                bail!(
                    "give --template, or at least one of --openai-url, --anthropic-url, --raw-url"
                );
            }
            // Options given with a template adjust the template's description.
            let spec = if spec.is_empty() {
                None
            } else {
                let base = match &template {
                    None => ProviderSpec::default(),
                    Some(id) => {
                        client
                            .templates()
                            .await?
                            .into_iter()
                            .find(|t| &t.id == id)
                            .ok_or_else(|| anyhow!("there is no template {id:?}"))?
                            .spec
                    }
                };
                Some(spec.apply(base)?)
            };
            let created = client
                .create_provider(&CreateProvider {
                    name: name.clone(),
                    template,
                    spec,
                    enabled: disabled.then_some(false),
                })
                .await?;
            show(&created)?;
            if !cli.json {
                println!(
                    "\nIf this provider needs a key, store it with: homebase provider set-key {name}"
                );
            }
        }
        ProviderCmd::Update { name, spec } => {
            if spec.is_empty() {
                bail!("nothing to change; see `homebase provider update --help`");
            }
            let current = client.provider(&name).await?;
            let spec = spec.apply(current.spec)?;
            let request = UpdateProvider {
                spec: Some(spec),
                enabled: None,
            };
            show(&client.update_provider(&name, &request).await?)?;
        }
        ProviderCmd::KeyPage { name, at } => {
            let link = client.key_page(&name, &AskPage { url: at }).await?;
            if cli.json {
                return print_json(&link);
            }
            // The link goes to standard output alone, as a new key does.
            eprintln!(
                "Open this link in a browser and enter the API key for {name} there.\n\
                 It works once, until {}:\n",
                when(link.expires_at)
            );
            println!("{}", link.url);
            eprintln!(
                "\nThe page shows where the key will be sent. A key that replaces one waits for\n\
                 approval with a passkey, where one is enrolled."
            );
        }
        ProviderCmd::SetKey { name } => {
            // Fail before prompting if the provider does not exist.
            client.provider(&name).await?;
            let key = read_secret(&format!("API key for {name} (input is hidden): "))?;
            let updated = client.set_key(&name, &key).await?;
            drop(key);
            show(&updated)?;
        }
        ProviderCmd::ClearKey { name } => show(&client.clear_key(&name).await?)?,
        ProviderCmd::Enable { name } => {
            show(&client.update_provider(&name, &set_enabled(true)).await?)?
        }
        ProviderCmd::Disable { name } => {
            show(&client.update_provider(&name, &set_enabled(false)).await?)?
        }
        ProviderCmd::Remove { name } => {
            client.remove_provider(&name).await?;
            if !cli.json {
                println!("removed {name}");
            }
        }
        ProviderCmd::Models { name, refresh } => {
            let models = client.models(&name, refresh).await?;
            if cli.json {
                return print_json(&models);
            }
            for model in &models.models {
                println!("{model}");
            }
            eprintln!(
                "{} model(s) from {name}, {} {}",
                models.models.len(),
                if models.cached {
                    "cached at"
                } else {
                    "fetched at"
                },
                when(models.fetched_at)
            );
        }
        ProviderCmd::Price(args) => return ledger_cli::price(cli, args).await,
        ProviderCmd::Test { name } => {
            let names = match name {
                Some(name) => vec![name],
                None => client
                    .providers()
                    .await?
                    .into_iter()
                    .map(|p| p.name)
                    .collect(),
            };
            let mut results = Vec::new();
            for name in names {
                results.push(client.test(&name).await?);
            }
            if cli.json {
                return print_json(&results);
            }
            let rows: Vec<Vec<String>> = results
                .iter()
                .map(|r| {
                    vec![
                        r.provider.clone(),
                        if r.ok { "ok" } else { "FAILED" }.to_owned(),
                        r.status
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".into()),
                        format!("{} ms", r.latency_ms),
                        match (&r.error, r.models) {
                            (Some(error), _) => error.clone(),
                            (None, Some(n)) => format!("{n} model(s)"),
                            (None, None) => String::new(),
                        },
                    ]
                })
                .collect();
            table(&["PROVIDER", "RESULT", "HTTP", "TIME", "DETAIL"], &rows);
            if results.iter().any(|r| !r.ok) {
                bail!("at least one provider failed its test");
            }
        }
    }
    Ok(())
}

async fn client_keys(cli: &Cli, command: ClientCmd) -> Result<()> {
    let client = connect(cli)?;
    let now = ledger_cli::unix_now();
    match command {
        ClientCmd::List => {
            let clients = client.clients().await?;
            if cli.json {
                return print_json(&clients);
            }
            if clients.is_empty() {
                println!("No client keys. Create one with: homebase client add <name>");
                return Ok(());
            }
            let rows: Vec<Vec<String>> = clients
                .iter()
                .map(|c| {
                    vec![
                        c.name.clone(),
                        c.role.to_string(),
                        if c.prefix.is_empty() {
                            "(config)".to_owned()
                        } else {
                            format!("{}...", c.prefix)
                        },
                        if c.created_at == 0 {
                            "-".to_owned()
                        } else {
                            when(c.created_at)
                        },
                        key_state(c, now),
                        scope_in_words(&c.allow),
                        grants_in_words(&c.mcp),
                    ]
                })
                .collect();
            table(
                &[
                    "NAME",
                    "ROLE",
                    "KEY",
                    "CREATED",
                    "STATE",
                    "MAY USE",
                    "MCP SERVERS",
                ],
                &rows,
            );
        }
        ClientCmd::Show { name } => {
            let view = one_client(&client, &name).await?;
            if cli.json {
                return print_json(&view);
            }
            show_client(&view, now);
        }
        ClientCmd::Add {
            name,
            role,
            mcp,
            allow,
            expires,
            note,
        } => {
            let expires_at = expires
                .as_deref()
                .map(|text| ledger_cli::ahead(text, now).context("--expires"))
                .transpose()?;
            let mut created = client
                .create_client(&CreateClient {
                    name: name.clone(),
                    role,
                    allow: (!allow.is_empty()).then(|| scope_rules(&allow)),
                    expires_at,
                    note,
                })
                .await?;
            // The key exists from here on, so it is printed before anything
            // that can still wait or fail. It goes to standard output alone,
            // so it can be captured; everything else goes to standard error.
            if !cli.json {
                eprintln!(
                    "Created client key {:?} with the {} role. It is shown once:\n",
                    created.client.name, created.client.role
                );
                println!("{}", created.key);
                eprintln!(
                    "\nGive it to a client as HOMEBASE_CLIENT_KEY, or wherever it asks for an API key."
                );
            }
            if !cli.json {
                eprintln!(
                    "\nIt may send inference to: {}",
                    scope_in_words(&created.client.allow)
                );
                if let Some(at) = created.client.expires_at {
                    eprintln!("It stops working: {}", when(at));
                }
            }
            if !mcp.is_empty() {
                let granted = client.set_client_grants(&name, &grant_names(&mcp)?).await;
                match granted {
                    Ok(view) => created.client = view,
                    Err(e) => {
                        if cli.json {
                            print_json(&created)?;
                        }
                        eprintln!("\nThe key was created; its MCP servers were not granted yet.");
                        return Err(e.into());
                    }
                }
                if !cli.json {
                    eprintln!("It may reach: {}", grants_in_words(&created.client.mcp));
                }
            }
            if cli.json {
                return print_json(&created);
            }
        }
        ClientCmd::Remove { name } => {
            client.remove_client(&name).await?;
            if !cli.json {
                println!("removed {name}");
            }
        }
        ClientCmd::Rotate {
            name,
            end_old: true,
            ..
        } => {
            let view = client.end_old_key(&name).await?;
            if cli.json {
                return print_json(&view);
            }
            println!(
                "The secret {name} had before it was rotated no longer works. Its key is now only {}...",
                view.prefix
            );
        }
        ClientCmd::Rotate { name, keep_old, .. } => {
            let keep_old_for = keep_old
                .as_deref()
                .map(|text| ledger_cli::how_long(text).context("--keep-old"))
                .transpose()?;
            let rotated = client
                .rotate_client(&name, &homebase_api::RotateClient { keep_old_for })
                .await?;
            if cli.json {
                return print_json(&rotated);
            }
            // As when a key is created: the key alone on standard output.
            eprintln!("Client key {name:?} has a new secret. It is shown once:\n");
            println!("{}", rotated.key);
            match &rotated.client.old_key {
                Some(old) => eprintln!(
                    "\nThe secret it had ({}...) goes on working until {}. See whether it is still used with: homebase client show {name}\nStop it sooner with: homebase client rotate {name} --end-old",
                    old.prefix,
                    when(old.until)
                ),
                None => eprintln!("\nThe secret it had no longer works."),
            }
        }
        ClientCmd::Grant {
            client: name,
            servers,
        } => {
            let mut mcp = granted_to(&client, &name).await?;
            mcp.extend(grant_names(&servers)?);
            show_grants(cli, &client.set_client_grants(&name, &mcp).await?)?;
        }
        ClientCmd::Revoke {
            client: name,
            servers,
        } => {
            let mut mcp = granted_to(&client, &name).await?;
            let taken = grant_names(&servers)?;
            // A server's name takes everything granted there; anything
            // else takes the grant that is written the same.
            let takes = |taken: &String, grant: &String| {
                taken == grant
                    || (!taken.contains('/')
                        && taken != homebase_api::ALL_MCP_SERVERS
                        && homebase_api::grant_reaches(grant, taken)
                        && grant != homebase_api::ALL_MCP_SERVERS)
            };
            if let Some(missing) = taken
                .iter()
                .find(|taken| !mcp.iter().any(|grant| takes(taken, grant)))
            {
                bail!(
                    "{name} was not granted {}; it may reach: {}",
                    if missing == homebase_api::ALL_MCP_SERVERS {
                        "every server"
                    } else {
                        missing.as_str()
                    },
                    grants_in_words(&mcp)
                );
            }
            mcp.retain(|grant| !taken.iter().any(|taken| takes(taken, grant)));
            show_grants(cli, &client.set_client_grants(&name, &mcp).await?)?;
        }
        ClientCmd::Scope {
            client: name,
            add,
            remove,
        } => {
            let mut view = one_client(&client, &name).await?;
            if !add.is_empty() || !remove.is_empty() {
                let mut allow = view.allow.clone();
                let taken = scope_rules(&remove);
                if let Some(missing) = taken.iter().find(|rule| !allow.contains(rule)) {
                    bail!(
                        "{name} has no rule {missing:?}; it may use: {}",
                        scope_in_words(&allow)
                    );
                }
                allow.retain(|rule| !taken.contains(rule));
                allow.extend(scope_rules(&add));
                view = client
                    .update_client(
                        &name,
                        &UpdateClient {
                            allow: Some(allow),
                            ..UpdateClient::default()
                        },
                    )
                    .await?;
            }
            if cli.json {
                return print_json(&view);
            }
            println!("{} may use: {}", view.name, scope_in_words(&view.allow));
        }
        ClientCmd::Disable { name } => switch_client(cli, &client, &name, true).await?,
        ClientCmd::Enable { name } => switch_client(cli, &client, &name, false).await?,
        ClientCmd::Expire { name, when: text } => {
            let expires_at = match text.trim() {
                "never" => None,
                text => Some(ledger_cli::ahead(text, now)?),
            };
            let view = client
                .update_client(
                    &name,
                    &UpdateClient {
                        expires_at: Some(expires_at),
                        ..UpdateClient::default()
                    },
                )
                .await?;
            if cli.json {
                return print_json(&view);
            }
            match view.expires_at {
                Some(at) => println!("{} stops working {}", view.name, when(at)),
                None => println!("{} does not expire", view.name),
            }
        }
        ClientCmd::Limits { name } => {
            show_limits(cli, &name, &client.client_limits(&name).await?, now)?;
        }
        ClientCmd::Limit {
            name,
            requests,
            tokens,
            cost,
            currency,
            per,
            rule,
        } => {
            let whole =
                |count: u64| homebase_api::Decimal::from_int(count.min(i64::MAX as u64) as i64);
            let (metric, amount) = match (requests, tokens, cost) {
                (Some(count), None, None) => (LimitMetric::Requests, whole(count)),
                (None, Some(count), None) => (LimitMetric::Tokens, whole(count)),
                (None, None, Some(amount)) => (LimitMetric::Cost, amount),
                _ => bail!("give exactly one of --requests, --tokens or --cost"),
            };
            let limit = LimitSpec {
                rule: limit_rule(rule.as_deref())?,
                metric,
                amount,
                currency: (metric == LimitMetric::Cost)
                    .then(|| currency.trim().to_ascii_uppercase()),
                period: per,
            };
            let mut limits: Vec<LimitSpec> = client
                .client_limits(&name)
                .await?
                .into_iter()
                .map(|view| view.limit)
                .filter(|had| !same_limit(had, &limit))
                .collect();
            limits.push(limit);
            show_limits(
                cli,
                &name,
                &client.set_client_limits(&name, &limits).await?,
                now,
            )?;
        }
        ClientCmd::Unlimit {
            name,
            metric,
            per,
            rule,
            currency,
            all,
        } => {
            let had: Vec<LimitSpec> = client
                .client_limits(&name)
                .await?
                .into_iter()
                .map(|view| view.limit)
                .collect();
            let kept: Vec<LimitSpec> = match (all, metric, per) {
                (true, _, _) => Vec::new(),
                (false, Some(metric), Some(period)) => {
                    let gone = LimitSpec {
                        rule: limit_rule(rule.as_deref())?,
                        metric,
                        amount: homebase_api::Decimal::ZERO,
                        currency: (metric == LimitMetric::Cost)
                            .then(|| currency.trim().to_ascii_uppercase()),
                        period,
                    };
                    if !had.iter().any(|limit| same_limit(limit, &gone)) {
                        bail!(
                            "{name} has no limit on {metric} per {period} for {}; see: homebase client limits {name}",
                            scope_in_words(std::slice::from_ref(&gone.rule))
                        );
                    }
                    had.into_iter()
                        .filter(|limit| !same_limit(limit, &gone))
                        .collect()
                }
                _ => bail!("say which limit: a metric and --per, or --all"),
            };
            show_limits(
                cli,
                &name,
                &client.set_client_limits(&name, &kept).await?,
                now,
            )?;
        }
        ClientCmd::Note { name, text } => {
            let view = client
                .update_client(
                    &name,
                    &UpdateClient {
                        note: Some(text),
                        ..UpdateClient::default()
                    },
                )
                .await?;
            if cli.json {
                return print_json(&view);
            }
            match &view.note {
                Some(note) => println!("{}: {note}", view.name),
                None => println!("{} has no note", view.name),
            }
        }
    }
    Ok(())
}

/// Switch a client key off or on, and say which it is now.
async fn switch_client(cli: &Cli, client: &Client, name: &str, disabled: bool) -> Result<()> {
    let view = client
        .update_client(
            name,
            &UpdateClient {
                disabled: Some(disabled),
                ..UpdateClient::default()
            },
        )
        .await?;
    if cli.json {
        return print_json(&view);
    }
    println!(
        "{} is switched {}",
        view.name,
        if view.disabled { "off" } else { "on" }
    );
    Ok(())
}

/// What a limit covers, as the gateway will store it: the rule in its
/// shortest form, so that a limit typed two ways is found to be the same.
fn limit_rule(typed: Option<&str>) -> Result<String> {
    match typed {
        None | Some("all") => Ok(homebase_api::ALL_PROVIDERS.to_owned()),
        Some(rule) => Ok(homebase::scope::Rule::parse(rule)?.to_string()),
    }
}

/// True when two limits are the same but for their amounts.
fn same_limit(a: &LimitSpec, b: &LimitSpec) -> bool {
    a.rule == b.rule && a.metric == b.metric && a.period == b.period && a.currency == b.currency
}

/// A limit's amount with what it counts: `2000000 tokens`, `50 USD`.
fn limit_amount(limit: &LimitSpec, amount: homebase_api::Decimal) -> String {
    match &limit.currency {
        Some(currency) => format!("{amount} {currency}"),
        None => format!("{amount} {}", limit.metric),
    }
}

fn show_limits(cli: &Cli, name: &str, limits: &[LimitView], now: i64) -> Result<()> {
    if cli.json {
        return print_json(&limits);
    }
    if limits.is_empty() {
        println!(
            "{name} has no limits. Set one with: homebase client limit {name} --tokens <count> --per day"
        );
        return Ok(());
    }
    let rows: Vec<Vec<String>> = limits
        .iter()
        .map(|view| {
            vec![
                format!(
                    "{} per {}",
                    limit_amount(&view.limit, view.limit.amount),
                    view.limit.period
                ),
                scope_in_words(std::slice::from_ref(&view.limit.rule)),
                view.used.to_string(),
                view.left.to_string(),
                format!(
                    "{} (in {})",
                    when(view.resets_at),
                    span(view.resets_at - now)
                ),
                if view.unmetered == 0 {
                    "-".to_owned()
                } else {
                    view.unmetered.to_string()
                },
            ]
        })
        .collect();
    table(
        &[
            "LIMIT",
            "FOR",
            "USED",
            "LEFT",
            "STARTS AGAIN",
            "NOT COUNTED",
        ],
        &rows,
    );
    if limits.iter().any(|view| view.unmetered > 0) {
        println!(
            "\nNOT COUNTED: requests that were answered but whose use could not be read or priced, so the limit did not count them."
        );
    }
    Ok(())
}

/// A length of time in its largest whole unit: `41s`, `12m`, `5h`, `3d`.
fn span(seconds: i64) -> String {
    match seconds.max(0) {
        s if s < 120 => format!("{s}s"),
        s if s < 2 * 3600 => format!("{}m", s / 60),
        s if s < 2 * 86_400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

/// Rules as typed, with `all` turned into the rule that means everything.
fn scope_rules(rules: &[String]) -> Vec<String> {
    rules
        .iter()
        .map(|rule| match rule.as_str() {
            "all" => homebase_api::ALL_PROVIDERS.to_owned(),
            other => other.to_owned(),
        })
        .collect()
}

fn scope_in_words(allow: &[String]) -> String {
    if allow.iter().any(|rule| rule == homebase_api::ALL_PROVIDERS) {
        "all".to_owned()
    } else if allow.is_empty() {
        "-".to_owned()
    } else {
        allow.join(", ")
    }
}

/// Whether a key works now, in a word or two.
fn key_state(client: &homebase_api::ClientView, now: i64) -> String {
    if client.disabled {
        "off".to_owned()
    } else if client.expired(now) {
        "expired".to_owned()
    } else if let Some(at) = client.expires_at {
        format!("until {}", when(at))
    } else {
        "on".to_owned()
    }
}

async fn one_client(client: &Client, name: &str) -> Result<homebase_api::ClientView> {
    client
        .clients()
        .await?
        .into_iter()
        .find(|c| c.name == name)
        .ok_or_else(|| anyhow!("there is no client key {name:?}"))
}

fn show_client(view: &homebase_api::ClientView, now: i64) {
    let or_dash = |at: Option<i64>| at.map(when).unwrap_or_else(|| "-".to_owned());
    println!("{}", view.name);
    println!("  role:         {}", view.role);
    println!(
        "  key:          {}",
        if view.prefix.is_empty() {
            "from the config file".to_owned()
        } else {
            format!("{}...", view.prefix)
        }
    );
    println!("  state:        {}", key_state(view, now));
    println!("  may use:      {}", scope_in_words(&view.allow));
    println!("  MCP servers:  {}", grants_in_words(&view.mcp));
    println!(
        "  created:      {}",
        or_dash((view.created_at != 0).then_some(view.created_at))
    );
    println!("  expires:      {}", or_dash(view.expires_at));
    println!("  last used:    {}", or_dash(view.last_used_at));
    println!("  rotated:      {}", or_dash(view.rotated_at));
    if let Some(old) = &view.old_key {
        println!(
            "  old key:      {}... works until {}; {}",
            old.prefix,
            when(old.until),
            match old.last_used_at {
                Some(at) => format!("last used {}", when(at)),
                None => "not used since the rotation".to_owned(),
            }
        );
    }
    println!("  note:         {}", view.note.as_deref().unwrap_or("-"));
    match view.limits.as_slice() {
        [] => println!("  limits:       -"),
        limits => {
            for (i, limit) in limits.iter().enumerate() {
                println!(
                    "  {}  {} per {} for {}",
                    if i == 0 {
                        "limits:     "
                    } else {
                        "            "
                    },
                    limit_amount(limit, limit.amount),
                    limit.period,
                    scope_in_words(std::slice::from_ref(&limit.rule))
                );
            }
        }
    }
}

/// Grants as typed, each in the form the gateway keeps it in: `all` turned
/// into the name that means it, and `notes/*` into `notes`.
fn grant_names(servers: &[String]) -> Result<Vec<String>> {
    let mut grants = Vec::new();
    for server in servers {
        let typed = match server.as_str() {
            "all" => homebase_api::ALL_MCP_SERVERS,
            other => other,
        };
        grants.extend(homebase::scope::Scope::parse_grants(&[typed])?.rules());
    }
    Ok(grants)
}

fn grants_in_words(mcp: &[String]) -> String {
    if mcp
        .iter()
        .any(|server| server == homebase_api::ALL_MCP_SERVERS)
    {
        "all".to_owned()
    } else if mcp.is_empty() {
        "-".to_owned()
    } else {
        mcp.join(", ")
    }
}

/// The MCP servers a client key may reach now.
async fn granted_to(client: &Client, name: &str) -> Result<Vec<String>> {
    Ok(client
        .clients()
        .await?
        .into_iter()
        .find(|c| c.name == name)
        .ok_or_else(|| anyhow!("there is no client key {name:?}"))?
        .mcp)
}

fn show_grants(cli: &Cli, view: &homebase_api::ClientView) -> Result<()> {
    if cli.json {
        return print_json(view);
    }
    println!("{} may reach: {}", view.name, grants_in_words(&view.mcp));
    Ok(())
}

/// A change that is waiting, or was: what it is and where it stands.
fn describe_change(change: &PendingChange) -> String {
    let mut lines = vec![change.summary.clone()];
    for detail in &change.details {
        lines.push(format!("  {}: {}", detail.label, detail.value));
    }
    lines.push(format!(
        "  asked for by: {}, {}",
        change.requested_by,
        when(change.requested_at)
    ));
    match change.state {
        PendingState::Pending => {
            lines.push(format!("  waiting until: {}", when(change.expires_at)));
            lines.push(match &change.approve_url {
                Some(url) => format!("  approve it at: {url}"),
                None => "  no passkey is enrolled, so it cannot be approved".to_owned(),
            });
        }
        state => {
            let by = change
                .decided_by
                .as_deref()
                .map(|by| format!(" by {by}"))
                .unwrap_or_default();
            let at = change
                .decided_at
                .map(|at| format!(", {}", when(at)))
                .unwrap_or_default();
            lines.push(format!("  {state}{by}{at}"));
            if let Some(note) = &change.note {
                lines.push(format!("  {note}"));
            }
        }
    }
    lines.join("\n")
}

async fn pending(cli: &Cli, command: PendingCmd) -> Result<()> {
    let client = connect(cli)?;
    match command {
        PendingCmd::List { all } => {
            let changes = client.pending(all).await?;
            if cli.json {
                return print_json(&changes);
            }
            if changes.is_empty() {
                println!("Nothing is waiting for approval.");
                return Ok(());
            }
            let rows: Vec<Vec<String>> = changes
                .iter()
                .map(|c| {
                    vec![
                        c.id.clone(),
                        c.state.to_string(),
                        c.summary.clone(),
                        c.requested_by.clone(),
                        when(c.requested_at),
                    ]
                })
                .collect();
            table(&["ID", "STATE", "CHANGE", "ASKED FOR BY", "WHEN"], &rows);
            if let Some(url) = changes.iter().find_map(|c| c.approve_url.as_deref()) {
                let page = url.rsplit_once('/').map_or(url, |(page, _)| page);
                println!("\nApprove one in a browser, with a passkey, at {page}/<ID>");
            }
        }
        PendingCmd::Show { id } => {
            let change = client.pending_change(&id).await?;
            if cli.json {
                return print_json(&change);
            }
            println!("{}", describe_change(&change));
        }
        PendingCmd::Withdraw { id } => {
            let change = client.withdraw_pending(&id).await?;
            if cli.json {
                return print_json(&change);
            }
            println!("withdrawn: {}", change.summary);
        }
    }
    Ok(())
}

/// Remove every passkey by writing to the gateway's database.
fn reset_passkeys(cli: &Cli, state_dir: Option<PathBuf>, yes: bool) -> Result<()> {
    // A folder named on the command line needs no config file, which the
    // gateway's own user may not even be able to read.
    let config = match settings_path(cli) {
        Some(path) if state_dir.is_none() => Config::load(&path)?,
        _ => Config::default(),
    };
    let chosen = state_dir.is_some() || env("HOMEBASE_STATE_DIR").is_some();
    let mut dir = paths::state_dir(state_dir, &config, &env)?;
    let system = Path::new(paths::SYSTEM_STATE_DIR);
    if !chosen && !dir.join("homebase.db").is_file() {
        if system.join("homebase.db").is_file() {
            dir = system.to_owned();
        } else if system.is_dir() {
            // A system install, whose state only its own user can see into.
            bail!(
                "there is no gateway database in {}. This machine has a system install, whose database in {} only root and the gateway's own user can open; run: sudo homebase passkey reset",
                dir.display(),
                system.display()
            );
        }
    }
    if !dir.join("homebase.db").is_file() {
        bail!(
            "there is no gateway database in {}; say where the gateway keeps its state with --state-dir",
            dir.display()
        );
    }
    if !yes {
        if !std::io::stdin().is_terminal() {
            bail!("this removes every passkey; pass --yes to do it without being asked");
        }
        eprint!(
            "This removes every passkey of the gateway that keeps its state in\n  {}\n\
             and gives up the changes waiting for one. Sensitive changes are then applied\n\
             without approval, until a passkey is enrolled again.\n\nType reset to go on: ",
            dir.display()
        );
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != "reset" {
            bail!("nothing was changed");
        }
    }
    let by = env("SUDO_USER").or_else(|| env("USER"));
    let reset = homebase::gateway::reset_passkeys(&dir, by.as_deref())?;
    if cli.json {
        return print_json(&serde_json::json!({
            "state_dir": dir,
            "removed": reset.removed,
            "withdrawn": reset.withdrawn,
        }));
    }
    if reset.removed.is_empty() {
        println!("No passkey was enrolled in {}.", dir.display());
    } else {
        println!(
            "Removed {} from {}.",
            match reset.removed.as_slice() {
                [one] => format!("the passkey {one}"),
                many => format!("{} passkeys ({})", many.len(), many.join(", ")),
            },
            dir.display()
        );
    }
    match reset.withdrawn {
        0 => {}
        1 => println!("One change that was waiting for approval was given up."),
        n => println!("{n} changes that were waiting for approval were given up."),
    }
    if !reset.removed.is_empty() {
        println!(
            "Approvals are off: every change is applied at once. Enrol a passkey again with: homebase passkey add <name>"
        );
    }
    Ok(())
}

async fn passkeys(cli: &Cli, command: PasskeyCmd) -> Result<()> {
    // The one passkey command that does not go through the gateway.
    let command = match command {
        PasskeyCmd::Reset { state_dir, yes } => return reset_passkeys(cli, state_dir, yes),
        other => other,
    };
    let client = connect(cli)?;
    match command {
        PasskeyCmd::List => {
            let passkeys = client.passkeys().await?;
            if cli.json {
                return print_json(&passkeys);
            }
            if passkeys.is_empty() {
                println!(
                    "No passkey is enrolled, so every change is applied at once.\n\
                     Enrol one, on the machine the gateway runs on, with: homebase passkey add <name>"
                );
                return Ok(());
            }
            let rows: Vec<Vec<String>> = passkeys
                .iter()
                .map(|p| {
                    vec![
                        p.name.clone(),
                        p.id.clone(),
                        when(p.added_at),
                        p.used_at.map(when).unwrap_or_else(|| "never".to_owned()),
                    ]
                })
                .collect();
            table(&["NAME", "ID", "ENROLLED", "LAST USED"], &rows);
        }
        PasskeyCmd::Add { name, at } => {
            let enrolment = client
                .add_passkey(&AddPasskey {
                    name: name.clone(),
                    url: at,
                })
                .await?;
            if cli.json {
                return print_json(&enrolment);
            }
            // The link goes to standard output alone, as a new key does.
            eprintln!(
                "Open this link in a browser on the device the passkey {name:?} will live on.\n\
                 It works once, until {}:\n",
                when(enrolment.expires_at)
            );
            println!("{}", enrolment.url);
            eprintln!(
                "\nOnce a passkey is enrolled, sensitive changes wait for it: a provider's addresses,\n\
                 replacing or deleting a key, removing a provider, an admin client key, and passkeys."
            );
        }
        PasskeyCmd::Remove { which } => {
            client.remove_passkey(&which).await?;
            if !cli.json {
                println!("removed {which}");
            }
        }
        PasskeyCmd::Reset { .. } => unreachable!("handled before connecting"),
    }
    Ok(())
}

async fn status(cli: &Cli) -> Result<()> {
    let client = connect(cli)?;
    let status = client.status().await?;
    if cli.json {
        return print_json(&status);
    }
    println!(
        "homebase {} (admin API v{})",
        status.version, status.api_version
    );
    println!("  reached at:   {}", client.endpoint());
    println!("  listening on: {}", status.listen);
    println!("  up for:       {} s", status.uptime_secs);
    println!(
        "  providers:    {} ({} enabled)",
        status.providers, status.providers_enabled
    );
    println!(
        "  MCP servers:  {} ({} enabled)",
        status.mcp_servers, status.mcp_servers_enabled
    );
    println!("  client keys:  {}", status.clients);
    println!(
        "  inference:    {}",
        if status.open_access {
            "open on loopback (no client key exists)"
        } else if status.clients == 0 {
            "REFUSED: no client key exists and the listener is not loopback-only"
        } else {
            "needs a client key"
        }
    );
    println!("  master key:   {}", status.master_key_source);
    let approvals = &status.approvals;
    if approvals.enforced {
        println!(
            "  approvals:    sensitive changes wait for a passkey ({} enrolled, at {}); {} waiting",
            approvals.passkeys,
            approvals.origin.as_deref().unwrap_or("an unknown address"),
            approvals.pending
        );
    } else {
        println!("  approvals:    off: no passkey is enrolled, so every change is applied at once");
    }
    if !status.persistent {
        println!("  registry:     in memory (lost on exit)");
    }
    Ok(())
}

async fn follow_events(cli: &Cli) -> Result<()> {
    let mut events = connect(cli)?.events(None).await?;
    eprintln!("following events; press Ctrl-C to stop");
    while let Some(event) = events.next().await {
        let event = event?;
        if cli.json {
            println!("{}", serde_json::to_string(&event)?);
        } else {
            let text = match &event.kind {
                EventKind::ProviderChanged { name, change } => {
                    format!("provider {name}: {change:?}")
                }
                EventKind::ApprovalsChanged => "approvals changed".to_owned(),
                EventKind::ClientChanged { name, change } => {
                    format!("client key {name}: {change:?}")
                }
                EventKind::RequestFinished(r) => {
                    // A proxied MCP server has one address; what the call
                    // was for stands where a provider's path would.
                    let what = if r.surface == "mcp" {
                        let mut what = format!("{} /mcp/{}", r.method, r.provider);
                        for part in [&r.rpc_method, &r.rpc_name].into_iter().flatten() {
                            what.push(' ');
                            what.push_str(part);
                        }
                        what
                    } else {
                        format!("{} {}{}", r.method, r.provider, r.path)
                    };
                    format!(
                        "{what} -> {} ({} bytes, {} ms{}) client={}",
                        r.status,
                        r.bytes,
                        r.ms,
                        if r.completed { "" } else { ", cut short" },
                        r.client
                    ) + &match r.usage.as_ref().map(homebase_app_state::format::usage) {
                        Some(usage) if !usage.is_empty() => format!(" [{usage}]"),
                        _ => String::new(),
                    }
                }
                EventKind::BalanceChanged { provider } => format!("balance of {provider} updated"),
                EventKind::Reset => "events were missed; state may have changed".to_owned(),
                EventKind::McpServerChanged { name, change } => {
                    format!("MCP server {name}: {change:?}")
                }
                EventKind::Unknown => "an event this version does not know".to_owned(),
            };
            println!("{:>6}  {text}", event.seq);
        }
        std::io::stdout().flush().ok();
    }
    Ok(())
}

async fn run(mut cli: Cli) -> Result<()> {
    let command = cli
        .command
        .take()
        .unwrap_or(Cmd::Serve(ServeArgs::default()));
    let cli = &cli;
    if !matches!(command, Cmd::Serve(_)) {
        // A command whose output is piped into `head` should end quietly when
        // the reader goes away. The daemon keeps Rust's default (ignore), so
        // a client that disconnects mid-stream cannot kill it.
        // SAFETY: setting a signal disposition before any output is written.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match command {
        Cmd::Serve(args) => serve(cli, &args).await,
        Cmd::Check => check(cli),
        Cmd::Service(ServiceCmd::RemoveKey(args)) => remove_service_key(cli, &args).await,
        Cmd::Service(command) => service_command(cli, &command),
        Cmd::Tui => homebase::tui::run(connect(cli)?).await,
        Cmd::Doctor => doctor::run(cli).await,
        Cmd::Mcp(command) => mcp_cli::run(cli, command).await,
        Cmd::Tailnet(command) => tailnet_cli::run(cli, &command).await,
        Cmd::Provider(command) => provider(cli, command).await,
        Cmd::Client(command) => client_keys(cli, command).await,
        Cmd::Web { at } => {
            let link = connect(cli)?.web_link(&AskPage { url: at }).await?;
            if cli.json {
                return print_json(&link);
            }
            // The link goes to standard output alone, as a new key does.
            eprintln!(
                "Open this link in a browser to see the gateway's status. It works once,\n\
                 until {}, and the browser then stays signed in for twelve hours:\n",
                when(link.expires_at)
            );
            println!("{}", link.url);
            eprintln!("\nThe page only reads. Whoever opens the link first is the one signed in.");
            Ok(())
        }
        Cmd::Pending(command) => pending(cli, command).await,
        Cmd::Passkey(command) => passkeys(cli, command).await,
        Cmd::Status => status(cli).await,
        Cmd::Events => follow_events(cli).await,
        Cmd::Usage(args) => ledger_cli::usage(cli, args).await,
        Cmd::Balance { command } => ledger_cli::balance(cli, command).await,
        Cmd::Templates => {
            let templates = connect(cli)?.templates().await?;
            if cli.json {
                return print_json(&templates);
            }
            let rows: Vec<Vec<String>> = templates
                .iter()
                .map(|t| {
                    vec![
                        t.id.clone(),
                        t.display_name.clone(),
                        surfaces(&t.spec),
                        t.docs_url.clone().unwrap_or_default(),
                    ]
                })
                .collect();
            table(&["ID", "NAME", "SURFACES", "DOCS"], &rows);
            Ok(())
        }
        Cmd::Connect {
            provider,
            harness,
            gateway_url,
        } => {
            let mut config = connect(cli)?
                .client_config(&provider, gateway_url.as_deref())
                .await?;
            if let Some(harness) = &harness {
                config.snippets.retain(|s| &s.harness == harness);
                if config.snippets.is_empty() {
                    bail!(
                        "{provider} has no settings for {harness:?}: it lacks the API surface that harness speaks"
                    );
                }
            }
            if cli.json {
                return print_json(&config);
            }
            for snippet in &config.snippets {
                println!("# {}\n{}", snippet.title, snippet.content);
            }
            for note in &config.notes {
                eprintln!("note: {note}");
            }
            Ok(())
        }
        Cmd::Metrics => {
            print!("{}", connect(cli)?.metrics().await?);
            Ok(())
        }
        Cmd::Audit { limit } => {
            let entries = connect(cli)?.audit(limit).await?;
            if cli.json {
                return print_json(&entries);
            }
            let rows: Vec<Vec<String>> = entries
                .iter()
                .map(|e| {
                    vec![
                        when(e.ts),
                        e.actor.clone(),
                        e.action.clone(),
                        e.target.clone(),
                        if e.detail.is_null() {
                            String::new()
                        } else {
                            e.detail.to_string()
                        },
                    ]
                })
                .collect();
            table(&["WHEN", "WHO", "ACTION", "TARGET", "DETAIL"], &rows);
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Service installation
// ---------------------------------------------------------------------------

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// The first word starting with a digit in a command's output: the version,
/// for the tools asked here (`systemd 255 (...)`, `1.104.6`).
fn tool_version(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .find(|word| word.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .map(str::to_owned)
}

fn systemd_version() -> Option<u32> {
    tool_version("systemctl", &["--version"])?.parse().ok()
}

/// `homebase service remove-key`.
async fn remove_service_key(cli: &Cli, args: &ServiceArgs) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!(
            "this is for the systemd service on Linux. Elsewhere the old copy of the master key is a file, which `homebase doctor` names: delete that file"
        );
    }
    // Root even for a dry run: nobody else can see whether the copy exists.
    if !is_root() {
        bail!(
            "the service's files can only be seen by root; run: sudo homebase service remove-key{}",
            if args.dry_run { " --dry-run" } else { "" }
        );
    }
    let gateway_key_source = match connect(cli) {
        Ok(client) => client
            .status()
            .await
            .map(|status| status.master_key_source)
            .map_err(|e| format!("{e:#}")),
        Err(e) => Err(format!("{e:#}")),
    };
    let unit = std::fs::read_to_string(service::UNIT_PATH).ok();
    let plan = service::systemd_remove_key(&service::KeyRemovalFacts {
        unit: unit.clone(),
        credential_exists: Path::new(service::ENCRYPTED_CREDENTIAL).exists(),
        plain_key_exists: Path::new(service::PLAIN_KEY_FILE).exists(),
        wrapped_by_kms: service::wrapped_key_path().exists(),
        gateway_key_source,
    })?;
    service::execute_key_removal(
        &plan,
        &unit.unwrap_or_default(),
        args.dry_run,
        &mut std::io::stdout(),
    )
}

fn service_command(cli: &Cli, command: &ServiceCmd) -> Result<()> {
    let exe = std::env::current_exe().context("finding this program's own path")?;
    let (args, action) = match command {
        ServiceCmd::Print(args) => (args, "print"),
        ServiceCmd::Install(args) => (args, "install"),
        ServiceCmd::Uninstall(args) => (args, "uninstall"),
        ServiceCmd::RemoveKey(_) => unreachable!("handled by remove_service_key"),
    };
    let mut out = std::io::stdout();

    if cfg!(target_os = "linux") {
        if action == "print" {
            print!(
                "{}",
                service::systemd_unit(
                    service::service_binary(&exe),
                    if systemd_version().is_none_or(|v| v >= 250) {
                        service::KeyDelivery::Encrypted
                    } else {
                        service::KeyDelivery::Plain
                    }
                )
            );
            return Ok(());
        }
        if !args.dry_run && !is_root() {
            bail!(
                "installing a system service needs root; run: sudo homebase service {action}\n(add --dry-run to see what it would do)"
            );
        }
        let plan = if action == "install" {
            service::systemd_install(&service::SystemdFacts {
                exe,
                systemd_version: systemd_version(),
                has_systemd_creds: tool_version("systemd-creds", &["--version"]).is_some(),
                credential_exists: Path::new(service::ENCRYPTED_CREDENTIAL).exists(),
                plain_key_exists: Path::new(service::PLAIN_KEY_FILE).exists(),
                wrapped_by_kms: service::wrapped_key_path().exists(),
            })?
        } else {
            service::systemd_uninstall(&exe)
        };
        return service::execute(&plan, args.dry_run, &mut out);
    }

    if cfg!(target_os = "macos") {
        if args.system && !args.dry_run && !is_root() && action != "print" {
            bail!("a boot-time service needs root; run: sudo homebase service {action} --system");
        }
        let run_as = env("SUDO_USER").or_else(|| env("USER"));
        let home = match (&run_as, args.system) {
            (Some(user), true) => PathBuf::from(format!("/Users/{user}")),
            _ => env("HOME").map(PathBuf::from).context("HOME is not set")?,
        };
        let facts = service::LaunchdFacts {
            exe,
            config: config_path(cli).map(|p| std::path::absolute(&p).unwrap_or(p)),
            home,
            // SAFETY: getuid has no preconditions and cannot fail.
            uid: unsafe { libc::getuid() },
            system: args.system,
            run_as,
        };
        let plan = match action {
            "uninstall" => service::launchd_uninstall(&facts),
            _ => service::launchd_install(&facts)?,
        };
        if action == "print" {
            for step in &plan.steps {
                if let service::Step::WriteFile { contents, .. } = step {
                    print!("{contents}");
                }
            }
            return Ok(());
        }
        return service::execute(&plan, args.dry_run, &mut out);
    }

    bail!("service installation is supported on Linux (systemd) and macOS (launchd)")
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Not a failure of the command, and not done either.
            if let Some(homebase_client::Error::ApprovalNeeded(change)) =
                e.downcast_ref::<homebase_client::Error>()
            {
                if json {
                    let _ = print_json(&Awaiting {
                        pending: (**change).clone(),
                    });
                } else {
                    eprintln!("Not done yet: this change waits for approval with a passkey.\n");
                    eprintln!("{}", describe_change(change));
                    eprintln!(
                        "\nSee what is waiting with `homebase pending list`; take this one back with `homebase pending withdraw {}`.",
                        change.id
                    );
                }
                return ExitCode::from(APPROVAL_NEEDED);
            }
            if e.is::<Logged>() {
                return ExitCode::FAILURE;
            }
            eprintln!("error: {e:#}");
            let text = format!("{e:#}");
            if text.contains("could not reach the gateway") && text.contains("ermission denied") {
                eprintln!(
                    "hint: the admin socket is open to root and the homebase group; use sudo, or run: sudo usermod -aG homebase \"$USER\" and log in again"
                );
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn an_mcp_servers_address_is_not_taken_for_the_gateways() {
        let cli = Cli::try_parse_from(["homebase", "mcp", "add", "notes", "https://a.example/mcp"])
            .unwrap();
        assert_eq!(cli.url, None);
        let cli = Cli::try_parse_from([
            "homebase",
            "--url",
            "https://gw.example",
            "mcp",
            "update",
            "notes",
            "--server-url",
            "https://b.example/mcp",
        ])
        .unwrap();
        assert_eq!(cli.url.as_deref(), Some("https://gw.example"));
    }

    #[test]
    fn formats_timestamps() {
        assert_eq!(when(0), "1970-01-01 00:00:00Z");
        assert_eq!(when(951_782_400), "2000-02-29 00:00:00Z");
        assert_eq!(when(1_798_070_400), "2026-12-24 00:00:00Z");
    }

    #[test]
    fn url_options_lay_over_an_existing_description() {
        let args = SpecArgs {
            openai_url: Some("https://new/v1".into()),
            responses_url: Some("https://new/r".into()),
            first_byte_timeout: Some(1200.0),
            ..SpecArgs::default()
        };
        let existing = ProviderSpec {
            openai: Some(SurfaceSpec {
                extra_paths: vec!["files".into()],
                ..SurfaceSpec::new("https://old/v1")
            }),
            anthropic: Some(SurfaceSpec::new("https://old/anthropic")),
            idle_timeout_secs: Some(60.0),
            ..ProviderSpec::default()
        };
        let spec = args.apply(existing).unwrap();
        let openai = spec.openai.unwrap();
        assert_eq!(openai.base_url, "https://new/v1");
        assert_eq!(openai.responses_base_url.as_deref(), Some("https://new/r"));
        assert_eq!(openai.extra_paths, ["files"]);
        assert_eq!(spec.anthropic.unwrap().base_url, "https://old/anthropic");
        assert_eq!(spec.first_byte_timeout_secs, Some(1200.0));
        assert_eq!(spec.idle_timeout_secs, Some(60.0));

        let orphan = SpecArgs {
            responses_url: Some("https://x".into()),
            ..SpecArgs::default()
        };
        assert!(orphan.apply(ProviderSpec::default()).is_err());
    }
}
