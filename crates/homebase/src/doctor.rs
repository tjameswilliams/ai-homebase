//! `homebase doctor`: read-only checks of this installation. Nothing here
//! changes anything, and nothing prints a secret.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use anyhow::{Result, bail};
use homebase::limits::{Priced, unpriced};
use homebase::{Config, paths, tailnet};
use homebase_api::{LimitMetric, ProviderView};

use super::{Cli, connect, env, settings_path, systemd_version, tool_version};

#[derive(Default)]
struct Report {
    warnings: u32,
    failures: u32,
}

impl Report {
    fn ok(&self, text: impl AsRef<str>) {
        println!("[ ok ] {}", text.as_ref());
    }
    fn info(&self, text: impl AsRef<str>) {
        println!("[info] {}", text.as_ref());
    }
    fn warn(&mut self, text: impl AsRef<str>) {
        self.warnings += 1;
        println!("[warn] {}", text.as_ref());
    }
    fn fail(&mut self, text: impl AsRef<str>) {
        self.failures += 1;
        println!("[FAIL] {}", text.as_ref());
    }
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> Option<u32> {
    None
}

pub async fn run(cli: &Cli) -> Result<()> {
    let mut report = Report::default();

    // -- configuration ------------------------------------------------------
    let settings = match settings_path(cli) {
        None => {
            report.info("no config file; the gateway runs on defaults and its database");
            Config::default()
        }
        Some(path) => match Config::load(&path) {
            Ok(config) => {
                report.ok(format!("config file {} is valid", path.display()));
                config
            }
            Err(e) => {
                report.fail(format!("config file {}: {e:#}", path.display()));
                Config::load_settings(&path).unwrap_or_default()
            }
        },
    };

    // -- the running gateway ------------------------------------------------
    let mut running = None;
    match connect(cli) {
        Err(e) => report.fail(format!("cannot work out how to reach the gateway: {e:#}")),
        Ok(client) => {
            match client.status().await {
                Err(e) => {
                    report.fail(format!("the gateway is not answering: {e}"));
                    report.info("start it with `homebase serve`, or install it with `homebase service install`");
                }
                Ok(status) => {
                    report.ok(format!(
                        "gateway {} is running, reached at {}",
                        status.version,
                        client.endpoint()
                    ));
                    if status.version != env!("CARGO_PKG_VERSION") {
                        report.warn(format!(
                            "this command is version {} but the gateway is {}",
                            env!("CARGO_PKG_VERSION"),
                            status.version
                        ));
                    }
                    if status.api_version != homebase_api::API_VERSION {
                        report.fail(format!(
                            "the gateway speaks admin API v{}, this command v{}",
                            status.api_version,
                            homebase_api::API_VERSION
                        ));
                    }
                    if status.open_access {
                        report.warn(format!(
                        "no client key exists: anything on this machine can use the providers through {}; create one with `homebase client add <name>`",
                        status.listen
                    ));
                    } else if status.clients == 0 {
                        report.fail("no client key exists and the listener is not loopback-only, so every inference request is refused; run `homebase client add <name>`");
                    } else {
                        report.ok(format!(
                            "{} client key(s); inference needs one",
                            status.clients
                        ));
                    }
                    if !status.persistent {
                        report.warn("the registry is in memory and will be lost on exit");
                    }
                    report.info(format!("master key source: {}", status.master_key_source));
                    // Seen only by root: the credential store is closed to
                    // everyone else.
                    if status
                        .master_key_source
                        .starts_with(homebase::kms::SOURCE_PREFIX)
                    {
                        for copy in [
                            homebase::service::ENCRYPTED_CREDENTIAL,
                            homebase::service::PLAIN_KEY_FILE,
                        ] {
                            if cfg!(target_os = "linux") && Path::new(copy).exists() {
                                report.warn(format!(
                                    "the master key is wrapped by AWS KMS, and the service still holds its own copy of it in {copy}; remove that with `sudo homebase service remove-key`"
                                ));
                            }
                        }
                    }
                    if let Ok(settings) = client.settings().await
                        && let Some(url) = settings.public_url
                    {
                        report.info(format!("clients are told to reach the gateway at {url}"));
                    }
                    running = Some(client);
                }
            }
        }
    }

    // -- state on disk ------------------------------------------------------
    // Only meaningful when this command runs as the gateway's own user.
    if let Ok(state_dir) = paths::state_dir(None, &settings, &env) {
        if state_dir.is_dir() {
            match mode_of(&state_dir) {
                Some(mode) if mode & 0o077 != 0 => report.warn(format!(
                    "state directory {} is accessible to other users (mode {mode:o}); run: chmod 700 {}",
                    state_dir.display(),
                    state_dir.display()
                )),
                _ => report.ok(format!("state directory {} is private", state_dir.display())),
            }
            let key = state_dir.join("master.key");
            let wrapped = state_dir.join(homebase::kms::WRAPPED_NAME);
            if wrapped.exists() {
                report.ok(format!(
                    "the master key is kept wrapped by AWS KMS in {}; a copy of the state directory cannot read the provider keys without that KMS key",
                    wrapped.display()
                ));
                if key.exists() {
                    report.warn(format!(
                        "the master key is also still in {}, where it was before it was wrapped; remove that file once the gateway has started without it",
                        key.display()
                    ));
                }
            } else if let Some(mode) = mode_of(&key) {
                if mode & 0o077 != 0 {
                    report.fail(format!(
                        "master key file {} is readable by other users (mode {mode:o}); run: chmod 600 {}",
                        key.display(),
                        key.display()
                    ));
                } else {
                    report.ok("the master key file is private");
                    report.info("it sits beside the database it protects; a backup that holds both can read the provider keys");
                }
            }
        } else if running.is_none() {
            report.info(format!(
                "state directory {} does not exist yet; it is created on first start",
                state_dir.display()
            ));
        }
    }

    // -- providers ----------------------------------------------------------
    let mut enabled: Vec<ProviderView> = Vec::new();
    if let Some(client) = &running {
        match client.providers().await {
            Err(e) => report.fail(format!("could not list providers: {e}")),
            Ok(providers) if providers.is_empty() => {
                report.info("no providers registered; add one with `homebase provider add <name> --template <id>`");
            }
            Ok(providers) => {
                for provider in providers {
                    let name = &provider.name;
                    if !provider.enabled {
                        report.info(format!("provider {name}: disabled, not tested"));
                        continue;
                    }
                    enabled.push(provider.clone());
                    if let Some(signing) = &provider.signing {
                        report.info(format!(
                            "provider {name}: stores no key; its requests are {}. Every client key that may reach it uses what those credentials allow",
                            signing.in_words()
                        ));
                    }
                    if let Some(key) = &provider.key
                        && !key.unbound_surfaces.is_empty()
                    {
                        report.warn(format!(
                            "provider {name}: the key will not be sent to its {} surface, whose URL moved after the key was entered; run `homebase provider set-key {name}`",
                            key.unbound_surfaces.join(", ")
                        ));
                    }
                    match client.test(name).await {
                        Ok(result) if result.ok => report.ok(format!(
                            "provider {name}: answered in {} ms{}",
                            result.latency_ms,
                            result
                                .models
                                .map(|n| format!(", {n} model(s)"))
                                .unwrap_or_default()
                        )),
                        Ok(result) => report.fail(format!(
                            "provider {name}: {}{}",
                            result.error.unwrap_or_else(|| "test failed".into()),
                            if provider.has_key || provider.signing.is_some() {
                                ""
                            } else {
                                " (no key is stored)"
                            }
                        )),
                        Err(e) => report.fail(format!("provider {name}: {e}")),
                    }
                }
            }
        }
    }

    // -- limits on cost -----------------------------------------------------
    // A limit on cost counts a request by a price, or by the provider's own
    // figure. Where neither exists the request goes through uncounted.
    if let Some(client) = &running
        && !enabled.is_empty()
        && let Ok(keys) = client.clients().await
    {
        let now = crate::ledger_cli::unix_now();
        let limited: Vec<_> = keys
            .iter()
            .filter(|key| !key.disabled && key.expires_at.is_none_or(|at| at > now))
            .filter(|key| key.limits.iter().any(|l| l.metric == LimitMetric::Cost))
            .collect();
        if !limited.is_empty() {
            // The models of a provider are asked for only where its prices
            // name some models and not the rest.
            let mut listings: HashMap<&str, Vec<String>> = HashMap::new();
            for provider in &enabled {
                let partly = provider
                    .spec
                    .pricing
                    .as_ref()
                    .is_some_and(|pricing| !pricing.models.contains_key("*"));
                if partly && let Ok(listing) = client.models(&provider.name, false).await {
                    listings.insert(&provider.name, listing.models);
                }
            }
            let priced: Vec<Priced<'_>> = enabled
                .iter()
                .map(|provider| Priced {
                    name: &provider.name,
                    pricing: provider.spec.pricing.as_ref(),
                    models: listings.get(provider.name.as_str()).map(Vec::as_slice),
                })
                .collect();
            // One line for each thing that is missing, with the keys it
            // matters to, however many keys share it.
            let mut gaps: BTreeMap<_, BTreeSet<&str>> = BTreeMap::new();
            for key in &limited {
                for limit in &key.limits {
                    for gap in unpriced(&key.allow, limit, &priced) {
                        gaps.entry(gap).or_default().insert(&key.name);
                    }
                }
            }
            if gaps.is_empty() {
                report.ok(format!(
                    "limits on cost: {} client key(s) have one, and everything they cover has a price",
                    limited.len()
                ));
            }
            for (gap, keys) in gaps {
                let keys: Vec<&str> = keys.into_iter().collect();
                report.warn(format!(
                    "{}; this matters to the limit on cost of {}; set prices with `homebase provider price {}`",
                    gap.reason,
                    keys.join(", "),
                    gap.provider
                ));
            }
        }
    }

    // -- proxied MCP servers ------------------------------------------------
    if let Some(client) = &running {
        match client.mcp_servers().await {
            Err(e) => report.fail(format!("could not list MCP servers: {e}")),
            // Nothing to say when none is registered: most gateways have none.
            Ok(servers) => {
                for server in servers {
                    let name = &server.name;
                    if !server.enabled {
                        report.info(format!("MCP server {name}: disabled, not tested"));
                        continue;
                    }
                    if let Some(key) = &server.key
                        && !key.unbound_surfaces.is_empty()
                    {
                        report.warn(format!(
                            "MCP server {name}: its key will not be sent, because the server's URL moved after the key was entered; run `homebase mcp set-key {name}`"
                        ));
                        continue;
                    }
                    match client.test_mcp_server(name).await {
                        Ok(result) if result.ok => report.ok(format!(
                            "MCP server {name}: answered in {} ms{}",
                            result.latency_ms,
                            result
                                .tools
                                .map(|n| format!(", {n} tool(s)"))
                                .unwrap_or_default()
                        )),
                        Ok(result) => report.fail(format!(
                            "MCP server {name}: {}",
                            result.error.unwrap_or_else(|| "test failed".into())
                        )),
                        Err(e) => report.fail(format!("MCP server {name}: {e}")),
                    }
                }
            }
        }
    }

    // -- the host -----------------------------------------------------------
    if cfg!(target_os = "linux") {
        match systemd_version() {
            None => report.info("systemd was not found; `homebase service install` needs it"),
            Some(v) if v < 250 => report.warn(format!(
                "systemd {v} cannot use encrypted credentials (250 or later can); the master key would be a root-only file"
            )),
            Some(v) => report.ok(format!("systemd {v} supports encrypted credentials")),
        }
        if Path::new(homebase::service::UNIT_PATH).exists() {
            report.ok("the systemd unit is installed");
            report.info("record its sandbox score with: systemd-analyze security homebase.service");
        } else {
            report.info("not installed as a service; `sudo homebase service install` makes it start at boot");
        }
    }

    match tool_version("tailscale", &["version"]).as_deref().and_then(tailnet::parse_version) {
        None => report.info("Tailscale was not found (it is optional)"),
        Some(v) if v < tailnet::MINIMUM_VERSION => report.warn(format!(
            "Tailscale {}.{}.{} is older than 1.104.4, which fixed several Serve security bugs; update it before exposing the gateway with Serve",
            v[0], v[1], v[2]
        )),
        Some(v) => report.ok(format!("Tailscale {}.{}.{}", v[0], v[1], v[2])),
    }

    println!(
        "\n{} failure(s), {} warning(s)",
        report.failures, report.warnings
    );
    if report.failures > 0 {
        bail!("doctor found problems");
    }
    Ok(())
}
