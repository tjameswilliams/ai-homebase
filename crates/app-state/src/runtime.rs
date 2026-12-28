//! Carries out [`Command`]s against a gateway and reports back as [`Msg`]s.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use homebase_api::{EventKind, UsageBy};
use homebase_client::{Client, Error};
use http::StatusCode;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use crate::model::Link;
use crate::update::{Command, Loaded, Msg, Outcome};

pub struct Runtime {
    client: Arc<Client>,
    tx: UnboundedSender<Msg>,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// What a change that was not made came to: kept for approval, or failed.
fn not_made(what: String, error: Error) -> Outcome {
    match error {
        Error::ApprovalNeeded(change) => Outcome::Held(*change),
        error => Outcome::Failed {
            what,
            error: error.to_string(),
        },
    }
}

fn forbidden(error: &Error) -> bool {
    matches!(
        error,
        Error::Api { status, .. }
            if *status == StatusCode::FORBIDDEN || *status == StatusCode::UNAUTHORIZED
    )
}

impl Runtime {
    pub fn new(client: Client, tx: UnboundedSender<Msg>) -> Self {
        Self {
            client: Arc::new(client),
            tx,
        }
    }

    /// The current time, for a model created before the first tick.
    pub fn now() -> i64 {
        unix_now()
    }

    /// Carry out one command in the background.
    pub fn run(&self, command: Command) -> JoinHandle<()> {
        let (client, tx) = (self.client.clone(), self.tx.clone());
        tokio::spawn(async move {
            let _ = tx.send(Msg::Busy(1));
            execute(&client, &tx, command).await;
            let _ = tx.send(Msg::Busy(-1));
        })
    }

    /// Follow the gateway's event feed until the receiver goes away,
    /// reconnecting (and resuming where it stopped) when the feed drops.
    pub fn follow_events(&self) -> JoinHandle<()> {
        let (client, tx) = (self.client.clone(), self.tx.clone());
        tokio::spawn(async move {
            let mut last_seen = None;
            let mut delay = Duration::from_secs(1);
            loop {
                let lost = match client.events(last_seen).await {
                    Ok(mut events) => {
                        let _ = tx.send(Msg::Link(Link::Live));
                        delay = Duration::from_secs(1);
                        loop {
                            match events.next().await {
                                Some(Ok(event)) => {
                                    // After a reset the old position means nothing.
                                    last_seen = match event.kind {
                                        EventKind::Reset => None,
                                        _ => Some(event.seq),
                                    };
                                    if tx.send(Msg::Event(event)).is_err() {
                                        return;
                                    }
                                }
                                Some(Err(e)) => break e.to_string(),
                                None => break "the gateway closed the connection".to_owned(),
                            }
                        }
                    }
                    Err(e) => e.to_string(),
                };
                if tx.send(Msg::Link(Link::Lost(lost))).is_err() {
                    return;
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(10));
            }
        })
    }

    /// Send the time once a second.
    pub fn tick(&self) -> JoinHandle<()> {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(1));
            loop {
                every.tick().await;
                if tx.send(Msg::Tick(unix_now())).is_err() {
                    return;
                }
            }
        })
    }
}

async fn execute(client: &Client, tx: &UnboundedSender<Msg>, command: Command) {
    let loaded = |loaded: Loaded| {
        let _ = tx.send(Msg::Loaded(loaded));
    };
    let done = |outcome: Outcome| {
        let _ = tx.send(Msg::Done(outcome));
    };
    let failed = |what: &'static str, error: Error| Loaded::Failed {
        what,
        error: error.to_string(),
    };
    let status = || async {
        match client.status().await {
            Ok(status) => Loaded::Status(status),
            Err(e) => failed("the gateway's status", e),
        }
    };
    let providers = || async {
        match client.providers().await {
            Ok(providers) => Loaded::Providers(providers),
            Err(e) => failed("providers", e),
        }
    };
    let mcp_servers = || async {
        match client.mcp_servers().await {
            Ok(servers) => Loaded::McpServers(servers),
            // A gateway from before it proxied MCP servers has none.
            Err(Error::Api { status, .. }) if status == StatusCode::NOT_FOUND => {
                Loaded::McpServers(Vec::new())
            }
            Err(e) => failed("MCP servers", e),
        }
    };
    let mcp_saved = |result: Result<_, Error>, name: &str, what: &'static str| match result {
        Ok(server) => Outcome::McpServerSaved { server, what },
        Err(e) => not_made(format!("MCP server {name}"), e),
    };
    let clients = || async {
        match client.clients().await {
            Ok(clients) => Loaded::Clients(clients),
            Err(e) if forbidden(&e) => Loaded::ClientsForbidden(e.to_string()),
            Err(e) => failed("client keys", e),
        }
    };
    let audit = || async {
        match client.audit(200).await {
            Ok(audit) => Loaded::Audit(audit),
            Err(e) => failed("the audit log", e),
        }
    };
    let balances = || async {
        match client.balances().await {
            Ok(balances) => Loaded::Balances(balances),
            Err(e) => failed("balances", e),
        }
    };
    let pending = || async {
        match client.pending(true).await {
            Ok(pending) => Loaded::Pending(pending),
            // A gateway from before approvals existed has nothing waiting.
            Err(Error::Api { status, .. }) if status == StatusCode::NOT_FOUND => {
                Loaded::Pending(Vec::new())
            }
            Err(e) => failed("the changes waiting for approval", e),
        }
    };
    let saved = |result: Result<_, Error>, name: &str, what: &'static str| match result {
        Ok(provider) => Outcome::ProviderSaved { provider, what },
        Err(e) => not_made(name.to_owned(), e),
    };

    match command {
        Command::LoadAll => {
            loaded(status().await);
            loaded(providers().await);
            loaded(match client.templates().await {
                Ok(templates) => Loaded::Templates(templates),
                Err(e) => failed("templates", e),
            });
            loaded(match client.settings().await {
                Ok(settings) => Loaded::Settings(settings),
                Err(e) => failed("settings", e),
            });
            loaded(mcp_servers().await);
            loaded(clients().await);
            loaded(audit().await);
            loaded(pending().await);
            loaded(balances().await);
        }
        Command::LoadMcpServers => loaded(mcp_servers().await),
        Command::LoadStatus => loaded(status().await),
        Command::LoadProviders => loaded(providers().await),
        Command::LoadClients => loaded(clients().await),
        Command::LoadClientLimits(name) => loaded(match client.client_limits(&name).await {
            Ok(limits) => Loaded::ClientLimits {
                client: name,
                limits,
            },
            // The key was removed a moment ago; the list will say so.
            Err(Error::Api { status, .. }) if status == StatusCode::NOT_FOUND => {
                Loaded::ClientLimits {
                    client: name,
                    limits: Vec::new(),
                }
            }
            Err(e) => failed("the limits of a client key", e),
        }),
        Command::LoadAudit => loaded(audit().await),
        Command::LoadPending => loaded(pending().await),
        Command::LoadBalances => loaded(balances().await),
        Command::LoadUsage { period, since } => {
            let by = [UsageBy::Provider, UsageBy::Model];
            // A little past now, so a request that has just ended is in.
            loaded(match client.usage(since, unix_now() + 2, None, &by).await {
                Ok(report) => Loaded::Usage { period, report },
                Err(e) => failed("usage", e),
            });
        }
        Command::RefreshBalance(provider) => {
            let result = client
                .refresh_balance(&provider)
                .await
                .map_err(|e| e.to_string());
            done(Outcome::Balance {
                provider,
                what: "balance read:",
                result,
            });
        }
        Command::SetAnchor { name, anchor } => {
            let result = client
                .set_anchor(&name, &anchor)
                .await
                .map_err(|e| e.to_string());
            done(Outcome::Balance {
                provider: name,
                what: "starting balance entered:",
                result,
            });
        }
        Command::ClearAnchor(name) => {
            let result = client.clear_anchor(&name).await.map_err(|e| e.to_string());
            done(Outcome::Balance {
                provider: name,
                what: "starting balance removed; balance",
                result,
            });
        }
        Command::CreateProvider(request) => {
            done(saved(
                client.create_provider(&request).await,
                &request.name,
                "added",
            ));
        }
        Command::UpdateProvider { name, update, what } => {
            done(saved(
                client.update_provider(&name, &update).await,
                &name,
                what,
            ));
        }
        Command::SetKey { name, key } => {
            done(saved(
                client.set_key(&name, key.expose()).await,
                &name,
                "key stored",
            ));
        }
        Command::ClearKey(name) => {
            done(saved(client.clear_key(&name).await, &name, "key deleted"));
        }
        Command::RemoveProvider(name) => done(match client.remove_provider(&name).await {
            Ok(()) => Outcome::ProviderRemoved(name),
            Err(e) => not_made(name, e),
        }),
        Command::Test(provider) => {
            let result = client.test(&provider).await.map_err(|e| e.to_string());
            done(Outcome::Tested { provider, result });
        }
        Command::Models { name, refresh } => {
            let result = client
                .models(&name, refresh)
                .await
                .map_err(|e| e.to_string());
            done(Outcome::Models {
                provider: name,
                result,
            });
        }
        Command::ClientConfig(provider) => {
            let result = client
                .client_config(&provider, None)
                .await
                .map_err(|e| e.to_string());
            done(Outcome::ClientConfig { provider, result });
        }
        Command::CreateClient(request) => done(match client.create_client(&request).await {
            Ok(created) => Outcome::ClientCreated(created),
            Err(e) => not_made(format!("client key {}", request.name), e),
        }),
        Command::RemoveClient(name) => done(match client.remove_client(&name).await {
            Ok(()) => Outcome::ClientRemoved(name),
            Err(e) => not_made(format!("client key {name}"), e),
        }),
        Command::SetClientGrants { name, mcp } => {
            done(match client.set_client_grants(&name, &mcp).await {
                Ok(client) => Outcome::ClientGranted(client),
                Err(e) => not_made(format!("client key {name}"), e),
            });
        }
        Command::CreateMcpServer(request) => {
            done(mcp_saved(
                client.create_mcp_server(&request).await,
                &request.name,
                "added",
            ));
        }
        Command::UpdateMcpServer { name, update, what } => {
            done(mcp_saved(
                client.update_mcp_server(&name, &update).await,
                &name,
                what,
            ));
        }
        Command::SetMcpKey { name, key } => {
            done(mcp_saved(
                client.set_mcp_key(&name, key.expose()).await,
                &name,
                "key stored",
            ));
        }
        Command::ClearMcpKey(name) => {
            done(mcp_saved(
                client.clear_mcp_key(&name).await,
                &name,
                "key deleted",
            ));
        }
        Command::RemoveMcpServer(name) => done(match client.remove_mcp_server(&name).await {
            Ok(()) => Outcome::McpServerRemoved(name),
            Err(e) => not_made(format!("MCP server {name}"), e),
        }),
        Command::TestMcp(server) => {
            let result = client
                .test_mcp_server(&server)
                .await
                .map_err(|e| e.to_string());
            done(Outcome::McpTested { server, result });
        }
        Command::McpClientConfig(server) => {
            let result = client
                .mcp_client_config(&server, None)
                .await
                .map_err(|e| e.to_string());
            done(Outcome::McpClientConfig { server, result });
        }
        Command::WithdrawPending(id) => done(match client.withdraw_pending(&id).await {
            Ok(change) => Outcome::Withdrawn(change),
            Err(e) => Outcome::Failed {
                what: "taking the change back".into(),
                error: e.to_string(),
            },
        }),
    }
}

/// A model kept up to date with one gateway: what an interface holds.
///
/// It applies every message to the model and carries out the commands that
/// follow, so an interface only has to call [`Session::act`] for input,
/// await [`Session::next`], and draw [`Session::model`].
pub struct Session {
    pub model: crate::Model,
    runtime: Runtime,
    rx: tokio::sync::mpsc::UnboundedReceiver<Msg>,
    background: Vec<JoinHandle<()>>,
}

impl Session {
    /// Start loading everything and following the event feed. Must be called
    /// inside a tokio runtime.
    pub fn start(client: Client) -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        Self::begin(client, tx, rx, Vec::new())
    }

    /// As [`Session::start`], for an interface that draws only when told
    /// to: `on_news` is called, from another thread, each time there is
    /// something for [`Session::poll`] to apply.
    pub fn start_with(client: Client, on_news: impl Fn() + Send + 'static) -> Self {
        let (tx, mut news) = tokio::sync::mpsc::unbounded_channel();
        let (forward, rx) = tokio::sync::mpsc::unbounded_channel();
        let relay = tokio::spawn(async move {
            while let Some(msg) = news.recv().await {
                if forward.send(msg).is_err() {
                    return;
                }
                on_news();
            }
        });
        Self::begin(client, tx, rx, vec![relay])
    }

    fn begin(
        client: Client,
        tx: UnboundedSender<Msg>,
        rx: tokio::sync::mpsc::UnboundedReceiver<Msg>,
        mut background: Vec<JoinHandle<()>>,
    ) -> Self {
        let endpoint = client.endpoint().to_string();
        let runtime = Runtime::new(client, tx);
        let model = crate::Model::new(endpoint, unix_now());
        runtime.run(Command::LoadAll);
        runtime.run(crate::load_usage(&model));
        background.extend([runtime.follow_events(), runtime.tick()]);
        Self {
            model,
            runtime,
            rx,
            background,
        }
    }

    pub fn apply(&mut self, msg: Msg) {
        for command in crate::update(&mut self.model, msg) {
            self.runtime.run(command);
        }
    }

    pub fn act(&mut self, action: crate::Action) {
        self.apply(Msg::Action(action));
    }

    /// Apply everything that has arrived, without waiting. True when
    /// something had.
    pub fn poll(&mut self) -> bool {
        let mut any = false;
        while let Ok(msg) = self.rx.try_recv() {
            self.apply(msg);
            any = true;
        }
        any
    }

    /// Wait for news from the gateway (or the clock) and apply all of it.
    /// Safe to drop part-way, as in a `select!`.
    pub async fn next(&mut self) {
        if let Some(msg) = self.rx.recv().await {
            self.apply(msg);
            while let Ok(msg) = self.rx.try_recv() {
                self.apply(msg);
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        for task in &self.background {
            task.abort();
        }
    }
}
