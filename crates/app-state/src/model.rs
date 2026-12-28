//! What a client knows and what the user is doing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use homebase_api::{
    AuditEntry, BalanceView, ClientConfig, ClientView, Event, EventKind, LimitView, McpServerSpec,
    McpServerView, McpTestResult, PendingChange, PendingState, ProviderSpec, ProviderView, Role,
    Settings, Status, TemplateView, TestResult, UsageReport,
};

/// How many events the activity view keeps.
pub const ACTIVITY_LIMIT: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Providers,
    Usage,
    Clients,
    Activity,
    Audit,
    Status,
    /// Changes waiting for a passkey, and what became of earlier ones.
    Approvals,
    /// Remote MCP servers the gateway proxies. Last, so that the views
    /// before it keep the numbers people know them by.
    Mcp,
}

impl Tab {
    pub const ALL: [Tab; 8] = [
        Tab::Providers,
        Tab::Usage,
        Tab::Clients,
        Tab::Activity,
        Tab::Audit,
        Tab::Status,
        Tab::Approvals,
        Tab::Mcp,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Providers => "Providers",
            Tab::Usage => "Usage",
            Tab::Clients => "Client keys",
            Tab::Activity => "Activity",
            Tab::Audit => "Audit log",
            Tab::Status => "Status",
            Tab::Approvals => "Approvals",
            Tab::Mcp => "MCP servers",
        }
    }

    /// The title for a window too narrow for [`Tab::title`].
    pub fn short_title(self) -> &'static str {
        match self {
            Tab::Clients => "Keys",
            Tab::Audit => "Audit",
            Tab::Mcp => "MCP",
            other => other.title(),
        }
    }

    pub fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

/// The stretch of time the usage view covers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Period {
    /// Since midnight, UTC.
    Today,
    #[default]
    Day,
    Week,
    Month,
}

impl Period {
    pub fn title(self) -> &'static str {
        match self {
            Period::Today => "today (UTC)",
            Period::Day => "the last 24 hours",
            Period::Week => "the last 7 days",
            Period::Month => "the last 30 days",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Period::Today => Period::Day,
            Period::Day => Period::Week,
            Period::Week => Period::Month,
            Period::Month => Period::Today,
        }
    }

    /// When the period starts, for a period ending at `now`.
    pub fn since(self, now: i64) -> i64 {
        match self {
            Period::Today => now - now.rem_euclid(86_400),
            Period::Day => now - 86_400,
            Period::Week => now - 7 * 86_400,
            Period::Month => now - 30 * 86_400,
        }
    }
}

/// A usage report and the period it was asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageSheet {
    pub period: Period,
    pub report: UsageReport,
}

/// The state of the connection to the gateway.
#[derive(Debug, Clone, PartialEq)]
pub enum Link {
    Connecting,
    Live,
    Lost(String),
}

/// Text that must not be printed: a provider key being typed, or a client
/// key being shown once.
#[derive(Clone, Default, PartialEq)]
pub struct SecretText(String);

impl SecretText {
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.chars().count()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn push_str(&mut self, text: &str) {
        self.0.push_str(text);
    }

    pub(crate) fn pop(&mut self) {
        self.0.pop();
    }

    pub(crate) fn clear(&mut self) {
        // Overwrite before truncating, so the bytes do not linger in the heap.
        // SAFETY: zero bytes are valid UTF-8.
        unsafe { self.0.as_bytes_mut().fill(0) };
        self.0.clear();
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.clear();
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretText(<{} characters>)", self.len())
    }
}

/// Something that is loaded separately and may not be allowed.
#[derive(Debug, Clone, PartialEq)]
pub enum Loadable<T> {
    Loading,
    Ready(T),
    /// The key this client presents may not see it.
    Forbidden(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum TestState {
    Running,
    Done { result: TestResult, at: i64 },
    Failed { error: String, at: i64 },
}

/// The last check of a proxied MCP server.
#[derive(Debug, Clone, PartialEq)]
pub enum McpTestState {
    Running,
    Done { result: McpTestResult, at: i64 },
    Failed { error: String, at: i64 },
}

/// Which registry a name is from. The two keep their names apart, so a
/// provider and an MCP server may share one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Provider,
    McpServer,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ModelsState {
    Loading,
    Loaded {
        models: Vec<String>,
        fetched_at: i64,
    },
    Failed(String),
}

/// Requests seen for one provider since this client connected.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProviderStats {
    pub requests: u64,
    /// Answers of 400 or above, and streams that were cut short.
    pub failed: u64,
    pub bytes: u64,
    pub last_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Info,
    Error,
}

/// A line of feedback that goes away by itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub text: String,
    pub kind: NoticeKind,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FieldKind {
    Text,
    /// One of a fixed set; `value` holds the chosen one.
    Choice(Vec<String>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub label: &'static str,
    pub value: String,
    pub hint: &'static str,
    pub kind: FieldKind,
}

impl Field {
    pub(crate) fn text(label: &'static str, value: impl Into<String>, hint: &'static str) -> Self {
        Self {
            label,
            value: value.into(),
            hint,
            kind: FieldKind::Text,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum FormPurpose {
    AddFromTemplate {
        template: String,
    },
    AddCustom,
    Edit {
        name: String,
        original: ProviderSpec,
    },
    AddClient,
    /// Which MCP servers a client key may reach.
    ClientGrants {
        name: String,
    },
    AddMcpServer,
    EditMcpServer {
        name: String,
        original: McpServerSpec,
    },
    /// A balance read off the provider's own site, for one that does not
    /// report it.
    StartingBalance {
        name: String,
        /// Whether one is entered already, so that it can be taken away.
        entered: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    pub title: String,
    pub fields: Vec<Field>,
    pub focus: usize,
    pub purpose: FormPurpose,
    /// Why the last attempt to submit was not accepted.
    pub error: Option<String>,
}

/// What a confirmed question carries out.
#[derive(Debug, Clone, PartialEq)]
pub enum Confirmed {
    RemoveProvider(String),
    ClearKey(String),
    RemoveClient(String),
    /// Take back the waiting change with this id.
    WithdrawPending(String),
    RemoveMcpServer(String),
    ClearMcpKey(String),
}

/// A dialog in front of the tabs. It takes all input while it is open.
#[derive(Debug, Clone, PartialEq)]
pub enum Modal {
    Help,
    /// Choosing what a new provider starts from: a template, or (last) none.
    PickTemplate {
        selected: usize,
    },
    Form(Form),
    /// A key being typed, for the provider or MCP server `provider` names.
    KeyEntry {
        kind: Kind,
        provider: String,
        input: SecretText,
    },
    Confirm {
        question: String,
        detail: String,
        action: Confirmed,
    },
    /// Settings that point a harness at a provider, or at an MCP server.
    Connect {
        kind: Kind,
        provider: String,
        config: Option<ClientConfig>,
        selected: usize,
    },
    /// A client key that has just been created, shown this once.
    NewClientKey {
        name: String,
        role: Role,
        key: SecretText,
    },
}

/// How an interface should read the keyboard right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    /// Single keys are commands.
    Normal,
    /// Keys are text for the focused field.
    Text,
    /// A yes-or-no question.
    Confirm,
    /// A list to move through and choose from.
    List,
    /// Something to read, closed explicitly.
    Dismiss,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Selections {
    pub provider: usize,
    pub client: usize,
    pub activity: usize,
    pub audit: usize,
    pub usage: usize,
    pub approval: usize,
    pub mcp: usize,
}

#[derive(Debug)]
pub struct Model {
    /// Where the gateway is being reached, for display.
    pub endpoint: String,
    pub link: Link,
    pub status: Option<Status>,
    pub settings: Option<Settings>,
    pub providers: Vec<ProviderView>,
    /// Remote MCP servers the gateway proxies.
    pub mcp_servers: Vec<McpServerView>,
    pub mcp_tests: BTreeMap<String, McpTestState>,
    pub templates: Vec<TemplateView>,
    pub clients: Loadable<Vec<ClientView>>,
    /// Where a client key stands against its limits, as last read, by the
    /// key's name. Read for the key that is being looked at.
    pub client_limits: BTreeMap<String, Vec<LimitView>>,
    pub audit: Vec<AuditEntry>,
    /// Changes kept for approval: the waiting ones first, then the decided
    /// ones, each newest first.
    pub pending: Vec<PendingChange>,
    /// Newest first.
    pub activity: VecDeque<Event>,
    pub stats: BTreeMap<String, ProviderStats>,
    /// The same for calls to proxied MCP servers, which have their own names.
    pub mcp_stats: BTreeMap<String, ProviderStats>,
    pub tests: BTreeMap<String, TestState>,
    pub models: BTreeMap<String, ModelsState>,
    /// The balance of each provider, as last told by the gateway.
    pub balances: BTreeMap<String, BalanceView>,
    /// Providers whose balance is being read right now.
    pub reading: BTreeSet<String>,
    /// The period the usage view shows.
    pub period: Period,
    /// The report last loaded, which may still be for another period.
    pub usage: Option<UsageSheet>,
    /// Requests have finished since balances and usage were last loaded.
    pub unsettled: bool,
    pub tab: Tab,
    pub selected: Selections,
    pub modal: Option<Modal>,
    pub notice: Option<Notice>,
    /// Requests to the gateway that have not been answered yet.
    pub busy: u32,
    pub last_event: Option<u64>,
    /// The current time (Unix seconds), advanced by ticks.
    pub now: i64,
    pub quit: bool,
}

impl Model {
    pub fn new(endpoint: impl Into<String>, now: i64) -> Self {
        Self {
            endpoint: endpoint.into(),
            link: Link::Connecting,
            status: None,
            settings: None,
            providers: Vec::new(),
            mcp_servers: Vec::new(),
            mcp_tests: BTreeMap::new(),
            templates: Vec::new(),
            clients: Loadable::Loading,
            client_limits: BTreeMap::new(),
            audit: Vec::new(),
            pending: Vec::new(),
            activity: VecDeque::new(),
            stats: BTreeMap::new(),
            mcp_stats: BTreeMap::new(),
            tests: BTreeMap::new(),
            models: BTreeMap::new(),
            balances: BTreeMap::new(),
            reading: BTreeSet::new(),
            period: Period::default(),
            usage: None,
            unsettled: false,
            tab: Tab::Providers,
            selected: Selections::default(),
            modal: None,
            notice: None,
            busy: 0,
            last_event: None,
            now,
            quit: false,
        }
    }

    pub fn selected_provider(&self) -> Option<&ProviderView> {
        self.providers.get(self.selected.provider)
    }

    pub fn selected_mcp_server(&self) -> Option<&McpServerView> {
        self.mcp_servers.get(self.selected.mcp)
    }

    pub fn client_list(&self) -> &[ClientView] {
        match &self.clients {
            Loadable::Ready(clients) => clients,
            _ => &[],
        }
    }

    /// The usage report, if the one held is for the period being shown.
    pub fn usage_report(&self) -> Option<&UsageReport> {
        self.usage
            .as_ref()
            .filter(|sheet| sheet.period == self.period)
            .map(|sheet| &sheet.report)
    }

    pub fn selected_client(&self) -> Option<&ClientView> {
        self.client_list().get(self.selected.client)
    }

    pub fn selected_change(&self) -> Option<&PendingChange> {
        self.pending.get(self.selected.approval)
    }

    /// Where a change stands now: one whose time ran out since it was
    /// loaded has expired, whatever the gateway said then.
    pub fn change_state(&self, change: &PendingChange) -> PendingState {
        match change.state {
            PendingState::Pending if change.expires_at <= self.now => PendingState::Expired,
            state => state,
        }
    }

    /// How many changes are waiting for approval.
    pub fn waiting(&self) -> usize {
        self.pending
            .iter()
            .filter(|change| self.change_state(change) == PendingState::Pending)
            .count()
    }

    /// Add one change to the list, or replace it there with what it is now.
    pub(crate) fn put_change(&mut self, change: PendingChange) {
        let mut pending = self.pending.clone();
        pending.retain(|held| held.id != change.id);
        pending.push(change);
        self.set_pending(pending);
    }

    /// Take a fresh list of changes, keeping the reader on the same one.
    pub(crate) fn set_pending(&mut self, mut pending: Vec<PendingChange>) {
        let selected = self.selected_change().map(|change| change.id.clone());
        let now = self.now;
        // Waiting first; within each group, newest first.
        pending.sort_by_key(|change| {
            let decided = change.state != PendingState::Pending || change.expires_at <= now;
            (decided, std::cmp::Reverse(change.requested_at))
        });
        self.pending = pending;
        if let Some(index) =
            selected.and_then(|id| self.pending.iter().position(|change| change.id == id))
        {
            self.selected.approval = index;
        }
    }

    pub fn input_mode(&self) -> InputMode {
        match &self.modal {
            None => InputMode::Normal,
            Some(Modal::Form(_) | Modal::KeyEntry { .. }) => InputMode::Text,
            Some(Modal::Confirm { .. }) => InputMode::Confirm,
            Some(Modal::PickTemplate { .. } | Modal::Connect { .. }) => InputMode::List,
            Some(Modal::Help | Modal::NewClientKey { .. }) => InputMode::Dismiss,
        }
    }

    /// The number of rows in the list the current tab shows.
    pub(crate) fn rows(&self, tab: Tab) -> usize {
        match tab {
            Tab::Providers => self.providers.len(),
            Tab::Usage => self.usage_report().map_or(0, |report| report.rows.len()),
            Tab::Clients => self.client_list().len(),
            Tab::Activity => self.activity.len(),
            Tab::Audit => self.audit.len(),
            Tab::Status => 0,
            Tab::Approvals => self.pending.len(),
            Tab::Mcp => self.mcp_servers.len(),
        }
    }

    pub(crate) fn selection_mut(&mut self, tab: Tab) -> Option<&mut usize> {
        match tab {
            Tab::Providers => Some(&mut self.selected.provider),
            Tab::Usage => Some(&mut self.selected.usage),
            Tab::Clients => Some(&mut self.selected.client),
            Tab::Activity => Some(&mut self.selected.activity),
            Tab::Audit => Some(&mut self.selected.audit),
            Tab::Status => None,
            Tab::Approvals => Some(&mut self.selected.approval),
            Tab::Mcp => Some(&mut self.selected.mcp),
        }
    }

    /// Keep every selection inside its list after the lists changed.
    pub(crate) fn clamp_selections(&mut self) {
        for tab in Tab::ALL {
            let rows = self.rows(tab);
            if let Some(selected) = self.selection_mut(tab) {
                *selected = (*selected).min(rows.saturating_sub(1));
            }
        }
    }

    pub(crate) fn say(&mut self, kind: NoticeKind, text: impl Into<String>) {
        let lifetime = match kind {
            NoticeKind::Info => 5,
            NoticeKind::Error => 12,
        };
        self.notice = Some(Notice {
            text: text.into(),
            kind,
            expires_at: self.now + lifetime,
        });
    }

    /// Record an event from the feed in the activity list and the counters.
    pub(crate) fn record(&mut self, event: Event) {
        if let EventKind::RequestFinished(request) = &event.kind {
            // A call to an MCP server moves no usage figure and no balance.
            let mcp = request.surface == "mcp";
            let stats = if mcp {
                &mut self.mcp_stats
            } else {
                &mut self.stats
            }
            .entry(request.provider.clone())
            .or_default();
            stats.requests += 1;
            stats.bytes += request.bytes;
            stats.last_ms = request.ms;
            if request.status >= 400 || !request.completed {
                stats.failed += 1;
            }
            self.unsettled |= !mcp;
        }
        // Keep the reader's place when they have moved off the newest line.
        if self.selected.activity > 0 && self.activity.len() < ACTIVITY_LIMIT {
            self.selected.activity += 1;
        }
        self.activity.push_front(event);
        self.activity.truncate(ACTIVITY_LIMIT);
    }
}
