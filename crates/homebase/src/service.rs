//! Installing the gateway as a boot-time service: a hardened systemd system
//! unit on Linux, a launchd job on macOS.
//!
//! Installation is expressed as a [`Plan`], a list of steps that can be
//! printed (`--dry-run`) before anything is changed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::crypto::{CREDENTIAL_NAME, MasterKey};
use crate::secret::Secret;

pub const UNIT_PATH: &str = "/etc/systemd/system/homebase.service";
pub const SYSTEM_BINARY: &str = "/usr/local/bin/homebase";
/// Where a distribution package (the `.deb`) puts the binary.
pub const PACKAGED_BINARY: &str = "/usr/bin/homebase";
pub const SYSTEM_CONFIG: &str = "/etc/homebase/homebase.toml";
pub const ENCRYPTED_CREDENTIAL: &str = "/etc/credstore.encrypted/homebase-master-key";
pub const PLAIN_KEY_FILE: &str = "/etc/homebase/master.key";
pub const LAUNCHD_LABEL: &str = "homebase.gateway";

const SYSUSERS_PATH: &str = "/etc/sysusers.d/homebase.conf";
const SYSUSERS: &str = "# Created by `homebase service install`.\n\
u homebase - \"homebase inference gateway\" /var/lib/homebase\n";

const DEFAULT_CONFIG: &str = "# homebase daemon settings. Providers and client keys are managed with the\n\
# `homebase` command and stored in /var/lib/homebase.\n\
\n\
listen = \"127.0.0.1:8787\"\n\
\n\
# The address clients use to reach the gateway, for generated snippets:\n\
# public_url = \"https://gateway.example.ts.net\"\n";

// ---------------------------------------------------------------------------
// Unit files
// ---------------------------------------------------------------------------

/// The binary the service runs. A copy owned by a package manager is run
/// where it is, so that upgrading the package upgrades the service. Any other
/// copy is installed as [`SYSTEM_BINARY`]: it may sit in a home directory,
/// which the unit's sandbox hides.
pub fn service_binary(exe: &Path) -> &Path {
    if exe == Path::new(PACKAGED_BINARY) {
        exe
    } else {
        Path::new(SYSTEM_BINARY)
    }
}

/// The systemd unit, running `binary`. `encrypted` selects
/// `LoadCredentialEncrypted=` (systemd 250 or later); otherwise the key is a
/// root-only file passed with `LoadCredential=`.
pub fn systemd_unit(binary: &Path, encrypted: bool) -> String {
    let binary = binary.display();
    let credential = if encrypted {
        format!("LoadCredentialEncrypted={CREDENTIAL_NAME}:{ENCRYPTED_CREDENTIAL}")
    } else {
        format!("LoadCredential={CREDENTIAL_NAME}:{PLAIN_KEY_FILE}")
    };
    format!(
        r#"# Installed by `homebase service install`. Local changes belong in a drop-in:
#   systemctl edit homebase.service

[Unit]
Description=homebase inference gateway
# Deliberately not Requires= or BindsTo=: a tailscaled restart must not kill
# streams that are in flight.
Wants=network-online.target tailscaled.service
After=network-online.target tailscaled.service

[Service]
Type=notify
NotifyAccess=main
ExecStart={binary} serve --config {SYSTEM_CONFIG}
# Optional KEY=value lines for providers declared in the config file.
EnvironmentFile=-/etc/homebase/env
WatchdogSec=30s
Restart=on-failure
RestartSec=2s
TimeoutStartSec=30s
# In-flight streams get two minutes to finish on stop.
TimeoutStopSec=150s
KillMode=mixed

User=homebase
Group=homebase
UMask=0077
StateDirectory=homebase
StateDirectoryMode=0700
RuntimeDirectory=homebase
RuntimeDirectoryMode=0750
{credential}

# --- sandbox ---
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
# AF_NETLINK is for the C library's name resolution.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
# A forward proxy must reach loopback, the LAN and the internet, so there is
# no PrivateNetwork= and no IPAddressDeny= here.

# Stay alive when GPU workloads exhaust memory.
OOMScoreAdjust=-900

[Install]
WantedBy=multi-user.target
"#
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub struct LaunchdJob {
    pub exe: PathBuf,
    pub config: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub log: PathBuf,
    /// For a LaunchDaemon: the account to run as, instead of root.
    pub user: Option<String>,
}

pub fn launchd_plist(job: &LaunchdJob) -> String {
    let mut args = vec![job.exe.display().to_string(), "serve".to_owned()];
    if let Some(config) = &job.config {
        args.push("--config".into());
        args.push(config.display().to_string());
    }
    let args: String = args
        .iter()
        .map(|a| format!("        <string>{}</string>\n", xml_escape(a)))
        .collect();
    let user = job
        .user
        .as_ref()
        .map(|u| {
            format!(
                "    <key>UserName</key>\n    <string>{}</string>\n",
                xml_escape(u)
            )
        })
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args}    </array>
{user}    <key>EnvironmentVariables</key>
    <dict>
        <key>HOMEBASE_STATE_DIR</key>
        <string>{state}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>ExitTimeOut</key>
    <integer>150</integer>
    <key>StandardErrorPath</key>
    <string>{log}</string>
    <key>StandardOutPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        state = xml_escape(&job.state_dir.display().to_string()),
        log = xml_escape(&job.log.display().to_string()),
    )
}

// ---------------------------------------------------------------------------
// Plans
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum Step {
    MakeDir {
        path: PathBuf,
        mode: u32,
    },
    WriteFile {
        path: PathBuf,
        contents: String,
        mode: u32,
        /// Leave an existing file alone.
        keep_existing: bool,
        /// Do not print the contents in a dry run.
        secret: bool,
    },
    Run {
        program: String,
        args: Vec<String>,
        /// Sent on standard input, never on the command line.
        stdin: Option<Secret>,
        /// A failure of this command does not stop the plan.
        best_effort: bool,
    },
    Remove {
        path: PathBuf,
    },
    /// Wait until a command stops succeeding: used to wait for a service
    /// manager to finish removing a job whose process is still shutting down.
    WaitUntilGone {
        what: String,
        program: String,
        args: Vec<String>,
        timeout_secs: u64,
    },
}

impl Step {
    pub(crate) fn run(program: &str, args: &[&str]) -> Self {
        Step::Run {
            program: program.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            stdin: None,
            best_effort: false,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Step::MakeDir { path, mode } => {
                format!("create directory {} (mode {mode:04o})", path.display())
            }
            Step::WriteFile {
                path,
                mode,
                keep_existing,
                ..
            } => format!(
                "write {} (mode {mode:04o}){}",
                path.display(),
                if *keep_existing {
                    ", unless it exists"
                } else {
                    ""
                }
            ),
            Step::Run {
                program,
                args,
                stdin,
                ..
            } => format!(
                "run: {program} {}{}",
                args.join(" "),
                if stdin.is_some() {
                    "   (the master key is sent on standard input)"
                } else {
                    ""
                }
            ),
            Step::Remove { path } => format!("remove {}", path.display()),
            Step::WaitUntilGone {
                what, timeout_secs, ..
            } => format!("wait up to {timeout_secs} s for {what}"),
        }
    }
}

#[derive(Debug)]
pub struct Plan {
    pub steps: Vec<Step>,
    /// Shown once after a successful install, and never stored by homebase.
    pub new_master_key: Option<Secret>,
    /// What the user should know or do afterwards.
    pub notes: Vec<String>,
}

/// What the installer found on this machine.
pub struct SystemdFacts {
    pub exe: PathBuf,
    /// `None` when systemd's version could not be determined.
    pub systemd_version: Option<u32>,
    pub has_systemd_creds: bool,
    pub credential_exists: bool,
    pub plain_key_exists: bool,
}

pub fn systemd_install(facts: &SystemdFacts) -> Result<Plan> {
    // Encrypted credentials need systemd 250 and the systemd-creds tool. An
    // existing plain key file is kept, so reinstalling never changes the key.
    let encrypted = facts.credential_exists
        || (!facts.plain_key_exists
            && facts.has_systemd_creds
            && facts.systemd_version.is_some_and(|v| v >= 250));
    let key_exists = facts.credential_exists || facts.plain_key_exists;

    let mut steps = vec![
        // Not every distribution ships this directory (Ubuntu does not).
        Step::MakeDir {
            path: "/etc/sysusers.d".into(),
            mode: 0o755,
        },
        Step::WriteFile {
            path: SYSUSERS_PATH.into(),
            contents: SYSUSERS.into(),
            mode: 0o644,
            keep_existing: false,
            secret: false,
        },
        Step::run("systemd-sysusers", &[SYSUSERS_PATH]),
    ];
    let binary = service_binary(&facts.exe);
    if facts.exe != binary {
        steps.push(Step::Run {
            program: "install".into(),
            args: vec![
                "-m".into(),
                "0755".into(),
                facts.exe.display().to_string(),
                binary.display().to_string(),
            ],
            stdin: None,
            best_effort: false,
        });
    }
    steps.push(Step::MakeDir {
        path: "/etc/homebase".into(),
        mode: 0o755,
    });
    steps.push(Step::WriteFile {
        path: SYSTEM_CONFIG.into(),
        contents: DEFAULT_CONFIG.into(),
        mode: 0o644,
        keep_existing: true,
        secret: false,
    });

    let mut new_master_key = None;
    if !key_exists {
        let key = Secret::new(MasterKey::generate()?.to_hex());
        if encrypted {
            steps.push(Step::MakeDir {
                path: "/etc/credstore.encrypted".into(),
                mode: 0o700,
            });
            steps.push(Step::Run {
                program: "systemd-creds".into(),
                args: vec![
                    "encrypt".into(),
                    format!("--name={CREDENTIAL_NAME}"),
                    "-".into(),
                    ENCRYPTED_CREDENTIAL.into(),
                ],
                stdin: Some(key.clone()),
                best_effort: false,
            });
            steps.push(Step::run("chmod", &["0600", ENCRYPTED_CREDENTIAL]));
        } else {
            steps.push(Step::WriteFile {
                path: PLAIN_KEY_FILE.into(),
                contents: key.expose().to_owned(),
                mode: 0o600,
                keep_existing: true,
                secret: true,
            });
        }
        new_master_key = Some(key);
    }

    steps.push(Step::WriteFile {
        path: UNIT_PATH.into(),
        contents: systemd_unit(binary, encrypted),
        mode: 0o644,
        keep_existing: false,
        secret: false,
    });
    steps.push(Step::run("systemctl", &["daemon-reload"]));
    steps.push(Step::run("systemctl", &["enable", "homebase.service"]));
    // Restart, not start: on an upgrade the service is already running the
    // old binary. In-flight streams get the unit's stop timeout to finish.
    steps.push(Step::run("systemctl", &["restart", "homebase.service"]));

    let mut notes = vec![
        "Manage the gateway with `sudo homebase ...`, or add yourself to the homebase group to do it without sudo: sudo usermod -aG homebase \"$USER\" (then log in again).".to_owned(),
        "Record the sandbox score with: systemd-analyze security homebase.service".to_owned(),
    ];
    if !encrypted && !key_exists {
        notes.push(format!(
            "This system cannot use encrypted credentials (it needs systemd 250 or later with systemd-creds), so the master key is a root-only file: {PLAIN_KEY_FILE}"
        ));
    }
    if binary == Path::new(PACKAGED_BINARY) {
        notes.push(format!(
            "The service runs {PACKAGED_BINARY}, which your package manager owns: upgrading the package restarts the service on the new version."
        ));
    }
    if encrypted {
        notes.push(
            "Back up /var/lib/homebase only. Never store /var/lib/systemd/credential.secret in the same place as /etc/credstore.encrypted."
                .to_owned(),
        );
    }
    Ok(Plan {
        steps,
        new_master_key,
        notes,
    })
}

/// `exe` is the binary doing the uninstalling: only a copy that
/// `service install` made is reported as left behind.
pub fn systemd_uninstall(exe: &Path) -> Plan {
    let copied_binary = if service_binary(exe) == Path::new(SYSTEM_BINARY) {
        format!(", {SYSTEM_BINARY}")
    } else {
        String::new()
    };
    Plan {
        steps: vec![
            Step::Run {
                program: "systemctl".into(),
                args: vec!["disable".into(), "--now".into(), "homebase.service".into()],
                stdin: None,
                best_effort: true,
            },
            Step::Remove {
                path: UNIT_PATH.into(),
            },
            Step::run("systemctl", &["daemon-reload"]),
        ],
        new_master_key: None,
        notes: vec![format!(
            "Left in place: /var/lib/homebase (registry), /etc/homebase (config), the master key ({ENCRYPTED_CREDENTIAL} or {PLAIN_KEY_FILE}){copied_binary} and the homebase user. Remove them by hand to erase everything."
        )],
    }
}

/// What the installer found on this Mac.
pub struct LaunchdFacts {
    pub exe: PathBuf,
    pub config: Option<PathBuf>,
    pub home: PathBuf,
    pub uid: u32,
    /// Install a LaunchDaemon that starts at boot (needs root) instead of a
    /// LaunchAgent that starts at login.
    pub system: bool,
    /// For a LaunchDaemon: the account to run as.
    pub run_as: Option<String>,
}

fn launchd_paths(facts: &LaunchdFacts) -> (PathBuf, String) {
    if facts.system {
        (
            format!("/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist").into(),
            "system".to_owned(),
        )
    } else {
        (
            facts
                .home
                .join(format!("Library/LaunchAgents/{LAUNCHD_LABEL}.plist")),
            format!("gui/{}", facts.uid),
        )
    }
}

pub fn launchd_install(facts: &LaunchdFacts) -> Result<Plan> {
    if facts.system && facts.run_as.is_none() {
        bail!(
            "a boot-time install needs the account to run as; run it with sudo from that account"
        );
    }
    let (plist, domain) = launchd_paths(facts);
    let job = LaunchdJob {
        exe: facts.exe.clone(),
        config: facts.config.clone(),
        state_dir: facts.home.join("Library/Application Support/homebase"),
        log: facts.home.join("Library/Logs/homebase.log"),
        user: if facts.system {
            facts.run_as.clone()
        } else {
            None
        },
    };
    let mut steps = Vec::new();
    if let Some(dir) = plist.parent() {
        steps.push(Step::MakeDir {
            path: dir.to_owned(),
            mode: 0o755,
        });
    }
    steps.push(Step::Run {
        program: "launchctl".into(),
        args: vec!["bootout".into(), format!("{domain}/{LAUNCHD_LABEL}")],
        stdin: None,
        best_effort: true,
    });
    steps.push(job_gone(&domain));
    steps.push(Step::WriteFile {
        path: plist.clone(),
        contents: launchd_plist(&job),
        mode: 0o644,
        keep_existing: false,
        secret: false,
    });
    steps.push(Step::run(
        "launchctl",
        &["bootstrap", &domain, &plist.display().to_string()],
    ));

    let mut notes = vec![format!("The gateway logs to {}", job.log.display())];
    notes.push(if facts.system {
        "This job starts at boot. With FileVault on, nothing runs after a cold boot until someone unlocks the disk.".to_owned()
    } else {
        "This job starts when you log in. For a start at boot, before login, run: sudo homebase service install --system".to_owned()
    });
    notes.push(format!(
        "The master key is created on first start as {}/master.key. Back it up: provider keys cannot be recovered without it.",
        job.state_dir.display()
    ));
    Ok(Plan {
        steps,
        new_master_key: None,
        notes,
    })
}

/// `launchctl bootout` returns while the old process may still be finishing
/// its streams, and a `bootstrap` in that window fails. Wait for the job to
/// leave the domain: at most the job's own exit timeout, plus a margin.
fn job_gone(domain: &str) -> Step {
    Step::WaitUntilGone {
        what: "the previous job to stop".into(),
        program: "launchctl".into(),
        args: vec!["print".into(), format!("{domain}/{LAUNCHD_LABEL}")],
        timeout_secs: 160,
    }
}

pub fn launchd_uninstall(facts: &LaunchdFacts) -> Plan {
    let (plist, domain) = launchd_paths(facts);
    Plan {
        steps: vec![
            Step::Run {
                program: "launchctl".into(),
                args: vec!["bootout".into(), format!("{domain}/{LAUNCHD_LABEL}")],
                stdin: None,
                best_effort: true,
            },
            job_gone(&domain),
            Step::Remove { path: plist },
        ],
        new_master_key: None,
        notes: vec![format!(
            "Left in place: {} (registry and master key).",
            facts
                .home
                .join("Library/Application Support/homebase")
                .display()
        )],
    }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/// Carry out a plan, or with `dry_run` only say what it would do.
pub fn execute(plan: &Plan, dry_run: bool, out: &mut dyn Write) -> Result<()> {
    for step in &plan.steps {
        writeln!(
            out,
            "{} {}",
            if dry_run { "would" } else { "->" },
            step.describe()
        )?;
        if dry_run {
            if let Step::WriteFile {
                contents,
                secret: false,
                ..
            } = step
            {
                for line in contents.lines() {
                    writeln!(out, "      | {line}")?;
                }
            }
            continue;
        }
        apply(step).with_context(|| format!("failed to {}", step.describe()))?;
    }
    if dry_run {
        if plan.new_master_key.is_some() {
            writeln!(out, "would generate a new master key and show it once")?;
        }
    } else if let Some(key) = &plan.new_master_key {
        writeln!(
            out,
            "\nMASTER KEY (shown once; store it in your password manager):\n\n    {}\n\n\
             Without it, a restore onto new hardware or a reinstalled system cannot\n\
             read the stored provider keys.",
            key.expose()
        )?;
    }
    for note in &plan.notes {
        writeln!(out, "note: {note}")?;
    }
    Ok(())
}

fn apply(step: &Step) -> Result<()> {
    match step {
        Step::MakeDir { path, mode } => {
            if !path.is_dir() {
                std::fs::create_dir_all(path)?;
                set_mode(path, *mode)?;
            }
        }
        Step::WriteFile {
            path,
            contents,
            mode,
            keep_existing,
            ..
        } => {
            if *keep_existing && path.exists() {
                return Ok(());
            }
            // Create with the final mode, so a secret is never briefly
            // readable by others.
            let _ = std::fs::remove_file(path);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(*mode);
            }
            let mut file = options.open(path)?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            set_mode(path, *mode)?;
        }
        Step::Run {
            program,
            args,
            stdin,
            best_effort,
        } => {
            let mut command = Command::new(program);
            command.args(args);
            if stdin.is_some() {
                command.stdin(Stdio::piped());
            }
            let outcome = (|| -> Result<()> {
                let mut child = command
                    .spawn()
                    .with_context(|| format!("starting {program}"))?;
                if let Some(secret) = stdin {
                    let mut pipe = child.stdin.take().context("no standard input pipe")?;
                    pipe.write_all(secret.expose().as_bytes())?;
                }
                let status = child.wait()?;
                if !status.success() {
                    bail!("{program} exited with {status}");
                }
                Ok(())
            })();
            if !*best_effort {
                outcome?;
            }
        }
        Step::Remove { path } => match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        },
        Step::WaitUntilGone {
            what,
            program,
            args,
            timeout_secs,
        } => {
            let deadline = std::time::Instant::now() + Duration::from_secs(*timeout_secs);
            loop {
                let still_there = std::process::Command::new(program)
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|status| status.success());
                if !still_there {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    bail!("gave up waiting for {what}");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The unit shipped for packagers is the one `service install` writes.
    /// Run with `HOMEBASE_BLESS=1` to rewrite the file after a change.
    #[test]
    fn the_packaged_unit_is_the_generated_one() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/systemd/homebase.service"
        );
        let generated = systemd_unit(Path::new(SYSTEM_BINARY), true);
        if std::env::var_os("HOMEBASE_BLESS").is_some() {
            std::fs::write(path, &generated).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path).unwrap(), generated);
    }

    fn facts(version: Option<u32>, creds: bool) -> SystemdFacts {
        SystemdFacts {
            exe: "/home/u/homebase".into(),
            systemd_version: version,
            has_systemd_creds: creds,
            credential_exists: false,
            plain_key_exists: false,
        }
    }

    fn rendered(plan: &Plan) -> String {
        let mut out = Vec::new();
        execute(plan, true, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_modern_systemd_gets_an_encrypted_credential() {
        let plan = systemd_install(&facts(Some(255), true)).unwrap();
        let key = plan.new_master_key.as_ref().unwrap().expose().to_owned();
        assert_eq!(key.len(), 64);

        let text = rendered(&plan);
        assert!(text.contains("systemd-creds encrypt --name=homebase-master-key - /etc/credstore.encrypted/homebase-master-key"));
        assert!(text.contains("LoadCredentialEncrypted=homebase-master-key:"));
        assert!(text.contains("install -m 0755 /home/u/homebase /usr/local/bin/homebase"));
        assert!(text.contains("systemctl enable homebase.service"));
        assert!(text.contains("systemctl restart homebase.service"));
        // The key goes to systemd-creds on standard input and is never printed
        // by a dry run.
        assert!(!text.contains(&key));
        assert!(
            plan.steps
                .iter()
                .any(|s| matches!(s, Step::Run { stdin: Some(_), .. }))
        );
        assert!(plan.steps.iter().all(|s| match s {
            Step::Run { args, .. } => !args.iter().any(|a| a.contains(&key)),
            _ => true,
        }));
    }

    #[test]
    fn an_old_systemd_falls_back_to_a_root_only_key_file() {
        for facts in [
            facts(Some(249), true),
            facts(Some(255), false),
            facts(None, true),
        ] {
            let plan = systemd_install(&facts).unwrap();
            let text = rendered(&plan);
            assert!(text.contains("LoadCredential=homebase-master-key:/etc/homebase/master.key"));
            assert!(!text.contains("LoadCredentialEncrypted"));
            assert!(text.contains("write /etc/homebase/master.key (mode 0600)"));
            assert!(!text.contains(plan.new_master_key.as_ref().unwrap().expose()));
        }
    }

    #[test]
    fn reinstalling_never_replaces_the_master_key() {
        let mut existing = facts(Some(255), true);
        existing.credential_exists = true;
        existing.exe = SYSTEM_BINARY.into();
        let plan = systemd_install(&existing).unwrap();
        assert!(plan.new_master_key.is_none());
        let text = rendered(&plan);
        assert!(!text.contains("systemd-creds"));
        assert!(!text.contains("install -m"));
        assert!(text.contains("LoadCredentialEncrypted"));

        // A plain key file from an earlier install keeps being used.
        let mut plain = facts(Some(255), true);
        plain.plain_key_exists = true;
        let plan = systemd_install(&plain).unwrap();
        assert!(plan.new_master_key.is_none());
        assert!(
            rendered(&plan).contains("LoadCredential=homebase-master-key:/etc/homebase/master.key")
        );
    }

    #[test]
    fn a_packaged_binary_is_run_where_the_package_put_it() {
        let mut packaged = facts(Some(255), true);
        packaged.exe = PACKAGED_BINARY.into();
        let plan = systemd_install(&packaged).unwrap();
        let text = rendered(&plan);
        assert!(!text.contains("install -m"));
        assert!(text.contains("ExecStart=/usr/bin/homebase serve"));
        assert!(!text.contains(SYSTEM_BINARY));
        assert!(!rendered(&systemd_uninstall(&packaged.exe)).contains(SYSTEM_BINARY));

        // Any other copy is installed for the service, and stays after an
        // uninstall.
        let built = facts(Some(255), true);
        let text = rendered(&systemd_install(&built).unwrap());
        assert!(text.contains("install -m 0755 /home/u/homebase /usr/local/bin/homebase"));
        assert!(text.contains("ExecStart=/usr/local/bin/homebase serve"));
        assert!(rendered(&systemd_uninstall(&built.exe)).contains(SYSTEM_BINARY));
    }

    #[test]
    fn the_unit_keeps_the_directives_a_forward_proxy_needs() {
        let unit = systemd_unit(Path::new(SYSTEM_BINARY), true);
        for wanted in [
            "Type=notify",
            "WatchdogSec=30s",
            "User=homebase",
            "StateDirectory=homebase",
            "RuntimeDirectory=homebase",
            "ProtectSystem=strict",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=\n",
            "TimeoutStopSec=150s",
        ] {
            assert!(unit.contains(wanted), "missing {wanted}");
        }
        for line in unit.lines().filter(|l| !l.trim_start().starts_with('#')) {
            assert!(
                !line.starts_with("PrivateNetwork="),
                "a proxy needs the network"
            );
            assert!(
                !line.starts_with("IPAddressDeny="),
                "providers sit behind CDNs"
            );
            assert!(
                !line.starts_with("Requires="),
                "must survive a tailscaled restart"
            );
        }
    }

    #[test]
    fn launchd_jobs_for_login_and_boot() {
        let mut facts = LaunchdFacts {
            exe: "/usr/local/bin/homebase".into(),
            config: Some("/Users/u/home base/homebase.toml".into()),
            home: "/Users/u".into(),
            uid: 501,
            system: false,
            run_as: None,
        };
        let text = rendered(&launchd_install(&facts).unwrap());
        assert!(text.contains("write /Users/u/Library/LaunchAgents/homebase.gateway.plist"));
        assert!(text.contains(
            "launchctl bootstrap gui/501 /Users/u/Library/LaunchAgents/homebase.gateway.plist"
        ));
        assert!(text.contains("<string>/Users/u/home base/homebase.toml</string>"));
        assert!(!text.contains("UserName"));

        facts.system = true;
        assert!(launchd_install(&facts).is_err());
        facts.run_as = Some("u".into());
        let text = rendered(&launchd_install(&facts).unwrap());
        assert!(text.contains("write /Library/LaunchDaemons/homebase.gateway.plist"));
        assert!(
            text.contains(
                "launchctl bootstrap system /Library/LaunchDaemons/homebase.gateway.plist"
            )
        );
        assert!(text.contains("<key>UserName</key>"));

        let text = rendered(&launchd_uninstall(&facts));
        assert!(text.contains("launchctl bootout system/homebase.gateway"));
    }

    #[test]
    fn waiting_for_a_job_to_go_ends_when_it_is_gone_or_gives_up() {
        let wait = |program: &str, timeout_secs| Plan {
            steps: vec![Step::WaitUntilGone {
                what: "the previous job to stop".into(),
                program: program.into(),
                args: vec![],
                timeout_secs,
            }],
            new_master_key: None,
            notes: vec![],
        };
        let mut out = Vec::new();
        // `false` fails at once: the job is gone.
        execute(&wait("false", 5), false, &mut out).unwrap();
        // `true` keeps succeeding: the job never goes.
        let stuck = execute(&wait("true", 0), false, &mut out).unwrap_err();
        assert!(
            format!("{stuck:#}").contains("gave up waiting"),
            "{stuck:#}"
        );
        // A dry run waits for nothing.
        execute(&wait("true", 0), true, &mut out).unwrap();
    }

    #[test]
    fn a_plan_runs_against_a_real_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sub/secret.txt");
        let plan = Plan {
            steps: vec![
                Step::MakeDir {
                    path: dir.path().join("sub"),
                    mode: 0o700,
                },
                Step::WriteFile {
                    path: file.clone(),
                    contents: "first".into(),
                    mode: 0o600,
                    keep_existing: true,
                    secret: true,
                },
                Step::WriteFile {
                    path: file.clone(),
                    contents: "second".into(),
                    mode: 0o600,
                    keep_existing: true,
                    secret: true,
                },
                Step::Run {
                    program: "sh".into(),
                    args: vec![
                        "-c".into(),
                        format!("cat > '{}'", dir.path().join("stdin.txt").display()),
                    ],
                    stdin: Some(Secret::new("piped")),
                    best_effort: false,
                },
                Step::Run {
                    program: "false".into(),
                    args: vec![],
                    stdin: None,
                    best_effort: true,
                },
            ],
            new_master_key: None,
            notes: vec![],
        };
        let mut out = Vec::new();
        execute(&plan, false, &mut out).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "first");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("stdin.txt")).unwrap(),
            "piped"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let failing = Plan {
            steps: vec![Step::run("false", &[])],
            new_master_key: None,
            notes: vec![],
        };
        assert!(execute(&failing, false, &mut Vec::new()).is_err());
    }
}
