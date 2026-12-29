use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use iam_audit::AuditLog;
use iam_core::model::*;
use iam_core::service::HostExecutor;
use iam_core::service::{ApplyOptions, PolicyService, ServiceContext, default_actor};
use iam_store::{SqliteStore, load_policy_file};
use iam_transport::{LocalExecutor, SshExecutor};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "iamctl",
    version,
    about = "policyd-iam: centralized Linux IAM & permission policy manager"
)]
struct Cli {
    /// Path to SQLite database
    #[arg(long, global = true, default_value_os_t = default_db_path())]
    db: PathBuf,

    /// Path to audit log database
    #[arg(long, global = true, default_value_os_t = default_audit_db_path())]
    audit_db: PathBuf,

    /// Output format
    #[arg(long, global = true, default_value = "text")]
    format: OutputFormat,

    /// Use local executor (manage local machine) instead of SSH
    #[arg(long, global = true, default_value_t = false)]
    local: bool,

    /// Accept unknown SSH host keys (bootstrap only; unsafe for production)
    #[arg(long, global = true, default_value_t = false)]
    insecure_accept_host_keys: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Debug, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize local state (creates DBs)
    Init,
    /// Policy operations
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Host operations
    Host {
        #[command(subcommand)]
        cmd: HostCmd,
    },
    /// Show diff between desired policy and observed host state
    Diff {
        /// Policy id or name
        #[arg(long)]
        policy: String,
        /// Host name
        #[arg(long)]
        host: String,
    },
    /// Apply policy to hosts
    Apply {
        /// Policy id or name
        #[arg(long)]
        policy: String,
        /// Only apply to this host (can be repeated)
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Dry-run: compute and show changes without applying
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Confirm apply (required for non-dry-run)
        #[arg(long, default_value_t = false)]
        confirm: bool,
    },
    /// Audit log operations
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Observe a host's current state (debug/inspection)
    Observe {
        /// Host name (must exist in DB)
        #[arg(long)]
        host: String,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyCmd {
    /// Validate a policy file (YAML/TOML)
    Validate { path: PathBuf },
    /// Import a policy file into the store
    Import { path: PathBuf },
    /// List imported policies
    List,
    /// Show a policy by id or name
    Show { id_or_name: String },
}

#[derive(Subcommand, Debug)]
enum HostCmd {
    /// Add or update a host
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        address: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        ssh_user: String,
        #[arg(long)]
        identity_file: Option<String>,
        /// Label key=value (repeatable)
        #[arg(long = "label")]
        labels: Vec<String>,
    },
    /// List hosts
    List,
    /// Test connectivity / executor
    Test { name: String },
}

#[derive(Subcommand, Debug)]
enum AuditCmd {
    /// List recent audit events
    List {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Verify hash-chain integrity
    Verify,
}

fn default_db_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("policyd-iam/state.db");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/policyd-iam/state.db");
    }
    PathBuf::from("./policyd-iam-state.db")
}

fn default_audit_db_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("policyd-iam/audit.db");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/policyd-iam/audit.db");
    }
    PathBuf::from("./policyd-iam-audit.db")
}

fn parse_labels(items: &[String]) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    for item in items {
        if let Some((k, v)) = item.split_once('=') {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

fn print_json<T: serde::Serialize>(v: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let store = SqliteStore::open(&cli.db).context("failed to open state db")?;
    let audit = AuditLog::open(&cli.audit_db).context("failed to open audit db")?;

    // Choose executor. For this CLI we pick one executor implementation; local is useful for tests.
    // In a real mixed fleet you'd select per host; here we support --local or SSH.
    let ctx = ServiceContext {
        actor: default_actor(),
        reason: None,
    };

    match cli.command {
        Commands::Init => {
            // DBs are created by open().
            match cli.format {
                OutputFormat::Text => {
                    println!("initialized");
                    println!("  state db: {}", cli.db.display());
                    println!("  audit db: {}", cli.audit_db.display());
                }
                OutputFormat::Json => print_json(
                    &serde_json::json!({"ok": true, "db": cli.db, "audit_db": cli.audit_db}),
                )?,
            }
        }
        Commands::Policy { cmd } => match cmd {
            PolicyCmd::Validate { path } => {
                let bundle = load_policy_file(&path)?;
                iam_core::validation::validate_policy(&bundle.policy)?;
                match cli.format {
                    OutputFormat::Text => println!(
                        "policy is valid: {} v{}",
                        bundle.policy.meta.name, bundle.policy.meta.version
                    ),
                    OutputFormat::Json => print_json(
                        &serde_json::json!({"valid": true, "name": bundle.policy.meta.name, "version": bundle.policy.meta.version}),
                    )?,
                }
            }
            PolicyCmd::Import { path } => {
                let bundle = load_policy_file(&path)?;
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                let stored = svc
                    .import_policy(&ctx, bundle)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                match cli.format {
                    OutputFormat::Text => println!(
                        "imported policy {} (id={}, version={})",
                        stored.name, stored.id, stored.version
                    ),
                    OutputFormat::Json => print_json(&stored)?,
                }
            }
            PolicyCmd::List => {
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                let items = svc
                    .list_policies()
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                match cli.format {
                    OutputFormat::Text => {
                        for p in &items {
                            println!(
                                "{}	{}	{}	{}",
                                p.id,
                                p.name,
                                p.version,
                                p.created_at.to_rfc3339()
                            );
                        }
                        if items.is_empty() {
                            println!("(no policies)");
                        }
                    }
                    OutputFormat::Json => print_json(&items)?,
                }
            }
            PolicyCmd::Show { id_or_name } => {
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                let p = svc
                    .get_policy(&id_or_name)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                match cli.format {
                    OutputFormat::Text => println!("{}", serde_yaml::to_string(&p.policy)?),
                    OutputFormat::Json => print_json(&p)?,
                }
            }
        },
        Commands::Host { cmd } => match cmd {
            HostCmd::Add {
                name,
                address,
                port,
                ssh_user,
                identity_file,
                labels,
            } => {
                let host = HostSpec {
                    name,
                    address,
                    port,
                    ssh_user,
                    identity_file,
                    labels: parse_labels(&labels),
                };
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                svc.upsert_host(&ctx, host.clone())
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                match cli.format {
                    OutputFormat::Text => println!("host saved: {}", host.name),
                    OutputFormat::Json => print_json(&host)?,
                }
            }
            HostCmd::List => {
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                let hosts = svc
                    .list_hosts()
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                match cli.format {
                    OutputFormat::Text => {
                        for h in &hosts {
                            println!(
                                "{}	{}:{}	user={}	status={:?}	last_error={}",
                                h.host.name,
                                h.host.address,
                                h.host.port,
                                h.host.ssh_user,
                                h.status,
                                h.last_error.clone().unwrap_or_default()
                            );
                        }
                        if hosts.is_empty() {
                            println!("(no hosts)");
                        }
                    }
                    OutputFormat::Json => print_json(&hosts)?,
                }
            }
            HostCmd::Test { name } => {
                let result = if cli.local {
                    let svc = PolicyService::new(LocalExecutor::default(), store, audit);
                    svc.test_host(&ctx, &name)
                        .await
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                } else {
                    let mut ssh = SshExecutor::new();
                    ssh.known_hosts_policy = if cli.insecure_accept_host_keys {
                        iam_transport::ssh::KnownHostsPolicy::AcceptAll
                    } else {
                        iam_transport::ssh::KnownHostsPolicy::Strict
                    };
                    let svc = PolicyService::new(ssh, store, audit);
                    svc.test_host(&ctx, &name)
                        .await
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                };
                match cli.format {
                    OutputFormat::Text => {
                        println!("exit_code: {}", result.exit_code);
                        if !result.stdout.is_empty() {
                            println!("{}", result.stdout);
                        }
                        if !result.stderr.is_empty() {
                            eprintln!("{}", result.stderr);
                        }
                    }
                    OutputFormat::Json => print_json(&result)?,
                }
                if !result.ok() {
                    std::process::exit(1);
                }
            }
        },
        Commands::Diff { policy, host } => {
            let report = if cli.local {
                let svc = PolicyService::new(LocalExecutor::default(), store, audit);
                svc.diff_host(&ctx, &policy, &host)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
            } else {
                let mut ssh = SshExecutor::new();
                ssh.known_hosts_policy = if cli.insecure_accept_host_keys {
                    iam_transport::ssh::KnownHostsPolicy::AcceptAll
                } else {
                    iam_transport::ssh::KnownHostsPolicy::Strict
                };
                let svc = PolicyService::new(ssh, store, audit);
                svc.diff_host(&ctx, &policy, &host)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
            };
            match cli.format {
                OutputFormat::Text => {
                    if report.items.is_empty() {
                        println!("no drift on {}", report.host);
                    } else {
                        println!("drift on {} ({} items):", report.host, report.items.len());
                        for item in &report.items {
                            println!("- {:?} {}: {}", item.kind, item.target, item.details);
                        }
                    }
                }
                OutputFormat::Json => print_json(&report)?,
            }
        }
        Commands::Apply {
            policy,
            hosts,
            dry_run,
            confirm,
        } => {
            let opts = ApplyOptions {
                dry_run,
                confirm,
                host_filter: hosts,
            };
            let reports = if cli.local {
                // For local mode, the host record is still used for naming; the executor applies locally.
                let svc = PolicyService::new(LocalExecutor::default(), store, audit);
                svc.apply(&ctx, &policy, opts)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
            } else {
                let mut ssh = SshExecutor::new();
                ssh.known_hosts_policy = if cli.insecure_accept_host_keys {
                    iam_transport::ssh::KnownHostsPolicy::AcceptAll
                } else {
                    iam_transport::ssh::KnownHostsPolicy::Strict
                };
                let svc = PolicyService::new(ssh, store, audit);
                svc.apply(&ctx, &policy, opts)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
            };
            match cli.format {
                OutputFormat::Text => {
                    for r in &reports {
                        println!("== {} ==", r.host);
                        println!("  dry_run: {}", r.dry_run);
                        println!("  planned: {}", r.planned.len());
                        for p in &r.planned {
                            println!("    - {:?} {}: {}", p.kind, p.target, p.details);
                        }
                        println!("  applied: {}", r.applied.len());
                        for p in &r.applied {
                            println!("    * {:?} {}: {}", p.kind, p.target, p.details);
                        }
                        if !r.errors.is_empty() {
                            println!("  errors:");
                            for e in &r.errors {
                                println!("    ! {e}");
                            }
                        }
                    }
                }
                OutputFormat::Json => print_json(&reports)?,
            }
            if reports.iter().any(|r| !r.errors.is_empty()) {
                std::process::exit(1);
            }
        }
        Commands::Audit { cmd } => match cmd {
            AuditCmd::List { limit } => {
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                let events = svc
                    .audit_events(limit)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                match cli.format {
                    OutputFormat::Text => {
                        for e in &events {
                            println!(
                                "{}	{}	{}	{}	{}	{}",
                                e.id, e.ts, e.actor, e.action, e.target, e.outcome
                            );
                        }
                        if events.is_empty() {
                            println!("(no audit events)");
                        }
                    }
                    OutputFormat::Json => print_json(&events)?,
                }
            }
            AuditCmd::Verify => {
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                let ok = svc
                    .verify_audit()
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                match cli.format {
                    OutputFormat::Text => println!(
                        "{}",
                        if ok {
                            "audit chain: OK"
                        } else {
                            "audit chain: INVALID"
                        }
                    ),
                    OutputFormat::Json => print_json(&serde_json::json!({"valid": ok}))?,
                }
                if !ok {
                    std::process::exit(2);
                }
            }
        },
        Commands::Observe { host } => {
            let host_rec = {
                let svc = PolicyService::new(
                    LocalExecutor::default().dry_run_only(true),
                    SqliteStore::open(&cli.db)?,
                    AuditLog::open(&cli.audit_db)?,
                );
                svc.list_hosts()
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
                    .into_iter()
                    .find(|h| h.host.name == host)
                    .ok_or_else(|| anyhow::anyhow!("host not found: {host}"))?
            };
            let observed = if cli.local {
                LocalExecutor::default()
                    .observe(&host_rec.host)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
            } else {
                let mut ssh = SshExecutor::new();
                ssh.known_hosts_policy = if cli.insecure_accept_host_keys {
                    iam_transport::ssh::KnownHostsPolicy::AcceptAll
                } else {
                    iam_transport::ssh::KnownHostsPolicy::Strict
                };
                ssh.observe(&host_rec.host)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
            };
            match cli.format {
                OutputFormat::Text => {
                    println!("host: {}", observed.host);
                    println!("users: {}", observed.users.len());
                    println!("groups: {}", observed.groups.len());
                    println!("managed sudoers files: {}", observed.sudoers_files.len());
                    println!(
                        "authorized_keys entries: {}",
                        observed.authorized_keys.len()
                    );
                    println!("acl entries observed: {}", observed.acls.len());
                }
                OutputFormat::Json => print_json(&observed)?,
            }
        }
    }

    Ok(())
}
