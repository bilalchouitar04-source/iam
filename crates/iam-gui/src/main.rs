use eframe::egui;
use iam_audit::AuditLog;
use iam_core::model::HostSpec;
use iam_core::service::{
    ApplyOptions, ApplyReport, DriftReport, PolicyService, ServiceContext, default_actor,
};
use iam_store::{SqliteStore, load_policy_file};
use iam_transport::{LocalExecutor, SshExecutor};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use tracing_subscriber::EnvFilter;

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

#[derive(Debug, Clone)]
enum Msg {
    Info(String),
    Error(String),
    Policies(Vec<iam_core::model::StoredPolicy>),
    Hosts(Vec<iam_core::model::HostRecord>),
    Drift(DriftReport),
    Apply(Vec<ApplyReport>),
    Audit(Vec<iam_core::service::AuditEvent>),
    AuditVerified(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Policies,
    Hosts,
    DiffApply,
    Audit,
}

struct IamApp {
    tab: Tab,
    db_path: String,
    audit_db_path: String,
    use_local: bool,
    accept_unknown_hosts: bool,
    policy_path: String,
    policy_id: String,
    host_name: String,
    host_address: String,
    host_port: String,
    host_ssh_user: String,
    host_identity_file: String,
    selected_policy: String,
    selected_host: String,
    confirm_apply: bool,
    dry_run: bool,
    status: String,
    policies: Vec<iam_core::model::StoredPolicy>,
    hosts: Vec<iam_core::model::HostRecord>,
    drift: Option<DriftReport>,
    apply_reports: Vec<ApplyReport>,
    audit_events: Vec<iam_core::service::AuditEvent>,
    audit_ok: Option<bool>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    rt: tokio::runtime::Runtime,
}

impl IamApp {
    fn new() -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let mut app = Self {
            tab: Tab::Policies,
            db_path: default_db_path().display().to_string(),
            audit_db_path: default_audit_db_path().display().to_string(),
            use_local: true,
            accept_unknown_hosts: false,
            policy_path: String::new(),
            policy_id: String::new(),
            host_name: String::new(),
            host_address: String::new(),
            host_port: "22".to_string(),
            host_ssh_user: "root".to_string(),
            host_identity_file: String::new(),
            selected_policy: String::new(),
            selected_host: String::new(),
            confirm_apply: false,
            dry_run: true,
            status: "Ready. Local executor is enabled by default for safe testing.".to_string(),
            policies: vec![],
            hosts: vec![],
            drift: None,
            apply_reports: vec![],
            audit_events: vec![],
            audit_ok: None,
            tx,
            rx,
            rt,
        };
        app.refresh_all();
        Ok(app)
    }

    fn ctx(&self) -> ServiceContext {
        ServiceContext {
            actor: default_actor(),
            reason: Some("iam-gui".into()),
        }
    }

    fn db_paths(&self) -> (PathBuf, PathBuf) {
        (
            PathBuf::from(self.db_path.clone()),
            PathBuf::from(self.audit_db_path.clone()),
        )
    }

    fn refresh_all(&mut self) {
        self.refresh_policies();
        self.refresh_hosts();
        self.refresh_audit();
    }

    fn refresh_policies(&self) {
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        self.rt.spawn(async move {
            let res = async {
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                svc.list_policies()
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            }
            .await;
            match res {
                Ok(v) => {
                    let _ = tx.send(Msg::Policies(v));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("load policies: {e}")));
                }
            }
        });
    }

    fn refresh_hosts(&self) {
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        self.rt.spawn(async move {
            let res = async {
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                svc.list_hosts()
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            }
            .await;
            match res {
                Ok(v) => {
                    let _ = tx.send(Msg::Hosts(v));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("load hosts: {e}")));
                }
            }
        });
    }

    fn refresh_audit(&self) {
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        self.rt.spawn(async move {
            let res = async {
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                svc.audit_events(100)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            }
            .await;
            match res {
                Ok(v) => {
                    let _ = tx.send(Msg::Audit(v));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("load audit: {e}")));
                }
            }
        });
    }

    fn import_policy(&mut self) {
        let path = PathBuf::from(self.policy_path.clone());
        let ctx = self.ctx();
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        self.status = "Importing policy...".into();
        self.rt.spawn(async move {
            let res = async {
                let bundle = load_policy_file(&path)?;
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                let stored = svc
                    .import_policy(&ctx, bundle)
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                Ok::<_, anyhow::Error>(format!("Imported policy {} ({})", stored.name, stored.id))
            }
            .await;
            match res {
                Ok(m) => {
                    let _ = tx.send(Msg::Info(m));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("import failed: {e}")));
                }
            }
        });
    }

    fn add_host(&mut self) {
        let port = match self.host_port.parse::<u16>() {
            Ok(p) => p,
            Err(_) => {
                self.status = "Invalid port".into();
                return;
            }
        };
        let host = HostSpec {
            name: self.host_name.clone(),
            address: self.host_address.clone(),
            port,
            ssh_user: self.host_ssh_user.clone(),
            identity_file: if self.host_identity_file.trim().is_empty() {
                None
            } else {
                Some(self.host_identity_file.clone())
            },
            labels: Default::default(),
        };
        let ctx = self.ctx();
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        self.status = "Saving host...".into();
        self.rt.spawn(async move {
            let res = async {
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                svc.upsert_host(&ctx, host.clone())
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                Ok::<_, anyhow::Error>(format!("Saved host {}", host.name))
            }
            .await;
            match res {
                Ok(m) => {
                    let _ = tx.send(Msg::Info(m));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("save host failed: {e}")));
                }
            }
        });
    }

    fn run_diff(&mut self) {
        let policy = self.selected_policy.clone();
        let host = self.selected_host.clone();
        let use_local = self.use_local;
        let accept_unknown_hosts = self.accept_unknown_hosts;
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        let ctx = self.ctx();
        self.status = "Computing diff...".into();
        self.rt.spawn(async move {
            let res = async {
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let report = if use_local {
                    let svc = PolicyService::new(LocalExecutor::default(), store, audit);
                    svc.diff_host(&ctx, &policy, &host)
                        .await
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                } else {
                    let mut ssh = SshExecutor::new();
                    ssh.known_hosts_policy = if accept_unknown_hosts {
                        iam_transport::ssh::KnownHostsPolicy::AcceptAll
                    } else {
                        iam_transport::ssh::KnownHostsPolicy::Strict
                    };
                    let svc = PolicyService::new(ssh, store, audit);
                    svc.diff_host(&ctx, &policy, &host)
                        .await
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                };
                Ok::<_, anyhow::Error>(report)
            }
            .await;
            match res {
                Ok(r) => {
                    let _ = tx.send(Msg::Drift(r));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("diff failed: {e}")));
                }
            }
        });
    }

    fn run_apply(&mut self) {
        let policy = self.selected_policy.clone();
        let host = self.selected_host.clone();
        let use_local = self.use_local;
        let accept_unknown_hosts = self.accept_unknown_hosts;
        let dry_run = self.dry_run;
        let confirm = self.confirm_apply;
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        let ctx = self.ctx();
        self.status = if dry_run {
            "Running dry-run...".into()
        } else {
            "Applying policy...".into()
        };
        self.rt.spawn(async move {
            let opts = ApplyOptions {
                dry_run,
                confirm,
                host_filter: vec![host],
            };
            let res = async {
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let reports = if use_local {
                    let svc = PolicyService::new(LocalExecutor::default(), store, audit);
                    svc.apply(&ctx, &policy, opts)
                        .await
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                } else {
                    let mut ssh = SshExecutor::new();
                    ssh.known_hosts_policy = if accept_unknown_hosts {
                        iam_transport::ssh::KnownHostsPolicy::AcceptAll
                    } else {
                        iam_transport::ssh::KnownHostsPolicy::Strict
                    };
                    let svc = PolicyService::new(ssh, store, audit);
                    svc.apply(&ctx, &policy, opts)
                        .await
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                };
                Ok::<_, anyhow::Error>(reports)
            }
            .await;
            match res {
                Ok(r) => {
                    let _ = tx.send(Msg::Apply(r));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("apply failed: {e}")));
                }
            }
        });
    }

    fn verify_audit(&self) {
        let tx = self.tx.clone();
        let (db, adb) = self.db_paths();
        self.rt.spawn(async move {
            let res = async {
                let store = SqliteStore::open(db)?;
                let audit = AuditLog::open(adb)?;
                let svc =
                    PolicyService::new(LocalExecutor::default().dry_run_only(true), store, audit);
                svc.verify_audit()
                    .await
                    .map_err(|e| anyhow::anyhow!(e.to_string()))
            }
            .await;
            match res {
                Ok(v) => {
                    let _ = tx.send(Msg::AuditVerified(v));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("audit verify failed: {e}")));
                }
            }
        });
    }

    fn drain_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Info(s) => {
                    self.status = s;
                    self.refresh_all();
                }
                Msg::Error(s) => {
                    self.status = format!("ERROR: {s}");
                }
                Msg::Policies(v) => {
                    self.policies = v;
                }
                Msg::Hosts(v) => {
                    self.hosts = v;
                }
                Msg::Drift(r) => {
                    self.status = format!("Diff complete: {} drift item(s)", r.items.len());
                    self.drift = Some(r);
                    self.refresh_hosts();
                    self.refresh_audit();
                }
                Msg::Apply(r) => {
                    let total_applied: usize = r.iter().map(|x| x.applied.len()).sum();
                    let total_errors: usize = r.iter().map(|x| x.errors.len()).sum();
                    self.status = if total_errors > 0 {
                        let first_err = r
                            .iter()
                            .flat_map(|x| x.errors.iter())
                            .next()
                            .cloned()
                            .unwrap_or_default();
                        format!(
                            "Apply finished with errors: {} applied, {} error(s) — {}",
                            total_applied, total_errors, first_err
                        )
                    } else {
                        format!("Apply complete: {} applied, 0 errors", total_applied)
                    };
                    self.apply_reports = r;
                    self.refresh_hosts();
                    self.refresh_audit();
                }
                Msg::Audit(v) => {
                    self.audit_events = v;
                }
                Msg::AuditVerified(v) => {
                    self.audit_ok = Some(v);
                    self.status = if v {
                        "Audit chain verified: OK".into()
                    } else {
                        "Audit chain INVALID".into()
                    };
                }
            }
        }
    }
}

impl eframe::App for IamApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_messages();

        egui::Panel::top("top").show(ui, |ui| {
            ui.heading("policyd-iam — Centralized Linux IAM & Permission Policy Manager");
            ui.horizontal(|ui| {
                ui.label("State DB:");
                ui.text_edit_singleline(&mut self.db_path);
                ui.label("Audit DB:");
                ui.text_edit_singleline(&mut self.audit_db_path);
                ui.checkbox(&mut self.use_local, "Local executor (safe test mode)");
                ui.checkbox(
                    &mut self.accept_unknown_hosts,
                    "Accept unknown SSH host keys (unsafe)",
                );
                if ui.button("Refresh").clicked() {
                    self.refresh_all();
                }
            });
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Policies, "Policies");
                ui.selectable_value(&mut self.tab, Tab::Hosts, "Hosts");
                ui.selectable_value(&mut self.tab, Tab::DiffApply, "Diff / Apply");
                ui.selectable_value(&mut self.tab, Tab::Audit, "Audit");
            });
            ui.colored_label(egui::Color32::from_rgb(120, 200, 120), &self.status);
        });

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Policies => {
                ui.heading("Policies");
                ui.horizontal(|ui| {
                    ui.label("Policy file (YAML/TOML):");
                    ui.text_edit_singleline(&mut self.policy_path);
                    if ui.button("Browse...").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .add_filter("Policy", &["yaml", "yml", "toml"])
                            .pick_file()
                    {
                        self.policy_path = path.display().to_string();
                    }
                    if ui.button("Import").clicked() {
                        self.import_policy();
                    }
                });
                ui.separator();
                ui.label("Imported policies (same PolicyService as CLI):");
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for p in &self.policies {
                        ui.horizontal(|ui| {
                            if ui.button("Select").clicked() {
                                self.selected_policy = p.name.clone();
                                self.policy_id = p.id.clone();
                            }
                            ui.monospace(&p.id);
                            ui.label(&p.name);
                            ui.label(format!("v{}", p.version));
                            ui.label(p.created_at.to_rfc3339());
                        });
                    }
                });
            }
            Tab::Hosts => {
                ui.heading("Hosts");
                ui.horizontal(|ui| {
                    ui.label("Name:");
                    ui.text_edit_singleline(&mut self.host_name);
                    ui.label("Address:");
                    ui.text_edit_singleline(&mut self.host_address);
                    ui.label("Port:");
                    ui.add(egui::TextEdit::singleline(&mut self.host_port).desired_width(60.0));
                });
                ui.horizontal(|ui| {
                    ui.label("SSH user:");
                    ui.text_edit_singleline(&mut self.host_ssh_user);
                    ui.label("Identity file:");
                    ui.text_edit_singleline(&mut self.host_identity_file);
                    if ui.button("Add / Update Host").clicked() {
                        self.add_host();
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for h in &self.hosts {
                        ui.horizontal(|ui| {
                            if ui.button("Select").clicked() {
                                self.selected_host = h.host.name.clone();
                            }
                            ui.monospace(&h.host.name);
                            ui.label(format!("{}:{}", h.host.address, h.host.port));
                            ui.label(format!("user={}", h.host.ssh_user));
                            ui.label(format!("status={:?}", h.status));
                            if let Some(err) = &h.last_error {
                                ui.colored_label(egui::Color32::RED, err);
                            }
                        });
                    }
                });
            }
            Tab::DiffApply => {
                ui.heading("Diff / Apply");
                ui.label(
                    "Uses the same PolicyService as iamctl. No direct DB/SSH logic in the GUI.",
                );
                ui.horizontal(|ui| {
                    ui.label("Policy (name or id):");
                    ui.text_edit_singleline(&mut self.selected_policy);
                    ui.label("Host:");
                    ui.text_edit_singleline(&mut self.selected_host);
                });
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.dry_run, "Dry-run");
                    ui.checkbox(
                        &mut self.confirm_apply,
                        "Confirm apply (required for real apply)",
                    );
                    if ui.button("Diff").clicked() {
                        self.run_diff();
                    }
                    let apply_enabled = self.dry_run || self.confirm_apply;
                    if ui
                        .add_enabled(apply_enabled, egui::Button::new("Apply"))
                        .clicked()
                    {
                        self.run_apply();
                    }
                });
                ui.separator();
                if let Some(drift) = &self.drift {
                    ui.label(format!(
                        "Drift for {}: {} item(s)",
                        drift.host,
                        drift.items.len()
                    ));
                    for item in &drift.items {
                        ui.label(format!(
                            "- {:?} {}: {}",
                            item.kind, item.target, item.details
                        ));
                    }
                }
                ui.separator();
                ui.label("Apply reports:");
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for r in &self.apply_reports {
                        ui.collapsing(
                            format!(
                                "{} (planned {}, applied {}, errors {})",
                                r.host,
                                r.planned.len(),
                                r.applied.len(),
                                r.errors.len()
                            ),
                            |ui| {
                                ui.label("Planned:");
                                for p in &r.planned {
                                    ui.label(format!("- {:?} {}: {}", p.kind, p.target, p.details));
                                }
                                ui.label("Applied:");
                                for p in &r.applied {
                                    ui.label(format!("* {:?} {}: {}", p.kind, p.target, p.details));
                                }
                                for e in &r.errors {
                                    ui.colored_label(egui::Color32::RED, format!("! {e}"));
                                }
                            },
                        );
                    }
                });
            }
            Tab::Audit => {
                ui.heading("Audit Log (hash-chained)");
                ui.horizontal(|ui| {
                    if ui.button("Refresh").clicked() {
                        self.refresh_audit();
                    }
                    if ui.button("Verify Chain").clicked() {
                        self.verify_audit();
                    }
                    if let Some(ok) = self.audit_ok {
                        let (text, color) = if ok {
                            ("VALID", egui::Color32::GREEN)
                        } else {
                            ("INVALID", egui::Color32::RED)
                        };
                        ui.colored_label(color, format!("Chain: {text}"));
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for e in &self.audit_events {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(format!("{}", e.id));
                            ui.label(&e.ts);
                            ui.label(&e.actor);
                            ui.monospace(&e.action);
                            ui.label(&e.target);
                            ui.label(&e.outcome);
                        });
                        ui.small(format!("prev={} hash={}", e.prev_hash, e.entry_hash));
                        ui.separator();
                    }
                });
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1200.0, 800.0]),
        ..Default::default()
    };

    eframe::run_native(
        "policyd-iam",
        options,
        Box::new(|_cc| {
            let app = IamApp::new().map_err(|e| anyhow::anyhow!(e.to_string()))?;
            Ok(Box::new(app))
        }),
    )
}
