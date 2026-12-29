use crate::diff::{DesiredState, diff_policy, plan_changes, resolve_desired};
use crate::error::{IamError, Result};
use crate::model::*;
use crate::validation::{is_break_glass, validate_policy};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tracing::{info, warn};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyOptions {
    pub dry_run: bool,
    pub confirm: bool,
    /// If non-empty, only apply to these host names.
    pub host_filter: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub host: String,
    pub dry_run: bool,
    pub planned: Vec<PlannedChange>,
    pub applied: Vec<PlannedChange>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftReport {
    pub host: String,
    pub items: Vec<DriftItem>,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceContext {
    pub actor: String,
    pub reason: Option<String>,
}

#[async_trait]
pub trait HostExecutor: Send + Sync {
    async fn observe(&self, host: &HostSpec) -> Result<ObservedState>;

    /// Observe POSIX ACLs for specific paths (via getfacl). Implementations that do not
    /// support ACL observation can rely on this default returning an empty map.
    async fn observe_acls(
        &self,
        _host: &HostSpec,
        _paths: &[String],
    ) -> Result<BTreeMap<String, Vec<String>>> {
        Ok(BTreeMap::new())
    }

    async fn apply_changes(
        &self,
        host: &HostSpec,
        policy: &Policy,
        desired: &DesiredState,
        plan: &[PlannedChange],
    ) -> Result<Vec<PlannedChange>>;
    async fn test_connection(&self, host: &HostSpec) -> Result<CommandResult>;
}

#[async_trait]
pub trait PolicyStore: Send + Sync {
    async fn save_policy(&self, bundle: &PolicyBundle) -> Result<StoredPolicy>;
    async fn list_policies(&self) -> Result<Vec<StoredPolicy>>;
    async fn get_policy(&self, id_or_name: &str) -> Result<StoredPolicy>;
    async fn save_host(&self, host: &HostSpec) -> Result<()>;
    async fn list_hosts(&self) -> Result<Vec<HostRecord>>;
    async fn get_host(&self, name: &str) -> Result<HostRecord>;
    async fn update_host_status(
        &self,
        name: &str,
        status: HostStatus,
        last_error: Option<String>,
    ) -> Result<()>;
    async fn record_apply(&self, host: &str, policy_name: &str, report: &ApplyReport)
    -> Result<()>;
    async fn record_drift(&self, host: &str, policy_name: &str, report: &DriftReport)
    -> Result<()>;
}

#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn log_event(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        details: serde_json::Value,
    ) -> Result<()>;
    async fn list_events(&self, limit: usize) -> Result<Vec<AuditEvent>>;
    async fn verify_chain(&self) -> Result<bool>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

pub struct PolicyService<E: HostExecutor, S: PolicyStore, A: AuditSink> {
    executor: E,
    store: S,
    audit: A,
}

impl<E: HostExecutor, S: PolicyStore, A: AuditSink> PolicyService<E, S, A> {
    pub fn new(executor: E, store: S, audit: A) -> Self {
        Self {
            executor,
            store,
            audit,
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }
    pub fn audit(&self) -> &A {
        &self.audit
    }
    pub fn executor(&self) -> &E {
        &self.executor
    }

    async fn observe_for_policy(&self, host: &HostSpec, policy: &Policy) -> Result<ObservedState> {
        let mut observed = self.executor.observe(host).await?;
        if !policy.acls.is_empty() {
            let mut paths: Vec<String> = policy.acls.iter().map(|a| a.path.clone()).collect();
            paths.sort();
            paths.dedup();
            let acls = self.executor.observe_acls(host, &paths).await?;
            for (path, rules) in acls {
                observed.acls.insert(path, rules);
            }
        }
        Ok(observed)
    }

    fn protected_plan(&self, policy: &Policy, observed: &ObservedState) -> Vec<PlannedChange> {
        let mut planned = plan_changes(policy, observed);
        planned.retain(|c| {
            let user_targeted = matches!(
                c.kind,
                ChangeKind::CreateUser
                    | ChangeKind::UpdateUser
                    | ChangeKind::RemoveUser
                    | ChangeKind::UpdateAuthorizedKeys
            );
            !(user_targeted && is_break_glass(policy, &c.target))
        });
        planned
    }

    fn validate_break_glass_policy_entries(policy: &Policy) -> Result<()> {
        for bg in &policy.break_glass_users {
            if !policy
                .users
                .iter()
                .any(|u| &u.name == bg && u.state == UserState::Present)
            {
                return Err(IamError::LockoutPrevention(format!(
                    "break-glass user '{bg}' is missing from policy users or not present"
                )));
            }
        }
        Ok(())
    }

    pub async fn validate_policy(&self, policy: &Policy) -> Result<()> {
        validate_policy(policy)
    }

    pub async fn import_policy(
        &self,
        ctx: &ServiceContext,
        bundle: PolicyBundle,
    ) -> Result<StoredPolicy> {
        validate_policy(&bundle.policy)?;
        let stored = self.store.save_policy(&bundle).await?;
        for host in &bundle.policy.hosts {
            self.store.save_host(host).await?;
        }
        self.audit
            .log_event(
                &ctx.actor,
                "policy.import",
                &stored.name,
                "success",
                serde_json::json!({
                    "id": stored.id,
                    "version": stored.version,
                    "source": bundle.source_path,
                    "hosts_registered": bundle.policy.hosts.len(),
                }),
            )
            .await?;
        Ok(stored)
    }

    pub async fn list_policies(&self) -> Result<Vec<StoredPolicy>> {
        self.store.list_policies().await
    }

    pub async fn get_policy(&self, id_or_name: &str) -> Result<StoredPolicy> {
        self.store.get_policy(id_or_name).await
    }

    pub async fn upsert_host(&self, ctx: &ServiceContext, host: HostSpec) -> Result<()> {
        crate::validation::validate_host(&host)?;
        self.store.save_host(&host).await?;
        self.audit.log_event(&ctx.actor, "host.upsert", &host.name, "success", serde_json::json!({"address": host.address, "port": host.port, "ssh_user": host.ssh_user})).await?;
        Ok(())
    }

    pub async fn list_hosts(&self) -> Result<Vec<HostRecord>> {
        self.store.list_hosts().await
    }

    pub async fn test_host(&self, ctx: &ServiceContext, host_name: &str) -> Result<CommandResult> {
        let record = self.store.get_host(host_name).await?;
        let res = self.executor.test_connection(&record.host).await;
        match &res {
            Ok(cmd) => {
                let outcome = if cmd.ok() { "success" } else { "failure" };
                let _ = self
                    .store
                    .update_host_status(
                        host_name,
                        if cmd.ok() {
                            HostStatus::Ok
                        } else {
                            HostStatus::Error
                        },
                        if cmd.ok() {
                            None
                        } else {
                            Some(cmd.stderr.clone())
                        },
                    )
                    .await;
                self.audit
                    .log_event(
                        &ctx.actor,
                        "host.test",
                        host_name,
                        outcome,
                        serde_json::json!({"exit_code": cmd.exit_code}),
                    )
                    .await?;
            }
            Err(e) => {
                let _ = self
                    .store
                    .update_host_status(host_name, HostStatus::Error, Some(e.to_string()))
                    .await;
                self.audit
                    .log_event(
                        &ctx.actor,
                        "host.test",
                        host_name,
                        "failure",
                        serde_json::json!({"error": e.to_string()}),
                    )
                    .await?;
            }
        }
        res
    }

    pub async fn diff_host(
        &self,
        ctx: &ServiceContext,
        policy_id: &str,
        host_name: &str,
    ) -> Result<DriftReport> {
        let stored = self.store.get_policy(policy_id).await?;
        validate_policy(&stored.policy)?;
        let host = self.store.get_host(host_name).await?;
        let observed = match self.observe_for_policy(&host.host, &stored.policy).await {
            Ok(o) => o,
            Err(e) => {
                let _ = self
                    .store
                    .update_host_status(host_name, HostStatus::Error, Some(e.to_string()))
                    .await;
                self.audit
                    .log_event(
                        &ctx.actor,
                        "policy.diff",
                        host_name,
                        "failure",
                        serde_json::json!({"error": e.to_string()}),
                    )
                    .await?;
                return Err(e);
            }
        };
        let items = diff_policy(&stored.policy, &observed);
        let report = DriftReport {
            host: host_name.to_string(),
            items,
        };
        self.store
            .record_drift(host_name, &stored.name, &report)
            .await?;
        let status = if report.items.is_empty() {
            HostStatus::Ok
        } else {
            HostStatus::Drifted
        };
        let _ = self.store.update_host_status(host_name, status, None).await;
        self.audit
            .log_event(
                &ctx.actor,
                "policy.diff",
                host_name,
                "success",
                serde_json::json!({"policy": stored.name, "drift_count": report.items.len()}),
            )
            .await?;
        Ok(report)
    }

    pub async fn plan_apply(&self, policy_id: &str, host_name: &str) -> Result<ApplyReport> {
        let stored = self.store.get_policy(policy_id).await?;
        validate_policy(&stored.policy)?;
        Self::validate_break_glass_policy_entries(&stored.policy)?;
        let host = self.store.get_host(host_name).await?;
        let observed = self.observe_for_policy(&host.host, &stored.policy).await?;
        let planned = self.protected_plan(&stored.policy, &observed);
        Ok(ApplyReport {
            host: host_name.to_string(),
            dry_run: true,
            planned,
            applied: vec![],
            errors: vec![],
        })
    }

    pub async fn apply(
        &self,
        ctx: &ServiceContext,
        policy_id: &str,
        opts: ApplyOptions,
    ) -> Result<Vec<ApplyReport>> {
        let stored = self.store.get_policy(policy_id).await?;
        validate_policy(&stored.policy)?;
        Self::validate_break_glass_policy_entries(&stored.policy)?;

        // Safety gate must be checked before any host observation or state mutation.
        if !opts.dry_run && !opts.confirm {
            return Err(IamError::Validation(
                "apply requires --confirm (or dry-run) to prevent accidental changes".into(),
            ));
        }

        let all_hosts = self.store.list_hosts().await?;
        let mut hosts = all_hosts.clone();
        if !opts.host_filter.is_empty() {
            let unknown: Vec<&String> = opts
                .host_filter
                .iter()
                .filter(|f| !all_hosts.iter().any(|h| &h.host.name == *f))
                .collect();
            if !unknown.is_empty() {
                let names: Vec<&str> = unknown.iter().map(|s| s.as_str()).collect();
                return Err(IamError::NotFound(format!(
                    "unknown host(s) in selection: {}",
                    names.join(", ")
                )));
            }
            hosts.retain(|h| opts.host_filter.iter().any(|f| f == &h.host.name));
        }
        if hosts.is_empty() {
            return Err(IamError::NotFound("no hosts matched the selection".into()));
        }

        let mut reports = Vec::new();
        for host_record in hosts {
            let host_name = host_record.host.name.clone();
            let observed = match self
                .observe_for_policy(&host_record.host, &stored.policy)
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    let _ = self
                        .store
                        .update_host_status(&host_name, HostStatus::Error, Some(e.to_string()))
                        .await;
                    self.audit
                        .log_event(
                            &ctx.actor,
                            "policy.apply.observe",
                            &host_name,
                            "failure",
                            serde_json::json!({"error": e.to_string()}),
                        )
                        .await?;
                    reports.push(ApplyReport {
                        host: host_name.clone(),
                        dry_run: opts.dry_run,
                        planned: vec![],
                        applied: vec![],
                        errors: vec![e.to_string()],
                    });
                    continue;
                }
            };

            // Lockout prevention: break-glass accounts must already exist on target hosts;
            // policyd-iam never creates, modifies, or deletes them.
            if !opts.dry_run {
                let missing_bg: Vec<&str> = stored
                    .policy
                    .break_glass_users
                    .iter()
                    .map(String::as_str)
                    .filter(|bg| !observed.users.contains_key(*bg))
                    .collect();
                if !missing_bg.is_empty() {
                    let msg = format!(
                        "lockout prevention: break-glass user(s) {} not found on host '{}'; refusing apply",
                        missing_bg.join(", "),
                        host_name
                    );
                    let report = ApplyReport {
                        host: host_name.clone(),
                        dry_run: false,
                        planned: vec![],
                        applied: vec![],
                        errors: vec![msg.clone()],
                    };
                    let _ = self
                        .store
                        .record_apply(&host_name, &stored.name, &report)
                        .await;
                    let _ = self
                        .store
                        .update_host_status(&host_name, HostStatus::Error, Some(msg.clone()))
                        .await;
                    self.audit.log_event(&ctx.actor, "policy.apply", &host_name, "failure", serde_json::json!({"policy": stored.name, "reason": "lockout_prevention", "missing_break_glass": missing_bg})).await?;
                    reports.push(report);
                    continue;
                }
            }

            let planned = self.protected_plan(&stored.policy, &observed);

            if planned.is_empty() {
                info!(host = %host_name, "no changes required");
                let report = ApplyReport {
                    host: host_name.clone(),
                    dry_run: opts.dry_run,
                    planned,
                    applied: vec![],
                    errors: vec![],
                };
                self.store
                    .record_apply(&host_name, &stored.name, &report)
                    .await?;
                if !opts.dry_run {
                    let _ = self
                        .store
                        .update_host_status(&host_name, HostStatus::Ok, None)
                        .await;
                }
                self.audit.log_event(&ctx.actor, "policy.apply", &host_name, "success", serde_json::json!({"policy": stored.name, "dry_run": opts.dry_run, "changes": 0})).await?;
                reports.push(report);
                continue;
            }

            if opts.dry_run {
                let report = ApplyReport {
                    host: host_name.clone(),
                    dry_run: true,
                    planned: planned.clone(),
                    applied: vec![],
                    errors: vec![],
                };
                self.store
                    .record_apply(&host_name, &stored.name, &report)
                    .await?;
                self.audit
                    .log_event(
                        &ctx.actor,
                        "policy.apply.dry_run",
                        &host_name,
                        "success",
                        serde_json::json!({"policy": stored.name, "planned": planned.len()}),
                    )
                    .await?;
                reports.push(report);
                continue;
            }

            // Real apply.
            let desired = resolve_desired(&stored.policy);
            let result = self
                .executor
                .apply_changes(&host_record.host, &stored.policy, &desired, &planned)
                .await;
            match result {
                Ok(applied) => {
                    let report = ApplyReport {
                        host: host_name.clone(),
                        dry_run: false,
                        planned: planned.clone(),
                        applied,
                        errors: vec![],
                    };
                    self.store
                        .record_apply(&host_name, &stored.name, &report)
                        .await?;
                    let _ = self
                        .store
                        .update_host_status(&host_name, HostStatus::Ok, None)
                        .await;
                    self.audit.log_event(&ctx.actor, "policy.apply", &host_name, "success", serde_json::json!({"policy": stored.name, "applied": report.applied.len()})).await?;
                    reports.push(report);
                }
                Err(e) => {
                    warn!(host = %host_name, error = %e, "apply failed");
                    let report = ApplyReport {
                        host: host_name.clone(),
                        dry_run: false,
                        planned: planned.clone(),
                        applied: vec![],
                        errors: vec![e.to_string()],
                    };
                    let _ = self
                        .store
                        .record_apply(&host_name, &stored.name, &report)
                        .await;
                    let _ = self
                        .store
                        .update_host_status(&host_name, HostStatus::Error, Some(e.to_string()))
                        .await;
                    self.audit
                        .log_event(
                            &ctx.actor,
                            "policy.apply",
                            &host_name,
                            "failure",
                            serde_json::json!({"policy": stored.name, "error": e.to_string()}),
                        )
                        .await?;
                    reports.push(report);
                }
            }
        }

        Ok(reports)
    }

    pub async fn audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        self.audit.list_events(limit).await
    }

    pub async fn verify_audit(&self) -> Result<bool> {
        self.audit.verify_chain().await
    }
}

// Convenience for building a context from env/user.
pub fn default_actor() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}
