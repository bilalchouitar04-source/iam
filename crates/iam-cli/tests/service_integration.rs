use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use iam_audit::AuditLog;
use iam_core::diff::desired_group_members;
use iam_core::model::*;
use iam_core::service::{ApplyOptions, HostExecutor, PolicyService, ServiceContext};
use iam_store::SqliteStore;
use tokio::sync::Mutex;

/// In-memory mock executor to test PolicyService orchestration without touching the real system.
#[derive(Clone)]
struct MockExecutor {
    state: Arc<Mutex<ObservedState>>,
    acls_to_return: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
}

impl Default for MockExecutor {
    fn default() -> Self {
        Self::with_ops_present()
    }
}

impl MockExecutor {
    /// Host state where break-glass user 'ops' and its group already exist (realistic production host).
    fn with_ops_present() -> Self {
        let mut users = BTreeMap::new();
        users.insert(
            "ops".to_string(),
            ObservedUser {
                name: "ops".into(),
                uid: Some(1000),
                gid: Some(1000),
                primary_group: Some("ops".into()),
                shell: Some("/bin/bash".into()),
                gecos: None,
                groups: vec!["ops".into()],
            },
        );
        let mut groups = BTreeMap::new();
        groups.insert(
            "ops".to_string(),
            ObservedGroup {
                name: "ops".into(),
                gid: Some(1000),
                members: vec!["ops".into()],
            },
        );
        Self {
            state: Arc::new(Mutex::new(ObservedState {
                host: String::new(),
                users,
                groups,
                sudoers_files: BTreeMap::new(),
                authorized_keys: BTreeMap::new(),
                acls: BTreeMap::new(),
            })),
            acls_to_return: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn empty_host() -> Self {
        let mut m = Self::with_ops_present();
        m.state = Arc::new(Mutex::new(ObservedState {
            host: String::new(),
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            sudoers_files: BTreeMap::new(),
            authorized_keys: BTreeMap::new(),
            acls: BTreeMap::new(),
        }));
        m
    }
}

#[async_trait]
impl HostExecutor for MockExecutor {
    async fn observe(&self, host: &HostSpec) -> iam_core::error::Result<ObservedState> {
        let mut s = self.state.lock().await;
        s.host = host.name.clone();
        Ok(s.clone())
    }

    async fn observe_acls(
        &self,
        _host: &HostSpec,
        paths: &[String],
    ) -> iam_core::error::Result<BTreeMap<String, Vec<String>>> {
        let map = self.acls_to_return.lock().await;
        Ok(paths
            .iter()
            .filter_map(|p| map.get(p).map(|r| (p.clone(), r.clone())))
            .collect())
    }

    async fn apply_changes(
        &self,
        _host: &HostSpec,
        _policy: &Policy,
        desired: &iam_core::diff::DesiredState,
        plan: &[PlannedChange],
    ) -> iam_core::error::Result<Vec<PlannedChange>> {
        let mut s = self.state.lock().await;
        for change in plan {
            match change.kind {
                ChangeKind::CreateUser | ChangeKind::UpdateUser => {
                    if let Some(u) = desired.users.get(&change.target) {
                        s.users.insert(
                            u.name.clone(),
                            ObservedUser {
                                name: u.name.clone(),
                                uid: u.uid,
                                gid: None,
                                primary_group: u.primary_group.clone(),
                                shell: Some(u.shell.clone()),
                                gecos: u.gecos.clone(),
                                groups: u.groups.clone(),
                            },
                        );
                    }
                }
                ChangeKind::CreateGroup | ChangeKind::UpdateGroup => {
                    if let Some(g) = desired.groups.get(&change.target) {
                        s.groups.insert(
                            g.name.clone(),
                            ObservedGroup {
                                name: g.name.clone(),
                                gid: g.gid,
                                members: desired_group_members(desired, g),
                            },
                        );
                    }
                }
                ChangeKind::UpdateSudoers => {
                    let fname = change
                        .target
                        .trim_start_matches("/etc/sudoers.d/")
                        .to_string();
                    if let Some(content) = desired.sudoers.get(&fname) {
                        s.sudoers_files
                            .insert(change.target.clone(), content.clone());
                    }
                }
                ChangeKind::RemoveSudoers => {
                    s.sudoers_files.remove(&change.target);
                }
                ChangeKind::UpdateAuthorizedKeys => {
                    let keys = desired
                        .authorized_keys
                        .get(&change.target)
                        .cloned()
                        .unwrap_or_default();
                    s.authorized_keys.insert(change.target.clone(), keys);
                }
                _ => {}
            }
        }
        Ok(plan.to_vec())
    }

    async fn test_connection(&self, _host: &HostSpec) -> iam_core::error::Result<CommandResult> {
        Ok(CommandResult {
            command: "mock".into(),
            exit_code: 0,
            stdout: "ok".into(),
            stderr: String::new(),
        })
    }
}

fn sample_policy() -> Policy {
    Policy {
        meta: PolicyMeta {
            name: "itest".into(),
            version: "1".into(),
            description: None,
        },
        break_glass_users: vec!["ops".into()],
        users: vec![
            UserSpec {
                name: "ops".into(),
                uid: Some(1000),
                primary_group: Some("ops".into()),
                groups: vec!["ops".into()],
                shell: "/bin/bash".into(),
                gecos: None,
                state: UserState::Present,
                ssh_keys: vec![],
                break_glass: true,
                manage_ssh_keys: false,
            },
            UserSpec {
                name: "dev".into(),
                uid: Some(1001),
                primary_group: Some("dev".into()),
                groups: vec!["dev".into()],
                shell: "/bin/bash".into(),
                gecos: None,
                state: UserState::Present,
                ssh_keys: vec![],
                break_glass: false,
                manage_ssh_keys: false,
            },
        ],
        groups: vec![
            GroupSpec {
                name: "ops".into(),
                gid: Some(1000),
                members: vec!["ops".into()],
                state: UserState::Present,
            },
            GroupSpec {
                name: "dev".into(),
                gid: Some(1001),
                members: vec!["dev".into()],
                state: UserState::Present,
            },
        ],
        roles: vec![RoleSpec {
            name: "dev-sudo".into(),
            groups: vec!["dev".into()],
            sudo: SudoSpec {
                mode: SudoMode::Limited,
                allowed_commands: vec!["/usr/bin/systemctl".into()],
                nopasswd: false,
                runas: "root".into(),
            },
        }],
        hosts: vec![],
        assignments: BTreeMap::from([("dev".into(), vec!["dev-sudo".into()])]),
        acls: vec![],
    }
}

fn ctx() -> ServiceContext {
    ServiceContext {
        actor: "tester".into(),
        reason: None,
    }
}

fn host_spec(name: &str) -> HostSpec {
    HostSpec {
        name: name.into(),
        address: "127.0.0.1".into(),
        port: 22,
        ssh_user: "root".into(),
        identity_file: None,
        labels: Default::default(),
    }
}

async fn setup_service(
    exec: MockExecutor,
) -> (
    tempfile::TempDir,
    PolicyService<MockExecutor, SqliteStore, AuditLog>,
    String,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(dir.path().join("state.db")).unwrap();
    let audit = AuditLog::open(dir.path().join("audit.db")).unwrap();
    let svc = PolicyService::new(exec, store, audit);
    let stored = svc
        .import_policy(
            &ctx(),
            PolicyBundle {
                policy: sample_policy(),
                source_path: None,
            },
        )
        .await
        .unwrap();
    svc.upsert_host(&ctx(), host_spec("h1")).await.unwrap();
    (dir, svc, stored.id)
}

#[tokio::test]
async fn service_dry_run_apply_converges_and_audit_chain_verifies() {
    let (_dir, svc, policy_id) = setup_service(MockExecutor::default()).await;

    // Without --confirm, real apply must be rejected.
    let err = svc
        .apply(
            &ctx(),
            &policy_id,
            ApplyOptions {
                dry_run: false,
                confirm: false,
                host_filter: vec!["h1".into()],
            },
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("confirm"));

    // Dry-run succeeds and plans creation, never touching break-glass.
    let dry = svc
        .apply(
            &ctx(),
            &policy_id,
            ApplyOptions {
                dry_run: true,
                confirm: false,
                host_filter: vec!["h1".into()],
            },
        )
        .await
        .unwrap();
    assert_eq!(dry.len(), 1);
    assert!(dry[0].planned.iter().any(|c| c.target == "dev"));
    assert!(dry[0].planned.iter().all(|c| c.target != "ops"));

    // Real apply with confirm works.
    let applied = svc
        .apply(
            &ctx(),
            &policy_id,
            ApplyOptions {
                dry_run: false,
                confirm: true,
                host_filter: vec!["h1".into()],
            },
        )
        .await
        .unwrap();
    assert!(applied[0].errors.is_empty(), "{:?}", applied[0].errors);
    assert!(applied[0].applied.iter().any(|c| c.target == "dev"));

    // Idempotency: second plan is empty.
    let plan2 = svc.plan_apply(&policy_id, "h1").await.unwrap();
    assert!(
        plan2.planned.is_empty(),
        "expected converged plan: {plan2:?}"
    );

    assert!(svc.verify_audit().await.unwrap());
}

#[tokio::test]
async fn confirm_required_even_when_plan_is_empty_and_unknown_host_rejected() {
    let (_dir, svc, policy_id) = setup_service(MockExecutor::default()).await;
    svc.apply(
        &ctx(),
        &policy_id,
        ApplyOptions {
            dry_run: false,
            confirm: true,
            host_filter: vec!["h1".into()],
        },
    )
    .await
    .unwrap();

    // Plan is now empty; non-confirm apply must STILL fail before observation.
    let err = svc
        .apply(
            &ctx(),
            &policy_id,
            ApplyOptions {
                dry_run: false,
                confirm: false,
                host_filter: vec!["h1".into()],
            },
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("confirm"));

    // Unknown host filter must be rejected, never silently ignored.
    let err2 = svc
        .apply(
            &ctx(),
            &policy_id,
            ApplyOptions {
                dry_run: true,
                confirm: false,
                host_filter: vec!["does-not-exist".into()],
            },
        )
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("does-not-exist"));
    assert!(err2.to_string().contains("host") && !err2.to_string().contains("policy not found"));
}

#[tokio::test]
async fn lockout_prevention_blocks_real_apply_when_break_glass_missing() {
    let (_dir, svc, policy_id) = setup_service(MockExecutor::empty_host()).await;

    // Dry-run works to inspect.
    let dry = svc
        .apply(
            &ctx(),
            &policy_id,
            ApplyOptions {
                dry_run: true,
                confirm: false,
                host_filter: vec!["h1".into()],
            },
        )
        .await
        .unwrap();
    assert!(dry[0].errors.is_empty());

    // Real apply refuses when break-glass account does not pre-exist on host.
    let real = svc
        .apply(
            &ctx(),
            &policy_id,
            ApplyOptions {
                dry_run: false,
                confirm: true,
                host_filter: vec!["h1".into()],
            },
        )
        .await
        .unwrap();
    assert_eq!(real.len(), 1);
    assert!(real[0].applied.is_empty());
    assert!(
        real[0]
            .errors
            .iter()
            .any(|e| e.contains("lockout prevention"))
    );
    assert!(svc.verify_audit().await.unwrap());
}

#[tokio::test]
async fn break_glass_drift_is_reported_but_never_planned() {
    let exec = MockExecutor::default();
    {
        let mut st = exec.state.lock().await;
        let ops = st.users.get_mut("ops").unwrap();
        ops.shell = Some("/bin/sh".into()); // drift from /bin/bash
    }
    let (_dir, svc, policy_id) = setup_service(exec).await;

    let plan = svc.plan_apply(&policy_id, "h1").await.unwrap();
    assert!(plan.planned.iter().all(|c| c.target != "ops"));

    let drift = svc.diff_host(&ctx(), &policy_id, "h1").await.unwrap();
    assert!(drift.items.iter().any(|d| d.target == "ops"));
}

#[tokio::test]
async fn acl_observation_drives_drift_and_plan() {
    let exec = MockExecutor::default();
    let (_dir, svc, policy_id) = setup_service(exec.clone()).await;

    // Insert an ACL into a stored policy by re-importing an updated policy version.
    let mut p = svc.get_policy(&policy_id).await.unwrap().policy;
    p.acls.push(AclSpec {
        path: "/srv/app".into(),
        user: None,
        group: Some("dev".into()),
        perms: "rwx".into(),
        default_entry: false,
        recursive: false,
    });
    let stored = svc
        .import_policy(
            &ctx(),
            PolicyBundle {
                policy: p,
                source_path: None,
            },
        )
        .await
        .unwrap();

    // Missing on host -> drift + plan.
    let drift = svc.diff_host(&ctx(), &stored.id, "h1").await.unwrap();
    assert!(drift.items.iter().any(|d| d.kind == DriftKind::AclMismatch));
    let plan = svc.plan_apply(&stored.id, "h1").await.unwrap();
    assert!(plan.planned.iter().any(|c| c.kind == ChangeKind::UpdateAcl));

    // Present on host -> no ACL drift/plan.
    exec.acls_to_return
        .lock()
        .await
        .insert("/srv/app".into(), vec!["g:dev:rwx".into()]);
    let drift2 = svc.diff_host(&ctx(), &stored.id, "h1").await.unwrap();
    assert!(
        drift2
            .items
            .iter()
            .all(|d| d.kind != DriftKind::AclMismatch)
    );
    let plan2 = svc.plan_apply(&stored.id, "h1").await.unwrap();
    assert!(
        plan2
            .planned
            .iter()
            .all(|c| c.kind != ChangeKind::UpdateAcl)
    );
}
