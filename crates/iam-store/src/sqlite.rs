use async_trait::async_trait;
use chrono::Utc;
use iam_core::error::{IamError, Result};
use iam_core::model::{HostRecord, HostSpec, HostStatus, Policy, PolicyBundle, StoredPolicy};
use iam_core::service::{ApplyReport, DriftReport, PolicyStore};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub struct SqliteStore {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                IamError::Storage(format!("failed to create db dir {}: {e}", parent.display()))
            })?;
        }
        let conn = Connection::open(&path).map_err(|e| {
            IamError::Storage(format!("failed to open sqlite db {}: {e}", path.display()))
        })?;
        let store = Self {
            conn: Mutex::new(conn),
            path,
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn migrate(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| IamError::Storage("sqlite mutex poisoned".into()))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS policies (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                created_at TEXT NOT NULL,
                source_path TEXT,
                policy_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_policies_name ON policies(name);

            CREATE TABLE IF NOT EXISTS hosts (
                name TEXT PRIMARY KEY,
                address TEXT NOT NULL,
                port INTEGER NOT NULL,
                ssh_user TEXT NOT NULL,
                identity_file TEXT,
                labels_json TEXT NOT NULL,
                last_seen TEXT,
                status TEXT NOT NULL,
                last_error TEXT
            );

            CREATE TABLE IF NOT EXISTS apply_history (
                id TEXT PRIMARY KEY,
                ts TEXT NOT NULL,
                host_name TEXT NOT NULL,
                policy_name TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                planned_count INTEGER NOT NULL,
                applied_count INTEGER NOT NULL,
                errors_json TEXT NOT NULL,
                report_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS drift_history (
                id TEXT PRIMARY KEY,
                ts TEXT NOT NULL,
                host_name TEXT NOT NULL,
                policy_name TEXT NOT NULL,
                drift_count INTEGER NOT NULL,
                report_json TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| IamError::Storage(format!("migration failed: {e}")))?;
        Ok(())
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| IamError::Storage("sqlite mutex poisoned".into()))?;
        f(&conn)
    }
}

#[async_trait]
impl PolicyStore for SqliteStore {
    async fn save_policy(&self, bundle: &PolicyBundle) -> Result<StoredPolicy> {
        let policy = bundle.policy.clone();
        let id = Uuid::new_v4().to_string();
        let created_at = Utc::now();
        let name = policy.meta.name.clone();
        let version = policy.meta.version.clone();
        let source_path = bundle.source_path.clone();
        let policy_json = serde_json::to_string(&policy)?;
        let created_at_str = created_at.to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO policies (id, name, version, created_at, source_path, policy_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, name, version, created_at_str, source_path, policy_json],
            ).map_err(|e| IamError::Storage(format!("failed to insert policy: {e}")))?;
            Ok(())
        })?;
        Ok(StoredPolicy {
            id,
            name: policy.meta.name.clone(),
            version: policy.meta.version.clone(),
            created_at,
            policy,
        })
    }

    async fn list_policies(&self) -> Result<Vec<StoredPolicy>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT id, name, version, created_at, policy_json FROM policies ORDER BY created_at DESC")
                .map_err(|e| IamError::Storage(e.to_string()))?;
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let name: String = row.get(1)?;
                let version: String = row.get(2)?;
                let created_at: String = row.get(3)?;
                let policy_json: String = row.get(4)?;
                Ok((id, name, version, created_at, policy_json))
            }).map_err(|e| IamError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                let (id, name, version, created_at, policy_json) = row.map_err(|e| IamError::Storage(e.to_string()))?;
                let policy: Policy = serde_json::from_str(&policy_json)?;
                let created_at = chrono::DateTime::parse_from_rfc3339(&created_at)
                    .map_err(|e| IamError::Storage(format!("invalid timestamp: {e}")))?
                    .with_timezone(&Utc);
                out.push(StoredPolicy { id, name, version, created_at, policy });
            }
            Ok(out)
        })
    }

    async fn get_policy(&self, id_or_name: &str) -> Result<StoredPolicy> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, version, created_at, policy_json FROM policies WHERE id = ?1 OR name = ?1 ORDER BY created_at DESC LIMIT 1"
            ).map_err(|e| IamError::Storage(e.to_string()))?;
            let row = stmt.query_row(params![id_or_name], |row| {
                let id: String = row.get(0)?;
                let name: String = row.get(1)?;
                let version: String = row.get(2)?;
                let created_at: String = row.get(3)?;
                let policy_json: String = row.get(4)?;
                Ok((id, name, version, created_at, policy_json))
            }).optional().map_err(|e| IamError::Storage(e.to_string()))?;
            let Some((id, name, version, created_at, policy_json)) = row else {
                return Err(IamError::NotFound(format!("policy '{id_or_name}'")));
            };
            let policy: Policy = serde_json::from_str(&policy_json)?;
            let created_at = chrono::DateTime::parse_from_rfc3339(&created_at)
                .map_err(|e| IamError::Storage(format!("invalid timestamp: {e}")))?
                .with_timezone(&Utc);
            Ok(StoredPolicy { id, name, version, created_at, policy })
        })
    }

    async fn save_host(&self, host: &HostSpec) -> Result<()> {
        let labels_json = serde_json::to_string(&host.labels)?;
        let name = host.name.clone();
        let address = host.address.clone();
        let port = host.port as i64;
        let ssh_user = host.ssh_user.clone();
        let identity_file = host.identity_file.clone();
        self.with_conn(|conn| {
            conn.execute(
                r#"INSERT INTO hosts (name, address, port, ssh_user, identity_file, labels_json, last_seen, status, last_error)
                   VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 'unknown', NULL)
                   ON CONFLICT(name) DO UPDATE SET
                     address=excluded.address,
                     port=excluded.port,
                     ssh_user=excluded.ssh_user,
                     identity_file=excluded.identity_file,
                     labels_json=excluded.labels_json"#,
                params![name, address, port, ssh_user, identity_file, labels_json],
            ).map_err(|e| IamError::Storage(format!("failed to upsert host: {e}")))?;
            Ok(())
        })
    }

    async fn list_hosts(&self) -> Result<Vec<HostRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT name, address, port, ssh_user, identity_file, labels_json, last_seen, status, last_error FROM hosts ORDER BY name")
                .map_err(|e| IamError::Storage(e.to_string()))?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, Option<String>>(8)?,
                ))
            }).map_err(|e| IamError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                let (name, address, port, ssh_user, identity_file, labels_json, last_seen, status, last_error) =
                    row.map_err(|e| IamError::Storage(e.to_string()))?;
                let labels = serde_json::from_str(&labels_json)?;
                let last_seen = match last_seen {
                    Some(s) => Some(chrono::DateTime::parse_from_rfc3339(&s).map_err(|e| IamError::Storage(e.to_string()))?.with_timezone(&Utc)),
                    None => None,
                };
                let status = parse_host_status(&status);
                out.push(HostRecord {
                    host: HostSpec { name, address, port: port as u16, ssh_user, identity_file, labels },
                    last_seen,
                    status,
                    last_error,
                });
            }
            Ok(out)
        })
    }

    async fn get_host(&self, name: &str) -> Result<HostRecord> {
        let hosts = self.list_hosts().await?;
        hosts
            .into_iter()
            .find(|h| h.host.name == name)
            .ok_or_else(|| IamError::NotFound(format!("host '{name}'")))
    }

    async fn update_host_status(
        &self,
        name: &str,
        status: HostStatus,
        last_error: Option<String>,
    ) -> Result<()> {
        let status_str = host_status_str(&status).to_string();
        let now = Utc::now().to_rfc3339();
        let name = name.to_string();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE hosts SET status=?1, last_error=?2, last_seen=?3 WHERE name=?4",
                params![status_str, last_error, now, name],
            )
            .map_err(|e| IamError::Storage(format!("failed to update host status: {e}")))?;
            Ok(())
        })
    }

    async fn record_apply(
        &self,
        host: &str,
        policy_name: &str,
        report: &ApplyReport,
    ) -> Result<()> {
        let id = Uuid::new_v4().to_string();
        let ts = Utc::now().to_rfc3339();
        let errors_json = serde_json::to_string(&report.errors)?;
        let report_json = serde_json::to_string(report)?;
        let host = host.to_string();
        let policy_name = policy_name.to_string();
        let dry_run = if report.dry_run { 1i64 } else { 0i64 };
        let planned_count = report.planned.len() as i64;
        let applied_count = report.applied.len() as i64;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO apply_history (id, ts, host_name, policy_name, dry_run, planned_count, applied_count, errors_json, report_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![id, ts, host, policy_name, dry_run, planned_count, applied_count, errors_json, report_json],
            ).map_err(|e| IamError::Storage(format!("failed to record apply: {e}")))?;
            Ok(())
        })
    }

    async fn record_drift(
        &self,
        host: &str,
        policy_name: &str,
        report: &DriftReport,
    ) -> Result<()> {
        let id = Uuid::new_v4().to_string();
        let ts = Utc::now().to_rfc3339();
        let report_json = serde_json::to_string(report)?;
        let drift_count = report.items.len() as i64;
        let host = host.to_string();
        let policy_name = policy_name.to_string();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO drift_history (id, ts, host_name, policy_name, drift_count, report_json) VALUES (?1,?2,?3,?4,?5,?6)",
                params![id, ts, host, policy_name, drift_count, report_json],
            ).map_err(|e| IamError::Storage(format!("failed to record drift: {e}")))?;
            Ok(())
        })
    }
}

fn host_status_str(s: &HostStatus) -> &'static str {
    match s {
        HostStatus::Unknown => "unknown",
        HostStatus::Ok => "ok",
        HostStatus::Drifted => "drifted",
        HostStatus::Error => "error",
    }
}

fn parse_host_status(s: &str) -> HostStatus {
    match s {
        "ok" => HostStatus::Ok,
        "drifted" => HostStatus::Drifted,
        "error" => HostStatus::Error,
        _ => HostStatus::Unknown,
    }
}
