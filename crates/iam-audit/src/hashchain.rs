use async_trait::async_trait;
use chrono::Utc;
use iam_core::error::{IamError, Result};
use iam_core::service::{AuditEvent, AuditSink};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct AuditLog {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                IamError::Audit(format!(
                    "failed to create audit dir {}: {e}",
                    parent.display()
                ))
            })?;
        }
        let conn = Connection::open(&path).map_err(|e| {
            IamError::Audit(format!("failed to open audit db {}: {e}", path.display()))
        })?;
        let log = Self {
            conn: Mutex::new(conn),
            path,
        };
        log.migrate()?;
        Ok(log)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn migrate(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| IamError::Audit("audit mutex poisoned".into()))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                outcome TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts);
            CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
            "#,
        )
        .map_err(|e| IamError::Audit(format!("audit migration failed: {e}")))?;
        Ok(())
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| IamError::Audit("audit mutex poisoned".into()))?;
        f(&conn)
    }

    fn compute_hash(
        ts: &str,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        details_json: &str,
        prev_hash: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"\n");
        hasher.update(ts.as_bytes());
        hasher.update(b"\n");
        hasher.update(actor.as_bytes());
        hasher.update(b"\n");
        hasher.update(action.as_bytes());
        hasher.update(b"\n");
        hasher.update(target.as_bytes());
        hasher.update(b"\n");
        hasher.update(outcome.as_bytes());
        hasher.update(b"\n");
        hasher.update(details_json.as_bytes());
        hex::encode(hasher.finalize())
    }
}

#[async_trait]
impl AuditSink for AuditLog {
    async fn log_event(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        details: serde_json::Value,
    ) -> Result<()> {
        let ts = Utc::now().to_rfc3339();
        let details_json = serde_json::to_string(&details)?;
        let actor = actor.to_string();
        let action = action.to_string();
        let target = target.to_string();
        let outcome = outcome.to_string();
        self.with_conn(|conn| {
            let prev_hash: Option<String> = conn
                .query_row("SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1", [], |row| row.get(0))
                .optional()
                .map_err(|e| IamError::Audit(format!("failed to read last audit hash: {e}")))?;
            let prev_hash = prev_hash.unwrap_or_else(|| "GENESIS".to_string());
            let entry_hash = Self::compute_hash(&ts, &actor, &action, &target, &outcome, &details_json, &prev_hash);
            conn.execute(
                "INSERT INTO audit_events (ts, actor, action, target, outcome, details_json, prev_hash, entry_hash) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![ts, actor, action, target, outcome, details_json, prev_hash, entry_hash],
            ).map_err(|e| IamError::Audit(format!("failed to insert audit event: {e}")))?;
            Ok(())
        })
    }

    async fn list_events(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        let limit = limit as i64;
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, ts, actor, action, target, outcome, details_json, prev_hash, entry_hash FROM audit_events ORDER BY id DESC LIMIT ?1"
            ).map_err(|e| IamError::Audit(e.to_string()))?;
            let rows = stmt.query_map(params![limit], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                ))
            }).map_err(|e| IamError::Audit(e.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                let (id, ts, actor, action, target, outcome, details_json, prev_hash, entry_hash) = row.map_err(|e| IamError::Audit(e.to_string()))?;
                let details: serde_json::Value = serde_json::from_str(&details_json)?;
                out.push(AuditEvent { id, ts, actor, action, target, outcome, details, prev_hash, entry_hash });
            }
            Ok(out)
        })
    }

    async fn verify_chain(&self) -> Result<bool> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT ts, actor, action, target, outcome, details_json, prev_hash, entry_hash FROM audit_events ORDER BY id ASC"
            ).map_err(|e| IamError::Audit(e.to_string()))?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                ))
            }).map_err(|e| IamError::Audit(e.to_string()))?;
            let mut expected_prev = "GENESIS".to_string();
            for row in rows {
                let (ts, actor, action, target, outcome, details_json, prev_hash, entry_hash) = row.map_err(|e| IamError::Audit(e.to_string()))?;
                if prev_hash != expected_prev {
                    return Ok(false);
                }
                let computed = Self::compute_hash(&ts, &actor, &action, &target, &outcome, &details_json, &prev_hash);
                if computed != entry_hash {
                    return Ok(false);
                }
                expected_prev = entry_hash;
            }
            Ok(true)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn chain_round_trip() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!(
            "policyd-iam-audit-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&base)?;
        let log = AuditLog::open(base.join("audit.db"))?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            log.log_event(
                "alice",
                "policy.import",
                "demo",
                "success",
                serde_json::json!({"x": 1}),
            )
            .await?;
            log.log_event(
                "alice",
                "policy.apply",
                "host1",
                "success",
                serde_json::json!({"y": 2}),
            )
            .await?;
            assert!(log.verify_chain().await?);
            let events = log.list_events(10).await?;
            assert_eq!(events.len(), 2);
            Ok::<_, iam_core::error::IamError>(())
        })?;
        let _ = std::fs::remove_dir_all(base);
        Ok(())
    }
}
