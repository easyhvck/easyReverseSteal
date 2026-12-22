use chrono::{SecondsFormat, Utc};
use easyreversesteal_local_shared::TrapStats;
use std::path::Path;
use turso::{Builder, Connection, Database};

fn now_utc_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[derive(Clone)]
pub struct HostDb {
    _db: Database,
    conn: Connection,
}

impl HostDb {
    pub async fn open(db_path: &Path) -> Result<Self, String> {
        let path_str = db_path.to_string_lossy().to_string();
        let db = Builder::new_local(&path_str)
            .build()
            .await
            .map_err(|e| format!("打开 Turso 数据库失败: {e}"))?;
        let conn = db
            .connect()
            .map_err(|e| format!("连接 Turso 数据库失败: {e}"))?;

        for pragma in [
            "PRAGMA journal_mode = WAL;",
            "PRAGMA synchronous = NORMAL;",
            "PRAGMA busy_timeout = 5000;",
        ] {
            let mut rows = conn
                .query(pragma, ())
                .await
                .map_err(|e| format!("初始化 {pragma} 失败: {e}"))?;
            rows.next()
                .await
                .map_err(|e| format!("读取 {pragma} 结果失败: {e}"))?;
        }

        let instance = Self { _db: db, conn };
        instance.migrate().await?;
        Ok(instance)
    }

    async fn migrate(&self) -> Result<(), String> {
        self.conn
            .execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )",
                (),
            )
            .await
            .map_err(|e| format!("创建 schema_migrations 失败: {e}"))?;

        let mut rows = self
            .conn
            .query("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", ())
            .await
            .map_err(|e| format!("查询迁移版本失败: {e}"))?;

        let current_ver: i64 = if let Some(row) = rows
            .next()
            .await
            .map_err(|e| format!("读取迁移版本失败: {e}"))?
        {
            row.get(0).unwrap_or(0)
        } else {
            0
        };

        if current_ver < 1 {
            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS kv_state (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )",
                    (),
                )
                .await
                .map_err(|e| format!("创建 kv_state 失败: {e}"))?;

            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS operation_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at TEXT NOT NULL,
                        message TEXT NOT NULL
                    )",
                    (),
                )
                .await
                .map_err(|e| format!("创建 operation_logs 失败: {e}"))?;

            self.conn
                .execute(
                    "CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at TEXT NOT NULL,
                        action TEXT NOT NULL,
                        detail TEXT NOT NULL
                    )",
                    (),
                )
                .await
                .map_err(|e| format!("创建 audit_events 失败: {e}"))?;

            let now = now_utc_iso();
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at)
                     VALUES (1, 'v1_init_reversesteal', ?1)",
                    [now],
                )
                .await
                .map_err(|e| format!("记录 schema_migrations v1 失败: {e}"))?;
        }
        Ok(())
    }

    pub async fn append_log(&self, message: &str) {
        let now = now_utc_iso();
        if let Err(e) = self
            .conn
            .execute(
                "INSERT INTO operation_logs (created_at, message) VALUES (?1, ?2)",
                [now, message.to_string()],
            )
            .await
        {
            eprintln!("✗ 写入 operation_logs 失败: {e}");
        }
    }

    pub async fn recent_logs(&self, limit: i64) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(mut rows) = self
            .conn
            .query(
                "SELECT message FROM operation_logs ORDER BY id DESC LIMIT ?1",
                [limit],
            )
            .await
        else {
            return out;
        };
        while let Ok(Some(row)) = rows.next().await {
            if let Ok(msg) = row.get::<String>(0) {
                out.push(msg);
            }
        }
        out.reverse();
        out
    }

    pub async fn record_audit(&self, action: &str, detail: &str) {
        let now = now_utc_iso();
        if let Err(e) = self
            .conn
            .execute(
                "INSERT INTO audit_events (created_at, action, detail) VALUES (?1, ?2, ?3)",
                [now, action.to_string(), detail.to_string()],
            )
            .await
        {
            eprintln!("✗ 写入 audit_events 失败: {e}");
        }
    }

    pub async fn set_kv(&self, key: &str, value: &str) {
        let now = now_utc_iso();
        if let Err(e) = self
            .conn
            .execute(
                "INSERT INTO kv_state (key, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                [key.to_string(), value.to_string(), now],
            )
            .await
        {
            eprintln!("✗ 写入 kv_state({key}) 失败: {e}");
        }
    }

    pub async fn get_kv(&self, key: &str) -> Option<String> {
        let mut rows = self
            .conn
            .query("SELECT value FROM kv_state WHERE key = ?1", [key.to_string()])
            .await
            .ok()?;
        let row = rows.next().await.ok()??;
        row.get::<String>(0).ok()
    }

    pub async fn save_trap_stats(&self, stats: &TrapStats) {
        if let Ok(json) = serde_json::to_string(stats) {
            self.set_kv("trap_stats", &json).await;
        }
    }

    pub async fn load_trap_stats(&self) -> TrapStats {
        self.get_kv("trap_stats")
            .await
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub async fn schema_version(&self) -> i64 {
        let Ok(mut rows) = self
            .conn
            .query("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", ())
            .await
        else {
            return 0;
        };
        if let Ok(Some(row)) = rows.next().await {
            row.get(0).unwrap_or(0)
        } else {
            0
        }
    }

    pub async fn checkpoint_passive(&self) {
        match self.conn.query("PRAGMA wal_checkpoint(PASSIVE);", ()).await {
            Ok(mut rows) => {
                if let Err(e) = rows.next().await {
                    eprintln!("[db] wal_checkpoint(PASSIVE) 读取结果失败: {e}");
                }
            }
            Err(e) => {
                eprintln!("[db] wal_checkpoint(PASSIVE) 执行失败: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn turso_migration_logs_kv_and_checkpoint_idempotent() {
        let dir = std::env::temp_dir().join(format!("ers_host_db_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("data.db");

        let db = HostDb::open(&db_path).await.unwrap();
        assert_eq!(db.schema_version().await, 1);

        db.append_log("[12:00:00] test log 1").await;
        db.append_log("[12:00:01] test log 2").await;
        db.record_audit("TEST_EVENT", "ok").await;

        let stats = TrapStats {
            rounds: 3,
            trx_earned: 42.5,
            usdt_deployed: 30.0,
            cost_trx_permission: 102.0,
            cost_trx_energy_stake: 200.0,
            cost_trx_fees: 0.0,
        };
        db.save_trap_stats(&stats).await;
        db.checkpoint_passive().await;

        // Re-open to verify migration idempotency & persistence
        let db2 = HostDb::open(&db_path).await.unwrap();
        assert_eq!(db2.schema_version().await, 1);
        let logs = db2.recent_logs(10).await;
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0], "[12:00:00] test log 1");
        assert_eq!(logs[1], "[12:00:01] test log 2");
        assert_eq!(db2.load_trap_stats().await, stats);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
