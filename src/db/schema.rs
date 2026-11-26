use super::*;

impl RiftDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .map_err(|e| anyhow!("Failed to open DuckDB at {}: {}", path.display(), e))?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    /// Open an in-memory database (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| anyhow!("DuckDB in-memory open failed: {}", e))?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    pub(super) fn migrate(&self) -> Result<()> {
        // Schema version tracking table - created first so it always exists.
        self.conn
            .execute_batch(
                "
            CREATE TABLE IF NOT EXISTS schema_meta (
                key   VARCHAR PRIMARY KEY,
                value VARCHAR NOT NULL
            );
        ",
            )
            .map_err(|e| anyhow!("schema_meta create failed: {}", e))?;

        // Check existing schema version; refuse if newer than what we know.
        let stored_ver: Option<u32> = self
            .conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .ok()
            .and_then(|v| v.parse().ok());

        if let Some(ver) = stored_ver {
            if ver > SCHEMA_VERSION {
                return Err(anyhow!(
                    "Database schema version {} is newer than this binary supports ({}). \
                     Upgrade rift or use a fresh database.",
                    ver,
                    SCHEMA_VERSION
                ));
            }
        }

        self.conn
            .execute_batch(&format!(
                "
            CREATE TABLE IF NOT EXISTS sessions (
                id          INTEGER PRIMARY KEY,
                ts          TIMESTAMP NOT NULL,
                dc          VARCHAR,
                domain      VARCHAR,
                level       INTEGER,
                duration_ms BIGINT,
                json_summary VARCHAR,
                complete    BOOLEAN NOT NULL DEFAULT FALSE,
                schema_ver  INTEGER NOT NULL DEFAULT {}
            );

            CREATE TABLE IF NOT EXISTS users (
                session_id  INTEGER,
                sam_account VARCHAR,
                enabled     BOOLEAN,
                admin_count BOOLEAN,
                kerberoastable BOOLEAN DEFAULT FALSE,
                asrep_roastable BOOLEAN DEFAULT FALSE,
                has_spn     BOOLEAN DEFAULT FALSE,
                member_of   VARCHAR,
                FOREIGN KEY (session_id) REFERENCES sessions(id)
            );

            CREATE TABLE IF NOT EXISTS computers (
                session_id  INTEGER,
                name        VARCHAR,
                os          VARCHAR,
                os_version  VARCHAR,
                enabled     BOOLEAN,
                dns_name    VARCHAR,
                FOREIGN KEY (session_id) REFERENCES sessions(id)
            );

            CREATE TABLE IF NOT EXISTS findings (
                session_id  INTEGER,
                category    VARCHAR,
                id          VARCHAR,
                severity    VARCHAR,
                target      VARCHAR,
                description VARCHAR,
                attack_cmd  VARCHAR,
                evidence    VARCHAR,
                confidence  VARCHAR DEFAULT 'POSSIBLE',
                FOREIGN KEY (session_id) REFERENCES sessions(id)
            );

            CREATE TABLE IF NOT EXISTS hashes (
                session_id  INTEGER,
                hash_type   VARCHAR,
                account     VARCHAR,
                hash_line   VARCHAR,
                FOREIGN KEY (session_id) REFERENCES sessions(id)
            );

            CREATE SEQUENCE IF NOT EXISTS sessions_seq START 1;
        ",
                SCHEMA_VERSION
            ))
            .map_err(|e| anyhow!("DB migration failed: {}", e))?;

        // Databases created by v1 already have these tables. CREATE IF NOT EXISTS
        // leaves them untouched, so add the columns explicitly. Existing v1
        // sessions were fully written by the old code and remain diff baselines.
        self.conn
            .execute_batch(
                "
            ALTER TABLE sessions ADD COLUMN IF NOT EXISTS complete BOOLEAN DEFAULT TRUE;
            ALTER TABLE sessions ADD COLUMN IF NOT EXISTS schema_ver INTEGER DEFAULT 1;
            ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence VARCHAR;
            ALTER TABLE findings ADD COLUMN IF NOT EXISTS confidence VARCHAR DEFAULT 'POSSIBLE';
        ",
            )
            .map_err(|e| anyhow!("DB column migration failed: {}", e))?;

        // Upsert the schema version
        self.conn
            .execute(
                "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![SCHEMA_VERSION.to_string()],
            )
            .map_err(|e| anyhow!("Failed to write schema version: {}", e))?;

        Ok(())
    }
}
