/// DuckDB persistence layer.
/// Stores scan sessions and findings across runs so we can:
/// - Track when new findings appear or disappear
/// - Query historical data ("which users were kerberoastable last week?")
/// - Generate diff reports between scans
///
/// [P1 DATA] Integrity guarantees:
/// - Schema version tracked in `schema_meta` table; migrations are additive only.
/// - Every session save is wrapped in a transaction; a failed write leaves
///   no partially-committed session in the database.
/// - Incomplete scans are marked with `complete = FALSE` until `mark_complete()`
///   is called; callers that crash before calling it leave a visible marker.
/// - `schema_ver` in `schema_meta` bumps every time the DDL changes so a future
///   binary can detect and refuse a stale / too-new database rather than
///   silently corrupting it.
use anyhow::{anyhow, Result};
use chrono::Utc;
use duckdb::{params, Connection};
use std::path::{Path, PathBuf};

/// Bump this every time the DDL schema changes.
pub const SCHEMA_VERSION: u32 = 2;

pub struct RiftDb {
    pub conn: Connection,
}

mod diff;
mod entities;
mod findings;
mod path;
mod scan;
mod schema;
mod sessions;
#[cfg(test)]
mod tests;
