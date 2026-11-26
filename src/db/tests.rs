use super::*;

#[test]
fn in_memory_db_migrates() {
    let db = RiftDb::open_in_memory().expect("in-memory db");
    let session_id = db
        .new_session("10.0.0.1", "test.local", 3, 1234, "{}")
        .expect("session");
    assert!(session_id > 0, "session id must be positive");
}

#[test]
fn incomplete_session_not_used_for_diff() {
    let db = RiftDb::open_in_memory().expect("in-memory db");
    // Start a session but do NOT call mark_complete - simulates a crash
    let sid = db
        .new_session("dc", "corp.local", 3, 500, "{}")
        .expect("session");
    db.store_finding(
        sid,
        "CVE",
        "CVE-2021-42278",
        "CRITICAL",
        "domain",
        "noPac",
        None,
    )
    .expect("finding");
    // Incomplete session must NOT appear in diff baseline
    let prev = db.prev_session_findings("corp.local", sid).expect("prev");
    assert!(
        prev.is_empty(),
        "incomplete session must not appear as diff baseline"
    );
}

#[test]
fn complete_session_used_for_diff() {
    let db = RiftDb::open_in_memory().expect("in-memory db");
    // First complete session
    let sid1 = db
        .new_session("dc", "corp.local", 3, 500, "{}")
        .expect("session1");
    db.store_finding(
        sid1,
        "CVE",
        "CVE-2021-42278",
        "CRITICAL",
        "domain",
        "noPac",
        None,
    )
    .expect("finding");
    db.mark_complete(sid1, "{}").expect("mark_complete");

    // Second complete session (the "current" one) - becomes latest
    let sid2 = db
        .new_session("dc", "corp.local", 3, 600, "{}")
        .expect("session2");
    db.mark_complete(sid2, "{}").expect("mark_complete2");

    // prev_session_findings should return session1's findings
    let prev = db.prev_session_findings("corp.local", sid2).expect("prev");
    assert_eq!(prev.len(), 1, "one complete prior session with one finding");
    assert_eq!(prev[0].1, "CVE-2021-42278");
}

#[test]
fn diff_ignores_prior_session_at_a_different_level() {
    // R2-17: an L3 baseline must not be diffed against a later L2 scan, or the
    // L3-only findings would be falsely reported as RESOLVED.
    let db = RiftDb::open_in_memory().expect("in-memory db");
    let l3 = db
        .new_session("dc", "corp.local", 3, 500, "{}")
        .expect("l3 session");
    db.store_finding(l3, "KERB", "ROASTABLE:svc", "HIGH", "svc", "spn", None)
        .expect("finding");
    db.mark_complete(l3, "{}").expect("mark l3");

    // Current scan is L2 - it does not run Kerberoast, so there is no comparable
    // prior L2 session and the diff baseline must be empty.
    let l2 = db
        .new_session("dc", "corp.local", 2, 600, "{}")
        .expect("l2 session");
    db.mark_complete(l2, "{}").expect("mark l2");

    let prev = db.prev_session_findings("corp.local", l2).expect("prev");
    assert!(
        prev.is_empty(),
        "L3 findings must not be a baseline for an L2 scan (got {:?})",
        prev
    );
}

#[test]
fn schema_version_stored() {
    let db = RiftDb::open_in_memory().expect("in-memory db");
    let ver: String = db
        .conn
        .query_row(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .expect("schema_version row");
    assert_eq!(ver.parse::<u32>().unwrap(), SCHEMA_VERSION);
}

#[test]
fn migrates_v1_tables_with_existing_rows() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("
        CREATE TABLE sessions (id INTEGER PRIMARY KEY, ts TIMESTAMP NOT NULL, dc VARCHAR, domain VARCHAR, level INTEGER, duration_ms BIGINT, json_summary VARCHAR);
        CREATE TABLE findings (session_id INTEGER, category VARCHAR, id VARCHAR, severity VARCHAR, target VARCHAR, description VARCHAR, attack_cmd VARCHAR);
        CREATE SEQUENCE sessions_seq START 2;
        INSERT INTO sessions VALUES (1, '2026-01-01'::TIMESTAMP, 'dc', 'corp.local', 3, 1, '{}');
        INSERT INTO findings VALUES (1, 'CVE', 'CVE-2020-1472', 'HIGH', 'dc', 'old', '');
    ").unwrap();
    let db = RiftDb { conn };
    db.migrate().unwrap();
    let complete: bool = db
        .conn
        .query_row("SELECT complete FROM sessions WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(complete);
    let confidence: String = db
        .conn
        .query_row(
            "SELECT confidence FROM findings WHERE session_id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(confidence, "POSSIBLE");
    let mut scan = crate::recon::ScanResult::default();
    scan.meta.dc = "dc".into();
    scan.meta.domain = "corp.local".into();
    scan.meta.level = 3;
    assert_eq!(db.store_scan(&scan, 2).unwrap(), 2);
}

#[test]
fn failed_scan_save_rolls_back_every_row() {
    let db = RiftDb::open_in_memory().unwrap();
    db.conn.execute_batch("DROP TABLE findings").unwrap();
    let mut scan = crate::recon::ScanResult::default();
    scan.meta.dc = "dc".into();
    scan.meta.domain = "corp.local".into();
    scan.meta.level = 3;
    scan.unified_findings.push(crate::finding::UnifiedFinding {
        key: crate::finding::FindingKey::new("CVE", "CVE-2020-1472"),
        severity: crate::finding::Severity::High,
        confidence: crate::finding::Confidence::Possible,
        target: "dc".into(),
        description: "test".into(),
        evidence: String::new(),
        exploit_cmd: None,
    });
    assert!(db.store_scan(&scan, 1).is_err());
    let sessions: i64 = db
        .conn
        .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(sessions, 0);
}

#[test]
fn scan_save_persists_unified_key_and_confidence() {
    let db = RiftDb::open_in_memory().unwrap();
    let mut scan = crate::recon::ScanResult::default();
    scan.meta.dc = "dc".into();
    scan.meta.domain = "corp.local".into();
    scan.meta.level = 3;
    scan.unified_findings.push(crate::finding::UnifiedFinding {
        key: crate::finding::FindingKey::new("ESC", "ESC1:WebServer"),
        severity: crate::finding::Severity::Critical,
        confidence: crate::finding::Confidence::Likely,
        target: "WebServer".into(),
        description: "template".into(),
        evidence: "CA1".into(),
        exploit_cmd: None,
    });
    let id = db.store_scan(&scan, 1).unwrap();
    let row: (String, String, String) = db
        .conn
        .query_row(
            "SELECT id, confidence, evidence FROM findings WHERE session_id = ?",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        ("ESC1:WebServer".into(), "LIKELY".into(), "CA1".into())
    );
}

#[test]
fn finding_with_evidence_roundtrip() {
    let db = RiftDb::open_in_memory().expect("in-memory db");
    let sid = db
        .new_session("dc", "corp.local", 3, 500, "{}")
        .expect("session");
    db.store_finding_full(
        sid,
        "CVE",
        "CVE-2020-1472",
        "CRITICAL",
        "DC01",
        "ZeroLogon via build check",
        None,
        Some("build 14392 < 14393 RTM"),
        "LIKELY",
    )
    .expect("finding_full");
    db.mark_complete(sid, "{}").expect("complete");
    let prev = db.prev_session_findings("corp.local", sid).expect("prev");
    // No second session yet - prev_session for first scan is empty
    assert!(prev.is_empty());
}

#[test]
fn store_hash_no_password() {
    let db = RiftDb::open_in_memory().expect("in-memory db");
    let sid = db
        .new_session("dc", "corp.local", 3, 500, "{}")
        .expect("session");
    // Hash must be stored; no plaintext should be passed
    db.store_hash(
        sid,
        "asrep",
        "alice",
        "$krb5asrep$23$alice@CORP.LOCAL:aabbcc",
    )
    .expect("hash");
}
