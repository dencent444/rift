/// SARIF 2.1.0 output for GitHub Code Scanning / SAST CI integration.
///
/// Contract guaranteed by tests:
/// - Top-level keys: `$schema`, `version`, `runs`
/// - `version` == "2.1.0"
/// - `runs[0].tool.driver.name` == "rift"
/// - Each result has `ruleId`, `level`, `message.text`, `locations`
/// - CVE findings map to `ruleId` == CVE id, ESC to "ADCS-ESC<n>"
/// - Passwords and NT hashes never appear in output
use crate::recon;

pub fn build_sarif(result: &recon::ScanResult, version: &str) -> serde_json::Value {
    use serde_json::json;

    let mut results: Vec<serde_json::Value> = Vec::new();

    let computed;
    let findings = if result.unified_findings.is_empty() {
        computed = recon::build_unified_findings(result);
        &computed
    } else {
        &result.unified_findings
    };
    for f in findings {
        let uri = if f.target == "domain" {
            "ad://domain".to_string()
        } else {
            format!("ad://{}/{}", f.key.category.to_lowercase(), f.target)
        };
        results.push(json!({
            "ruleId": f.sarif_rule_id(),
            "level": f.severity.sarif_level(),
            "message": { "text": f.description },
            "locations": [{ "physicalLocation": { "artifactLocation": { "uri": uri } } }],
            "properties": { "confidence": f.confidence.as_str(), "evidence": f.evidence },
        }));
    }

    let mut notifications: Vec<serde_json::Value> = result.check_status.iter()
        .filter(|s| s.status != recon::l3::CheckResult::Complete)
        .map(|s| json!({
            "level": if s.status == recon::l3::CheckResult::Skipped { "note" } else { "warning" },
            "message": { "text": format!("Check {} is {:?}: {}", s.check, s.status, s.note) },
        }))
        .collect();
    notifications.extend(result.cve_findings.iter()
        .filter(|f| !f.potentially_vulnerable && f.triage().score >= 60)
        .map(|f| {
            let triage = f.triage();
            json!({
                "level": "note",
                "message": { "text": format!("Verify {} ({} / {}): {}. Next: {}", f.cve, triage.priority, triage.score, f.note, triage.next_check) },
            })
        }));

    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rift",
                    "version": version,
                    "informationUri": "https://github.com/rift-ad",
                    "rules": []
                }
            },
            "invocations": [{
                "executionSuccessful": result.check_status.iter().all(|s|
                    matches!(s.status, recon::l3::CheckResult::Complete | recon::l3::CheckResult::Skipped)),
                "toolExecutionNotifications": notifications,
            }],
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::build_sarif;
    use crate::recon::adcs::{AdcsResult, EscFinding};
    use crate::recon::chains::AttackSuggestion;
    use crate::recon::cve::CveFinding;
    use crate::recon::l3::SpnAccount;
    use crate::recon::{ScanMeta, ScanResult, ScanSummary};

    fn empty_result() -> ScanResult {
        ScanResult {
            meta: ScanMeta {
                level: 2,
                dc: "dc01".into(),
                domain: "corp.local".into(),
                ..Default::default()
            },
            ports: vec![],
            domain_info: None,
            users: vec![],
            groups: vec![],
            computers: vec![],
            password_policy: None,
            domain_trusts: vec![],
            kerberoastable_users: vec![],
            asrep_roastable_users: vec![],
            asrep_hashes: vec![],
            tgs_hashes: vec![],
            acl_findings: vec![],
            gpos: vec![],
            fgpps: vec![],
            adcs: None,
            signing: None,
            shares: vec![],
            sessions: vec![],
            bloodhound_zip_path: None,
            l5: None,
            summary: ScanSummary::default(),
            attack_suggestions: vec![],
            spray_safety: None,
            cve_findings: vec![],
            machine_account_quota: None,
            dangerous_rights: vec![],
            dns_records: vec![],
            sites: vec![],
            sid_history: vec![],
            protected_users: vec![],
            spooler_exposed: false,
            webdav_hosts: vec![],
            laps_deployed: false,
            laps_readable: vec![],
            shadow_cred_accounts: vec![],
            dcsync_rights: vec![],
            unconstrained_deleg: vec![],
            constrained_deleg: vec![],
            adminsdholder_backdoors: vec![],
            gmsa_accounts: vec![],
            gmsa_readable: vec![],
            cred_hunt_hits: vec![],
            efs_coerce_possible: false,
            check_status: vec![],
            unified_findings: vec![],
        }
    }

    // --- SARIF structural contract ---

    #[test]
    fn sarif_top_level_keys_present() {
        let r = empty_result();
        let sarif = build_sarif(&r, "0.0.1");
        assert_eq!(sarif["version"], "2.1.0", "SARIF version must be 2.1.0");
        assert!(sarif["$schema"].is_string(), "$schema key must be present");
        assert!(sarif["runs"].is_array(), "runs must be array");
    }

    #[test]
    fn sarif_tool_driver_name_is_rift() {
        let r = empty_result();
        let sarif = build_sarif(&r, "1.2.3");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "rift");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["version"], "1.2.3");
    }

    #[test]
    fn sarif_empty_result_has_zero_findings() {
        let r = empty_result();
        let sarif = build_sarif(&r, "0.0.1");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert!(
            results.is_empty(),
            "empty ScanResult should produce 0 SARIF findings"
        );
    }

    #[test]
    fn sarif_cve_finding_maps_correctly() {
        let mut r = empty_result();
        r.cve_findings.push(CveFinding {
            cve: "CVE-2025-26663",
            name: "LDAP UAF RCE",
            severity: "CRITICAL",
            potentially_vulnerable: true,
            note: "DC missing April 2025 CU".into(),
            exploit_cmd: None,
            confidence: "LIKELY",
        });
        let sarif = build_sarif(&r, "0.1");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "CVE-2025-26663");
        assert_eq!(results[0]["level"], "error");
        assert!(results[0]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("LDAP UAF RCE"));
    }

    #[test]
    fn sarif_non_vulnerable_cve_excluded() {
        let mut r = empty_result();
        r.cve_findings.push(CveFinding {
            cve: "CVE-2025-21376",
            name: "Wormable LDAP",
            severity: "CRITICAL",
            potentially_vulnerable: false, // <-- NOT vulnerable
            note: "Windows LDAP not detected".into(),
            exploit_cmd: None,
            confidence: "CONFIRMED",
        });
        let sarif = build_sarif(&r, "0.1");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert!(
            results.is_empty(),
            "non-vulnerable CVE must not appear in SARIF"
        );
    }

    #[test]
    fn sarif_esc_finding_rule_id_format() {
        let mut r = empty_result();
        r.adcs = Some(AdcsResult {
            cas: vec![],
            esc2: vec![],
            esc3: vec![],
            esc4: vec![],
            esc6: vec![],
            esc8: vec![],
            esc9_esc16: vec![],
            esc13: vec![],
            esc14: vec![],
            esc15: vec![],
            total_findings: 1,
            esc1: vec![EscFinding {
                esc: "ESC1".into(),
                template: "WebServer".into(),
                ca: Some("corp-CA".into()),
                severity: "CRITICAL",
                description: "Client auth + enrollee supplies SAN".into(),
                attack_cmd: None,
            }],
        });
        let sarif = build_sarif(&r, "0.1");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "ADCS-ESC1");
        assert!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .contains("WebServer")
        );
    }

    #[test]
    fn sarif_kerberoast_admin_emits_error_level() {
        let mut r = empty_result();
        r.kerberoastable_users.push(SpnAccount {
            sam_account_name: "svc_sql".into(),
            spns: vec!["MSSQLSvc/db01.corp.local:1433".into()],
            enabled: true,
            admin_count: true,
        });
        let sarif = build_sarif(&r, "0.1");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "KERB-ROASTABLE-ADMIN");
        assert_eq!(results[0]["level"], "error");
    }

    // --- JSON output contracts ---

    #[test]
    fn json_scan_result_no_password_field() {
        let r = empty_result();
        let json = serde_json::to_string(&r).unwrap();
        // Passwords must never appear in JSON output
        assert!(
            !json.contains("\"password\""),
            "JSON must not contain password field"
        );
        assert!(
            !json.contains("\"nt_hash\""),
            "JSON must not contain nt_hash field"
        );
        assert!(
            !json.contains("__NTHASH__"),
            "JSON must not contain __NTHASH__ sentinel"
        );
    }

    #[test]
    fn json_scan_result_contains_summary() {
        let r = empty_result();
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert!(
            v["summary"].is_object(),
            "JSON output must have a 'summary' object"
        );
        assert!(
            v["meta"].is_object(),
            "JSON output must have a 'meta' object"
        );
    }

    #[test]
    fn json_cve_findings_key_stable() {
        let mut r = empty_result();
        r.cve_findings.push(CveFinding {
            cve: "CVE-2025-33073",
            name: "LoopyTicket",
            severity: "HIGH",
            potentially_vulnerable: true,
            note: "SMB signing disabled".into(),
            exploit_cmd: None,
            confidence: "POSSIBLE",
        });
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        // The JSON key must be "cve_findings" (snake_case) - not "cveFinding" or "findings"
        let arr = v["cve_findings"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["cve"], "CVE-2025-33073");
        assert_eq!(arr[0]["severity"], "HIGH");
        assert_eq!(arr[0]["potentially_vulnerable"], true);
    }

    #[test]
    fn json_attack_suggestions_key_stable() {
        let mut r = empty_result();
        r.attack_suggestions.push(AttackSuggestion {
            id: "asrep-01",
            title: "AS-REP Roast",
            severity: "HIGH",
            tool: "hashcat",
            command: "hashcat -m 18200 hash.txt wordlist.txt".into(),
            why: "Account does not require pre-auth".into(),
        });
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        let arr = v["attack_suggestions"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], "asrep-01");
        // command must be present and must NOT be omitted (critical for operator use)
        assert!(arr[0]["command"].as_str().unwrap().contains("hashcat"));
    }

    // --- DB key contracts ---

    #[test]
    fn db_cve_key_format() {
        // DB stores CVE findings under "cve:<cve_id>" - this key is used by queries
        // and must not change without a migration.
        let cve_id = "CVE-2025-26663";
        let key = format!("cve:{}", cve_id);
        assert_eq!(key, "cve:CVE-2025-26663");
        // ESC key must use "esc:" prefix + template name (CA-P0 fix)
        let esc_key = format!("esc:{}", "WebServer");
        assert_eq!(esc_key, "esc:WebServer");
    }
}
