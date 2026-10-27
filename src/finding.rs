/// Unified finding model - [P1 CONTRACTS]
///
/// Every check that produces an actionable finding converts to `UnifiedFinding`.
/// This single type is what flows to:
/// - Terminal output  (`output::Output`)
/// - JSON scan result (`ScanResult::unified_findings`)
/// - SARIF emission   (`sarif::build_sarif`)
/// - DB persistence   (`db::RiftDb::store_finding_full`)
/// - Markdown report  (`report::write_report`)
///
/// A `FindingKey` (category + id) is the stable identity across repeated scans.
/// Two scans with the same FindingKey and same target are the "same" finding.
use serde::{Deserialize, Serialize};

/// Stable identity for a finding - used for diff and dedup.
/// Format: "<CATEGORY>:<ID>", e.g. "CVE:CVE-2021-42278", "ESC:ESC1:WebServer", "ACL:WriteDacl".
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FindingKey {
    /// Finding category - uppercase: "CVE", "ESC", "ACL", "DELEG", "RELAY", "KERB", "GPP", etc.
    pub category: String,
    /// Finding id within the category - CVE number, ESC type, right name, etc.
    pub id: String,
}

impl FindingKey {
    pub fn new(category: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            category: category.into(),
            id: id.into(),
        }
    }

    /// Canonical string representation for logs and DB keys.
    pub fn as_key(&self) -> String {
        format!("{}:{}", self.category, self.id)
    }
}

impl std::fmt::Display for FindingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.category, self.id)
    }
}

/// Severity level for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "CRITICAL" => Severity::Critical,
            "HIGH" => Severity::High,
            "MEDIUM" => Severity::Medium,
            _ => Severity::Low,
        }
    }

    /// Map to SARIF `level` field.
    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }
}

/// Confidence in a finding - how certain we are it's a real vulnerability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    /// Directly verified (e.g. read the cpassword, the hash cracked).
    Confirmed,
    /// High-confidence inference from build number, specific flags, etc.
    Likely,
    /// Plausible based on indirect evidence (e.g. OS name without patch level).
    Possible,
    /// Unable to determine from available data.
    Unknown,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::Confirmed => "CONFIRMED",
            Confidence::Likely => "LIKELY",
            Confidence::Possible => "POSSIBLE",
            Confidence::Unknown => "UNKNOWN",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "CONFIRMED" => Confidence::Confirmed,
            "LIKELY" => Confidence::Likely,
            "POSSIBLE" => Confidence::Possible,
            _ => Confidence::Unknown,
        }
    }
}

/// A fully populated finding ready for output in any format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedFinding {
    pub key: FindingKey,
    pub severity: Severity,
    pub confidence: Confidence,
    /// The affected object (account name, template name, DC hostname, etc.)
    pub target: String,
    /// Human-readable description: what it is and why it matters.
    pub description: String,
    /// Machine-collected evidence: build number, flag value, attribute, etc.
    /// Empty string if no structured evidence is available.
    pub evidence: String,
    /// A ready-to-run exploit command for the operator. None if not applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exploit_cmd: Option<String>,
}

impl UnifiedFinding {
    /// Convert to a (category, id) tuple for DB diff queries.
    pub fn db_key(&self) -> (String, String) {
        (self.key.category.clone(), self.key.id.clone())
    }

    /// SARIF `ruleId` string - "<CATEGORY>-<ID>", e.g. "CVE-2021-42278", "ADCS-ESC1".
    pub fn sarif_rule_id(&self) -> String {
        match self.key.category.as_str() {
            "CVE" => self.key.id.clone(),
            "ESC" => format!(
                "ADCS-{}",
                self.key.id.split(':').next().unwrap_or(&self.key.id)
            ),
            "KERB" if self.key.id.starts_with("ROASTABLE-ADMIN:") => "KERB-ROASTABLE-ADMIN".into(),
            "CHAIN" => format!("RIFT-{}", self.key.id.to_uppercase()),
            other => format!(
                "RIFT-{}-{}",
                other,
                self.key.id.to_uppercase().replace(':', "-")
            ),
        }
    }
}

// --- Conversions from domain-specific finding types ---

impl From<&crate::recon::cve::CveFinding> for Option<UnifiedFinding> {
    fn from(f: &crate::recon::cve::CveFinding) -> Self {
        if !f.potentially_vulnerable {
            return None;
        }
        Some(UnifiedFinding {
            key: FindingKey::new("CVE", f.cve),
            severity: Severity::from_str(f.severity),
            confidence: Confidence::from_str(f.confidence),
            target: "domain".into(),
            description: format!("{}: {}", f.name, f.note),
            evidence: f.note.clone(),
            exploit_cmd: f.exploit_cmd.clone(),
        })
    }
}

impl From<&crate::recon::adcs::EscFinding> for UnifiedFinding {
    fn from(f: &crate::recon::adcs::EscFinding) -> Self {
        let esc_id = format!("{}:{}", f.esc, f.template);
        UnifiedFinding {
            key: FindingKey::new("ESC", &esc_id),
            severity: Severity::from_str(f.severity),
            confidence: Confidence::Likely,
            target: f.template.clone(),
            description: f.description.clone(),
            evidence: format!(
                "template={} ca={}",
                f.template,
                f.ca.as_deref().unwrap_or("?")
            ),
            exploit_cmd: f.attack_cmd.clone(),
        }
    }
}

impl From<&crate::recon::l3::AclFinding> for UnifiedFinding {
    fn from(f: &crate::recon::l3::AclFinding) -> Self {
        UnifiedFinding {
            key: FindingKey::new(
                "ACL",
                format!("{}:{}:{}", f.trustee_sid, f.right, f.object_dn),
            ),
            severity: Severity::High,
            confidence: Confidence::Confirmed,
            target: f.object_dn.clone(),
            description: format!("{} has {} on {}", f.trustee, f.right, f.object_dn),
            evidence: format!(
                "trustee={} right={} target={}",
                f.trustee, f.right, f.object_dn
            ),
            exploit_cmd: None,
        }
    }
}

impl From<&crate::recon::chains::AttackSuggestion> for UnifiedFinding {
    fn from(s: &crate::recon::chains::AttackSuggestion) -> Self {
        UnifiedFinding {
            key: FindingKey::new("CHAIN", s.id),
            severity: Severity::from_str(s.severity),
            confidence: Confidence::Possible,
            target: "domain".into(),
            description: format!("{}: {}", s.title, s.why),
            evidence: s.why.clone(),
            exploit_cmd: Some(s.command.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_key_format() {
        let k = FindingKey::new("CVE", "CVE-2021-42278");
        assert_eq!(k.as_key(), "CVE:CVE-2021-42278");
        assert_eq!(k.to_string(), "CVE:CVE-2021-42278");
    }

    #[test]
    fn sarif_rule_id_cve() {
        let f = UnifiedFinding {
            key: FindingKey::new("CVE", "CVE-2021-42278"),
            severity: Severity::Critical,
            confidence: Confidence::Likely,
            target: "domain".into(),
            description: "noPac".into(),
            evidence: "MAQ=10".into(),
            exploit_cmd: None,
        };
        assert_eq!(f.sarif_rule_id(), "CVE-2021-42278");
    }

    #[test]
    fn sarif_rule_id_esc() {
        let f = UnifiedFinding {
            key: FindingKey::new("ESC", "ESC1:WebServer"),
            severity: Severity::Critical,
            confidence: Confidence::Likely,
            target: "WebServer".into(),
            description: "Client auth + enrollee supplies SAN".into(),
            evidence: "".into(),
            exploit_cmd: None,
        };
        assert_eq!(f.sarif_rule_id(), "ADCS-ESC1");
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
    }

    #[test]
    fn severity_sarif_levels() {
        assert_eq!(Severity::Critical.sarif_level(), "error");
        assert_eq!(Severity::High.sarif_level(), "error");
        assert_eq!(Severity::Medium.sarif_level(), "warning");
        assert_eq!(Severity::Low.sarif_level(), "note");
    }

    #[test]
    fn confidence_roundtrip() {
        for (s, expected) in &[
            ("CONFIRMED", Confidence::Confirmed),
            ("LIKELY", Confidence::Likely),
            ("POSSIBLE", Confidence::Possible),
            ("UNKNOWN", Confidence::Unknown),
        ] {
            assert_eq!(Confidence::from_str(s), *expected);
            assert_eq!(
                Confidence::from_str(&expected.as_str().to_lowercase()),
                *expected
            );
        }
    }

    #[test]
    fn cve_finding_to_unified() {
        let cve = crate::recon::cve::CveFinding {
            cve: "CVE-2021-42278",
            name: "noPac",
            severity: "CRITICAL",
            potentially_vulnerable: true,
            note: "MAQ=10".into(),
            exploit_cmd: None,
            confidence: "LIKELY",
        };
        let u: Option<UnifiedFinding> = (&cve).into();
        assert!(u.is_some());
        let u = u.unwrap();
        assert_eq!(u.key.as_key(), "CVE:CVE-2021-42278");
        assert_eq!(u.severity, Severity::Critical);
    }

    #[test]
    fn non_vulnerable_cve_converts_to_none() {
        let cve = crate::recon::cve::CveFinding {
            cve: "CVE-2020-1472",
            name: "ZeroLogon",
            severity: "CRITICAL",
            potentially_vulnerable: false,
            note: "not vulnerable".into(),
            exploit_cmd: None,
            confidence: "CONFIRMED",
        };
        let u: Option<UnifiedFinding> = (&cve).into();
        assert!(u.is_none(), "non-vulnerable finding must convert to None");
    }

    #[test]
    fn unified_finding_serializes_no_exploit_when_none() {
        let f = UnifiedFinding {
            key: FindingKey::new("CVE", "CVE-2021-42278"),
            severity: Severity::Critical,
            confidence: Confidence::Likely,
            target: "domain".into(),
            description: "noPac".into(),
            evidence: "MAQ=10".into(),
            exploit_cmd: None,
        };
        let json = serde_json::to_string(&f).unwrap();
        assert!(
            !json.contains("exploit_cmd"),
            "None exploit_cmd must be omitted from JSON"
        );
    }
}
