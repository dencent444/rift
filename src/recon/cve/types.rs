use super::*;

#[derive(Debug, Clone)]
pub struct CveFinding {
    pub cve: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub potentially_vulnerable: bool,
    pub note: String,
    pub exploit_cmd: Option<String>,
    /// Confidence level for this finding:
    /// "CONFIRMED" - multiple independent indicators (build number + behavior)
    /// "LIKELY"    - strong heuristic (patch missing based on build, etc.)
    /// "POSSIBLE"  - single weak indicator (port open, OS name only)
    /// "UNKNOWN"   - could not determine (probe failed, OS not detected)
    /// "NOT_APPLICABLE" - affected Windows implementation is absent
    pub confidence: &'static str,
}

#[derive(Debug, Serialize)]
pub struct CveTriage {
    pub score: u8,
    pub priority: &'static str,
    pub reason: &'static str,
    pub next_check: &'static str,
}

impl CveFinding {
    /// Deterministic triage score, not an exploitability probability. The
    /// evidence confidence and impact determine whether verification is worth
    /// operator time; an unknown patch state never becomes a vulnerability.
    pub fn triage(&self) -> CveTriage {
        if self.confidence == "NOT_APPLICABLE" {
            return CveTriage {
                score: 0,
                priority: "LOW",
                reason: "No affected Windows domain controller was identified",
                next_check: "None",
            };
        }
        let patch_unknown = matches!(
            self.cve,
            "CVE-2020-1472"
                | "CVE-2021-42278"
                | "CVE-2025-26663"
                | "CVE-2025-21376"
                | "CVE-2025-54918"
        ) && self.confidence == "UNKNOWN";
        let score: u8 = if patch_unknown {
            if self.severity == "CRITICAL" {
                75
            } else {
                65
            }
        } else if self.potentially_vulnerable {
            match self.confidence {
                "CONFIRMED" => 95,
                "LIKELY" => 85,
                "POSSIBLE" => {
                    if self.severity == "CRITICAL" {
                        75
                    } else {
                        65
                    }
                }
                _ => 45,
            }
        } else if self.confidence == "UNKNOWN" {
            if self.severity == "CRITICAL" {
                45
            } else {
                35
            }
        } else {
            0
        };
        let priority = if score >= 85 {
            "IMMEDIATE"
        } else if score >= 60 {
            "HIGH"
        } else if score >= 35 {
            "REVIEW"
        } else {
            "LOW"
        };
        let (reason, next_check) = if patch_unknown {
            ("Domain controller LDAP is in scope; inventory does not establish the vendor fix or configuration",
             "Read installed KB/build revision or vendor security release on each DC; for ZeroLogon check Netlogon secure-channel settings")
        } else if self.potentially_vulnerable {
            (
                "Collected indicators match this check, but confidence depends on the probe",
                "Review the finding evidence and run the specific non-destructive verification",
            )
        } else if self.confidence == "UNKNOWN" {
            (
                "The check lacked enough evidence to classify the target",
                "Repeat the failed query or probe with sufficient access",
            )
        } else {
            (
                "The check did not produce an actionable vulnerability indicator",
                "None",
            )
        };
        CveTriage {
            score,
            priority,
            reason,
            next_check,
        }
    }
}

impl Serialize for CveFinding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("CveFinding", 8)?;
        s.serialize_field("cve", self.cve)?;
        s.serialize_field("name", self.name)?;
        s.serialize_field("severity", self.severity)?;
        s.serialize_field("potentially_vulnerable", &self.potentially_vulnerable)?;
        s.serialize_field("note", &self.note)?;
        s.serialize_field("exploit_cmd", &self.exploit_cmd)?;
        s.serialize_field("confidence", self.confidence)?;
        s.serialize_field("triage", &self.triage())?;
        s.end()
    }
}

impl Default for CveFinding {
    fn default() -> Self {
        CveFinding {
            cve: "",
            name: "",
            severity: "INFO",
            potentially_vulnerable: false,
            note: String::new(),
            exploit_cmd: None,
            confidence: "POSSIBLE",
        }
    }
}

pub struct CveCheckContext<'a> {
    pub dc: &'a str,
    pub domain: &'a str,
    pub ldap: &'a mut LdapClient,
    pub smb_port: u16,
    pub _kerberos_port: u16,
    pub out: &'a Output,
}
