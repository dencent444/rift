use crate::ldap::attr_first;
use ldap3::SearchEntry;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DcOs {
    WindowsPresent,
    NonWindowsOnly,
    Unknown,
}

pub(super) fn classify_dc_os(entries: &[SearchEntry]) -> DcOs {
    if entries.is_empty() {
        return DcOs::Unknown;
    }
    let mut unknown = false;
    for entry in entries {
        let os = attr_first(entry, "operatingSystem").unwrap_or_default();
        if os.to_ascii_lowercase().contains("windows") {
            return DcOs::WindowsPresent;
        }
        if os.trim().is_empty() {
            unknown = true;
        }
    }
    if unknown {
        DcOs::Unknown
    } else {
        DcOs::NonWindowsOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn entry(os: Option<&str>) -> SearchEntry {
        let mut attrs = HashMap::new();
        if let Some(os) = os {
            attrs.insert("operatingSystem".to_string(), vec![os.to_string()]);
        }
        SearchEntry {
            dn: String::new(),
            attrs,
            bin_attrs: HashMap::new(),
        }
    }

    #[test]
    fn non_windows_dc_is_not_a_windows_patch_queue_item() {
        assert!(matches!(
            classify_dc_os(&[entry(Some("Samba 4.17"))]),
            DcOs::NonWindowsOnly
        ));
        assert!(matches!(classify_dc_os(&[entry(None)]), DcOs::Unknown));
        assert!(matches!(
            classify_dc_os(&[entry(Some("Samba")), entry(Some("Windows Server 2019"))]),
            DcOs::WindowsPresent
        ));
    }

    #[test]
    fn not_applicable_cve_has_no_verification_priority() {
        let finding = crate::recon::cve::CveFinding {
            cve: "CVE-2025-26663",
            name: "Windows LDAP CVE",
            severity: "CRITICAL",
            potentially_vulnerable: false,
            note: "Only non-Windows DCs identified".into(),
            exploit_cmd: None,
            confidence: "NOT_APPLICABLE",
        };
        assert_eq!(finding.triage().score, 0);
    }
}
