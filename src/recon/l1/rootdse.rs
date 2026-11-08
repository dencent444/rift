#![allow(clippy::empty_line_after_doc_comments, clippy::doc_lazy_continuation)]
use super::*;

/// Unauthenticated rootDSE query - works without credentials on most AD setups.
// This opens an LDAP connection on port 389 (plaintext).
// If LDAPS is preferred, we should try 636 first and fall back.

pub(super) async fn query_rootdse_anonymous(
    dc: &str,
    ldap_port: u16,
    out: &Output,
) -> Option<DomainInfo> {
    use ldap3::{LdapConnAsync, LdapConnSettings, Scope};

    let url = format!("ldap://{}:{}", dc, ldap_port);
    out.info(&format!("Querying rootDSE (anonymous): {}", url));

    let settings = LdapConnSettings::new().set_conn_timeout(Duration::from_secs(5));

    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url).await.ok()?;
    ldap3::drive!(conn);

    let attrs = vec![
        "dnsHostName",
        "defaultNamingContext",
        "rootDomainNamingContext",
        "domainFunctionality",
        "forestFunctionality",
        "domainControllerFunctionality",
        "schemaNamingContext",
        "configurationNamingContext",
        "serverName",
        "ldapServiceName",
        "supportedSASLMechanisms",
        "supportedCapabilities",
    ];

    let search_fut = ldap.search("", Scope::Base, "(objectClass=*)", attrs);
    let timed = tokio::time::timeout(Duration::from_secs(8), search_fut).await;
    let _ = ldap.unbind().await;
    let result = match timed {
        Ok(r) => r,
        Err(_) => {
            out.err("rootDSE query timed out after 8s");
            return None;
        }
    };

    parse_rootdse_result(result, out)
}

/// rootDSE query on a known domain - same as anonymous but after bind.
pub(super) async fn query_rootdse(
    dc: &str,
    ldap_port: u16,
    _domain: &str,
    out: &Output,
) -> Option<DomainInfo> {
    // rootDSE is always accessible anonymously, no bind needed
    query_rootdse_anonymous(dc, ldap_port, out).await
}

pub(super) fn parse_rootdse_result(
    result: Result<ldap3::SearchResult, ldap3::LdapError>,
    out: &Output,
) -> Option<DomainInfo> {
    use ldap3::SearchEntry;

    let result = match result {
        Ok(r) => r,
        Err(e) => {
            out.err(&format!("rootDSE query failed: {}", e));
            return None;
        }
    };

    let (entries, _) = match result.success() {
        Ok(r) => r,
        Err(e) => {
            out.err(&format!("rootDSE returned error: {}", e));
            return None;
        }
    };

    let entry = entries.into_iter().next().map(SearchEntry::construct)?;

    let get = |k: &str| -> Option<String> { entry.attrs.get(k)?.first().cloned() };
    let get_all = |k: &str| -> Vec<String> { entry.attrs.get(k).cloned().unwrap_or_default() };

    let dns_domain = get("defaultNamingContext");
    let detected = dns_domain.as_deref().map(base_dn_to_domain);

    let info = DomainInfo {
        dc_hostname: get("dnsHostName"),
        dns_domain,
        detected_domain: detected.clone(),
        forest: get("rootDomainNamingContext"),
        domain_functional_level: get("domainFunctionality"),
        forest_functional_level: get("forestFunctionality"),
        dc_functional_level: get("domainControllerFunctionality"),
        schema_version: get("schemaNamingContext"),
        configuration_naming_context: get("configurationNamingContext"),
        server_name: get("serverName"),
        ldap_service_name: get("ldapServiceName"),
        sasl_mechanisms: get_all("supportedSASLMechanisms"),
        supported_capabilities: get_all("supportedCapabilities"),
    };

    if let Some(domain) = &info.detected_domain {
        out.ok(&format!("Domain detected: {}", domain));
    }
    if let Some(dn) = &info.dns_domain {
        out.finding("  Naming context:", dn);
    }
    if let Some(forest) = &info.forest {
        out.finding("  Forest root:", &base_dn_to_domain(forest));
    }
    if let Some(level) = &info.domain_functional_level {
        // Map numeric level to human-readable Windows version
        let ver = match level.as_str() {
            "7" => "2016",
            "8" => "2019",
            "9" => "2022",
            "6" => "2012 R2",
            "5" => "2012",
            "4" => "2008 R2",
            "3" => "2008",
            "2" => "2003",
            _ => level,
        };
        out.finding(
            "  Domain FL:",
            &format!("{} (Windows Server {})", level, ver),
        );
    }
    if let Some(lvl) = &info.forest_functional_level {
        out.finding("  Forest FL:", lvl);
    }
    if let Some(host) = &info.dc_hostname {
        out.finding("  DC hostname:", host);
    }
    if let Some(sn) = &info.server_name {
        out.finding("  Server name:", sn);
    }
    if !info.sasl_mechanisms.is_empty() {
        out.finding("  SASL mechs:", &info.sasl_mechanisms.join(", "));
    }

    Some(info)
}
