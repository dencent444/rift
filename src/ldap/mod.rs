#![allow(dead_code)]

use crate::creds::{Credential, CredentialSecret};
use anyhow::{anyhow, Result};
use ldap3::adapters::PagedResults as LdapPagedResults;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use std::time::Duration;

const CONN_TIMEOUT_SECS: u64 = 5;
const OP_TIMEOUT_SECS: u64 = 30;
const LARGE_OP_TIMEOUT: u64 = 300;
/// Default page size for paged LDAP searches (1000 is the AD default max per page)
pub const LDAP_PAGE_SIZE: i32 = 1000;
/// Stealth page size - smaller pages avoid triggering MDI "LDAP recon" heuristics
pub const LDAP_PAGE_SIZE_STEALTH: i32 = 100;

pub struct LdapClient {
    pub ldap: Ldap,
    pub base_dn: String,
    /// Fixed delay in ms between queries (rate limiting). 0 = none.
    pub rate_limit_ms: u64,
    /// If true: add random 100-500ms jitter on top of rate_limit_ms, use stealth page size.
    pub stealth: bool,
    /// LDAP page size override (from timing profile). 0 = use built-in defaults.
    pub page_size_override: i32,
    /// Query failures retained even if a caller substitutes an empty result.
    pub query_errors: Vec<String>,
}

impl LdapClient {
    /// Bind to LDAP (plaintext) or LDAPS (TLS) depending on `use_ldaps`.
    // plain LDAP on port 389 sends credentials in cleartext.
    // Use --use-ldaps when possible (port 636). The ldap3 crate accepts
    // ldaps:// URLs and validates the server certificate by default.
    pub async fn connect(dc: &str, port: u16, cred: &Credential, domain: &str) -> Result<Self> {
        Self::connect_opts(dc, port, cred, domain, false).await
    }

    pub async fn connect_ldaps(
        dc: &str,
        port: u16,
        cred: &Credential,
        domain: &str,
    ) -> Result<Self> {
        Self::connect_opts_full(dc, port, cred, domain, true, false).await
    }

    pub async fn connect_ldaps_insecure(
        dc: &str,
        port: u16,
        cred: &Credential,
        domain: &str,
    ) -> Result<Self> {
        Self::connect_opts_full(dc, port, cred, domain, true, true).await
    }

    /// Anonymous bind - no credentials. Used for rootDSE queries and connectivity checks.
    pub async fn connect_anonymous(dc: &str, port: u16) -> Result<Self> {
        let url = format!("ldap://{}:{}", dc, port);
        let settings =
            LdapConnSettings::new().set_conn_timeout(Duration::from_secs(CONN_TIMEOUT_SECS));
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|e| anyhow!("LDAP connect to {} failed: {}", url, e))?;
        ldap3::drive!(conn);
        // Anonymous simple bind (empty DN + empty password).
        // Bind the operation to a timeout: a TCP-accepting server that never sends
        // a bind response would otherwise hang the scan forever.
        tokio::time::timeout(
            Duration::from_secs(OP_TIMEOUT_SECS),
            ldap.simple_bind("", ""),
        )
        .await
        .map_err(|_| anyhow!("LDAP anonymous bind timed out after {}s", OP_TIMEOUT_SECS))?
        .map_err(|e| anyhow!("LDAP anonymous bind failed: {}", e))?
        .success()
        .map_err(|e| anyhow!("LDAP anonymous bind rejected: {}", e))?;
        let base_dn = String::new(); // anonymous sessions don't know the base DN
        Ok(Self {
            ldap,
            base_dn,
            rate_limit_ms: 0,
            stealth: false,
            page_size_override: 0,
            query_errors: Vec::new(),
        })
    }

    async fn connect_opts(
        dc: &str,
        port: u16,
        cred: &Credential,
        domain: &str,
        tls: bool,
    ) -> Result<Self> {
        Self::connect_opts_full(dc, port, cred, domain, tls, false).await
    }

    async fn connect_opts_full(
        dc: &str,
        port: u16,
        cred: &Credential,
        domain: &str,
        tls: bool,
        no_verify: bool,
    ) -> Result<Self> {
        let scheme = if tls { "ldaps" } else { "ldap" };
        let url = format!("{}://{}:{}", scheme, dc, port);
        let settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(CONN_TIMEOUT_SECS))
            .set_no_tls_verify(no_verify);
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
            .await
            .map_err(|e| anyhow!("LDAP connect to {} failed: {}", url, e))?;
        ldap3::drive!(conn);

        let bind_dn = cred.upn(domain);
        // LDAP simple-bind requires a plaintext password - NTLM/PTH is not supported
        // over ldap3 without an SASL NTLM module.
        // When --hash is provided without a password, return an actionable error.
        let pass = match cred.secret() {
            CredentialSecret::Password(pass) => pass,
            CredentialSecret::NtHash(_) => {
                return Err(anyhow!(
                    "LDAP auth with --hash is not supported by this simple-bind client. \
                Use -p with a password for rift LDAP checks, or use nxc/impacket \
                with -hashes :<nthash> for NTLM over LDAP"
                ))
            }
        };

        // Bind the operation to a timeout so a server that accepts the TCP
        // connection but never answers the bind cannot hang the scan.
        tokio::time::timeout(
            Duration::from_secs(OP_TIMEOUT_SECS),
            ldap.simple_bind(&bind_dn, pass),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "LDAP bind as '{}' timed out after {}s",
                bind_dn,
                OP_TIMEOUT_SECS
            )
        })?
        .map_err(|e| anyhow!("LDAP bind as '{}' failed: {}", bind_dn, e))?
        .success()
        .map_err(|e| anyhow!("LDAP bind rejected for '{}': {}", bind_dn, e))?;

        let base_dn = domain_to_base_dn(domain);
        Ok(Self {
            ldap,
            base_dn,
            rate_limit_ms: 0,
            stealth: false,
            page_size_override: 0,
            query_errors: Vec::new(),
        })
    }

    /// Apply configured rate-limit delay and optional stealth jitter before a query.
    async fn apply_rate_limit(&self) {
        if self.rate_limit_ms == 0 && !self.stealth {
            return;
        }
        let base = self.rate_limit_ms;
        let jitter = if self.stealth {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            // Simple pseudo-random jitter seeded by current time
            let mut h = DefaultHasher::new();
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
                .hash(&mut h);
            100 + (h.finish() % 400) // 100-500ms
        } else {
            0
        };
        let total = base + jitter;
        if total > 0 {
            tokio::time::sleep(Duration::from_millis(total)).await;
        }
    }

    /// Search the full subtree under base_dn. Returns up to ~10k entries efficiently.
    pub async fn search(&mut self, filter: &str, attrs: Vec<&str>) -> Result<Vec<SearchEntry>> {
        self.search_base(&self.base_dn.clone(), filter, attrs).await
    }

    /// Like search() but logs the error and returns an empty vec on failure.
    /// Use in checks where a failed search should produce a "skipped" result
    /// rather than a hard error - always call this with an `out` reference so
    /// the failure is visible to the operator.
    pub async fn search_or_warn(
        &mut self,
        filter: &str,
        attrs: Vec<&str>,
        label: &str,
        out: &crate::output::Output,
    ) -> Vec<SearchEntry> {
        match self.search(filter, attrs).await {
            Ok(entries) => entries,
            Err(e) => {
                out.warn(&format!(
                    "[{}] LDAP search failed: {} - results may be incomplete",
                    label, e
                ));
                Vec::new()
            }
        }
    }

    /// Paged search under base_dn - handles large domains (50k+ objects) via
    /// SimplePagedResults control, pulling LDAP_PAGE_SIZE entries per round-trip.
    pub async fn search_paged(
        &mut self,
        filter: &str,
        attrs: Vec<&str>,
    ) -> Result<Vec<SearchEntry>> {
        self.search_base_paged(&self.base_dn.clone(), filter, attrs)
            .await
    }

    /// Search a custom base DN (e.g. Configuration NC for AD CS enumeration).
    pub async fn search_base(
        &mut self,
        base: &str,
        filter: &str,
        attrs: Vec<&str>,
    ) -> Result<Vec<SearchEntry>> {
        let outcome: Result<Vec<SearchEntry>> = async {
            self.apply_rate_limit().await;
            let base = base.to_string();
            let filter = filter.to_string();
            let fut = self.ldap.search(&base, Scope::Subtree, &filter, attrs);
            let res = tokio::time::timeout(Duration::from_secs(OP_TIMEOUT_SECS), fut)
                .await
                .map_err(|_| {
                    anyhow!(
                        "LDAP search '{}' timed out after {}s",
                        filter,
                        OP_TIMEOUT_SECS
                    )
                })?
                .map_err(|e| anyhow!("LDAP search '{}' failed: {}", filter, e))?;

            let (entries, _res) = res
                .success()
                .map_err(|e| anyhow!("LDAP search '{}' returned error: {}", filter, e))?;

            Ok(entries.into_iter().map(SearchEntry::construct).collect())
        }
        .await;
        if let Err(ref e) = outcome {
            self.query_errors.push(e.to_string());
        }
        outcome
    }

    /// Paged search on a custom base DN using ldap3's PagedResults adapter.
    /// Handles AD's 1000-entry default limit transparently.
    pub async fn search_base_paged(
        &mut self,
        base: &str,
        filter: &str,
        attrs: Vec<&str>,
    ) -> Result<Vec<SearchEntry>> {
        let outcome: Result<Vec<SearchEntry>> =
            async {
                self.apply_rate_limit().await;
                let mut all: Vec<SearchEntry> = Vec::new();
                let page_size = if self.page_size_override > 0 {
                    self.page_size_override
                } else if self.stealth {
                    LDAP_PAGE_SIZE_STEALTH
                } else {
                    LDAP_PAGE_SIZE
                };

                // PagedResults handles pagination. EntriesOnly is not composable as a vec adapter,
                // so we filter out non-entry results (referrals) manually in the loop.
                let mut stream = self
                    .ldap
                    .streaming_search_with(
                        LdapPagedResults::new(page_size),
                        base,
                        Scope::Subtree,
                        filter,
                        attrs,
                    )
                    .await
                    .map_err(|e| anyhow!("LDAP paged search init failed: {}", e))?;

                loop {
                    let next =
                        tokio::time::timeout(Duration::from_secs(LARGE_OP_TIMEOUT), stream.next())
                            .await
                            .map_err(|_| anyhow!("LDAP paged search next() timed out"))?
                            .map_err(|e| anyhow!("LDAP paged search failed: {}", e))?;

                    match next {
                        Some(entry) => {
                            // Only process SearchResultEntry (tag ID 4) - skip referrals (tag ID 19)
                            // SearchEntry::construct panics on non-entry tags, so we must guard here.
                            if entry.0.id == 4 {
                                all.push(SearchEntry::construct(entry));
                            }
                        }
                        None => break,
                    }
                }

                // Propagate server-side errors from the final paged-results response
                stream.finish().await.success().map_err(|e| {
                    anyhow!("LDAP paged search terminated with server error: {}", e)
                })?;
                Ok(all)
            }
            .await;
        if let Err(ref e) = outcome {
            self.query_errors.push(e.to_string());
        }
        outcome
    }

    /// Search using Scope::One (one level, not subtree).
    pub async fn search_one(
        &mut self,
        base: &str,
        filter: &str,
        attrs: Vec<&str>,
    ) -> Result<Vec<SearchEntry>> {
        let outcome: Result<Vec<SearchEntry>> = async {
            self.apply_rate_limit().await;
            let fut = self.ldap.search(base, Scope::OneLevel, filter, attrs);
            let res = tokio::time::timeout(Duration::from_secs(OP_TIMEOUT_SECS), fut)
                .await
                .map_err(|_| anyhow!("LDAP one-level search timed out"))?
                .map_err(|e| anyhow!("LDAP one-level search failed: {}", e))?;

            let (entries, _) = res
                .success()
                .map_err(|e| anyhow!("LDAP one-level search error: {}", e))?;

            Ok(entries.into_iter().map(SearchEntry::construct).collect())
        }
        .await;
        if let Err(ref e) = outcome {
            self.query_errors.push(e.to_string());
        }
        outcome
    }

    /// Return the Configuration NC base DN: "CN=Configuration,DC=corp,DC=local"
    pub fn config_dn(&self) -> String {
        format!("CN=Configuration,{}", self.base_dn)
    }

    /// Return the PKI services base DN for AD CS enumeration.
    pub fn pki_dn(&self) -> String {
        format!("CN=Public Key Services,CN=Services,{}", self.config_dn())
    }

    pub async fn unbind(&mut self) {
        let _ = self.ldap.unbind().await;
    }
}

/// Connect using Args - picks LDAPS when --use-ldaps is set, applies stealth/rate-limit settings.
pub async fn connect_with_args(
    dc: &str,
    cred: &crate::creds::Credential,
    domain: &str,
    args: &crate::args::Args,
) -> Result<LdapClient> {
    let mut client = if args.use_ldaps {
        LdapClient::connect_opts_full(dc, args.ldaps_port, cred, domain, true, args.insecure)
            .await?
    } else {
        LdapClient::connect(dc, args.ldap_port, cred, domain).await?
    };
    let (ldap_delay_ms, _, page_size) = args.timing();
    client.stealth = args.stealth;
    client.rate_limit_ms = ldap_delay_ms;
    client.page_size_override = page_size as i32;
    Ok(client)
}

/// Convert "corp.local" -> "DC=corp,DC=local"
pub fn domain_to_base_dn(domain: &str) -> String {
    domain
        .split('.')
        .map(|part| format!("DC={}", part))
        .collect::<Vec<_>>()
        .join(",")
}

/// Convert "DC=corp,DC=local" -> "corp.local"
pub fn base_dn_to_domain(base_dn: &str) -> String {
    base_dn
        .split(',')
        .filter_map(|part| {
            let p = part.trim();
            p.to_uppercase().starts_with("DC=").then(|| &p[3..])
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Helper: get the first value of an attribute from a SearchEntry.
pub fn attr_first(entry: &SearchEntry, attr: &str) -> Option<String> {
    entry.attrs.get(attr)?.first().cloned()
}

/// Helper: get all values of an attribute from a SearchEntry.
pub fn attr_all(entry: &SearchEntry, attr: &str) -> Vec<String> {
    entry.attrs.get(attr).cloned().unwrap_or_default()
}

/// Extract the CN from a distinguished name: "CN=Domain Admins,CN=Users,DC=corp,DC=local" -> "Domain Admins"
pub fn cn_from_dn(dn: &str) -> String {
    dn.split(',')
        .next()
        .and_then(|part| {
            let p = part.trim();
            if p.to_uppercase().starts_with("CN=") {
                Some(&p[3..])
            } else {
                None
            }
        })
        .unwrap_or(dn)
        .to_string()
}

/// Helper: check if a UAC flag is set in userAccountControl attribute.
/// Common flags: 0x0002 = ACCOUNTDISABLE, 0x10000 = DONT_EXPIRE_PASSWORD,
/// 0x0400 = NORMAL_ACCOUNT, 0x0020 = PASSWD_NOTREQD
pub fn uac_flag(entry: &SearchEntry, flag: u32) -> bool {
    attr_first(entry, "userAccountControl")
        .and_then(|v| v.parse::<u32>().ok())
        .map(|uac| uac & flag != 0)
        .unwrap_or(false)
}
