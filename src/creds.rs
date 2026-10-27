#![allow(clippy::items_after_test_module)]
use crate::args::Args;
use serde::Serialize;
use zeroize::Zeroize;

/// Whether this credential is a domain account, local account, or hash-only (PTH).
/// Affects where and how the credential is applied - LAPS passwords are local credentials
/// bound to a specific host and must not be applied domain-wide.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum CredType {
    /// Domain user account (the default)
    #[default]
    Domain,
    /// Local machine account - apply only to the specific host in host_binding
    Local,
    /// Pass-the-hash using an NT hash (no plaintext password)
    Hash,
    /// gMSA-derived NT hash - apply only to the host that holds the gMSA
    Gmsa,
}

/// Explicit protocol secret: a password can contain any prefix, including
/// strings that older code used as hash sentinels.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CredentialSecret<'a> {
    Password(&'a str),
    NtHash(&'a str),
}

// Zeroize clears the password bytes on Drop, but Clone creates copies
// that each get their own Drop. If a credential is cloned many times and
// clones linger (e.g. held in async tasks), the window where passwords sit
// in memory is longer than a single-ownership design would allow.
// For this CLI tool the risk is acceptable; revisit if the library is embedded.
#[derive(Clone, Serialize)]
pub struct Credential {
    pub username: String,
    #[serde(skip_serializing)] // never include passwords in JSON output
    pub password: String,
    /// Optional NT hash (hex string) for PTH - if set, use in Kerberos RC4 key derivation.
    /// Format: 32 hex chars (the NT/NTLM hash).
    #[serde(skip_serializing)]
    pub nt_hash: Option<String>,
    /// Credential kind - controls where this credential may be applied.
    pub cred_type: CredType,
    /// For Local/Gmsa credentials: the hostname this credential is valid for.
    /// A LAPS password for DESKTOP-01 must NOT be tried against DESKTOP-02.
    pub host_binding: Option<String>,
    /// Domain this credential belongs to. Populated from --domain on input;
    /// gMSA-derived creds carry the domain they were obtained from.
    pub domain: Option<String>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("username", &self.username)
            .field("secret", &"[redacted]")
            .field("cred_type", &self.cred_type)
            .field("host_binding", &self.host_binding)
            .field("domain", &self.domain)
            .finish()
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.password.zeroize();
        self.username.zeroize();
        if let Some(ref mut h) = self.nt_hash {
            h.zeroize();
        }
    }
}

impl Credential {
    pub fn secret(&self) -> CredentialSecret<'_> {
        match self.nt_hash.as_deref() {
            Some(hash) => CredentialSecret::NtHash(hash),
            None => CredentialSecret::Password(&self.password),
        }
    }
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            nt_hash: None,
            cred_type: CredType::Domain,
            host_binding: None,
            domain: None,
        }
    }

    pub fn with_hash(username: impl Into<String>, nt_hash: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: String::new(),
            nt_hash: Some(nt_hash.into()),
            cred_type: CredType::Hash,
            host_binding: None,
            domain: None,
        }
    }

    /// Create a local/LAPS credential bound to a specific host.
    pub fn local(
        username: impl Into<String>,
        password: impl Into<String>,
        host: impl Into<String>,
    ) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            nt_hash: None,
            cred_type: CredType::Local,
            host_binding: Some(host.into()),
            domain: None,
        }
    }

    /// Create a gMSA-derived NT hash credential bound to the gMSA's target host.
    pub fn gmsa_hash(
        username: impl Into<String>,
        nt_hash: impl Into<String>,
        domain: impl Into<String>,
    ) -> Self {
        Self {
            username: username.into(),
            password: String::new(),
            nt_hash: Some(nt_hash.into()),
            cred_type: CredType::Gmsa,
            host_binding: None,
            domain: Some(domain.into()),
        }
    }

    /// Return true if this credential may be used against the given host.
    /// Domain credentials apply everywhere; local credentials only apply to their bound host.
    pub fn applies_to(&self, host: &str) -> bool {
        match &self.host_binding {
            None => self.cred_type != CredType::Local,
            Some(bound_host) => {
                let h = host.trim_end_matches('.').to_ascii_lowercase();
                let b = bound_host.trim_end_matches('.').to_ascii_lowercase();
                if h == b {
                    return true;
                }
                if h.parse::<std::net::IpAddr>().is_ok() || b.parse::<std::net::IpAddr>().is_ok() {
                    return false;
                }
                // A short hostname can match an FQDN; two different FQDNs cannot.
                if h.contains('.') && b.contains('.') {
                    return false;
                }
                h.split('.').next() == b.split('.').next()
            }
        }
    }

    /// Return UPN-style bind string: user@domain, or pass-through if already qualified.
    pub fn upn(&self, domain: &str) -> String {
        if self.username.contains('@') || self.username.contains('\\') {
            self.username.clone()
        } else {
            format!("{}@{}", self.username, domain)
        }
    }
}

#[cfg(test)]
mod binding_tests {
    use super::Credential;

    #[test]
    fn local_credential_stays_on_its_host() {
        let cred = Credential::local("Administrator", "pass", "dc01.corp.local");
        assert!(cred.applies_to("dc01"));
        assert!(!cred.applies_to("dc01.other.local"));
        assert!(!cred.applies_to("dc02.corp.local"));
        let ip_cred = Credential::local("Administrator", "pass", "10.1.1.1");
        assert!(!ip_cred.applies_to("10.2.2.2"));
    }
}

pub fn load(args: &Args) -> anyhow::Result<Vec<Credential>> {
    let mut creds: Vec<Credential> = Vec::new();

    // Primary -u / -p or -u / --hash (PTH)
    match (&args.username, &args.password, &args.hash) {
        (Some(u), Some(p), None) => creds.push(Credential::new(u, p)),
        (Some(u), None, Some(h)) => {
            // PTH mode: validate hash format
            let clean_hash = h.trim_start_matches(':'); // accept :NTHASH or NTHASH
            if clean_hash.len() != 32 || !clean_hash.chars().all(|c| c.is_ascii_hexdigit()) {
                anyhow::bail!("--hash must be a 32-char hex NT hash (optionally prefixed with ':')")
            }
            creds.push(Credential::with_hash(u, clean_hash));
        }
        (Some(_), Some(_), Some(_)) => anyhow::bail!("-p and --hash are mutually exclusive"),
        (Some(_), None, None) | (None, Some(_), _) => {
            anyhow::bail!("-u and -p must be used together (or -u with --hash for PTH)")
        }
        (None, None, _) => {}
    }

    // --u1/--p1 .. --u5/--p5
    let pairs: [(&Option<String>, &Option<String>, usize); 5] = [
        (&args.u1, &args.p1, 1),
        (&args.u2, &args.p2, 2),
        (&args.u3, &args.p3, 3),
        (&args.u4, &args.p4, 4),
        (&args.u5, &args.p5, 5),
    ];
    for (u, p, n) in pairs {
        match (u, p) {
            (Some(u), Some(p)) => creds.push(Credential::new(u, p)),
            (Some(_), None) | (None, Some(_)) => {
                anyhow::bail!("--u{n} and --p{n} must be used together")
            }
            (None, None) => {}
        }
    }

    // --creds-file
    if let Some(path) = &args.creds_file {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Cannot read creds file '{}': {}", path, e))?;

        for (line_num, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // splitn(2, ':') preserves colons inside the password
            let mut parts = line.splitn(2, ':');
            match (parts.next(), parts.next()) {
                (Some(u), Some(p)) if !u.is_empty() => {
                    creds.push(Credential::new(u.trim(), p));
                }
                _ => {
                    eprintln!(
                        "[!] Skipping malformed line {} in creds file (expected user:pass)",
                        line_num + 1
                    );
                }
            }
        }
    }

    Ok(creds)
}
