//! SYSVOL access for checks that need Group Policy files.
//! The recon layer depends on `SysvolSource`, so the command-line backend can
//! be replaced with a native SMB reader without changing detection logic.
#![allow(async_fn_in_trait)]

use crate::creds::Credential;
use anyhow::{anyhow, bail, Result};
use base64::Engine as _;

const GPP_XML_NAMES: &[&str] = &[
    "Groups.xml",
    "Printers.xml",
    "Drives.xml",
    "Services.xml",
    "ScheduledTasks.xml",
    "DataSources.xml",
];

/// Maximum XML file size to read (prevent reading huge files from SYSVOL)
const MAX_XML_BYTES: usize = 512 * 1024; // 512 KiB

/// Result of a GPP cpassword check - honest about what was actually verified.
#[derive(Debug)]
pub struct GppCheckResult {
    /// Files found in SYSVOL that match GPP XML names
    pub candidates: Vec<String>,
    /// Files that were read and contained a cpassword attribute
    pub cpassword_hits: Vec<GppCpasswordHit>,
    /// Files that could not be read (access denied, timeout, etc.)
    pub read_errors: Vec<String>,
    /// Whether any file was actually read (vs only listing)
    pub content_checked: bool,
}

#[derive(Debug, Clone)]
pub struct GppCpasswordHit {
    pub filename: String,
    pub username: Option<String>,
    /// The raw cpassword value (encrypted) - use decrypt_cpassword() to get plaintext
    pub cpassword: String,
    pub plaintext_password: Option<String>,
}

/// Decrypt a GPP cpassword value using the known AES-256-CBC key.
///
/// Microsoft published the AES key used by Group Policy Preferences in MS-GPPREF
/// appendix A. The key and IV are fixed constants, making all cpassword values
/// trivially reversible. (MS14-025 - CVE-2014-1812)
///
/// The plaintext is encoded as null-terminated UTF-16-LE (no PKCS7 padding).
/// Reference: https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/2c15cbf0-f086-4c74-8b70-1f2fa45dd4be
pub fn decrypt_cpassword(cpassword: &str) -> Result<String> {
    use aes::Aes256Dec;
    use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};

    // AES-256 key published by Microsoft (MS-GPPREF Appendix A)
    const GPP_AES_KEY: &[u8] = &[
        0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe,
        0xe8, 0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6,
        0x6c, 0x1b,
    ];
    // IV is all zeros
    const GPP_IV: &[u8] = &[0u8; 16];

    // GPP base64 may omit trailing = padding - restore it
    let padded = match cpassword.len() % 4 {
        2 => format!("{}==", cpassword),
        3 => format!("{}=", cpassword),
        _ => cpassword.to_string(),
    };

    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(&padded)
        .map_err(|e| anyhow::anyhow!("GPP base64 decode failed: {}", e))?;

    if ciphertext.len() % 16 != 0 || ciphertext.is_empty() {
        anyhow::bail!(
            "GPP ciphertext length {} is not a multiple of 16",
            ciphertext.len()
        );
    }

    type Aes256CbcDec = cbc::Decryptor<Aes256Dec>;
    let mut buf = ciphertext.clone();
    Aes256CbcDec::new(GPP_AES_KEY.into(), GPP_IV.into())
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| anyhow::anyhow!("GPP AES-256-CBC decrypt failed"))?;

    // Plaintext is null-terminated UTF-16-LE
    let utf16: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&c| c != 0)
        .collect();

    String::from_utf16(&utf16)
        .map_err(|e| anyhow::anyhow!("GPP decrypt: plaintext is not valid UTF-16-LE: {}", e))
}

pub trait SysvolSource {
    async fn list_policy_xml(
        &self,
        dc: &str,
        domain: &str,
        cred: &Credential,
    ) -> Result<Vec<String>>;
    /// Read a file from SYSVOL by its full UNC path relative to the SYSVOL root.
    /// Returns raw bytes up to MAX_XML_BYTES.
    async fn read_file(
        &self,
        dc: &str,
        domain: &str,
        cred: &Credential,
        path: &str,
    ) -> Result<Vec<u8>>;
}

pub struct SmbclientSource;

struct TemporaryDirectory(std::path::PathBuf);

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl SysvolSource for SmbclientSource {
    async fn list_policy_xml(
        &self,
        dc: &str,
        domain: &str,
        cred: &Credential,
    ) -> Result<Vec<String>> {
        use tokio::io::AsyncReadExt;
        // Bound the listing we read into memory: a recursive SYSVOL listing is
        // normally tiny, but a hostile or broken share could stream unboundedly.
        // Read at most MAX_LISTING_BYTES, then mark the result truncated.
        const MAX_LISTING_BYTES: usize = 8 * 1024 * 1024;

        let mut child = tokio::process::Command::new("smbclient")
            .arg(format!("//{dc}/SYSVOL"))
            .arg("-D")
            .arg(format!("{domain}/Policies"))
            .arg("-U")
            .arg(format!("{}%{}", cred.username, cred.password))
            .args(["--no-pass", "-c", "recurse; ls *.xml"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| anyhow!("spawn smbclient: {}", e))?;

        let mut buf = Vec::new();
        let truncated = {
            let mut stdout = child.stdout.take().expect("piped stdout");
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                (&mut stdout)
                    .take(MAX_LISTING_BYTES as u64 + 1)
                    .read_to_end(&mut buf),
            )
            .await
            .map_err(|_| anyhow!("smbclient SYSVOL listing timed out"))?
            .map_err(|e| anyhow!("read smbclient stdout: {}", e))?;
            buf.len() > MAX_LISTING_BYTES
            // stdout handle dropped here -> closing the pipe lets a truncated child exit
        };
        if truncated {
            buf.truncate(MAX_LISTING_BYTES);
        }
        let status = child
            .wait()
            .await
            .map_err(|e| anyhow!("wait smbclient: {}", e))?;
        // Only enforce the exit status when we read the whole listing; a truncated
        // read closes the pipe and the child dies with a non-zero status by design.
        if !truncated && !status.success() {
            bail!("smbclient could not list SYSVOL (exit status: {})", status);
        }

        Ok(parse_xml_listing(&String::from_utf8_lossy(&buf), domain))
    }

    async fn read_file(
        &self,
        dc: &str,
        domain: &str,
        cred: &Credential,
        path: &str,
    ) -> Result<Vec<u8>> {
        if path.is_empty()
            || path
                .chars()
                .any(|c| matches!(c, '"' | ';' | '\r' | '\n' | '\0'))
            || path.split(['/', '\\']).any(|part| part == "..")
        {
            bail!("invalid SYSVOL path");
        }
        // The local path is unique to this read; a failed get cannot reuse a stale XML.
        let dir = crate::exec::create_private_work_dir("gpp")?;
        let _cleanup = TemporaryDirectory(dir.clone());
        let tmp = dir.join("policy.xml");
        let get_cmd = format!("get \"{}\" \"{}\"", path, tmp.to_string_lossy());
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::process::Command::new("smbclient")
                .arg(format!("//{dc}/SYSVOL"))
                .arg("-U")
                .arg(format!("{}%{}", cred.username, cred.password))
                .args(["--no-pass", "-c", &get_cmd])
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        if !output.status.success() {
            bail!(
                "smbclient get '{}' failed: {}",
                path,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        if std::fs::metadata(&tmp)?.len() > MAX_XML_BYTES as u64 {
            bail!("GPP XML exceeds {} bytes", MAX_XML_BYTES);
        }
        let bytes = std::fs::read(&tmp)?;
        let _ = domain; // silence unused variable warning
        Ok(bytes)
    }
}

fn parse_xml_listing(listing: &str, domain: &str) -> Vec<String> {
    let mut directory = format!("{domain}/Policies");
    let mut files = Vec::new();
    for line in listing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('\\') && !trimmed.contains(' ') {
            let path = trimmed.trim_start_matches('\\').replace('\\', "/");
            directory = if path.starts_with(domain) {
                path
            } else {
                format!("{domain}/{path}")
            };
        } else if let Some(name) = trimmed.split_whitespace().next() {
            if name.to_ascii_lowercase().ends_with(".xml") {
                files.push(format!("{directory}/{name}"));
            }
        }
    }
    files
}

/// Search XML content for `cpassword` attribute values.
/// Returns list of (username, cpassword) pairs found.
/// GPP XML format example:
/// <User clsid="{...}" name="admin" image="2" changed="..." uid="{...}">
/// <Properties action="U" newName="" fullName="" description="" cpassword="AAAA..." />
pub fn extract_cpasswords(xml: &str) -> Vec<(Option<String>, String)> {
    let mut results = Vec::new();
    // Simple substring search - avoids pulling in an XML parser dependency.
    // Look for cpassword="<value>" patterns.
    let mut remaining = xml;
    while let Some(pos) = remaining.find("cpassword=\"") {
        remaining = &remaining[pos + 11..]; // skip past 'cpassword="'
        if let Some(end) = remaining.find('"') {
            let cpassword = remaining[..end].to_string();
            if !cpassword.is_empty() {
                // Try to find a name/username in the same element
                // Look backwards in a window for name="..." or userName="..."
                let offset = remaining.as_ptr() as usize - xml.as_ptr() as usize;
                let before = &xml[..offset];
                let context = &before[before.rfind('<').unwrap_or(0)..];
                let username = extract_attr(context, "userName")
                    .or_else(|| extract_attr(context, "name"))
                    .or_else(|| extract_attr(context, "runAs"));
                results.push((username, cpassword));
            }
            remaining = &remaining[end + 1..];
        } else {
            break;
        }
    }
    results
}

fn extract_attr(xml: &str, attr: &str) -> Option<String> {
    let needle = format!("{}=\"", attr);
    let pos = xml.rfind(&needle)?;
    let after = &xml[pos + needle.len()..];
    let end = after.find('"')?;
    let val = &after[..end];
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Full GPP check: list XML files AND read content to find cpassword attributes.
pub async fn check_gpp_cpasswords<S: SysvolSource>(
    source: &S,
    dc: &str,
    domain: &str,
    cred: &Credential,
) -> GppCheckResult {
    let candidates = match source.list_policy_xml(dc, domain, cred).await {
        Ok(files) => files
            .into_iter()
            .filter(|file| {
                file.rsplit('/').next().is_some_and(|name| {
                    GPP_XML_NAMES
                        .iter()
                        .any(|known| name.eq_ignore_ascii_case(known))
                })
            })
            .collect::<Vec<_>>(),
        Err(_) => {
            return GppCheckResult {
                candidates: Vec::new(),
                cpassword_hits: Vec::new(),
                read_errors: vec!["SYSVOL listing failed".into()],
                content_checked: false,
            }
        }
    };

    let mut hits = Vec::new();
    let mut errors = Vec::new();

    // For each candidate, attempt to read its content
    for name in &candidates {
        match source.read_file(dc, domain, cred, name).await {
            Ok(bytes) => {
                if let Ok(xml) = std::str::from_utf8(&bytes) {
                    for (username, cpassword) in extract_cpasswords(xml) {
                        let plaintext = decrypt_cpassword(&cpassword).ok();
                        hits.push(GppCpasswordHit {
                            filename: name.clone(),
                            username,
                            cpassword,
                            plaintext_password: plaintext,
                        });
                    }
                } else {
                    errors.push(format!("{}: invalid UTF-8 XML", name));
                }
            }
            Err(e) => errors.push(format!("{}: {}", name, e)),
        }
    }

    let content_checked = errors.is_empty();
    GppCheckResult {
        candidates,
        cpassword_hits: hits,
        read_errors: errors,
        content_checked,
    }
}

pub async fn gpp_xml_candidates<S: SysvolSource>(
    source: &S,
    dc: &str,
    domain: &str,
    cred: &Credential,
) -> Result<Vec<&'static str>> {
    let files = source.list_policy_xml(dc, domain, cred).await?;
    Ok(GPP_XML_NAMES
        .iter()
        .copied()
        .filter(|known| {
            files.iter().any(|file| {
                file.rsplit('/')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case(known))
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::{extract_cpasswords, parse_xml_listing};

    #[test]
    fn parses_smbclient_xml_listing() {
        let listing =
            "  Groups.xml                         A       123  Mon Jan  1 00:00:00 2024\n\
                       \\Policies\\{GUID}\\Machine\\Preferences\\Groups\n\
                       Printers.XML                       A       456  Mon Jan  1 00:00:00 2024\n";
        assert_eq!(
            parse_xml_listing(listing, "corp.local"),
            [
                "corp.local/Policies/Groups.xml",
                "corp.local/Policies/{GUID}/Machine/Preferences/Groups/Printers.XML",
            ]
        );
    }

    struct UnreadableSource;
    impl super::SysvolSource for UnreadableSource {
        async fn list_policy_xml(
            &self,
            _: &str,
            _: &str,
            _: &crate::creds::Credential,
        ) -> anyhow::Result<Vec<String>> {
            Ok(vec![
                "corp.local/Policies/{GUID}/Machine/Preferences/Groups/Groups.xml".into(),
            ])
        }
        async fn read_file(
            &self,
            _: &str,
            _: &str,
            _: &crate::creds::Credential,
            path: &str,
        ) -> anyhow::Result<Vec<u8>> {
            assert_eq!(
                path,
                "corp.local/Policies/{GUID}/Machine/Preferences/Groups/Groups.xml"
            );
            anyhow::bail!("access denied")
        }
    }

    #[tokio::test]
    async fn unreadable_gpp_candidate_is_incomplete() {
        let cred = crate::creds::Credential::new("alice", "password");
        let result =
            super::check_gpp_cpasswords(&UnreadableSource, "dc", "corp.local", &cred).await;
        assert_eq!(result.candidates.len(), 1);
        assert!(!result.content_checked);
        assert_eq!(result.read_errors.len(), 1);
    }

    #[test]
    fn extracts_cpassword_from_groups_xml() {
        // Realistic Groups.xml snippet with cpassword attribute
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator" image="2" changed="2024-01-15 10:00:00" uid="{ABC}">
    <Properties action="U" newName="" fullName="Administrator" description=""
                cpassword="AzVJmXh4N+V7M9h8TqnGHe0eVGCFVNlf+Z3T9T1jnRk="
                changeLogon="0" noChange="0" neverExpires="1" acctDisabled="0" userName="admin"/>
  </User>
</Groups>"#;
        let hits = extract_cpasswords(xml);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, "AzVJmXh4N+V7M9h8TqnGHe0eVGCFVNlf+Z3T9T1jnRk=");
    }

    #[test]
    fn no_cpassword_returns_empty() {
        let xml = r#"<?xml version="1.0"?><Groups><User><Properties action="U" newName="" /></User></Groups>"#;
        assert!(extract_cpasswords(xml).is_empty());
    }

    #[test]
    fn empty_cpassword_ignored() {
        let xml = r#"<Properties cpassword="" userName="admin" />"#;
        assert!(extract_cpasswords(xml).is_empty());
    }

    #[test]
    fn gpp_decrypt_known_vector() {
        // Test vector generated with MS-GPPREF Appendix A key, IV=0, UTF-16-LE null-padded.
        // "Password1".encode('utf-16-le') padded to 32 bytes, AES-256-CBC encrypted.
        // Verified with the cryptography Python library.
        let cpassword = "VPe/o9YRyz2cksnYRbNeQlXPm1mAZWWDjcs8/GKk5xk=";
        let result = super::decrypt_cpassword(cpassword).unwrap();
        assert_eq!(result, "Password1");
    }

    #[test]
    fn gpp_decrypt_invalid_base64_returns_err() {
        // Invalid base64 must return Err, never panic
        let result = super::decrypt_cpassword("!!!notbase64!!!");
        assert!(result.is_err(), "invalid base64 must return Err");
    }

    #[test]
    fn gpp_decrypt_nonstandard_padding() {
        // cpassword values without trailing = must be accepted (or return Err, not panic)
        let cpassword_no_eq = "edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdUtQPgqwgr/nSbnxswFaiMfyDWX67Lnx3doVl64VS98itp45kOW07nn7EptHvUXwVRr2dnKyfemoQe3IT9f5h7NQ";
        let _ = super::decrypt_cpassword(cpassword_no_eq);
    }
}
