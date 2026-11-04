use super::*;

/// Parse SPN string into PrincipalName.
/// "MSSQLSvc/host.corp.local:1433" -> NT_SRV_INST with [MSSQLSvc, host.corp.local:1433]
/// "MSSQLSvc/host.corp.local"      -> NT_SRV_INST with [MSSQLSvc, host.corp.local]
pub(super) fn parse_spn(spn: &str) -> PrincipalName {
    if let Some((svc, host)) = spn.split_once('/') {
        let mut pn = PrincipalName::new(NT_SRV_INST, KerberosString::from(svc));
        pn.push(KerberosString::from(host));
        pn
    } else {
        PrincipalName::new(NT_SRV_HST, KerberosString::from(spn))
    }
}

/// Format an RC4 service ticket for hashcat mode 13100.
pub(super) fn format_tgs_hash(
    _username: &str,
    service_account: &str,
    realm: &str,
    spn: &str,
    enc: &EncryptedData,
) -> Result<String> {
    if enc.etype != RC4_HMAC || enc.cipher.len() <= 16 {
        return Err(anyhow!("unsupported or truncated TGS encrypted part"));
    }
    let (checksum, body) = enc.cipher.split_at(16);
    let checksum = hex::encode(checksum);
    let body = hex::encode(body);
    Ok(format!(
        "$krb5tgs$23$*{service_account}${realm}${spn}*${checksum}${body}"
    ))
}

#[cfg(test)]
mod hash_format_tests {
    use super::*;

    #[test]
    fn rc4_tgs_has_separate_checksum_and_body() {
        let enc = EncryptedData {
            etype: RC4_HMAC,
            kvno: None,
            cipher: (0u8..20).collect(),
        };
        assert_eq!(
            format_tgs_hash("requester", "service", "EXAMPLE.COM", "HTTP/host", &enc).unwrap(),
            "$krb5tgs$23$*service$EXAMPLE.COM$HTTP/host*$000102030405060708090a0b0c0d0e0f$10111213"
        );
    }
}

//
// Username Enumeration (kerbrute-style)
//
