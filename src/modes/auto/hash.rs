/// Verify a candidate password against an RC4 AS-REP hash.
///
/// Hash format (hashcat -m 18200): `$krb5asrep$23$user@REALM:<checksum>$<encdata>`
/// where <checksum> is the 16-byte RC4-HMAC integrity checksum and <encdata> is
/// the encrypted part. The Kerberos RC4 cipher takes the two concatenated
/// (checksum || encdata) and verifies the checksum on decrypt, so a successful
/// decrypt with the key derived from `password` means the password is correct.
pub(super) fn verify_asrep_hash(hash: &str, password: &str) -> bool {
    // AS-REP encrypted part is sealed under the client's long-term key with this
    // key usage (same value the authenticated AS-REP path uses).
    const KEY_USAGE_AS_REP_ENC_PART: i32 = 3;

    let parts: Vec<&str> = hash.splitn(5, '$').collect();
    if parts.len() < 5 || parts[2] != "23" {
        return false;
    }
    // parts[3] = "user@REALM:<checksum>", parts[4] = "<encdata>"
    let checksum_hex = match parts[3].rsplit(':').next() {
        Some(c) if !c.is_empty() => c,
        _ => return false,
    };
    let (checksum, enc) = match (hex::decode(checksum_hex), hex::decode(parts[4])) {
        (Ok(a), Ok(b)) if a.len() == 16 && !b.is_empty() => (a, b),
        _ => return false,
    };
    let mut blob = checksum;
    blob.extend_from_slice(&enc);

    let cipher = match kerberos_crypto::new_kerberos_cipher(23) {
        Ok(c) => c,
        Err(_) => return false,
    };
    // RC4 key = NT hash = MD4(UTF-16LE(password)); derived by the crypto library.
    let key = cipher.generate_key_from_string(password, &[]);
    cipher
        .decrypt(&key, KEY_USAGE_AS_REP_ENC_PART, &blob)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::verify_asrep_hash;

    // Real RC4 AS-REP hash captured for svc_backup (password "Chelsea1") from a
    // Windows Server 2022 KDC during testing.
    const HASH: &str = "$krb5asrep$23$svc_backup@LAB.LOCAL:c0fc160b6d098840dcd73be0b131461e$d0b1b3fdb1d3cffa16a92c897bb951de2dbb2fa1641d03be3d29465d08bf0e5d8479359427fc183c6f19f24dab217a3ae34b5a7907163b20a2d49d4496f70376fbecac6aed0151db22fce47c14ded507a295178b88b531744949669536b5d690e59943f434fd55a85822a490d4a82b60587de031a5b57032feaa8a7f05ee295d4416228806546d57d1cd444fd07ef50ee08e22e4e360225d42a2506dc3596fcdce2e319b7c4f48fbb2ddfa4576e07f3ce173449d63b1b74c26f104cec33e87c7ba4cb1ff3802cc94e04e556d0195bc95c19a5d";

    #[test]
    fn correct_password_verifies() {
        assert!(verify_asrep_hash(HASH, "Chelsea1"));
    }

    #[test]
    fn wrong_password_rejected() {
        assert!(!verify_asrep_hash(HASH, "Chelsea2"));
        assert!(!verify_asrep_hash(HASH, "password"));
    }
}
