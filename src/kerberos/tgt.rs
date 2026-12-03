#![allow(clippy::field_reassign_with_default, clippy::vec_init_then_push)]
use super::*;

/// Acquire a TGT using AS-REQ with PA-ENC-TIMESTAMP (pre-auth with password or NT hash).
/// Returns (TGT Ticket bytes, session_key bytes).
/// NT hash mode (PTH): uses the hash directly as the RC4 key (NT hash == RC4 Kerberos key).
pub(super) async fn get_tgt(
    dc: &str,
    port: u16,
    domain: &str,
    username: &str,
    password: &str,
) -> Result<(kerberos_asn1::Ticket, Vec<u8>, i32)> {
    get_tgt_with_hash(dc, port, domain, username, password, None).await
}

/// PTH variant: accepts pre-computed NT hash (hex string) instead of password.
pub async fn get_tgt_pth(
    dc: &str,
    port: u16,
    domain: &str,
    username: &str,
    nt_hash: &str,
) -> Result<(kerberos_asn1::Ticket, Vec<u8>, i32)> {
    get_tgt_with_hash(dc, port, domain, username, "", Some(nt_hash)).await
}

pub(super) async fn get_tgt_with_hash(
    dc: &str,
    port: u16,
    domain: &str,
    username: &str,
    password: &str,
    nt_hash: Option<&str>,
) -> Result<(kerberos_asn1::Ticket, Vec<u8>, i32)> {
    let realm = domain.to_uppercase();
    let mut rng = rand::thread_rng();
    let nonce: u32 = rng.gen();

    // Negotiate the encryption type with the KDC so this works on an AES-only
    // (RC4-disabled) domain, not just RC4. If the probe is inconclusive, fall back
    // to the legacy RC4-direct behaviour so we never regress.
    let askey: AsKey = match probe_etype_info(dc, port, &realm, username).await {
        Probe::PreauthRequired(entries) => {
            select_key(&entries, password, nt_hash, &realm, username)?
        }
        _ => {
            let cipher = new_kerberos_cipher(RC4_HMAC)?;
            let key = match nt_hash {
                Some(hash) => hex::decode(hash).map_err(|e| anyhow!("Invalid NT hash: {}", e))?,
                None => cipher.generate_key_from_string(password, &[]),
            };
            AsKey {
                etype: RC4_HMAC,
                key,
            }
        }
    };

    let now = chrono::Utc::now();
    let padata = build_preauth_padata_etype(&askey)?;

    let mut req_body = KdcReqBody::default();
    req_body.realm = Realm::from(realm.as_str());
    req_body.nonce = nonce;
    req_body.cname = Some(PrincipalName {
        name_type: NT_PRINCIPAL,
        name_string: vec![KerberosString::from(username)],
    });
    req_body.sname = Some(PrincipalName {
        name_type: NT_SRV_INST,
        name_string: vec![
            KerberosString::from("krbtgt"),
            KerberosString::from(realm.as_str()),
        ],
    });
    req_body.till = KerberosTime::from(now + chrono::Duration::days(10));
    req_body.kdc_options = kerberos_asn1::KdcOptions::from(
        kerberos_constants::kdc_options::FORWARDABLE
            | kerberos_constants::kdc_options::RENEWABLE
            | kerberos_constants::kdc_options::CANONICALIZE,
    );
    // Request only the negotiated etype so the AS-REP enc-part comes back encrypted
    // with the key we hold.
    let mut etypes: SequenceOf<i32> = SequenceOf::default();
    etypes.push(askey.etype);
    req_body.etypes = etypes;

    let as_req = AsReq {
        pvno: 5,
        msg_type: 10,
        padata: Some(padata),
        req_body,
    };

    let req_bytes = AsReq::build(&as_req);
    let raw = send_kerberos_tcp(dc, port, &req_bytes).await?;

    let (_, as_rep) = <AsRep as Asn1Object>::parse(&raw)
        .map_err(|e| anyhow!("AS-REP parse failed (bad creds?): {:?}", e))?;

    // Decrypt AS-REP enc_part to get session key, using the negotiated cipher.
    let cipher = new_kerberos_cipher(askey.etype)?;
    let dec_bytes = cipher
        .decrypt(
            &askey.key,
            KEY_USAGE_AS_REP_ENC_PART,
            &as_rep.enc_part.cipher,
        )
        .map_err(|e| anyhow!("AS-REP decryption failed: {}", e))?;

    let (_, enc_rep_part) = <EncAsRepPart as Asn1Object>::parse(&dec_bytes)
        .map_err(|e| anyhow!("EncAsRepPart parse failed: {:?}", e))?;

    let session_key = enc_rep_part.key.keyvalue.clone();
    // The TGS-REQ authenticator must be encrypted with the SAME etype as the TGT
    // session key - which is whatever the KDC negotiated (AES or RC4), not always
    // RC4. Return it so request_tgs uses the right cipher.
    let session_etype = enc_rep_part.key.keytype;
    // Zeroize the derived/provided key bytes now that we have the session key
    let mut key_to_zero = askey.key;
    key_to_zero.zeroize();
    Ok((as_rep.ticket, session_key, session_etype))
}
