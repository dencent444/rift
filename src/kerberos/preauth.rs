#![allow(clippy::field_reassign_with_default, clippy::vec_init_then_push)]
use super::*;
use kerberos_asn1::{EtypeInfo2, KrbError};

/// PA-ETYPE-INFO2 preauth-data type.
const PA_ETYPE_INFO2: i32 = 19;
/// KDC error: additional pre-authentication required.
const KDC_ERR_PREAUTH_REQUIRED: i32 = 25;
/// KDC error: client principal unknown.
const KDC_ERR_C_PRINCIPAL_UNKNOWN: i32 = 6;

/// Compute NT hash (MD4 of UTF-16LE password) using the kerberos_crypto cipher.
/// This is the same RC4 key used in Kerberos RC4-HMAC.
pub(crate) fn rc4_md4_hash(password_utf8: &[u8]) -> Vec<u8> {
    // kerberos_crypto generates the key from a UTF-8 string via MD4(UTF-16LE)
    if let Ok(cipher) = new_kerberos_cipher(RC4_HMAC) {
        cipher.generate_key_from_string(&String::from_utf8_lossy(password_utf8), &[])
    } else {
        vec![]
    }
}

/// A negotiated AS pre-auth key: the encryption type the KDC supports for this
/// account, and the derived long-term key.
pub(super) struct AsKey {
    pub etype: i32,
    pub key: Vec<u8>,
}

/// Outcome of a no-preauth AS-REQ probe.
pub(super) enum Probe {
    /// KDC requires pre-auth and advertised these etype/salt pairs.
    PreauthRequired(EtypeInfo2),
    /// Account has DONT_REQUIRE_PREAUTH - an AS-REP came back directly.
    AsRepReturned,
    /// Client principal unknown.
    NotFound,
    /// Any other KRB-ERROR code.
    OtherError(i32),
    /// Transport failure.
    Network,
}

/// Send an AS-REQ with no pre-auth, offering AES256/AES128/RC4, and classify the
/// reply. Used to learn which etype + salt the KDC wants before encrypting the
/// pre-auth timestamp, so the flow works on an AES-only (RC4-disabled) KDC.
pub(super) async fn probe_etype_info(
    dc: &str,
    port: u16,
    realm: &str,
    username: &str,
) -> Probe {
    let mut rng = rand::thread_rng();
    let nonce: u32 = rng.gen();
    let mut req_body = KdcReqBody::default();
    req_body.realm = Realm::from(realm);
    req_body.nonce = nonce;
    req_body.cname = Some(PrincipalName {
        name_type: NT_PRINCIPAL,
        name_string: vec![KerberosString::from(username.to_string())],
    });
    req_body.sname = Some(PrincipalName {
        name_type: NT_SRV_INST,
        name_string: vec![
            KerberosString::from("krbtgt".to_string()),
            KerberosString::from(realm.to_string()),
        ],
    });
    req_body.till = KerberosTime::from(chrono::Utc::now() + chrono::Duration::days(1));
    let mut etypes: SequenceOf<i32> = SequenceOf::default();
    etypes.push(AES256_CTS_HMAC_SHA1_96);
    etypes.push(AES128_CTS_HMAC_SHA1_96);
    etypes.push(RC4_HMAC);
    req_body.etypes = etypes;

    let as_req = AsReq {
        pvno: 5,
        msg_type: 10,
        padata: None,
        req_body,
    };
    let raw = match send_kerberos_tcp(dc, port, &AsReq::build(&as_req)).await {
        Ok(r) => r,
        Err(_) => return Probe::Network,
    };

    if <AsRep as Asn1Object>::parse(&raw).is_ok() {
        return Probe::AsRepReturned;
    }
    let krb = match <KrbError as Asn1Object>::parse(&raw) {
        Ok((_, e)) => e,
        Err(_) => return Probe::OtherError(-1),
    };
    match krb.error_code {
        KDC_ERR_C_PRINCIPAL_UNKNOWN => Probe::NotFound,
        KDC_ERR_PREAUTH_REQUIRED => match parse_etype_info2(krb.e_data.as_deref()) {
            Some(info) if !info.is_empty() => Probe::PreauthRequired(info),
            // No ETYPE-INFO2 - fall back to an RC4-only assumption.
            _ => {
                let mut entry = kerberos_asn1::EtypeInfo2Entry::default();
                entry.etype = RC4_HMAC;
                Probe::PreauthRequired(vec![entry])
            }
        },
        other => Probe::OtherError(other),
    }
}

/// Extract the PA-ETYPE-INFO2 entries from a KRB-ERROR e-data blob.
fn parse_etype_info2(e_data: Option<&[u8]>) -> Option<EtypeInfo2> {
    let data = e_data?;
    let (_, padata) = <SequenceOf<PaData> as Asn1Object>::parse(data).ok()?;
    for pa in &padata {
        if pa.padata_type == PA_ETYPE_INFO2 {
            if let Ok((_, info)) = <EtypeInfo2 as Asn1Object>::parse(&pa.padata_value) {
                return Some(info);
            }
        }
    }
    None
}

/// Choose the strongest etype the KDC offered and derive the long-term key for
/// it. Prefers AES256 > AES128 > RC4. With an NT hash (PTH) only RC4 is possible,
/// so an AES-only KDC yields an explicit error instead of a silent failure.
pub(super) fn select_key(
    entries: &EtypeInfo2,
    password: &str,
    nt_hash: Option<&str>,
    realm: &str,
    username: &str,
) -> Result<AsKey> {
    let offered: Vec<i32> = entries.iter().map(|e| e.etype).collect();
    let salt_for = |etype: i32| -> Option<String> {
        entries
            .iter()
            .find(|e| e.etype == etype)
            .and_then(|e| e.salt.as_ref().map(|s| s.to_string()))
    };

    if let Some(hash) = nt_hash {
        // PTH: the NT hash is only the RC4 key; AES keys cannot be derived from it.
        if offered.contains(&RC4_HMAC) {
            let key = hex::decode(hash).map_err(|e| anyhow!("Invalid NT hash: {}", e))?;
            return Ok(AsKey {
                etype: RC4_HMAC,
                key,
            });
        }
        return Err(anyhow!(
            "KDC does not offer RC4 (AES-only); --hash / pass-the-hash is not supported for Kerberos here - use -p with a password"
        ));
    }

    for &etype in &[AES256_CTS_HMAC_SHA1_96, AES128_CTS_HMAC_SHA1_96, RC4_HMAC] {
        if !offered.contains(&etype) {
            continue;
        }
        let cipher = new_kerberos_cipher(etype)?;
        let key = if etype == RC4_HMAC {
            cipher.generate_key_from_string(password, &[])
        } else {
            // AES: use the KDC-advertised salt, else the AD default (REALM + username).
            let salt = salt_for(etype).unwrap_or_else(|| format!("{}{}", realm, username));
            cipher.generate_key_from_string(password, salt.as_bytes())
        };
        return Ok(AsKey { etype, key });
    }
    Err(anyhow!(
        "KDC offered no supported encryption type (have AES256/AES128/RC4)"
    ))
}

/// Build a PA-ENC-TIMESTAMP SequenceOf using the negotiated etype + key.
pub(super) fn build_preauth_padata_etype(askey: &AsKey) -> Result<SequenceOf<PaData>> {
    let cipher = new_kerberos_cipher(askey.etype)?;
    let now = chrono::Utc::now();
    let ts_enc = kerberos_asn1::PaEncTsEnc::from(now);
    let ts_bytes = kerberos_asn1::PaEncTsEnc::build(&ts_enc);
    let enc_ts = cipher.encrypt(&askey.key, 1, &ts_bytes); // KEY_USAGE_AS_REQ_TIMESTAMP = 1
    let pa_enc = EncryptedData {
        etype: askey.etype,
        kvno: None,
        cipher: enc_ts,
    };
    let pa_bytes = EncryptedData::build(&pa_enc);
    let mut seq: SequenceOf<PaData> = SequenceOf::default();
    seq.push(PaData::new(2, pa_bytes)); // PA_ENC_TIMESTAMP = 2
    Ok(seq)
}
