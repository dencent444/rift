#![allow(clippy::field_reassign_with_default, clippy::vec_init_then_push)]
use super::*;

/// Enumerate valid usernames by analyzing KDC error codes.
///
/// KRB5 error codes:
/// 6  = KDC_ERR_C_PRINCIPAL_UNKNOWN -> username does NOT exist
/// 25  = KDC_ERR_PREAUTH_REQUIRED    -> username EXISTS (password required)
/// 18  = KDC_ERR_CLIENT_REVOKED      -> account DISABLED / locked
/// 24  = KDC_ERR_PREAUTH_FAILED      -> username EXISTS (preauth wrong)
///
/// We send AS-REQ without padata. DONT_REQUIRE_PREAUTH accounts respond with AS-REP
/// (we detect those too). All others get PREAUTH_REQUIRED (exists) or C_PRINCIPAL_UNKNOWN.
#[derive(Debug, Clone)]
pub struct UserEnumResult {
    pub username: String,
    pub exists: bool,
    pub note: &'static str,
}

pub async fn enumerate_users(
    dc: &str,
    port: u16,
    domain: &str,
    usernames: &[&str],
) -> Vec<UserEnumResult> {
    // Process in chunks of 10 - each chunk runs sequentially but fast enough for typical wordlists.
    // Full parallelism would require futures::future::join_all which needs `futures` crate.
    // The 5s per-probe timeout means 10 sequential probes = 50s worst case per chunk,
    // but in practice KDC responds in <100ms so 1000 users takes ~10s.
    const CHUNK: usize = 10;
    let mut results = Vec::with_capacity(usernames.len());
    for chunk in usernames.chunks(CHUNK) {
        for u in chunk {
            results.push(probe_username(dc, port, domain, u).await);
        }
    }
    results
}

async fn probe_username(dc: &str, port: u16, domain: &str, username: &str) -> UserEnumResult {
    let realm = domain.to_uppercase();
    let mut rng = rand::thread_rng();
    let nonce: u32 = rng.gen();

    let mut req_body = KdcReqBody::default();
    req_body.realm = Realm::from(realm.as_str());
    req_body.nonce = nonce;
    req_body.cname = Some(PrincipalName {
        name_type: NT_PRINCIPAL,
        name_string: vec![KerberosString::from(username.to_string())],
    });
    req_body.sname = Some(PrincipalName {
        name_type: NT_SRV_INST,
        name_string: vec![
            KerberosString::from("krbtgt".to_string()),
            KerberosString::from(realm.clone()),
        ],
    });
    req_body.till = KerberosTime::from(chrono::Utc::now() + chrono::Duration::days(1));
    // Offer AES as well as RC4 so an RC4-disabled KDC still evaluates the
    // principal (and returns PRINCIPAL_UNKNOWN / PREAUTH_REQUIRED) instead of
    // rejecting on etype and causing a misclassification.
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
    let req_bytes = AsReq::build(&as_req);

    let raw = match send_kerberos_tcp(dc, port, &req_bytes).await {
        Ok(r) => r,
        Err(_) => {
            return UserEnumResult {
                username: username.to_string(),
                exists: false,
                note: "network error",
            }
        }
    };

    // Check if we got an AS-REP (the account has DONT_REQUIRE_PREAUTH)
    if <AsRep as Asn1Object>::parse(&raw).is_ok() {
        return UserEnumResult {
            username: username.to_string(),
            exists: true,
            note: "DONT_REQUIRE_PREAUTH",
        };
    }

    // Parse KRB-ERROR - the first 2 tag bytes and then the error code
    // RFC 4120 sec 5.9.1: KRB-ERROR ::= [APPLICATION 30] SEQUENCE { error-code [6] Int32, ... }
    // We scan for the error code value bytes at a known position in the raw ASN.1.
    // A proper parser is expensive; instead extract the error-code field by looking for the
    // context tag [6] (0xa6) which immediately precedes the INTEGER containing the error code.
    let err_code = extract_krb_error_code(&raw);

    match err_code {
        Some(6) => UserEnumResult {
            username: username.to_string(),
            exists: false,
            note: "not found",
        },
        Some(25) => UserEnumResult {
            username: username.to_string(),
            exists: true,
            note: "preauth required",
        },
        Some(18) => UserEnumResult {
            username: username.to_string(),
            exists: true,
            note: "account disabled/locked",
        },
        Some(24) => UserEnumResult {
            username: username.to_string(),
            exists: true,
            note: "preauth failed",
        },
        Some(23) => UserEnumResult {
            username: username.to_string(),
            exists: true,
            note: "password expired",
        },
        _ => UserEnumResult {
            username: username.to_string(),
            exists: false,
            note: "unknown error",
        },
    }
}
