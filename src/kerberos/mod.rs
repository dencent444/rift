// Kerberos AS-REP roasting and native Kerberoasting (TGS-REQ).
//
// AS-REP roasting: targets accounts with DONT_REQUIRE_PREAUTH (UAC 0x400000).
// No credentials required. hashcat -m 18200.
//
// TGS-REQ Kerberoasting: requires valid credentials.
// Requests a service ticket for each SPN. Extracts enc-part encrypted with
// the service account RC4/AES key. hashcat -m 13100 (RC4) / -m 19600 (AES128)
// / -m 19700 (AES256).
//
// References:
// - RFC 4120
// - https://github.com/fortra/impacket (GetNPUsers.py, GetUserSPNs.py)
// - https://github.com/zer1t0/cerbero

#![allow(dead_code)]

use anyhow::{anyhow, Result};
use kerberos_asn1::{
    ApOptions, ApReq, AsRep, AsReq, Authenticator, EncAsRepPart, EncryptedData, KdcReqBody,
    KerberosString, KerberosTime, PaData, PrincipalName, Realm, TgsRep, TgsReq,
};
use kerberos_constants::{
    etypes::{AES128_CTS_HMAC_SHA1_96, AES256_CTS_HMAC_SHA1_96, RC4_HMAC},
    key_usages::{KEY_USAGE_AS_REP_ENC_PART, KEY_USAGE_TGS_REQ_AUTHEN},
    pa_data_types::PA_TGS_REQ,
    principal_names::{NT_PRINCIPAL, NT_SRV_HST, NT_SRV_INST},
};
use kerberos_crypto::new_kerberos_cipher;
use rand::Rng;
use red_asn1::{Asn1Object, SequenceOf};
use std::time::Duration;
use zeroize::Zeroize;

mod asrep;
mod error;
mod preauth;
mod spray;
mod tgs;
mod tgs_format;
mod tgs_request;
mod tgt;
mod transport;
mod types;
mod user_enum;

pub use asrep::asrep_roast;
pub(crate) use error::extract_krb_error_code;
pub(crate) use preauth::rc4_md4_hash;
use preauth::{build_preauth_padata_etype, probe_etype_info, select_key, AsKey, Probe};
pub use spray::spray_kerberos;
pub use tgs::kerberoast;
use tgs_format::{format_tgs_hash, parse_spn};
use tgs_request::request_tgs;
use tgt::get_tgt;
pub use tgt::get_tgt_pth;
use transport::send_kerberos_tcp;
pub use types::*;
pub use user_enum::enumerate_users;
