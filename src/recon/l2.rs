#![allow(dead_code)]

use crate::args::Args;
use crate::creds::Credential;
use crate::ldap::{attr_all, attr_first, cn_from_dn, uac_flag, LdapClient};
use crate::output::Output;
use anyhow::Result;

mod computers;
mod groups;
mod policy;
mod trusts;
mod types;
mod users;

use computers::enum_computers;
use groups::enum_groups;
pub use policy::get_password_policy;
use trusts::enum_trusts;
pub use types::*;
use types::{UAC_ACCOUNTDISABLE, UAC_DONT_EXPIRE_PASS, UAC_PASSWD_NOTREQD};
use users::enum_users;

pub async fn run(args: &Args, cred: &Credential, domain: &str, out: &Output) -> Result<L2Result> {
    let dc = args.dc.as_deref().unwrap_or("");

    let mut ldap = crate::ldap::connect_with_args(dc, cred, domain, args)
        .await
        .map_err(|e| {
            out.err(&format!("LDAP bind failed: {}", e));
            e
        })?;

    out.ok(&format!("Bound as: {}", cred.upn(domain)));

    let mut result = L2Result::default();

    result.users = enum_users(&mut ldap, out).await?;
    result.groups = enum_groups(&mut ldap, out).await?;
    result.computers = enum_computers(&mut ldap, out).await?;
    result.password_policy = get_password_policy(&mut ldap, out).await;
    result.domain_trusts = enum_trusts(&mut ldap, out).await?;

    result.query_errors = ldap.query_errors.clone();

    ldap.unbind().await;
    Ok(result)
}
