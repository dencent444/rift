mod ace_helper;
mod archive;
mod computers;
mod dn_map;
mod domain;
mod groups;
mod guid;
mod ous;
pub mod sid;
mod types;
mod users;

use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::io::Write as _;
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

use crate::args::Args;
use crate::creds::Credential;
use crate::ldap::{attr_all, attr_first, LdapClient};
use crate::output::Output;
use types::*;

const UAC_ACCOUNTDISABLE: u32 = 0x0002;
const UAC_DONT_REQUIRE_PREAUTH: u32 = 0x400000;
const UAC_TRUSTED_FOR_DELEG: u32 = 0x80000;
const UAC_TRUSTED_TO_AUTH_DELEG: u32 = 0x1000000;
const UAC_PASSWD_NOTREQD: u32 = 0x0020;

/// Domain functional level integer -> human-readable string
fn functional_level(val: &str) -> &'static str {
    match val {
        "0" => "2000",
        "1" => "2003 Interim",
        "2" => "2003",
        "3" => "2008",
        "4" => "2008 R2",
        "5" => "2012",
        "6" => "2012 R2",
        "7" => "2016",
        "8" => "2019",
        "9" => "2022",
        _ => "Unknown",
    }
}

/// Windows FILETIME (100ns intervals since 1601-01-01) -> Unix timestamp seconds.
/// Returns -1 for "never" values (0 or the max sentinel 9223372036854775807).
fn filetime_to_unix(val: &str) -> i64 {
    let ft: i64 = val.parse().unwrap_or(0);
    if ft <= 0 || ft == i64::MAX {
        return -1;
    }
    // 11644473600 = seconds between 1601-01-01 and 1970-01-01
    (ft / 10_000_000) - 11_644_473_600
}

pub async fn collect(
    args: &Args,
    cred: &Credential,
    effective_domain: &str,
    out: &Output,
) -> Result<String> {
    let dc = args.dc.as_deref().unwrap_or("");
    // Use effective_domain (may be auto-detected from rootDSE) instead of args.domain
    // which may be empty when --domain was not passed on the CLI.
    let domain = if effective_domain.is_empty() {
        args.domain.as_deref().unwrap_or("")
    } else {
        effective_domain
    };
    let domain_upper = domain.to_uppercase();

    out.info("BloodHound collection starting via LDAP...");

    let mut ldap = crate::ldap::connect_with_args(dc, cred, domain, args)
        .await
        .map_err(|e| {
            out.err(&format!("LDAP bind failed: {}", e));
            e
        })?;

    // Pass 1: build DN -> (SID, type) map for member resolution
    out.info("Building object map (DN -> SID)...");
    let dn_map = build_dn_map(&mut ldap, out).await?;

    // Collect objects
    out.info("Collecting users...");
    let users = collect_users(&mut ldap, &domain_upper, &dn_map, out).await?;
    out.ok(&format!("  {} users", users.len()));

    out.info("Collecting groups...");
    let groups = collect_groups(&mut ldap, &domain_upper, &dn_map, out).await?;
    out.ok(&format!("  {} groups", groups.len()));

    out.info("Collecting computers...");
    let computers = collect_computers(&mut ldap, &domain_upper, &dn_map, out).await?;
    out.ok(&format!("  {} computers", computers.len()));

    out.info("Collecting domain object...");
    let domains = collect_domain(&mut ldap, &domain_upper, &dn_map, out).await?;

    out.info("Collecting OUs...");
    let ous = collect_ous(&mut ldap, &domain_upper, &dn_map, out).await?;
    out.ok(&format!("  {} OUs", ous.len()));

    ldap.unbind().await;

    // Write zip
    let out_dir = args.output.as_deref().unwrap_or(".");
    let zip_path = format!(
        "{}/bloodhound_{}.zip",
        out_dir,
        chrono::Utc::now().format("%Y%m%d_%H%M%S"),
    );
    std::fs::create_dir_all(out_dir)?;

    write_zip(
        &zip_path,
        BhFile::new("users", users),
        BhFile::new("groups", groups),
        BhFile::new("computers", computers),
        BhFile::new("domains", domains),
        BhFile::new("ous", ous),
    )?;

    Ok(zip_path)
}

use archive::write_zip;
use computers::collect_computers;
/// Build a map of distinguishedName -> (SID, object_type_string) for all
/// users, groups, and computers. Used to resolve group member DNs.
use dn_map::build_dn_map;
use domain::collect_domain;
use groups::collect_groups;
use guid::format_guid;
use ous::collect_ous;
use users::collect_users;
