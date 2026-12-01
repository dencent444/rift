use crate::{args::Args, discovery, ldap, output};

pub async fn run_check_mode(args: &Args, creds: &[crate::creds::Credential]) -> anyhow::Result<()> {
    use std::time::Instant;

    let out = output::Output::new_with_color(false, args.no_color);
    let ok = |s: &str| out.ok(s);
    let fail = |s: &str| out.err(s);
    let info = |s: &str| out.info(s);

    let mut all_ok = true;
    let t0 = Instant::now();

    if !args.json && !args.quiet {
        out.section("Pre-flight check");
    }

    // 1. Determine DC
    let dc = match &args.dc {
        Some(d) => d.clone(),
        None => match &args.domain {
            Some(dom) => {
                info(&format!("Resolving DC for {}...", dom));
                match discovery::find_dc(dom).await {
                    Some(d) => {
                        ok(&format!("DC auto-discovered: {}", d));
                        d
                    }
                    None => {
                        fail("DC discovery failed - provide --dc explicitly");
                        return Err(anyhow::anyhow!("check failed"));
                    }
                }
            }
            None => {
                fail("No --dc or --domain provided");
                return Err(anyhow::anyhow!("check failed"));
            }
        },
    };

    // 2. TCP probe: LDAP port
    let ldap_port = if args.use_ldaps {
        args.ldaps_port
    } else {
        args.ldap_port
    };
    let t_ldap = Instant::now();
    let ldap_ok = tokio::time::timeout(
        std::time::Duration::from_millis(args.probe_timeout_ms),
        tokio::net::TcpStream::connect(format!("{}:{}", dc, ldap_port)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    if ldap_ok {
        ok(&format!(
            "{}:{} reachable ({:.0}ms)",
            dc,
            ldap_port,
            t_ldap.elapsed().as_secs_f64() * 1000.0
        ));
    } else {
        fail(&format!(
            "{}:{} unreachable (timeout={}ms)",
            dc, ldap_port, args.probe_timeout_ms
        ));
        all_ok = false;
    }

    // 3. TCP probe: SMB port
    let t_smb = Instant::now();
    let smb_ok = tokio::time::timeout(
        std::time::Duration::from_millis(args.probe_timeout_ms),
        tokio::net::TcpStream::connect(format!("{}:{}", dc, args.smb_port)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    if smb_ok {
        ok(&format!(
            "{}:{} reachable (SMB, {:.0}ms)",
            dc,
            args.smb_port,
            t_smb.elapsed().as_secs_f64() * 1000.0
        ));
    } else {
        // SMB is optional for --check; warn but don't fail
        out.warn(&format!(
            "{}:{} unreachable (SMB, non-fatal)",
            dc, args.smb_port
        ));
    }

    // 4. TCP probe: Kerberos port
    let t_krb = Instant::now();
    let krb_ok = tokio::time::timeout(
        std::time::Duration::from_millis(args.probe_timeout_ms),
        tokio::net::TcpStream::connect(format!("{}:{}", dc, args.kerberos_port)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    if krb_ok {
        ok(&format!(
            "{}:{} reachable (Kerberos, {:.0}ms)",
            dc,
            args.kerberos_port,
            t_krb.elapsed().as_secs_f64() * 1000.0
        ));
    } else {
        out.warn(&format!(
            "{}:{} unreachable (Kerberos, non-fatal)",
            dc, args.kerberos_port
        ));
    }

    // 5. LDAP rootDSE (anonymous) - domain detection
    if ldap_ok {
        match ldap::LdapClient::connect_anonymous(&dc, ldap_port).await {
            Ok(mut anon) => {
                match anon
                    .ldap
                    .search(
                        "",
                        ldap3::Scope::Base,
                        "(objectClass=*)",
                        vec!["defaultNamingContext", "dnsHostName"],
                    )
                    .await
                {
                    Ok(res) => {
                        if let Ok((entries, _)) = res.success() {
                            if let Some(entry) = entries.first() {
                                let se = ldap3::SearchEntry::construct(entry.clone());
                                let domain_nc = ldap::attr_first(&se, "defaultNamingContext")
                                    .unwrap_or_default();
                                let dc_hostname =
                                    ldap::attr_first(&se, "dnsHostName").unwrap_or_default();
                                if !domain_nc.is_empty() {
                                    let domain_str = ldap::base_dn_to_domain(&domain_nc);
                                    ok(&format!("LDAP rootDSE: domain={}", domain_str));
                                    if !dc_hostname.is_empty() {
                                        info(&format!("DC hostname: {}", dc_hostname));
                                    }
                                } else {
                                    ok("LDAP rootDSE reachable (no domain info returned)");
                                }
                            }
                        }
                        let _ = anon.unbind().await;
                    }
                    Err(e) => {
                        fail(&format!("rootDSE query failed: {}", e));
                        all_ok = false;
                    }
                }
            }
            Err(e) => {
                out.warn(&format!(
                    "Anonymous LDAP bind failed: {} (non-fatal if auth bind succeeds)",
                    e
                ));
            }
        }
    }

    // 6. Authenticated LDAP bind - only if credentials provided
    if !creds.is_empty() {
        let cred = &creds[0];
        let domain_str = args.domain.as_deref().unwrap_or("auto");
        info(&format!(
            "Testing LDAP bind as {}@{}...",
            cred.username, domain_str
        ));

        let bind_result = if args.use_ldaps {
            if args.insecure {
                ldap::LdapClient::connect_ldaps_insecure(&dc, args.ldaps_port, cred, domain_str)
                    .await
            } else {
                ldap::LdapClient::connect_ldaps(&dc, args.ldaps_port, cred, domain_str).await
            }
        } else {
            ldap::LdapClient::connect(&dc, ldap_port, cred, domain_str).await
        };
        match bind_result {
            Ok(mut client) => {
                // Run a minimal LDAP query to confirm full access
                let whoami = client.ldap.extended(ldap3::exop::WhoAmI).await;
                let _ = client.unbind().await;
                match whoami {
                    Ok(res) => {
                        let identity = res
                            .0
                            .val
                            .and_then(|v| String::from_utf8(v).ok())
                            .unwrap_or_else(|| cred.username.clone());
                        ok(&format!("LDAP bind success - identity: {}", identity));
                    }
                    Err(_) => {
                        // Bind succeeded but WhoAmI may not be supported - still OK
                        ok(&format!("LDAP bind success as {}", cred.username));
                    }
                }
            }
            Err(e) => {
                fail(&format!("LDAP bind failed for {}: {}", cred.username, e));
                all_ok = false;
            }
        }
    } else {
        info("No credentials provided - skipping authenticated bind check");
    }

    let elapsed = t0.elapsed();
    eprintln!();
    if all_ok {
        ok(&format!(
            "All checks passed in {:.0}ms",
            elapsed.as_secs_f64() * 1000.0
        ));
        Ok(())
    } else {
        fail("Pre-flight check failed - see errors above");
        std::process::exit(1);
    }
}
