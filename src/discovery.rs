/// Domain controller auto-discovery via DNS SRV records.
/// RFC 2782 / MS-ADTS: _ldap._tcp.dc._msdcs.<domain> -> DC hostnames.
///
/// Used when --dc is not specified. Falls back to A record for the domain name.
/// SRV lookup uses `dig` or `nslookup` subprocess since the standard library
/// does not query SRV records.
use std::net::ToSocketAddrs;

pub async fn find_dc(domain: &str) -> Option<String> {
    find_all_dcs(domain).await.into_iter().next()
}

/// Return all resolved DC IPs for the domain (via SRV then A record).
pub async fn find_all_dcs(domain: &str) -> Vec<String> {
    // SRV: _ldap._tcp.dc._msdcs.<domain> (MS-ADTS sec 6.3.6)
    let srv_name = format!("_ldap._tcp.dc._msdcs.{}", domain);
    let srv_hosts = query_srv_hosts(&srv_name).await;
    if !srv_hosts.is_empty() {
        // Resolve each SRV target hostname to an IP
        let mut ips = Vec::new();
        for h in srv_hosts {
            ips.extend(resolve_a(&h).await);
        }
        ips.dedup();
        if !ips.is_empty() {
            return ips;
        }
    }
    // Fallback: direct A record for domain name
    resolve_a(domain).await
}

/// Query DNS SRV records via `dig` subprocess, return target hostnames.
async fn query_srv_hosts(srv_name: &str) -> Vec<String> {
    let srv_name = srv_name.to_string();
    let result = tokio::task::spawn_blocking(move || {
        // Try `dig +short SRV <name>` - returns lines like "0 100 389 dc1.domain.com."
        let out = std::process::Command::new("dig")
            .args(["+short", "+time=2", "+tries=1", "SRV", &srv_name])
            .output();
        let bytes = match out {
            Ok(o) => o.stdout,
            Err(_) => return vec![],
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut hosts = Vec::new();
        for line in text.lines() {
            // SRV record: priority weight port target
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 4 {
                let target = parts[3].trim_end_matches('.');
                if !target.is_empty() {
                    hosts.push(target.to_string());
                }
            }
        }
        hosts
    })
    .await;
    result.unwrap_or_default()
}

async fn resolve_a(host: &str) -> Vec<String> {
    let host = host.to_string();
    let result = tokio::task::spawn_blocking(move || {
        format!("{}:389", host)
            .to_socket_addrs()
            .ok()
            .map(|addrs| {
                let mut ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
                ips.dedup();
                ips
            })
            .unwrap_or_default()
    })
    .await;
    result.unwrap_or_default()
}
