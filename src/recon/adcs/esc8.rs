use super::*;

pub(super) async fn check(result: &mut AdcsResult, out: &Output) {
    // ESC8: Web enrollment endpoint
    // Check if CA host has HTTP enrollment available. We detect this by checking
    // if the CA's dNSHostName has port 80/443 open and /certsrv/ accessible.
    // Simple TCP check here; full HTTP check deferred to a later iteration.
    for ca in &mut result.cas {
        if let Some(ref dns) = ca.dns_name {
            let http_open = tcp_check(dns, 80).await || tcp_check(dns, 443).await;
            if http_open {
                ca.web_services = true;
                // An open 80/443 is not proof of the /certsrv/ web-enrollment
                // endpoint, and relay only works when it also lacks EPA/channel
                // binding - neither is checked here. Report as a lead to verify,
                // not a confirmed HIGH.
                let finding = EscFinding {
                    esc: "ESC8".into(),
                    template: "*".into(),
                    ca: Some(ca.name.clone()),
                    severity: "MEDIUM",
                    description: format!(
                        "CA '{}' ({}) has HTTP(S) open - web enrollment NOT verified. Confirm /certsrv/ is reachable and lacks EPA before relying on relay.",
                        ca.name, dns
                    ),
                    attack_cmd: Some(format!(
                        "# Verify web enrollment first:\ncurl -sk https://{dns}/certsrv/ | grep -i 'Certificate Services'\n\
                         # If present and EPA is off:\ncertipy relay -ca {dns} -template Machine",
                        dns = dns
                    )),
                };
                out.info(&format!(
                    "[ESC8] CA HTTP open (web enrollment unverified): {}",
                    dns
                ));
                result.esc8.push(finding);
            }
        }
    }
}

async fn tcp_check(host: &str, port: u16) -> bool {
    use std::time::Duration;
    use tokio::net::TcpStream;
    let addr = format!("{}:{}", host, port);
    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}
