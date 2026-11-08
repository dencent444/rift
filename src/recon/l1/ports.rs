use super::*;
use tokio::net::TcpStream;

pub(super) async fn probe_ports(
    dc: &str,
    ports: &PortConfig,
    timeout_ms: u64,
    out: &Output,
) -> Vec<PortFinding> {
    let mut handles = Vec::new();
    let t = if timeout_ms == 0 {
        PROBE_TIMEOUT_MS
    } else {
        timeout_ms
    };

    for (port, service) in ports.probe_list() {
        let addr = format!("{}:{}", dc, port);
        handles.push(tokio::spawn(async move {
            let open = tokio::time::timeout(Duration::from_millis(t), TcpStream::connect(&addr))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            (port, service, open)
        }));
    }

    let mut findings = Vec::new();
    for handle in handles {
        if let Ok((port, service, open)) = handle.await {
            if open {
                out.ok(&format!("Port {:>5}/tcp  open   ({})", port, service));
            }
            findings.push(PortFinding {
                port,
                service: service.to_string(),
                open,
            });
        }
    }

    // Sort by port number for consistent output
    findings.sort_by_key(|f| f.port);
    findings
}
