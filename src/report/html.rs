use super::*;

/// Generate a self-contained HTML report with embedded CSS.
/// Single file, no external dependencies, renders in any browser.
pub fn generate_html(result: &ScanResult) -> String {
    let css = r#"
    <style>
    :root { --bg:#1a1a2e; --surface:#16213e; --border:#0f3460; --text:#e0e0e0; --dim:#888;
            --crit:#ff4d4d; --high:#ff9900; --med:#ffd700; --low:#4fc3f7; --ok:#66bb6a; }
    body { background:var(--bg); color:var(--text); font-family:'Segoe UI',system-ui,sans-serif;
           margin:0; padding:24px 32px; line-height:1.6; }
    h1 { color:var(--ok); font-size:1.6em; margin-bottom:4px; }
    h2 { color:var(--low); border-bottom:1px solid var(--border); padding-bottom:4px; margin-top:32px; }
    h3 { color:var(--dim); font-size:1em; }
    table { border-collapse:collapse; width:100%; margin:12px 0; }
    th { background:var(--border); padding:8px 12px; text-align:left; font-weight:600; }
    td { padding:7px 12px; border-bottom:1px solid var(--border); }
    tr:hover { background:var(--surface); }
    .crit { color:var(--crit); font-weight:bold; }
    .high { color:var(--high); font-weight:bold; }
    .med  { color:var(--med); }
    .low  { color:var(--low); }
    .ok   { color:var(--ok); }
    .badge { display:inline-block; padding:2px 8px; border-radius:4px; font-size:.85em;
             font-weight:bold; }
    .badge-crit { background:#7f0000; color:#ff4d4d; }
    .badge-high { background:#7f4000; color:#ff9900; }
    .badge-med  { background:#7f6600; color:#ffd700; }
    .badge-low  { background:#003060; color:#4fc3f7; }
    .badge-ok   { background:#003020; color:#66bb6a; }
    .cmd { background:#0d1117; border:1px solid var(--border); border-radius:4px;
           padding:8px 12px; font-family:monospace; font-size:.9em; white-space:pre-wrap;
           overflow-x:auto; color:#c9d1d9; }
    .meta-row { display:flex; gap:40px; flex-wrap:wrap; margin:16px 0; }
    .meta-box { background:var(--surface); border:1px solid var(--border); border-radius:6px;
                padding:12px 20px; min-width:160px; }
    .meta-box .label { color:var(--dim); font-size:.8em; text-transform:uppercase; }
    .meta-box .value { font-size:1.2em; font-weight:bold; color:var(--text); margin-top:4px; }
    .section-ok { color:var(--ok); }
    </style>"#;

    let sev_badge = |sev: &str| match sev {
        "CRITICAL" => r#"<span class="badge badge-crit">CRITICAL</span>"#.to_string(),
        "HIGH" => r#"<span class="badge badge-high">HIGH</span>"#.to_string(),
        "MEDIUM" => r#"<span class="badge badge-med">MEDIUM</span>"#.to_string(),
        "LOW" => r#"<span class="badge badge-low">LOW</span>"#.to_string(),
        _ => r#"<span class="badge badge-ok">INFO</span>"#.to_string(),
    };

    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\n', "<br>")
    };

    let mut html = String::new();
    html.push_str("<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>");
    html.push_str("<meta name='viewport' content='width=device-width,initial-scale=1'>");
    html.push_str("<title>rift - AD Security Report</title>");
    html.push_str(css);
    html.push_str("</head><body>");

    // Header
    html.push_str("<h1>rift - Active Directory Security Report</h1>");
    html.push_str(&format!("<p style='color:var(--dim)'>Domain: <strong>{}</strong> &nbsp;|&nbsp; DC: <strong>{}</strong> &nbsp;|&nbsp; {} &nbsp;|&nbsp; L{}</p>",
        esc(&result.meta.domain), esc(&result.meta.dc), esc(&result.meta.timestamp), result.meta.level));

    // Stat tiles
    html.push_str("<div class='meta-row'>");
    let tiles = [
        (
            "CVE Candidates",
            result.summary.cve_critical.to_string(),
            "crit",
        ),
        (
            "Kerberoastable",
            result.summary.kerberoastable.to_string(),
            "high",
        ),
        (
            "AS-REP Roastable",
            result.summary.asrep_roastable.to_string(),
            "high",
        ),
        (
            "ADCS Critical",
            result.summary.adcs_critical.to_string(),
            "crit",
        ),
        (
            "Relay Possible",
            if result.summary.relay_possible {
                "YES"
            } else {
                "no"
            }
            .to_string(),
            "high",
        ),
        ("Total Users", result.summary.users_total.to_string(), "low"),
    ];
    for (label, val, cls) in &tiles {
        html.push_str(&format!(
            "<div class='meta-box'><div class='label'>{}</div><div class='value {}'>{}</div></div>",
            label, cls, val
        ));
    }
    html.push_str("</div>");

    let incomplete: Vec<_> = result
        .check_status
        .iter()
        .filter(|s| {
            matches!(
                s.status,
                crate::recon::l3::CheckResult::Partial | crate::recon::l3::CheckResult::Failed
            )
        })
        .collect();
    if !incomplete.is_empty() {
        html.push_str("<h2>Incomplete Checks</h2><table><tr><th>Check</th><th>Status</th><th>Reason</th></tr>");
        for s in incomplete {
            html.push_str(&format!(
                "<tr><td>{}</td><td>{:?}</td><td>{}</td></tr>",
                esc(s.check),
                s.status,
                esc(&s.note)
            ));
        }
        html.push_str("</table>");
    }

    // Actionable records come from the same collection as DB, SARIF and Markdown.
    let computed;
    let findings = if result.unified_findings.is_empty() {
        computed = crate::recon::build_unified_findings(result);
        &computed
    } else {
        &result.unified_findings
    };
    if !findings.is_empty() {
        html.push_str("<h2>Security Findings</h2><table>");
        html.push_str("<tr><th>Finding</th><th>Severity</th><th>Confidence</th><th>Target</th><th>Evidence and action</th></tr>");
        for f in findings {
            html.push_str(&format!(
                "<tr><td><code>{}</code><br>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}",
                esc(&f.key.as_key()),
                esc(&f.description),
                sev_badge(f.severity.as_str()),
                esc(f.confidence.as_str()),
                esc(&f.target),
                esc(&f.evidence)
            ));
            if let Some(ref cmd) = f.exploit_cmd {
                html.push_str(&format!("<div class='cmd'>{}</div>", esc(cmd)));
            }
            html.push_str("</td></tr>");
        }
        html.push_str("</table>");
    }

    let mut verification: Vec<_> = result
        .cve_findings
        .iter()
        .filter(|f| !f.potentially_vulnerable && f.triage().score >= 60)
        .collect();
    verification.sort_by_key(|f| std::cmp::Reverse(f.triage().score));
    if !verification.is_empty() {
        html.push_str("<h2>CVE Verification Queue</h2><p>Priority ranks operator effort, not exploit probability.</p><table>");
        html.push_str("<tr><th>CVE</th><th>Priority</th><th>Confidence</th><th>Evidence</th><th>Next check</th></tr>");
        for f in verification {
            let triage = f.triage();
            html.push_str(&format!("<tr><td><code>{}</code></td><td>{} ({})</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(f.cve), triage.priority, triage.score, esc(f.confidence),
                esc(&f.note), esc(triage.next_check)));
        }
        html.push_str("</table>");
    }

    // Kerberoastable
    if !result.kerberoastable_users.is_empty() {
        html.push_str("<h2>Kerberoastable Accounts</h2><table>");
        html.push_str("<tr><th>Account</th><th>SPNs</th><th>Enabled</th><th>adminCount</th></tr>");
        for u in &result.kerberoastable_users {
            html.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&u.sam_account_name),
                esc(&u.spns.join(", ")),
                if u.enabled { "Y" } else { "N" },
                if u.admin_count {
                    "<span class='crit'>YES</span>"
                } else {
                    "no"
                }
            ));
        }
        html.push_str("</table>");
    }

    // SID History
    if !result.sid_history.is_empty() {
        html.push_str("<h2>SID History Findings</h2><table>");
        html.push_str("<tr><th>Account</th><th>Historic SIDs</th></tr>");
        for f in &result.sid_history {
            html.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                esc(&f.account),
                esc(&f.sid_history.join(", "))
            ));
        }
        html.push_str("</table>");
    }

    // Footer
    html.push_str("<hr><p style='color:var(--dim);font-size:.8em'>Generated by rift - AD Recon Framework. CONFIDENTIAL - Penetration Test Output.</p>");
    html.push_str("</body></html>");
    html
}
