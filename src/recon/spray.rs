use crate::output::Output;
use crate::recon::l2::PasswordPolicy;
/// Password spray safety analysis.
/// Before attempting a spray, this checks the lockout policy and
/// gives a safe recommendation on attempt count and timing.
///
/// This module does NOT perform spraying - it only analyzes conditions.
/// Use nxc / spray.sh for the actual spray.
use serde::Serialize;

#[derive(Debug, Serialize, Default, Clone)]
pub struct SpraySafetyReport {
    pub lockout_threshold: Option<u32>,
    pub lockout_window_mins: Option<u64>,
    pub safe_attempts: u32,
    pub recommended_wait_min: u64,
    pub warning: Option<String>,
    pub spray_command_hint: Option<String>,
}

/// Analyze password policy and produce a spray safety report.
pub fn analyze(
    policy: Option<&PasswordPolicy>,
    _domain: &str,
    dc: &str,
    _username: &str,
    password: &str,
    out: &Output,
) -> SpraySafetyReport {
    let mut report = SpraySafetyReport::default();

    let Some(pol) = policy else {
        out.warn("Password policy unknown - spray at your own risk");
        report.warning =
            Some("Password policy not retrieved - cannot determine safe attempt count".into());
        report.safe_attempts = 1;
        return report;
    };

    // Lockout threshold: 0 = no lockout (spray freely)
    let threshold: u32 = pol
        .lockout_threshold
        .as_deref()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    report.lockout_threshold = Some(threshold);

    if threshold == 0 {
        out.warn("Lockout threshold = 0 - unlimited attempts, spray freely (no lockout risk)");
        report.safe_attempts = 9999;
        report.recommended_wait_min = 0;
        report.spray_command_hint = Some(format!(
            "nxc smb {dc} -u users.txt -p '{password}' --continue-on-success",
            dc = dc,
            password = password
        ));
        return report;
    }

    // Safe attempts = threshold - 2 (leave 2 buffer before lockout)
    let safe = if threshold > 2 { threshold - 2 } else { 1 };
    report.safe_attempts = safe;

    // Safe spray timing uses lockoutObservationWindow (failure counter reset period), NOT
    // lockoutDuration (how long an account stays locked). These can differ - an observation
    // window longer than lockout duration means prior failures still count even after the
    // account unlocks. Wait for the observation window to expire between spray rounds.
    let parse_filetime_min = |v: &str| -> u64 {
        v.parse::<i64>()
            .ok()
            .map(|n| n.unsigned_abs() / 600_000_000)
            .unwrap_or(0)
    };
    let obs_win_min: u64 = pol
        .lockout_observation_window
        .as_deref()
        .map(parse_filetime_min)
        .filter(|&m| m > 0)
        .unwrap_or(0);
    let lock_dur_min: u64 = pol
        .lockout_duration
        .as_deref()
        .map(parse_filetime_min)
        .filter(|&m| m > 0)
        .unwrap_or(0);

    // The safe wait is the maximum of the two; if observation window is unknown, use 30min
    let safe_wait_min: u64 = match (obs_win_min, lock_dur_min) {
        (0, 0) => 30, // unknown - use conservative default
        (o, l) => o.max(l),
    };

    report.lockout_window_mins = Some(safe_wait_min);
    report.recommended_wait_min = safe_wait_min + 5; // buffer

    if safe == 1 {
        report.warning = Some(format!(
            "Lockout threshold = {} - only 1 safe attempt. Very high lockout risk.",
            threshold
        ));
        out.critical(&format!(
            "Spray risk: threshold={}, only {} safe attempt(s), wait {}min between rounds",
            threshold, safe, report.recommended_wait_min
        ));
    } else {
        out.warn(&format!(
            "Spray safety: {} safe attempt(s) per account, wait {}min between rounds",
            safe, report.recommended_wait_min
        ));
    }

    report.spray_command_hint = Some(format!(
        "# Safe: 1 password per round, wait {wait}min between rounds\n\
         nxc smb {dc} -u users.txt -p '{password}' --continue-on-success",
        wait = report.recommended_wait_min,
        dc = dc,
        password = password
    ));

    out.finding("Safe attempts/round:", &safe.to_string());
    out.finding(
        "Wait between rounds:",
        &format!("{}min", report.recommended_wait_min),
    );
    out.finding(
        "Spray command:",
        &format!("nxc smb {} -u users.txt -p '...' --continue-on-success", dc),
    );

    report
}
