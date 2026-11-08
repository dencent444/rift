use super::*;

pub async fn get_password_policy(ldap: &mut LdapClient, out: &Output) -> Option<PasswordPolicy> {
    let attrs = vec![
        "minPwdLength",
        "pwdProperties",
        "lockoutThreshold",
        "lockoutDuration",
        "lockoutObservationWindow",
        "maxPwdAge",
    ];
    // Password policy is on the domain object itself
    let entries = ldap.search("(objectClass=domain)", attrs).await.ok()?;
    let e = entries.first()?;

    let complexity = attr_first(e, "pwdProperties")
        .and_then(|v| v.parse::<u32>().ok())
        .map(|flags| flags & 1 != 0) // DOMAIN_PASSWORD_COMPLEX = 0x1
        .unwrap_or(false);

    let policy = PasswordPolicy {
        min_length: attr_first(e, "minPwdLength").and_then(|v| v.parse().ok()),
        complexity_enabled: complexity,
        lockout_threshold: attr_first(e, "lockoutThreshold"),
        lockout_duration: attr_first(e, "lockoutDuration"),
        lockout_observation_window: attr_first(e, "lockoutObservationWindow"),
        max_password_age: attr_first(e, "maxPwdAge"),
    };

    out.ok("Password policy retrieved");
    if let Some(len) = policy.min_length {
        out.finding("Min password length:", &len.to_string());
    }
    out.finding(
        "Complexity required:",
        if policy.complexity_enabled {
            "yes"
        } else {
            "no"
        },
    );
    if let Some(ref thresh) = policy.lockout_threshold {
        let thresh_val = thresh.parse::<u32>().unwrap_or(1);
        if thresh_val == 0 {
            out.warn("Lockout threshold = 0 - unlimited password attempts (spray freely)");
        } else {
            out.finding("Lockout threshold:", thresh);
        }
    }

    Some(policy)
}
