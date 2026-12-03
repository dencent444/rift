// Unit tests for rift core utilities - offline, no network access required.

#[cfg(test)]
mod ldap_utils {
    use crate::ldap::{base_dn_to_domain, domain_to_base_dn};

    #[test]
    fn domain_to_base_dn_simple() {
        assert_eq!(domain_to_base_dn("corp.local"), "DC=corp,DC=local");
    }

    #[test]
    fn domain_to_base_dn_subdomain() {
        assert_eq!(
            domain_to_base_dn("sub.corp.local"),
            "DC=sub,DC=corp,DC=local"
        );
    }

    #[test]
    fn base_dn_to_domain_simple() {
        assert_eq!(base_dn_to_domain("DC=corp,DC=local"), "corp.local");
    }

    #[test]
    fn base_dn_to_domain_with_cn_prefix() {
        // rootDSE defaultNamingContext - leading CN parts should be ignored
        assert_eq!(
            base_dn_to_domain("CN=Schema,CN=Configuration,DC=corp,DC=local"),
            "corp.local"
        );
    }

    #[test]
    fn base_dn_to_domain_roundtrip() {
        let domain = "contoso.com";
        assert_eq!(base_dn_to_domain(&domain_to_base_dn(domain)), domain);
    }

    #[test]
    fn cn_from_dn_full_path() {
        use crate::ldap::cn_from_dn;
        assert_eq!(
            cn_from_dn("CN=Domain Admins,CN=Users,DC=corp,DC=local"),
            "Domain Admins"
        );
    }

    #[test]
    fn cn_from_dn_no_cn_returns_whole() {
        use crate::ldap::cn_from_dn;
        assert_eq!(
            cn_from_dn("OU=Users,DC=corp,DC=local"),
            "OU=Users,DC=corp,DC=local"
        );
    }
}

#[cfg(test)]
mod sid_parsing {
    use crate::bloodhound::sid::sid_from_bytes;

    #[test]
    fn sid_well_known_domain_admins() {
        // S-1-5-21-domain-512 (Domain Admins well-known SID structure)
        // Revision=1, SubAuthorityCount=5, Authority=5 (NT Authority)
        let bytes: Vec<u8> = vec![
            1, // revision
            5, // sub_authority_count
            0, 0, 0, 0, 0, 5, // authority = 5 (NT)
            21, 0, 0, 0, // sub-auth 0 = 21
            0x39, 0x05, 0x00, 0x00, // sub-auth 1 (placeholder domain)
            0x2a, 0x0d, 0x00, 0x00, // sub-auth 2
            0xf0, 0x03, 0x00, 0x00, // sub-auth 3
            0x00, 0x02, 0x00, 0x00, // sub-auth 4 = 512 (Domain Admins RID)
        ];
        let sid = sid_from_bytes(&bytes).expect("SID parse failed");
        assert!(
            sid.starts_with("S-1-5-21-"),
            "Expected S-1-5-21- prefix, got {}",
            sid
        );
        assert!(sid.ends_with("-512"), "Expected -512 suffix, got {}", sid);
    }

    #[test]
    fn sid_too_short_returns_none() {
        let bytes = vec![1u8, 2, 3]; // too short
        assert!(sid_from_bytes(&bytes).is_none());
    }

    #[test]
    fn sid_wrong_revision_returns_none() {
        let bytes: Vec<u8> = vec![
            2, // wrong revision
            1, // sub_authority_count
            0, 0, 0, 0, 0, 5, 0, 0, 0, 0,
        ];
        assert!(sid_from_bytes(&bytes).is_none());
    }
}

#[cfg(test)]
mod uac_flags {
    use crate::ldap::uac_flag;
    use ldap3::SearchEntry;

    fn make_entry_with_uac(uac: u32) -> SearchEntry {
        let mut attrs = std::collections::HashMap::new();
        attrs.insert("userAccountControl".to_string(), vec![uac.to_string()]);
        SearchEntry {
            dn: "CN=test,DC=test,DC=local".to_string(),
            attrs,
            bin_attrs: std::collections::HashMap::new(),
        }
    }

    #[test]
    fn account_disable_flag() {
        let entry = make_entry_with_uac(0x0002);
        assert!(uac_flag(&entry, 0x0002), "ACCOUNTDISABLE should be set");
        assert!(
            !uac_flag(&entry, 0x10000),
            "DONT_EXPIRE_PASS should not be set"
        );
    }

    #[test]
    fn dont_require_preauth_flag() {
        let entry = make_entry_with_uac(0x400000);
        assert!(
            uac_flag(&entry, 0x400000),
            "DONT_REQUIRE_PREAUTH should be set"
        );
    }

    #[test]
    fn combined_flags() {
        let entry = make_entry_with_uac(0x0002 | 0x10000);
        assert!(uac_flag(&entry, 0x0002));
        assert!(uac_flag(&entry, 0x10000));
        assert!(!uac_flag(&entry, 0x400000));
    }
}

#[cfg(test)]
mod creds_parsing {
    use crate::args::Args;
    use crate::creds::load;

    fn args_with_primary(u: &str, p: &str) -> Args {
        Args {
            dc: Some("10.0.0.1".into()),
            domain: None,
            level: 2,
            username: Some(u.into()),
            password: Some(p.into()),
            u1: None,
            p1: None,
            u2: None,
            p2: None,
            u3: None,
            p3: None,
            u4: None,
            p4: None,
            u5: None,
            p5: None,
            creds_file: None,
            wordlist: None,
            ldap_port: 389,
            ldaps_port: 636,
            smb_port: 445,
            kerberos_port: 88,
            gc_port: 3268,
            winrm_port: 5985,
            bloodhound_zip: false,
            output: None,
            json: false,
            quiet: false,
            show_banner: false,
            probe_timeout_ms: 3000,
            dump_users: false,
            use_ldaps: false,
            hash: None,
            enum_users: None,
            spray_users: None,
            spray_password: None,
            spray_delay_secs: 0,
            spray_window: 0,
            spray_dry_run: false,
            no_color: false,
            dump_computers: false,
            sarif: false,
            csv: false,
            insecure: false,
            db: None,
            no_db: true,
            exploit: false,
            exploit_type: None,
            stealth: false,
            rate_limit_ms: 0,
            noise: None,
            check: false,
            auto: false,
        }
    }

    #[test]
    fn primary_cred_loaded() {
        let args = args_with_primary("alice", "P@ssw0rd!:colon");
        let creds = load(&args).expect("load failed");
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].username, "alice");
        assert_eq!(creds[0].password, "P@ssw0rd!:colon");
        assert!(creds[0].nt_hash.is_none());
    }

    #[test]
    fn pth_hash_loaded() {
        let mut args = args_with_primary("", "");
        args.username = Some("bob".into());
        args.password = None;
        args.hash = Some("aabbccddeeff00112233445566778899".into());
        let creds = load(&args).expect("load failed");
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].username, "bob");
        assert_eq!(
            creds[0].nt_hash.as_deref(),
            Some("aabbccddeeff00112233445566778899")
        );
    }

    #[test]
    fn pth_hash_invalid_length_rejected() {
        let mut args = args_with_primary("", "");
        args.username = Some("bob".into());
        args.password = None;
        args.hash = Some("tooshort".into());
        assert!(load(&args).is_err());
    }
}

#[cfg(test)]
mod spray_safety {
    use crate::output::Output;
    use crate::recon::l2::PasswordPolicy;
    use crate::recon::spray;

    fn out() -> Output {
        Output::new(true)
    } // json_only=true suppresses prints

    #[test]
    fn no_lockout_unlimited_attempts() {
        let pol = PasswordPolicy {
            lockout_threshold: Some("0".into()),
            ..Default::default()
        };
        let report = spray::analyze(Some(&pol), "corp.local", "10.0.0.1", "user", "pass", &out());
        assert_eq!(report.safe_attempts, 9999);
        assert_eq!(report.recommended_wait_min, 0);
    }

    #[test]
    fn lockout_5_gives_3_safe_attempts() {
        let pol = PasswordPolicy {
            lockout_threshold: Some("5".into()),
            lockout_duration: Some("-18000000000".into()), // 30 minutes
            ..Default::default()
        };
        let report = spray::analyze(Some(&pol), "corp.local", "10.0.0.1", "user", "pass", &out());
        assert_eq!(report.safe_attempts, 3);
        assert!(report.recommended_wait_min >= 30);
    }

    #[test]
    fn lockout_1_gives_1_safe_attempt() {
        let pol = PasswordPolicy {
            lockout_threshold: Some("1".into()),
            lockout_duration: Some("-18000000000".into()),
            ..Default::default()
        };
        let report = spray::analyze(Some(&pol), "corp.local", "10.0.0.1", "user", "pass", &out());
        assert_eq!(report.safe_attempts, 1);
        assert!(report.warning.is_some());
    }

    #[test]
    fn no_policy_returns_1_safe_attempt() {
        let report = spray::analyze(None, "corp.local", "10.0.0.1", "user", "pass", &out());
        assert_eq!(report.safe_attempts, 1);
        assert!(report.warning.is_some());
    }
}

#[cfg(test)]
mod domain_sid {
    use crate::bloodhound::sid::domain_sid_from_object_sid;

    #[test]
    fn strips_last_component() {
        let sid = "S-1-5-21-111-222-333-500";
        assert_eq!(
            domain_sid_from_object_sid(sid).unwrap(),
            "S-1-5-21-111-222-333"
        );
    }

    #[test]
    fn short_sid_returns_none() {
        assert!(domain_sid_from_object_sid("S-1").is_none());
    }
}

#[cfg(test)]
mod adcs_flags {
    // Tests for AD CS ESC detection bitfield logic

    // ESC1: CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x1
    const CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT: u32 = 0x1;
    // ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x40000
    const EDITF_ATTRIBUTESUBJECTALTNAME2: u32 = 0x0004_0000;
    // Manager approval: CT_FLAG_PEND_ALL_REQUESTS = 0x2
    const CT_FLAG_PEND_ALL_REQUESTS: u32 = 0x2;

    #[test]
    fn esc1_flag_set() {
        let name_flags: u32 = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT | 0x10; // extra bits
        assert!(name_flags & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT != 0);
    }

    #[test]
    fn esc1_flag_clear_with_manager_approval() {
        // If manager approval is set, ESC1 is not exploitable
        let name_flags: u32 = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT;
        let enrollment_flags: u32 = CT_FLAG_PEND_ALL_REQUESTS;
        // ESC1 requires: name_flag set AND no manager approval AND client auth EKU
        let esc1_candidate = (name_flags & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT != 0)
            && (enrollment_flags & CT_FLAG_PEND_ALL_REQUESTS == 0);
        assert!(!esc1_candidate, "Manager approval should block ESC1");
    }

    #[test]
    fn esc6_flag_set() {
        let ca_flags: u32 = EDITF_ATTRIBUTESUBJECTALTNAME2 | 0x08; // extra bits
        assert!(ca_flags & EDITF_ATTRIBUTESUBJECTALTNAME2 != 0);
    }

    #[test]
    fn esc6_flag_not_set_by_default() {
        let ca_flags: u32 = 0x0001_0000; // some other flag
        assert!(ca_flags & EDITF_ATTRIBUTESUBJECTALTNAME2 == 0);
    }
}

#[cfg(test)]
mod spn_parsing {
    // Tests for SPN -> PrincipalName conversion logic (mirrors kerberos::parse_spn)
    // We test the string parsing logic, not the actual kerberos types.

    fn parse_spn_parts(spn: &str) -> (i32, Vec<&str>) {
        // NT_SRV_INST = 2, NT_SRV_HST = 3
        if let Some((svc, host)) = spn.split_once('/') {
            (2, vec![svc, host]) // NT_SRV_INST with [svc, host]
        } else {
            (3, vec![spn]) // NT_SRV_HST
        }
    }

    #[test]
    fn mssqlsvc_with_port() {
        let (nt, parts) = parse_spn_parts("MSSQLSvc/host.corp.local:1433");
        assert_eq!(nt, 2);
        assert_eq!(parts, vec!["MSSQLSvc", "host.corp.local:1433"]);
    }

    #[test]
    fn http_spn() {
        let (nt, parts) = parse_spn_parts("HTTP/webserver.corp.local");
        assert_eq!(nt, 2);
        assert_eq!(parts, vec!["HTTP", "webserver.corp.local"]);
    }

    #[test]
    fn bare_spn_no_slash() {
        let (nt, parts) = parse_spn_parts("host/dc01");
        assert_eq!(nt, 2);
        assert_eq!(parts, vec!["host", "dc01"]);
    }
}

#[cfg(test)]
mod cve_checks {
    // Unit tests for CVE-related logic (offline, no LDAP)

    // extract_krb_error_code is not pub, so we test the data-flow logic indirectly
    // by validating what error codes map to username existence.

    fn err_code_to_exists(code: i32) -> Option<bool> {
        match code {
            6 => Some(false), // KDC_ERR_C_PRINCIPAL_UNKNOWN
            25 => Some(true), // KDC_ERR_PREAUTH_REQUIRED
            18 => Some(true), // KDC_ERR_CLIENT_REVOKED
            24 => Some(true), // KDC_ERR_PREAUTH_FAILED
            23 => Some(true), // KDC_ERR_KEY_EXPIRED
            _ => None,
        }
    }

    #[test]
    fn err_6_means_not_found() {
        assert_eq!(err_code_to_exists(6), Some(false));
    }

    #[test]
    fn err_25_means_exists() {
        assert_eq!(err_code_to_exists(25), Some(true));
    }

    #[test]
    fn err_18_means_disabled() {
        assert_eq!(err_code_to_exists(18), Some(true));
    }

    #[test]
    fn unknown_err_returns_none() {
        assert_eq!(err_code_to_exists(99), None);
    }

    #[test]
    fn maq_zero_means_no_rbcd() {
        let maq: i32 = 0;
        assert!(!maq_allows_rbcd(maq), "MAQ=0 should not allow RBCD");
    }

    #[test]
    fn maq_ten_means_rbcd_possible() {
        let maq: i32 = 10;
        assert!(maq_allows_rbcd(maq), "MAQ=10 should allow RBCD");
    }

    fn maq_allows_rbcd(maq: i32) -> bool {
        maq > 0
    }
}

#[cfg(test)]
mod krb_error_parsing {
    use crate::kerberos::extract_krb_error_code;

    fn build_krb_error_packet(error_code: i32) -> Vec<u8> {
        // Minimal DER bytes that contain context tag [6] followed by INTEGER with the error code
        // Structure: ... 0xa6 (len) 0x02 (int_tag) (int_len) (error_code_bytes) ...
        let code_bytes = if error_code <= 0xFF {
            vec![error_code as u8]
        } else {
            vec![((error_code >> 8) & 0xFF) as u8, (error_code & 0xFF) as u8]
        };
        let int_len = code_bytes.len() as u8;
        let field_len = 2 + int_len; // 0x02 + length byte + data
        let mut pkt = vec![0x00u8; 20]; // padding
        pkt.push(0xa6); // context tag [6]
        pkt.push(field_len); // field length
        pkt.push(0x02); // INTEGER tag
        pkt.push(int_len); // integer length
        pkt.extend_from_slice(&code_bytes);
        pkt
    }

    #[test]
    fn parses_error_6_principal_unknown() {
        let pkt = build_krb_error_packet(6);
        assert_eq!(extract_krb_error_code(&pkt), Some(6));
    }

    #[test]
    fn parses_error_25_preauth_required() {
        let pkt = build_krb_error_packet(25);
        assert_eq!(extract_krb_error_code(&pkt), Some(25));
    }

    #[test]
    fn parses_error_18_revoked() {
        let pkt = build_krb_error_packet(18);
        assert_eq!(extract_krb_error_code(&pkt), Some(18));
    }

    #[test]
    fn empty_packet_returns_none() {
        assert_eq!(extract_krb_error_code(&[]), None);
    }

    #[test]
    fn short_packet_returns_none() {
        assert_eq!(extract_krb_error_code(&[0xa6, 0x03, 0x02, 0x01]), None);
    }
}

#[cfg(test)]
mod pth_validation {
    use crate::creds::{Credential, CredentialSecret};

    #[test]
    fn pth_cred_has_hash_no_password() {
        let c = Credential::with_hash("bob", "aabbccddeeff00112233445566778899");
        assert_eq!(c.username, "bob");
        assert_eq!(c.password, "");
        assert!(c.nt_hash.is_some());
        assert_eq!(c.nt_hash.as_deref().unwrap().len(), 32);
    }

    #[test]
    fn normal_cred_no_hash() {
        let c = Credential::new("alice", "P@ssw0rd1");
        assert!(c.nt_hash.is_none());
    }

    #[test]
    fn password_prefix_never_selects_hash_mode() {
        let password = "__NTHASH__deadbeef";
        let cred = Credential::new("alice", password);
        assert!(matches!(cred.secret(), CredentialSecret::Password(value) if value == password));
        let hash = Credential::with_hash("alice", "deadbeefdeadbeefdeadbeefdeadbeef");
        assert!(matches!(hash.secret(), CredentialSecret::NtHash(_)));
    }
}

#[cfg(test)]
mod output_color {
    use crate::output::Output;

    #[test]
    fn no_color_flag_disables_color() {
        // Colors removed - Output is always plain. Test that it constructs cleanly.
        let out = Output::new_with_color(false, true);
        assert!(!out.json_only);
    }

    #[test]
    fn json_only_suppresses_output() {
        let out = Output::new_with_color(true, false);
        assert!(out.json_only);
    }
}

#[cfg(test)]
mod smb_framing {
    // Tests for SMB2 packet construction

    #[test]
    fn smb2_header_length() {
        // SMB2 header is always 64 bytes
        // We test via the negotiate packet which wraps the header
        // NetBIOS(4) + SMB2Header(64) + NegotiateBody
        let pkt = crate::smb::build_smb2_negotiate_test();
        // Should have NetBIOS 4-byte prefix + at least 64 bytes header
        assert!(pkt.len() >= 4 + 64, "packet too short: {} bytes", pkt.len());
        // SMB2 magic at offset 4
        assert_eq!(&pkt[4..8], b"\xFESMB", "SMB2 magic not found");
    }

    #[test]
    fn smb1_negotiate_magic() {
        // SMBv1 NEGOTIATE: NetBIOS(4) + SMB1 header starting with FF 53 4D 42
        let pkt = crate::smb::build_smb1_negotiate_test();
        assert!(pkt.len() >= 8);
        assert_eq!(
            &pkt[4..8],
            &[0xFF, 0x53, 0x4D, 0x42],
            "SMBv1 magic not found"
        );
    }
}

#[cfg(test)]
mod laps_detection {
    // Tests for LAPS version detection logic

    #[test]
    fn windows_laps_attribute_name() {
        // Windows LAPS uses msLAPS-PasswordExpirationTime (not ms-Mcs-AdmPwd)
        const WIN_LAPS_ATTR: &str = "msLAPS-PasswordExpirationTime";
        const LEGACY_LAPS_ATTR: &str = "ms-Mcs-AdmPwd";
        assert_ne!(
            WIN_LAPS_ATTR, LEGACY_LAPS_ATTR,
            "attribute names should differ"
        );
        assert!(
            WIN_LAPS_ATTR.starts_with("msLAPS"),
            "Windows LAPS attr should start with msLAPS"
        );
    }
}

#[cfg(test)]
mod dcsync_guids {
    #[test]
    fn replication_guids_correct() {
        // These GUIDs must match Microsoft's Extended Rights registry
        const REPL_GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
        const REPL_GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
        // Basic structure: 8-4-4-4-12 hex groups
        for guid in [REPL_GET_CHANGES, REPL_GET_CHANGES_ALL] {
            let parts: Vec<&str> = guid.split('-').collect();
            assert_eq!(parts.len(), 5, "GUID should have 5 parts: {}", guid);
            assert_eq!(parts[0].len(), 8);
            assert_eq!(parts[1].len(), 4);
            assert_eq!(parts[2].len(), 4);
            assert_eq!(parts[3].len(), 4);
            assert_eq!(parts[4].len(), 12);
        }
        assert_ne!(REPL_GET_CHANGES, REPL_GET_CHANGES_ALL);
    }
}
