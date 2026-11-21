use crate::recon::sddl::{
    parse_dacl, AceType, RIGHT_ADS_CREATE_CHILD, RIGHT_ADS_WRITE_PROP, RIGHT_DS_CONTROL_ACCESS,
    RIGHT_GENERIC_ALL, RIGHT_GENERIC_WRITE, RIGHT_WRITE_DACL, RIGHT_WRITE_OWNER,
};
use std::collections::HashMap;

fn mask_to_right_name(mask: u32) -> Option<&'static str> {
    if mask & RIGHT_GENERIC_ALL != 0 || mask == 0x000F_01FF {
        return Some("GenericAll");
    }
    if mask & RIGHT_WRITE_DACL != 0 {
        return Some("WriteDacl");
    }
    if mask & RIGHT_WRITE_OWNER != 0 {
        return Some("WriteOwner");
    }
    if mask & RIGHT_GENERIC_WRITE != 0 {
        return Some("GenericWrite");
    }
    if mask & RIGHT_DS_CONTROL_ACCESS != 0 {
        return Some("ExtendedRight");
    }
    if mask & RIGHT_ADS_WRITE_PROP != 0 {
        return Some("WriteProperty");
    }
    if mask & RIGHT_ADS_CREATE_CHILD != 0 {
        return Some("AddMember");
    }
    None
}

pub(super) fn aces_from_sd(
    sd_bytes: &[u8],
    dn_map: &HashMap<String, (String, String)>,
) -> Vec<serde_json::Value> {
    let aces = parse_dacl(sd_bytes);
    let mut out = Vec::new();
    for ace in &aces {
        if !matches!(ace.ace_type, AceType::Allow | AceType::AllowObject) {
            continue;
        }
        let right_name = match mask_to_right_name(ace.mask) {
            Some(r) => r,
            None => continue,
        };
        // Resolve principal type from dn_map (keyed by DN); fall back to SID lookup
        let principal_type = dn_map
            .values()
            .find(|(sid, _)| sid == &ace.trustee_sid)
            .map(|(_, t)| t.as_str())
            .unwrap_or("Base");
        out.push(serde_json::json!({
            "RightName": right_name,
            "IsInherited": false,
            "PrincipalSID": ace.trustee_sid,
            "PrincipalType": principal_type,
        }));
    }
    out
}
