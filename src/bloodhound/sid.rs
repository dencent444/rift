/// Parse a Windows binary SID (objectSid LDAP attribute) into "S-1-5-21-..." string.
// this returns None instead of panicking on malformed input, but callers
// should log a warning when None is returned - a missing SID means BloodHound
// will silently drop the object from the graph.
pub fn sid_from_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }

    let revision = bytes[0];
    let sub_count = bytes[1] as usize;

    // Windows SIDs always have revision 1; reject anything else to avoid silently
    // producing a malformed SID that BloodHound won't recognise.
    if revision != 1 {
        return None;
    }

    if bytes.len() < 8 + sub_count * 4 {
        return None;
    }

    // Identifier authority is a 48-bit big-endian value in bytes[2..8]
    let authority = (bytes[2] as u64) << 40
        | (bytes[3] as u64) << 32
        | (bytes[4] as u64) << 24
        | (bytes[5] as u64) << 16
        | (bytes[6] as u64) << 8
        | bytes[7] as u64;

    let mut sid = format!("S-{}-{}", revision, authority);

    for i in 0..sub_count {
        let off = 8 + i * 4;
        let sub = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        sid.push_str(&format!("-{}", sub));
    }

    Some(sid)
}

/// Parse a Windows binary GUID (objectGUID) into standard UUID string form.
/// Windows GUIDs have mixed endianness: Data1/2/3 are little-endian, Data4 is big-endian.
#[allow(dead_code)]
pub fn guid_from_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 16 {
        return None;
    }
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1,
        d2,
        d3,
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    ))
}

/// Return domain SID from a full user/computer SID by stripping the last RID component.
/// e.g. "S-1-5-21-111-222-333-500" -> "S-1-5-21-111-222-333"
pub fn domain_sid_from_object_sid(sid: &str) -> Option<String> {
    let last_dash = sid.rfind('-')?;
    if last_dash < 2 {
        return None;
    }
    Some(sid[..last_dash].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sid_parsing() {
        // Known SID: S-1-5-21-... Administrator (RID 500)
        // Encoded as: revision=1, count=5, authority=5,
        // sub-authorities: 21, X, X, X, 500
        let bytes = vec![
            0x01, // revision = 1
            0x05, // sub-authority count = 5
            0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // authority = 5
            0x15, 0x00, 0x00, 0x00, // sub[0] = 21
            0x01, 0x00, 0x00, 0x00, // sub[1] = 1
            0x02, 0x00, 0x00, 0x00, // sub[2] = 2
            0x03, 0x00, 0x00, 0x00, // sub[3] = 3
            0xF4, 0x01, 0x00, 0x00, // sub[4] = 500
        ];
        let sid = sid_from_bytes(&bytes).unwrap();
        assert_eq!(sid, "S-1-5-21-1-2-3-500");

        let domain = domain_sid_from_object_sid(&sid).unwrap();
        assert_eq!(domain, "S-1-5-21-1-2-3");
    }
}
