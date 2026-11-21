/// Format a 16-byte GUID as uppercase string: {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
pub(super) fn format_guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return format!("GUID-{}", hex::encode(b));
    }
    // GUID bytes are stored in mixed-endian order in AD
    format!(
        "{{{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        b[3], b[2], b[1], b[0],
        b[5], b[4],
        b[7], b[6],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}
