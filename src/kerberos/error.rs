/// Extract the error-code integer from a raw KRB-ERROR packet.
/// Scans for context tag [6] (0xa6) followed by INTEGER (0x02).
pub(crate) fn extract_krb_error_code(raw: &[u8]) -> Option<i32> {
    // Walk the DER bytes looking for tag 0xa6 (context [6] constructed) -> 0x02 (integer)
    for i in 0..raw.len().saturating_sub(4) {
        if raw[i] == 0xa6 {
            // next: length byte, then 0x02 (INTEGER tag), then length, then value
            let _field_len = raw[i + 1] as usize;
            if i + 2 < raw.len() && raw[i + 2] == 0x02 {
                let int_len = raw[i + 3] as usize;
                if int_len == 0 || int_len > 4 || i + 4 + int_len > raw.len() {
                    continue;
                }
                let mut val: i32 = 0;
                for j in 0..int_len {
                    val = (val << 8) | (raw[i + 4 + j] as i32);
                }
                return Some(val);
            }
        }
    }
    None
}
