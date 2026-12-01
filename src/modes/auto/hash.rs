/// Fast AS-REP hash verification using the krb5asrep RC4 format.
/// Returns true only if the MD4/HMAC-MD5 matches the candidate password.
/// This is a simplified check - for production use hashcat/john.
pub(super) fn verify_asrep_hash(hash: &str, password: &str) -> bool {
    // Format: $krb5asrep$23$user@DOMAIN:SALT$HASH
    // We can't do a proper RC4-HMAC check without the full KRB5 crypto stack.
    // The kerberos_crypto crate provides this:
    // RC4_HMAC etype = 23 (0x17)
    if let Ok(cipher) = kerberos_crypto::new_kerberos_cipher(23) {
        // Extract encrypted data from hash string
        let parts: Vec<&str> = hash.splitn(5, '$').collect();
        if parts.len() < 5 {
            return false;
        }
        let after_colon = parts[4]; // "SALT$HASH" portion
        if let Some((_salt, enc_hex)) = after_colon.split_once('$') {
            if let Ok(enc_bytes) = hex::decode(enc_hex) {
                // Derive key from password using Unicode encoding
                let key: Vec<u8> = {
                    let wide: Vec<u16> = password.encode_utf16().collect();
                    let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                    // RC4 key = MD4(password_unicode)
                    let digest = md4_hash(&bytes);
                    digest.to_vec()
                };
                // Try decrypt - if it doesn't panic and returns valid data, it's correct
                return cipher
                    .decrypt(&key, 7 /* AS-REP EncryptedData */, &enc_bytes)
                    .is_ok();
            }
        }
    }
    false
}

/// Minimal MD4 implementation for AS-REP crack (NT hash derivation).
/// NT hash = MD4(password_utf16le)
fn md4_hash(input: &[u8]) -> [u8; 16] {
    // MD4 constants
    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;

    // Pad to 64-byte blocks
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for block in msg.as_chunks::<16>().0 {
        let x: Vec<u32> = block
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .collect();
        if x.len() < 4 {
            continue;
        }

        let (aa, bb, cc, dd) = (a, b, c, d);

        macro_rules! f {
            ($x:expr,$y:expr,$z:expr) => {
                ($x & $y) | ((!$x) & $z)
            };
        }
        macro_rules! g {
            ($x:expr,$y:expr,$z:expr) => {
                ($x & $y) | ($x & $z) | ($y & $z)
            };
        }
        macro_rules! h {
            ($x:expr,$y:expr,$z:expr) => {
                $x ^ $y ^ $z
            };
        }
        macro_rules! r1 {
            ($a:expr,$b:expr,$c:expr,$d:expr,$k:expr,$s:expr) => {
                $a = ($a.wrapping_add(f!($b, $c, $d)).wrapping_add($k)).rotate_left($s)
            };
        }
        macro_rules! r2 {
            ($a:expr,$b:expr,$c:expr,$d:expr,$k:expr,$s:expr) => {
                $a = ($a
                    .wrapping_add(g!($b, $c, $d))
                    .wrapping_add($k)
                    .wrapping_add(0x5A827999))
                .rotate_left($s)
            };
        }
        macro_rules! r3 {
            ($a:expr,$b:expr,$c:expr,$d:expr,$k:expr,$s:expr) => {
                $a = ($a
                    .wrapping_add(h!($b, $c, $d))
                    .wrapping_add($k)
                    .wrapping_add(0x6ED9EBA1))
                .rotate_left($s)
            };
        }

        let xi = |i: usize| *x.get(i % x.len()).unwrap_or(&0);

        r1!(a, b, c, d, xi(0), 3);
        r1!(d, a, b, c, xi(1), 7);
        r1!(c, d, a, b, xi(2), 11);
        r1!(b, c, d, a, xi(3), 19);
        r1!(a, b, c, d, xi(4), 3);
        r1!(d, a, b, c, xi(5), 7);
        r1!(c, d, a, b, xi(6), 11);
        r1!(b, c, d, a, xi(7), 19);
        r1!(a, b, c, d, xi(8), 3);
        r1!(d, a, b, c, xi(9), 7);
        r1!(c, d, a, b, xi(10), 11);
        r1!(b, c, d, a, xi(11), 19);
        r1!(a, b, c, d, xi(12), 3);
        r1!(d, a, b, c, xi(13), 7);
        r1!(c, d, a, b, xi(14), 11);
        r1!(b, c, d, a, xi(15), 19);

        r2!(a, b, c, d, xi(0), 3);
        r2!(d, a, b, c, xi(4), 5);
        r2!(c, d, a, b, xi(8), 9);
        r2!(b, c, d, a, xi(12), 13);
        r2!(a, b, c, d, xi(1), 3);
        r2!(d, a, b, c, xi(5), 5);
        r2!(c, d, a, b, xi(9), 9);
        r2!(b, c, d, a, xi(13), 13);
        r2!(a, b, c, d, xi(2), 3);
        r2!(d, a, b, c, xi(6), 5);
        r2!(c, d, a, b, xi(10), 9);
        r2!(b, c, d, a, xi(14), 13);
        r2!(a, b, c, d, xi(3), 3);
        r2!(d, a, b, c, xi(7), 5);
        r2!(c, d, a, b, xi(11), 9);
        r2!(b, c, d, a, xi(15), 13);

        r3!(a, b, c, d, xi(0), 3);
        r3!(d, a, b, c, xi(8), 9);
        r3!(c, d, a, b, xi(4), 11);
        r3!(b, c, d, a, xi(12), 15);
        r3!(a, b, c, d, xi(2), 3);
        r3!(d, a, b, c, xi(10), 9);
        r3!(c, d, a, b, xi(6), 11);
        r3!(b, c, d, a, xi(14), 15);
        r3!(a, b, c, d, xi(1), 3);
        r3!(d, a, b, c, xi(9), 9);
        r3!(c, d, a, b, xi(5), 11);
        r3!(b, c, d, a, xi(13), 15);
        r3!(a, b, c, d, xi(3), 3);
        r3!(d, a, b, c, xi(11), 9);
        r3!(c, d, a, b, xi(7), 11);
        r3!(b, c, d, a, xi(15), 15);

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..].copy_from_slice(&d.to_le_bytes());
    out
}
