//! Pure byte-level logic, deliberately free of web APIs.
//!
//! Everything here is ordinary Rust: no `web-sys`, no `leptos`, no DOM. That
//! is the point — these are the functions that encode the wire format, and
//! they can be unit tested on any machine without a browser or a wasm
//! toolchain. Keep it that way: if a change here needs `window()`, it belongs
//! somewhere else.

use sha2::{Digest, Sha256};

// ------------------------------------------------------------------- base64
// Hand-rolled to avoid a dependency for two functions.

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(triple >> 18) as usize & 0x3f] as char);
        out.push(B64[(triple >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            B64[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a') as u32 + 26),
        b'0'..=b'9' => Some((c - b'0') as u32 + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for quad in bytes.chunks(4) {
        let mut vals = [0u32; 4];
        let mut pad = 0usize;
        for (i, &c) in quad.iter().enumerate() {
            if c == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                vals[i] = b64_value(c)?;
            }
        }
        let triple = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((triple >> 16) as u8);
        if pad < 2 {
            out.push((triple >> 8) as u8);
        }
        if pad < 1 {
            out.push(triple as u8);
        }
    }
    Some(out)
}

// -------------------------------------------------- MQTT remaining length
// The variable-length integer at the head of every MQTT packet: 7 bits per
// byte, high bit means "another byte follows", maximum four bytes.

pub fn encode_len(mut len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out
}

pub fn read_len(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let mut multiplier = 1usize;
    let mut value = 0usize;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        value += ((byte & 0x7f) as usize) * multiplier;
        if byte & 0x80 == 0 {
            break;
        }
        multiplier *= 128;
        if multiplier > 128 * 128 * 128 {
            return None;
        }
    }
    Some(value)
}

// ------------------------------------------------------- attachment ids

/// Content address: first 16 hex chars of SHA-256. Identical files dedupe,
/// and the id is what binds an encrypted blob to its content.
pub fn att_id(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ------------------------------------------------------------------- tests
//
// These are the functions that have actually broken things. Run them with
// `cargo test` once this file has a host-testable target; see the README.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_every_length_up_to_64() {
        for len in 0..=64usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 % 251) as u8).collect();
            let encoded = b64_encode(&data);
            assert_eq!(encoded.len(), data.len().div_ceil(3) * 4, "length {len}");
            let decoded = b64_decode(&encoded).expect("decode");
            assert_eq!(decoded, data, "round trip at length {len}");
        }
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(b64_encode(b""), "");
        assert_eq!(b64_encode(b"f"), "Zg==");
        assert_eq!(b64_encode(b"fo"), "Zm8=");
        assert_eq!(b64_encode(b"foo"), "Zm9v");
        assert_eq!(b64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(b64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn base64_rejects_bad_input() {
        assert!(b64_decode("abc").is_none(), "length not a multiple of 4");
        assert!(b64_decode("ab!d").is_none(), "invalid character");
    }

    #[test]
    fn varint_round_trips_across_all_byte_widths() {
        // 1 byte, 2 bytes, 3 bytes and the 4-byte maximum
        for value in [0usize, 1, 127, 128, 16_383, 16_384, 2_097_151, 268_435_455] {
            let encoded = encode_len(value);
            assert!(
                encoded.len() <= 4,
                "value {value} encoded to {} bytes",
                encoded.len()
            );
            let mut pos = 0usize;
            assert_eq!(read_len(&encoded, &mut pos), Some(value), "value {value}");
            assert_eq!(pos, encoded.len(), "consumed everything for {value}");
        }
    }

    #[test]
    fn varint_rejects_five_byte_encoding() {
        // 0x80 x4 then a terminator would be five bytes: invalid in MQTT.
        let bytes = [0x80u8, 0x80, 0x80, 0x80, 0x00];
        let mut pos = 0usize;
        assert_eq!(read_len(&bytes, &mut pos), None);
    }

    #[test]
    fn varint_handles_truncation() {
        let bytes = [0x80u8];
        let mut pos = 0usize;
        assert_eq!(read_len(&bytes, &mut pos), None);
    }

    #[test]
    fn attachment_id_is_stable_and_content_addressed() {
        let a = att_id(b"hello world");
        assert_eq!(a.len(), 16, "16 hex chars");
        assert_eq!(a, att_id(b"hello world"), "same bytes, same id");
        assert_ne!(a, att_id(b"hello worle"), "different bytes, different id");
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
