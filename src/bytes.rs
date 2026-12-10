// Small helpers for bytes, hex and SHA-256.
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub fn sha256(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

// Lowercase or uppercase hex to bytes. None if it isn't hex.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    text.as_bytes().chunks(2).map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?)).collect()
}

pub fn hash_from_hex(text: &str) -> Option<Hash> {
    unhex(text)?.try_into().ok()
}

// A whole number written biggest byte first, at most 16 bytes.
pub fn be(bytes: &[u8]) -> u128 {
    bytes.iter().fold(0u128, |sum, byte| (sum << 8) | *byte as u128)
}

pub fn address(bytes: &[u8]) -> String {
    format!("0x{}", hex(bytes))
}
