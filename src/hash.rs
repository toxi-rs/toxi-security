//! Hashing and message authentication.
//!
//! These are plain hashes. **Do not hash passwords with them.** SHA-2 is
//! built to be fast, which is the opposite of what a password needs. Use
//! Argon2 or bcrypt, which `toxi-auth` already wires up.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

type HmacSha256 = Hmac<Sha256>;

/// SHA-256 of `data`, lowercase hex.
#[must_use]
pub fn sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// SHA-512 of `data`, lowercase hex.
#[must_use]
pub fn sha512(data: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// HMAC-SHA256 of `data` under `key`, lowercase hex.
///
/// Do not compare the return value with `==` to check a signature someone
/// sent you. String equality stops at the first differing byte, and the time
/// that takes is enough to recover a valid signature one byte at a time. Use
/// [`verify_hmac_sha256`].
///
/// Any key length is accepted because HMAC is defined for any key length. An
/// empty key is accepted too and authenticates nothing; use at least 32
/// random bytes.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac_sha256_bytes(key, data))
}

/// HMAC-SHA256 as raw bytes, for signatures carried as base64 or binary.
#[must_use]
pub fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Check a hex signature against `data` in constant time.
///
/// The comparison goes through `Mac::verify_slice`, which compares with
/// `subtle`'s `ConstantTimeEq` over the full tag, so the time it takes does
/// not depend on how much of the signature was right.
///
/// Returns false for a signature that is not hex or not 32 bytes long. That
/// check is on the attacker supplied length only and leaks nothing about the
/// real tag.
#[must_use]
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], signature: &str) -> bool {
    let Ok(provided) = hex::decode(signature) else {
        return false;
    };
    verify_hmac_sha256_bytes(key, data, &provided)
}

/// Same as [`verify_hmac_sha256`] for a raw, already decoded tag.
#[must_use]
pub fn verify_hmac_sha256_bytes(key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(data);
    mac.verify_slice(signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let hash = sha256(b"hello");
        assert_eq!(hash.len(), 64); // 256 bits = 32 bytes = 64 hex chars
    }

    #[test]
    fn test_sha512() {
        let hash = sha512(b"hello");
        assert_eq!(hash.len(), 128); // 512 bits = 64 bytes = 128 hex chars
    }

    #[test]
    fn test_hmac() {
        let key = b"secret-key";
        let data = b"message";

        let sig = hmac_sha256(key, data);
        assert!(verify_hmac_sha256(key, data, &sig));
        assert!(!verify_hmac_sha256(key, b"other", &sig));
    }

    #[test]
    fn test_hmac_invalid_hex_signature() {
        assert!(!verify_hmac_sha256(b"k", b"m", "not-hex"));
    }

    #[test]
    fn raw_and_hex_agree() {
        let raw = hmac_sha256_bytes(b"k", b"m");
        assert_eq!(hex::encode(raw), hmac_sha256(b"k", b"m"));
        assert!(verify_hmac_sha256_bytes(b"k", b"m", &raw));
        assert!(!verify_hmac_sha256_bytes(b"k", b"m", &raw[..31]));
    }
}
