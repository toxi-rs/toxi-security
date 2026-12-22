//! Random generation for security use.
//!
//! Everything here draws from a CSPRNG. `rand::rng()` is a ChaCha12 generator
//! seeded from the operating system and reseeded periodically, so output is
//! not predictable from earlier output. Nothing in this module is seedable
//! and nothing is reproducible; that is on purpose.
//!
//! Range sampling is rejection based, not `%`, so there is no modulo bias.
//! The crate turns on rand's `unbiased` feature, which removes the residual
//! bias its default fast path allows.

use crate::{Result, SecurityError};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::Rng;

/// Smallest token [`secure_token`] will produce, in bytes. 128 bits.
///
/// ```
/// use toxi_security::MIN_TOKEN_BYTES;
///
/// assert_eq!(MIN_TOKEN_BYTES, 16);
/// ```
pub const MIN_TOKEN_BYTES: usize = 16;

/// `length` random bytes.
///
/// The returned `Vec` is not wiped when it drops. If these bytes are a key,
/// wrap them in `zeroize::Zeroizing`.
///
/// ```
/// use toxi_security::random_bytes;
///
/// let bytes = random_bytes(32);
/// assert_eq!(bytes.len(), 32);
/// assert_ne!(bytes, random_bytes(32));
///
/// // a length of zero is an empty vec, not an error
/// assert!(random_bytes(0).is_empty());
/// ```
#[must_use]
pub fn random_bytes(length: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let mut bytes = vec![0u8; length];
    rng.fill(&mut bytes[..]);
    bytes
}

/// `length` random **bytes**, hex encoded, so the string is `2 * length`
/// characters. `random_hex(16)` is 128 bits in 32 characters.
///
/// This is the argument people misread. The number you pass is bytes of
/// entropy, and the string that comes back is twice as long.
///
/// ```
/// use toxi_security::random_hex;
///
/// let s = random_hex(16);
/// assert_eq!(s.len(), 32);
/// assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
/// ```
#[must_use]
pub fn random_hex(length: usize) -> String {
    hex::encode(random_bytes(length))
}

/// A URL safe token carrying `bytes * 8` bits of entropy.
///
/// Good for session ids, password reset links, API keys, CSRF tokens:
/// anything an attacker must not be able to guess or enumerate. 32 bytes is
/// a sensible default.
///
/// # Panics
///
/// If `bytes` is below [`MIN_TOKEN_BYTES`]. A token short enough to be
/// guessed is not a secure token, and the argument is nearly always a
/// literal, so this fails on the first call rather than quietly shipping.
///
/// What it gives you is an unguessable string. It is not signed, not bound
/// to an account, and carries no expiry: whatever issued it has to store
/// it, or a hash of it, alongside who it belongs to and when it dies.
///
/// ```
/// use toxi_security::secure_token;
///
/// let token = secure_token(32);
/// assert_eq!(token.len(), 43); // 32 bytes, URL safe base64, unpadded
/// assert!(token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
/// assert_ne!(token, secure_token(32));
/// ```
///
/// ```should_panic
/// toxi_security::secure_token(8);
/// ```
#[must_use]
pub fn secure_token(bytes: usize) -> String {
    assert!(
        bytes >= MIN_TOKEN_BYTES,
        "secure_token needs at least {MIN_TOKEN_BYTES} bytes of entropy, got {bytes}"
    );
    URL_SAFE_NO_PAD.encode(random_bytes(bytes))
}

/// A random alphanumeric string, `length` characters.
///
/// The alphabet is 62 characters, so this is about 5.95 bits per character.
/// For anything secret prefer [`secure_token`]; use this where a human has to
/// read the value back.
///
/// There is no minimum length here, and the alphabet contains `0`, `O`,
/// `1`, `l` and `I`, which a person reading aloud will confuse.
///
/// ```
/// use toxi_security::random_alphanumeric;
///
/// let code = random_alphanumeric(10);
/// assert_eq!(code.len(), 10);
/// assert!(code.chars().all(|c| c.is_ascii_alphanumeric()));
/// ```
#[must_use]
pub fn random_alphanumeric(length: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();

    (0..length)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// A uniform random number in the half open range `min..max`.
///
/// # Panics
///
/// If the range is empty, which includes `min == max` and `min > max`. There
/// is no value in `5..5` to return. Use [`try_random_range`] where the bounds
/// come from outside the program.
///
/// ```
/// use toxi_security::random_range;
///
/// let jitter = random_range(100, 500);
/// assert!((100..500).contains(&jitter));
/// ```
///
/// ```should_panic
/// toxi_security::random_range(5, 5);
/// ```
#[must_use]
pub fn random_range(min: u64, max: u64) -> u64 {
    match try_random_range(min, max) {
        Ok(n) => n,
        Err(_) => panic!("random_range called with the empty range {min}..{max}"),
    }
}

/// A uniform random number in the half open range `min..max`.
///
/// # Errors
///
/// [`SecurityError::InvalidRange`] if the range is empty, which is both
/// `min == max` and `min > max`.
///
/// ```
/// use toxi_security::{try_random_range, SecurityError};
///
/// assert!(try_random_range(0, 10)? < 10);
///
/// assert!(matches!(
///     try_random_range(5, 5),
///     Err(SecurityError::InvalidRange { min: 5, max: 5 })
/// ));
/// assert!(try_random_range(6, 5).is_err());
/// # Ok::<(), SecurityError>(())
/// ```
pub fn try_random_range(min: u64, max: u64) -> Result<u64> {
    if min >= max {
        return Err(SecurityError::InvalidRange { min, max });
    }
    let mut rng = rand::rng();
    Ok(rng.random_range(min..max))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_bytes() {
        let bytes = random_bytes(32);
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn test_random_hex() {
        let hex_str = random_hex(16);
        assert_eq!(hex_str.len(), 32); // 16 bytes = 32 hex chars
    }

    #[test]
    fn test_secure_token() {
        let token = secure_token(32);
        // Base64 encoded 32 bytes is about 43 chars
        assert!(token.len() > 40);
    }

    #[test]
    fn test_random_range() {
        for _ in 0..100 {
            let n = random_range(10, 20);
            assert!((10..20).contains(&n));
        }
    }

    #[test]
    fn test_try_random_range_validation() {
        assert!(try_random_range(5, 6).is_ok());
        assert!(try_random_range(5, 5).is_err());
        assert!(try_random_range(6, 5).is_err());
    }

    #[test]
    fn alphanumeric_stays_in_alphabet() {
        let s = random_alphanumeric(256);
        assert_eq!(s.len(), 256);
        assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
    }
}
