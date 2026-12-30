//! # Toxi Security
//!
//! Security building blocks for web apps: AES-256-GCM encryption, SHA-2
//! hashing, HMAC signatures, secure random tokens and HTML escaping. The
//! HTML sanitizer is behind the `sanitize` feature.
//!
//! Password hashing, sessions, CSRF and TLS are not here; see `toxi-auth`,
//! `toxi-middleware` and your server.
//!
//! ## Signing a webhook
//!
//! ```
//! use toxi_security::{hmac_sha256, verify_hmac_sha256};
//!
//! let secret = b"shared with the sender, 32+ random bytes";
//! let body = br#"{"event":"payment.succeeded"}"#;
//!
//! let signature = hmac_sha256(secret, body);
//! assert!(verify_hmac_sha256(secret, body, &signature));
//! ```
//!
//! Check signatures with [`verify_hmac_sha256`], not `==`.
//!
//! ## Encrypting a field
//!
//! ```
//! use toxi_security::AesKey;
//!
//! let key = AesKey::generate();
//! let sealed = key.encrypt_with_aad(b"4111111111111111", b"user:42")?;
//! let plain = key.decrypt_with_aad(&sealed, b"user:42")?;
//!
//! assert_eq!(plain, b"4111111111111111");
//! # Ok::<(), toxi_security::SecurityError>(())
//! ```
//!
//! ## A token nobody can guess
//!
//! ```
//! use toxi_security::secure_token;
//!
//! let reset_token = secure_token(32);
//! # let _ = reset_token;
//! ```
//!
//! ## Showing user HTML
//!
//! With `features = ["sanitize"]`:
//!
//! ```
//! # #[cfg(feature = "sanitize")] {
//! use toxi_security::sanitize_html;
//!
//! let safe = sanitize_html(r#"<p onclick="steal()">hi <b>there</b></p>"#);
//! assert_eq!(safe, "<p>hi <b>there</b></p>");
//! # }
//! ```
//!
//! The README lists what each function is safe for, and `examples/` has
//! runnable versions of each task.

#![forbid(unsafe_code)]

// the README shows the sanitizer, so it compiles with that feature on
#[cfg(all(doctest, feature = "sanitize"))]
#[doc = include_str!("../README.md")]
pub struct ReadmeExamples;

/// AES-256-GCM encryption and decryption
pub mod crypto;
/// Hashing and HMAC
pub mod hash;
/// Secure random generation
pub mod random;
/// HTML sanitization and escaping
pub mod sanitize;

/// Re-export of [`encrypt`], [`decrypt`], [`AesKey`]
pub use crypto::{decrypt, encrypt, AesKey};
/// Re-export of the hash and HMAC functions
pub use hash::{
    hmac_sha256, hmac_sha256_bytes, sha256, sha512, verify_hmac_sha256, verify_hmac_sha256_bytes,
};
/// Re-export of the random generators
pub use random::{
    random_alphanumeric, random_bytes, random_hex, random_range, secure_token, try_random_range,
    MIN_TOKEN_BYTES,
};
/// Re-export of [`escape_html`]
pub use sanitize::escape_html;
/// Re-export of [`sanitize_html`] and [`strip_tags`]
#[cfg(feature = "sanitize")]
pub use sanitize::{sanitize_html, strip_tags};

use thiserror::Error;

/// Security errors
#[derive(Error, Debug)]
pub enum SecurityError {
    /// Encryption failed
    #[error("Encryption failed: {0}")]
    EncryptionError(String),

    /// Decryption failed. Wrong key, modified data, or mismatched associated
    /// data; the error does not say which.
    #[error("Decryption failed: {0}")]
    DecryptionError(String),

    /// Invalid key length
    #[error("Invalid key length")]
    InvalidKeyLength,

    /// The key was all zeroes, which is an unset value rather than a key
    #[error("Refusing an all zero key")]
    WeakKey,

    /// Invalid data format
    #[error("Invalid data format")]
    InvalidFormat,

    /// The range had nothing in it
    #[error("Invalid random range: {min}..{max} is empty")]
    InvalidRange { min: u64, max: u64 },
}

/// Security result type alias
pub type Result<T> = std::result::Result<T, SecurityError>;
