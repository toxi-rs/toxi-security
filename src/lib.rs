//! # Toxi Security
//!
//! Four things a web application needs and should not write itself:
//! authenticated encryption, hashing and HMAC, random tokens, and HTML
//! sanitizing.
//!
//! What this crate is **not**: it is not password hashing (use Argon2 or
//! bcrypt through `toxi-auth`), not sessions or CSRF middleware (also
//! `toxi-auth` and `toxi-middleware`), not a TLS stack, and not a key
//! management system. It encrypts with a key you give it and stores nothing.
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
//! Verify with [`verify_hmac_sha256`], never by comparing strings.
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
//! ```
//!
//! ## Rendering user HTML
//!
//! ```
//! use toxi_security::sanitize_html;
//!
//! let safe = sanitize_html(r#"<p onclick="steal()">hi <b>there</b></p>"#);
//! assert_eq!(safe, "<p>hi <b>there</b></p>");
//! ```
//!
//! Longer, runnable versions of all four are in `examples/`, and the README
//! says, primitive by primitive, what each one protects against and what it
//! does not.

#![forbid(unsafe_code)]

#[cfg(doctest)]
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
/// Re-export of [`sanitize_html`], [`escape_html`], [`strip_tags`]
pub use sanitize::{escape_html, sanitize_html, strip_tags};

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
