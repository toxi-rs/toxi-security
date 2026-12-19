//! Authenticated encryption with AES-256-GCM.
//!
//! Every message gets a fresh 96 bit nonce drawn from the OS, written in
//! front of the ciphertext. GCM is an AEAD, so a modified ciphertext fails to
//! decrypt rather than returning garbage.
//!
//! # Limits that are yours to respect
//!
//! Random 96 bit nonces are only safe for a bounded number of messages under
//! one key. Stay under 2^32 messages per key, around four billion. Past that
//! the chance of drawing the same nonce twice stops being negligible, and two
//! messages sharing a nonce under GCM leak the xor of their plaintexts *and*
//! the authentication key, which lets an attacker forge any message they
//! like. Rotate keys long before that.
//!
//! GCM also caps a single message at just under 64 GiB. Do not stream a file
//! through this; encrypt fields and records.

use crate::{Result, SecurityError};
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use zeroize::Zeroizing;

/// Nonce length in bytes. 96 bits, the only size GCM is fast and safe at.
pub const NONCE_LEN: usize = 12;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;

/// An AES-256-GCM key.
///
/// The expanded key is wiped when the value drops. The bytes you passed to
/// [`AesKey::from_bytes`] are still yours to wipe.
pub struct AesKey {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for AesKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AesKey(redacted)")
    }
}

impl AesKey {
    /// Build a key from exactly 32 bytes.
    ///
    /// # Errors
    ///
    /// [`SecurityError::InvalidKeyLength`] if the slice is not 32 bytes, and
    /// [`SecurityError::WeakKey`] if it is all zeroes. An all zero key is
    /// almost always an unset config value or a zeroed buffer, never a real
    /// key, so it is refused rather than used.
    pub fn from_bytes(key: &[u8]) -> Result<Self> {
        if key.len() != KEY_LEN {
            return Err(SecurityError::InvalidKeyLength);
        }
        if key.iter().all(|&b| b == 0) {
            return Err(SecurityError::WeakKey);
        }

        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| SecurityError::EncryptionError(e.to_string()))?;

        Ok(Self { cipher })
    }

    /// Generate a key you cannot export. Useful for a process lifetime key,
    /// useless for anything you need to decrypt after a restart. For that,
    /// use [`AesKey::generate_bytes`] and store the bytes somewhere safe.
    #[must_use]
    pub fn generate() -> Self {
        let cipher = Aes256Gcm::new(&Aes256Gcm::generate_key(&mut OsRng));
        Self { cipher }
    }

    /// Generate 32 key bytes from the OS CSPRNG, wiped on drop.
    #[must_use]
    pub fn generate_bytes() -> Zeroizing<[u8; KEY_LEN]> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(key.as_mut());
        key
    }

    /// Encrypt. Output is `nonce || ciphertext || tag`.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal(plaintext, b"")
    }

    /// Encrypt and bind the result to `aad`.
    ///
    /// The associated data is not encrypted and not stored. Decryption only
    /// succeeds when the same `aad` is supplied again, so this is how you stop
    /// a ciphertext being moved somewhere it does not belong. Encrypting a
    /// column with the row id as `aad` means a row copied over another row
    /// fails to decrypt instead of silently reading as the attacker's value.
    pub fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.seal(plaintext, aad)
    }

    /// Decrypt output of [`AesKey::encrypt`].
    ///
    /// # Errors
    ///
    /// [`SecurityError::DecryptionError`] if the key is wrong, the data was
    /// modified, or the `aad` does not match. The error never says which.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.open(ciphertext, b"")
    }

    /// Decrypt output of [`AesKey::encrypt_with_aad`], with the same `aad`.
    pub fn decrypt_with_aad(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.open(ciphertext, aad)
    }

    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .map_err(|e| SecurityError::EncryptionError(e.to_string()))?;

        let mut result = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend(ciphertext);

        Ok(result)
    }

    fn open(&self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < NONCE_LEN {
            return Err(SecurityError::InvalidFormat);
        }

        let (nonce_bytes, encrypted) = ciphertext.split_at(NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);

        self.cipher
            .decrypt(nonce, Payload { msg: encrypted, aad })
            .map_err(|e| SecurityError::DecryptionError(e.to_string()))
    }
}

/// Encrypt with a 32 byte key, base64 (standard alphabet) out.
///
/// Builds the key schedule on every call. If you are encrypting more than a
/// handful of values, keep an [`AesKey`] instead.
pub fn encrypt(key: &[u8], plaintext: &[u8]) -> Result<String> {
    let aes_key = AesKey::from_bytes(key)?;
    let encrypted = aes_key.encrypt(plaintext)?;
    Ok(STANDARD.encode(&encrypted))
}

/// Decrypt what [`encrypt`] produced.
pub fn decrypt(key: &[u8], ciphertext: &str) -> Result<Vec<u8>> {
    let aes_key = AesKey::from_bytes(key)?;
    let encrypted = STANDARD
        .decode(ciphertext)
        .map_err(|_| SecurityError::InvalidFormat)?;
    aes_key.decrypt(&encrypted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key = AesKey::generate();
        let plaintext = b"Hello, World!";

        let encrypted = key.encrypt(plaintext).unwrap();
        let decrypted = key.decrypt(&encrypted).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_convenience_functions() {
        let key = AesKey::generate_bytes();
        let plaintext = b"Secret message";

        let encrypted = encrypt(key.as_ref(), plaintext).unwrap();
        let decrypted = decrypt(key.as_ref(), &encrypted).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn zero_key_refused() {
        assert!(matches!(
            AesKey::from_bytes(&[0u8; 32]),
            Err(SecurityError::WeakKey)
        ));
    }

    #[test]
    fn aad_must_match() {
        let key = AesKey::generate();
        let sealed = key.encrypt_with_aad(b"balance", b"row-7").unwrap();

        assert_eq!(key.decrypt_with_aad(&sealed, b"row-7").unwrap(), b"balance");
        assert!(key.decrypt_with_aad(&sealed, b"row-8").is_err());
        assert!(key.decrypt(&sealed).is_err());
    }

    #[test]
    fn debug_does_not_leak() {
        let key = AesKey::generate();
        assert_eq!(format!("{key:?}"), "AesKey(redacted)");
    }

    #[test]
    fn truncated_input_is_rejected() {
        let key = AesKey::generate();
        assert!(key.decrypt(b"short").is_err());
        assert!(key.decrypt(&[0u8; NONCE_LEN]).is_err());
    }
}
