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
///
/// A sealed message is `NONCE_LEN` bytes of nonce, then the ciphertext,
/// then a 16 byte tag, so it is 28 bytes longer than the plaintext.
///
/// ```
/// use toxi_security::crypto::{AesKey, NONCE_LEN};
///
/// let key = AesKey::generate();
/// let sealed = key.encrypt(b"twelve bytes")?;
/// assert_eq!(sealed.len(), NONCE_LEN + 12 + 16);
/// # Ok::<(), toxi_security::SecurityError>(())
/// ```
pub const NONCE_LEN: usize = 12;

/// Key length in bytes.
///
/// ```
/// use toxi_security::crypto::KEY_LEN;
///
/// assert_eq!(KEY_LEN, 32);
/// ```
pub const KEY_LEN: usize = 32;

/// An AES-256-GCM key.
///
/// The expanded key is wiped when the value drops. The bytes you passed to
/// [`AesKey::from_bytes`] are still yours to wipe.
///
/// Build it once and keep it. The key schedule is derived on construction,
/// so a new `AesKey` per value is work you are paying for twice.
///
/// ```
/// use toxi_security::AesKey;
///
/// let key = AesKey::generate();
/// let sealed = key.encrypt(b"over the wire")?;
/// assert_eq!(key.decrypt(&sealed)?, b"over the wire");
///
/// // and it does not print itself
/// assert_eq!(format!("{key:?}"), "AesKey(redacted)");
/// # Ok::<(), toxi_security::SecurityError>(())
/// ```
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
    ///
    /// Nothing else is checked. A key of 32 ASCII characters out of a
    /// config file is accepted and carries whatever entropy that string
    /// had, which is a long way under 256 bits. Store 32 random bytes,
    /// base64 or hex encoded, and decode them here.
    ///
    /// ```
    /// use toxi_security::{AesKey, SecurityError};
    ///
    /// assert!(AesKey::from_bytes(&[7u8; 32]).is_ok());
    ///
    /// assert!(matches!(
    ///     AesKey::from_bytes(&[0u8; 32]),
    ///     Err(SecurityError::WeakKey)
    /// ));
    /// assert!(matches!(
    ///     AesKey::from_bytes(&[7u8; 16]),
    ///     Err(SecurityError::InvalidKeyLength)
    /// ));
    /// ```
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
    ///
    /// ```
    /// use toxi_security::AesKey;
    ///
    /// let key = AesKey::generate();
    /// let sealed = key.encrypt(b"session scratch")?;
    /// assert_eq!(key.decrypt(&sealed)?, b"session scratch");
    ///
    /// // a second key cannot read the first one's output
    /// assert!(AesKey::generate().decrypt(&sealed).is_err());
    /// # Ok::<(), toxi_security::SecurityError>(())
    /// ```
    #[must_use]
    pub fn generate() -> Self {
        let cipher = Aes256Gcm::new(&Aes256Gcm::generate_key(&mut OsRng));
        Self { cipher }
    }

    /// Generate 32 key bytes from the OS CSPRNG, wiped on drop.
    ///
    /// These are the bytes to store, in a secrets manager or an environment
    /// variable, so the same key comes back after a restart.
    ///
    /// ```
    /// use toxi_security::{crypto::KEY_LEN, AesKey};
    ///
    /// let bytes = AesKey::generate_bytes();
    /// assert_eq!(bytes.len(), KEY_LEN);
    ///
    /// let key = AesKey::from_bytes(bytes.as_ref())?;
    /// let sealed = key.encrypt(b"survives a restart")?;
    ///
    /// // later, same bytes, same plaintext
    /// let again = AesKey::from_bytes(bytes.as_ref())?;
    /// assert_eq!(again.decrypt(&sealed)?, b"survives a restart");
    /// # Ok::<(), toxi_security::SecurityError>(())
    /// ```
    #[must_use]
    pub fn generate_bytes() -> Zeroizing<[u8; KEY_LEN]> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(key.as_mut());
        key
    }

    /// Encrypt. Output is `nonce || ciphertext || tag`.
    ///
    /// The nonce is drawn fresh from the OS for every call, so encrypting
    /// the same plaintext twice gives two different ciphertexts and an
    /// observer learns nothing by comparing them.
    ///
    /// ```
    /// use toxi_security::AesKey;
    ///
    /// let key = AesKey::generate();
    /// assert_ne!(key.encrypt(b"same")?, key.encrypt(b"same")?);
    /// # Ok::<(), toxi_security::SecurityError>(())
    /// ```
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
    ///
    /// ```
    /// use toxi_security::AesKey;
    ///
    /// let key = AesKey::generate();
    /// let sealed = key.encrypt_with_aad(b"4111111111111111", b"user:42")?;
    ///
    /// assert_eq!(key.decrypt_with_aad(&sealed, b"user:42")?, b"4111111111111111");
    ///
    /// // moved to another user, it no longer opens
    /// assert!(key.decrypt_with_aad(&sealed, b"user:43").is_err());
    /// // and neither does reading it without the binding
    /// assert!(key.decrypt(&sealed).is_err());
    /// # Ok::<(), toxi_security::SecurityError>(())
    /// ```
    pub fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.seal(plaintext, aad)
    }

    /// Decrypt output of [`AesKey::encrypt`].
    ///
    /// # Errors
    ///
    /// [`SecurityError::DecryptionError`] if the key is wrong, the data was
    /// modified, or the `aad` does not match. The error never says which.
    /// [`SecurityError::InvalidFormat`] if the input is shorter than a
    /// nonce.
    ///
    /// ```
    /// use toxi_security::AesKey;
    ///
    /// let key = AesKey::generate();
    /// let mut sealed = key.encrypt(b"do not touch")?;
    ///
    /// // flip one bit anywhere and the tag no longer checks out
    /// let last = sealed.len() - 1;
    /// sealed[last] ^= 1;
    /// assert!(key.decrypt(&sealed).is_err());
    /// # Ok::<(), toxi_security::SecurityError>(())
    /// ```
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.open(ciphertext, b"")
    }

    /// Decrypt output of [`AesKey::encrypt_with_aad`], with the same `aad`.
    ///
    /// The associated data is not carried in the ciphertext, so you have to
    /// know it here. Pass the same bytes, or decryption fails the way a
    /// wrong key does.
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
///
/// ```
/// use toxi_security::{decrypt, encrypt, AesKey};
///
/// let key = AesKey::generate_bytes();
/// let sealed = encrypt(key.as_ref(), b"a config value")?;
///
/// // base64, so it goes in a text column or a JSON field as it is
/// assert_eq!(decrypt(key.as_ref(), &sealed)?, b"a config value");
/// # Ok::<(), toxi_security::SecurityError>(())
/// ```
pub fn encrypt(key: &[u8], plaintext: &[u8]) -> Result<String> {
    let aes_key = AesKey::from_bytes(key)?;
    let encrypted = aes_key.encrypt(plaintext)?;
    Ok(STANDARD.encode(&encrypted))
}

/// Decrypt what [`encrypt`] produced.
///
/// # Errors
///
/// [`SecurityError::InvalidFormat`] if the string is not standard base64,
/// and everything [`AesKey::decrypt`] can return beyond that.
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
