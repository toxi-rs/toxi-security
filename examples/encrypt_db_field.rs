//! Encrypting one column before it goes in the database.
//!
//! Run with: cargo run --example encrypt_db_field
//!
//! The key lives in your secret store or environment, never in the database
//! holding the ciphertext. If both sit in the same backup, encrypting the
//! column bought you nothing.
//!
//! The row id goes in as associated data. It is not encrypted and not
//! stored; decryption only succeeds when the same value is supplied again.
//! Without it, an attacker with write access to the table can copy their own
//! encrypted row over yours and the application decrypts it happily, because
//! the ciphertext is perfectly valid. It is just valid for the wrong row.

use toxi_security::{AesKey, SecurityError};

struct Row {
    id: u64,
    ssn_encrypted: Vec<u8>,
}

fn store(key: &AesKey, id: u64, ssn: &str) -> Result<Row, SecurityError> {
    Ok(Row {
        id,
        ssn_encrypted: key.encrypt_with_aad(ssn.as_bytes(), &id.to_be_bytes())?,
    })
}

fn load(key: &AesKey, row: &Row) -> Result<String, SecurityError> {
    let plain = key.decrypt_with_aad(&row.ssn_encrypted, &row.id.to_be_bytes())?;
    String::from_utf8(plain).map_err(|_| SecurityError::InvalidFormat)
}

fn main() -> Result<(), SecurityError> {
    // In production: read 32 bytes from your secret store and use
    // AesKey::from_bytes. AesKey::generate_bytes makes a new one, wiped on
    // drop, which you have to persist somewhere before the process exits.
    let key_bytes = AesKey::generate_bytes();
    let key = AesKey::from_bytes(key_bytes.as_ref())?;

    let row = store(&key, 42, "123-45-6789")?;
    println!("stored {} bytes of ciphertext", row.ssn_encrypted.len());
    println!("read back: {}", load(&key, &row)?);

    // the same plaintext under the same key encrypts differently every time,
    // because the nonce is fresh, so nobody can tell two rows match
    let again = store(&key, 42, "123-45-6789")?;
    assert_ne!(row.ssn_encrypted, again.ssn_encrypted);
    println!("ciphertexts of equal plaintext differ");

    // an attacker moves their row's ciphertext onto row 42
    let attacker = store(&key, 99, "000-00-0000")?;
    let moved = Row {
        id: 42,
        ssn_encrypted: attacker.ssn_encrypted,
    };
    assert!(load(&key, &moved).is_err());
    println!("ciphertext moved between rows rejected");

    // a flipped bit anywhere fails the tag
    let mut bitflip = store(&key, 7, "123-45-6789")?;
    let last = bitflip.ssn_encrypted.len() - 1;
    bitflip.ssn_encrypted[last] ^= 0b0000_0001;
    assert!(load(&key, &bitflip).is_err());
    println!("modified ciphertext rejected");

    Ok(())
}
