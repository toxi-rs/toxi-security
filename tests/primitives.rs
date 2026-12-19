//! Contract tests for the crypto, hash and random primitives.

use toxi_security::{
    decrypt, encrypt, hmac_sha256, random_bytes, random_range, secure_token, sha256, sha512,
    try_random_range, verify_hmac_sha256,
};

// NIST / RFC known answers. The 3.1.1 suite only checked string lengths, so a
// wrong digest would have passed.
#[test]
fn sha256_known_answer() {
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn sha512_known_answer() {
    assert_eq!(
        sha512(b"abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

// RFC 4231 test case 2
#[test]
fn hmac_sha256_known_answer() {
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn hmac_verify_rejects_truncated_signature() {
    let sig = hmac_sha256(b"k", b"m");
    assert!(verify_hmac_sha256(b"k", b"m", &sig));
    assert!(!verify_hmac_sha256(b"k", b"m", &sig[..32]));
    assert!(!verify_hmac_sha256(b"k", b"m", ""));
}

#[test]
fn all_zero_key_is_rejected() {
    let key = [0u8; 32];
    assert!(encrypt(&key, b"secret").is_err());
}

#[test]
fn ciphertext_tampering_is_detected() {
    let key = random_bytes(32);
    let sealed = encrypt(&key, b"secret").unwrap();
    let mut raw = base64_decode(&sealed);
    let last = raw.len() - 1;
    raw[last] ^= 1;
    assert!(decrypt(&key, &base64_encode(&raw)).is_err());
}

#[test]
fn nonce_is_fresh_per_message() {
    let key = random_bytes(32);
    let a = base64_decode(&encrypt(&key, b"same").unwrap());
    let b = base64_decode(&encrypt(&key, b"same").unwrap());
    assert_ne!(a[..12], b[..12]);
    assert_ne!(a, b);
}

#[test]
fn short_keys_are_rejected() {
    assert!(encrypt(&[1u8; 16], b"x").is_err());
    assert!(encrypt(&[1u8; 31], b"x").is_err());
}

#[test]
fn empty_range_is_an_error() {
    assert!(try_random_range(5, 5).is_err());
    assert!(try_random_range(6, 5).is_err());
    assert!(try_random_range(5, 6).is_ok());
}

#[test]
#[should_panic]
fn random_range_panics_on_empty_range() {
    let _ = random_range(5, 5);
}

#[test]
#[should_panic]
fn random_range_panics_on_inverted_range() {
    let _ = random_range(6, 5);
}

#[test]
fn random_range_stays_in_range() {
    for _ in 0..1000 {
        let n = random_range(10, 20);
        assert!((10..20).contains(&n));
    }
}

#[test]
#[should_panic]
fn secure_token_refuses_weak_sizes() {
    let _ = secure_token(8);
}

#[test]
fn secure_token_has_enough_entropy() {
    let t = secure_token(16);
    assert!(t.len() >= 21, "{t}");
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.decode(s).unwrap()
}

fn base64_encode(b: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(b)
}
