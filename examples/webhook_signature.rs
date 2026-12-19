//! Signing and verifying a webhook payload.
//!
//! Run with: cargo run --example webhook_signature
//!
//! The sender and the receiver share a secret. The sender HMACs the exact
//! bytes of the body and sends the result in a header. The receiver recomputes
//! it over the bytes it received and compares.
//!
//! Three things people get wrong here:
//!
//! 1. Signing the parsed object instead of the raw body. Re-serializing JSON
//!    changes key order and whitespace and the signature stops matching, so
//!    sign and verify the bytes that went over the wire.
//! 2. Comparing signatures with `==`. That returns early on the first wrong
//!    byte, which is enough to recover a valid signature one byte at a time.
//!    `verify_hmac_sha256` compares in constant time.
//! 3. Not checking a timestamp, so a captured request can be replayed
//!    forever. The signature covers the timestamp below for that reason.

use toxi_security::{hmac_sha256, verify_hmac_sha256};

const MAX_SKEW_SECS: u64 = 300;

fn sign(secret: &[u8], timestamp: u64, body: &[u8]) -> String {
    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(body);
    format!("sha256={}", hmac_sha256(secret, &signed))
}

fn verify(secret: &[u8], timestamp: u64, body: &[u8], header: &str, now: u64) -> bool {
    let Some(hex) = header.strip_prefix("sha256=") else {
        return false;
    };
    if now.saturating_sub(timestamp) > MAX_SKEW_SECS {
        return false;
    }

    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(body);
    verify_hmac_sha256(secret, &signed, hex)
}

fn main() {
    let secret = b"a 32 byte secret shared out of band";
    let body = br#"{"event":"payment.succeeded","amount":1999}"#;
    let sent_at = 1_766_000_000u64;
    let now = sent_at + 2;

    let header = sign(secret, sent_at, body);
    println!("X-Signature: {header}");

    assert!(verify(secret, sent_at, body, &header, now));
    println!("accepted");

    // a single changed byte in the body
    let tampered = br#"{"event":"payment.succeeded","amount":9999}"#;
    assert!(!verify(secret, sent_at, tampered, &header, now));
    println!("tampered body rejected");

    // the same request replayed an hour later
    assert!(!verify(secret, sent_at, body, &header, sent_at + 3600));
    println!("replay rejected");

    // somebody else's secret
    assert!(!verify(b"wrong secret", sent_at, body, &header, now));
    println!("wrong secret rejected");
}
