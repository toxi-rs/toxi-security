//! A password reset token that cannot be guessed.
//!
//! Run with: cargo run --example password_reset_token
//!
//! The rules this follows:
//!
//! - 256 bits from a CSPRNG. Not a uuid, not a timestamp, not a counter,
//!   not anything derived from the account.
//! - The database stores the SHA-256 of the token, never the token. A stolen
//!   database then contains nothing an attacker can send back. A plain hash
//!   is right here, unlike for passwords, because the input already has 256
//!   bits of entropy and there is nothing to brute force.
//! - The hash is also the lookup key, so the check is an indexed read and no
//!   secret is ever compared in application code. Nothing to leak by timing.
//! - Single use and short lived. Delete on use, and on a password change,
//!   delete every outstanding token for that account.
//! - The token goes in the URL path or a POST body, not a query string that
//!   lands in access logs and Referer headers.

use std::collections::HashMap;
use toxi_security::{secure_token, sha256};

const TTL_SECS: u64 = 900;

struct Resets {
    // sha256(token) -> (user id, expiry)
    by_hash: HashMap<String, (u64, u64)>,
}

impl Resets {
    fn issue(&mut self, user_id: u64, now: u64) -> String {
        let token = secure_token(32);
        self.by_hash
            .insert(sha256(token.as_bytes()), (user_id, now + TTL_SECS));
        token
    }

    /// Returns the user id once, then the token is spent.
    fn redeem(&mut self, token: &str, now: u64) -> Option<u64> {
        let (user_id, expires_at) = self.by_hash.remove(&sha256(token.as_bytes()))?;
        (now < expires_at).then_some(user_id)
    }
}

fn main() {
    let mut resets = Resets {
        by_hash: HashMap::new(),
    };
    let now = 1_766_000_000u64;

    let token = resets.issue(7, now);
    println!("https://example.com/reset/{token}");
    println!("{} characters, 256 bits", token.len());

    assert_eq!(resets.redeem(&token, now + 60), Some(7));
    println!("redeemed");

    // spent
    assert_eq!(resets.redeem(&token, now + 61), None);
    println!("second use rejected");

    // expired
    let stale = resets.issue(7, now);
    assert_eq!(resets.redeem(&stale, now + TTL_SECS + 1), None);
    println!("expired token rejected");

    // guessed
    assert_eq!(resets.redeem(&secure_token(32), now), None);
    println!("guessed token rejected");
}
