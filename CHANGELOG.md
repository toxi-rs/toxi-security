# Changelog: `toxi-security`

Per-crate history extracted from the monolith changelog
([toxi-rs/toxi-security](https://github.com/toxi-rs/toxi-security/blob/main/CHANGELOG.md)),
which remains the full documentation hub.

## 4.0.0 - 2026-12-20

The HTML sanitizer parses HTML the way a browser does and sits behind the `sanitize` feature, so the default build is lighter.

### Security

- `sanitize_html` and `strip_tags` are rebuilt on [`ammonia`](https://docs.rs/ammonia), which parses HTML the way a browser does. If you render user HTML with 3.x, upgrade.
- `strip_tags` escapes its output and drops the contents of `<script>` and `<style>`, so the result is safe in page text and quoted attributes.
- AES key material is wiped from memory when an `AesKey` is dropped.
- `AesKey::from_bytes` refuses an all zero key.

### Changed

- **Breaking:** `sanitize_html` and `strip_tags` are behind the new `sanitize` feature, off by default. ammonia and its HTML parser were most of the crate's dependency tree; without the feature you keep encryption, hashing, HMAC, tokens and `escape_html`. Add `features = ["sanitize"]` if you use either function.
- **Breaking:** `sanitize_html` uses an allowlist. Tags and attributes not on it, including `class`, `id` and `style`, are removed. Links get `rel="noopener noreferrer"`.
- **Breaking:** `AesKey::from_bytes` returns the new `SecurityError::WeakKey` for an all zero key. An exhaustive `match` on `SecurityError` needs an arm for it or a `_`. An all zero key usually means the key variable was unset.
- **Breaking:** `random_range` panics on an empty range, and `try_random_range(n, n)` returns an error. 3.x quietly returned `min`; pass a non-empty range, or use `try_random_range` and handle the error.
- **Breaking:** `secure_token` panics below 16 bytes. Ask for at least `random::MIN_TOKEN_BYTES`.
- **Breaking:** `SecurityError::InvalidRange` reads `Invalid random range: 5..5 is empty`.
- `AesKey` prints as `AesKey(redacted)` in debug output.
- The minimum supported Rust version is now 1.89.

### Added

- `AesKey::encrypt_with_aad` and `AesKey::decrypt_with_aad`, to bind a ciphertext to the row or purpose it belongs to.
- `AesKey::generate_bytes`, 32 random bytes you can store and load later.
- `hmac_sha256_bytes` and `verify_hmac_sha256_bytes`, for signatures in base64 or raw bytes.
- `crypto::KEY_LEN`, `crypto::NONCE_LEN` and `random::MIN_TOKEN_BYTES`.
- `examples/`: signing a webhook, encrypting a database field, issuing a password reset token, rendering user HTML.
- The README says what each function is safe for, and every public item has a doc example.

## 3.1.1 - 2026-09-28

- **toxi-security** (`3.1.1`): sanitizer passes reuse two buffers
  instead of allocating per pass; matching rules unchanged.
