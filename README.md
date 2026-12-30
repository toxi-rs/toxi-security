# toxi-security

Security building blocks for web apps: AES-256-GCM encryption, SHA-2
hashing, HMAC signatures, secure random tokens, HTML escaping and an
optional HTML sanitizer. Works on its own; nothing here depends on the rest
of Toxi.

```toml
[dependencies]
toxi-security = "4"

# with sanitize_html and strip_tags
toxi-security = { version = "4", features = ["sanitize"] }
```

| Feature | Adds |
|---|---|
| `sanitize` | `sanitize_html` and `strip_tags`, on [`ammonia`](https://docs.rs/ammonia). Off by default: ammonia's HTML parser is most of this crate's dependency tree |

`escape_html` is always available.

## Quick start

```rust
use toxi_security::{escape_html, hmac_sha256, secure_token, verify_hmac_sha256, AesKey};

// encrypt and decrypt
let key = AesKey::from_bytes(&[0x5a; 32])?;
let sealed = key.encrypt(b"secret")?;
assert_eq!(key.decrypt(&sealed)?, b"secret");

// sign and verify
let signature = hmac_sha256(b"shared secret key", b"payload");
assert!(verify_hmac_sha256(b"shared secret key", b"payload", &signature));

// an unguessable token
let token = secure_token(32);
assert!(!token.is_empty());

// a user string going into a page
assert_eq!(escape_html("<b>hi</b>"), "&lt;b&gt;hi&lt;/b&gt;");
# Ok::<(), toxi_security::SecurityError>(())
```

## What is in it

| Function | Use it for |
|---|---|
| `AesKey`, `encrypt`, `decrypt` | encrypting fields and records with AES-256-GCM |
| `sha256`, `sha512` | hex digests for fingerprints, cache keys and storing tokens |
| `hmac_sha256`, `verify_hmac_sha256` | signing and verifying webhooks and other messages |
| `secure_token`, `random_bytes`, `random_hex`, `random_alphanumeric`, `random_range` | tokens, ids and keys from a secure random source |
| `escape_html` | putting untrusted text into a page |
| `sanitize_html`, `strip_tags` (`sanitize` feature) | showing untrusted HTML safely |

Not included: password hashing (use Argon2 or bcrypt, for example through
`toxi-auth`), sessions, CSRF (see `CsrfLayer` in `toxi-middleware`), TLS,
and key storage.

## Common tasks

### Sign and verify a webhook

```rust
use toxi_security::{hmac_sha256, verify_hmac_sha256};

// shared with the sender, 32 random bytes or more
let secret = b"8f3c1d9ab4e7025fc6a1b8d403e9172c";

// sign the raw bytes, with a timestamp inside them
let timestamp = 1_766_000_000u64;
let body = br#"{"event":"payment.succeeded"}"#;
let mut signed = format!("{timestamp}.").into_bytes();
signed.extend_from_slice(body);

let signature = hmac_sha256(secret, &signed);

// the receiver rebuilds the same bytes and verifies
assert!(verify_hmac_sha256(secret, &signed, &signature));
```

Always check with `verify_hmac_sha256`, never with `==`: it runs in
constant time. Reject old timestamps too, or a captured request can be
replayed. Sign the raw body as received, not re-serialized JSON.

For signatures sent as base64 or raw bytes, use `hmac_sha256_bytes` and
`verify_hmac_sha256_bytes`.

### Encrypt a database field

```rust
use toxi_security::AesKey;

// 32 random bytes from your secrets manager, not a passphrase
let key = AesKey::from_bytes(&[0x5a; 32])?;

// bind the ciphertext to the row it belongs to
let sealed = key.encrypt_with_aad(b"4111111111111111", b"card:user:42")?;
assert_eq!(key.decrypt_with_aad(&sealed, b"card:user:42")?, b"4111111111111111");

// copied onto another row, it no longer decrypts
assert!(key.decrypt_with_aad(&sealed, b"card:user:43").is_err());
# Ok::<(), toxi_security::SecurityError>(())
```

### Create a key

```rust
use toxi_security::AesKey;

// 32 random bytes you can save (hex or base64) and load after a restart
let bytes = AesKey::generate_bytes();
let key = AesKey::from_bytes(&bytes[..])?;
# let _ = key;

// a key for this process only; it cannot be exported
let _temporary = AesKey::generate();
# Ok::<(), toxi_security::SecurityError>(())
```

### Issue a password reset token

```rust
use toxi_security::{secure_token, sha256};

// 256 bits of randomness, url-safe
let token = secure_token(32);

// store the hash, email the token
let stored = sha256(token.as_bytes());

// when the link is used, hash what arrived and look the row up by it
assert_eq!(sha256(token.as_bytes()), stored);
```

SHA-256 is fine here because the token is already random. Store an expiry
and the owner next to the hash, and delete the row once it is used.

### Show user HTML safely

Needs the `sanitize` feature.

```rust
use toxi_security::{escape_html, sanitize_html, strip_tags};

let untrusted = r#"<p onclick="steal()">hi <b>there</b></p>"#;

// rendering it as HTML
assert_eq!(sanitize_html(untrusted), "<p>hi <b>there</b></p>");

// a preview or a search index
assert_eq!(strip_tags(untrusted), "hi there");

// plain text going into a page or a quoted attribute
assert_eq!(escape_html("a <b> c"), "a &lt;b&gt; c");
```

## Good to know

### Encryption

- Each sealed value is 28 bytes longer than the plaintext (a 12 byte random
  nonce in front, a 16 byte tag at the end). Any change to it makes
  `decrypt` fail.
- Ciphertext length matches plaintext length. Pad first if the length
  itself is sensitive.
- Without `encrypt_with_aad`, a ciphertext can be copied to another row and
  still decrypt. Pass the row id or column name as associated data to
  prevent that.
- Rotate keys before encrypting about four billion (2^32) messages with
  one key.
- `from_bytes` needs exactly 32 bytes and refuses all zeros. It cannot tell
  a weak key from a strong one, so use random bytes.
- Key material inside `AesKey` is wiped when it is dropped. Wrap your own
  copy of the bytes in `zeroize::Zeroizing`.
- The whole message is held in memory. Use it for fields and records, not
  large files.
- The free functions `encrypt` and `decrypt` take key bytes and return
  base64. For many values, keep an `AesKey` instead.

### Hashing and HMAC

- `sha256` and `sha512` return lowercase hex. A digest is not a signature:
  anyone can compute it. Use HMAC when someone could tamper with the data.
- Never use SHA-2 or HMAC to store passwords; they are too fast to resist
  guessing.
- HMAC accepts any key length, including empty. Use 32 random bytes.

### Random values

- All functions use a cryptographically secure generator.
- `secure_token(n)` returns `n` random bytes as url-safe base64, and panics
  if `n` is under 16.
- `random_hex` and `random_bytes` take a length in bytes. `random_hex(16)`
  is 32 characters.
- `random_alphanumeric` takes a length in characters, about 6 bits each.
  Use 22 or more for a 128 bit token.
- `random_range(min, max)` returns a value in `min..max` and panics on an
  empty range. `try_random_range` returns an error instead.
- If your process forks without `exec` and keeps running Rust code, reseed
  in the child.

### HTML

- `sanitize_html` and `strip_tags` need the `sanitize` feature.
- `sanitize_html` keeps common formatting tags, lists, tables, headings,
  links and images. It removes scripts, styles, comments, event handlers,
  `class`, `id`, `style`, and links with scripting schemes such as
  `javascript:`. Links get `rel="noopener noreferrer"`. The allowlist is
  fixed; for a custom one, use [`ammonia`](https://docs.rs/ammonia)
  directly.
- Its output is safe as HTML content. Do not put it inside `<script>`, an
  event handler or an unquoted attribute, and do not escape it again.
- `strip_tags` removes all tags and returns escaped text, safe in page text
  and in quoted attributes. Decode entities if you need raw characters.
- `escape_html` escapes `&`, `<`, `>`, `"` and `'`. It is safe for text and
  quoted attributes, but not for unquoted attributes, URLs or anything
  inside `<script>` or `<style>`. Escape once, at output.

```rust
use toxi_security::sanitize_html;

assert_eq!(sanitize_html("a<script>alert(1)</script>b"), "ab");
assert_eq!(sanitize_html("<img src=x onerror=alert(1)>"), r#"<img src="x">"#);
assert_eq!(
    sanitize_html(r#"<a href="JaVaScRiPt:alert(1)">x</a>"#),
    r#"<a rel="noopener noreferrer">x</a>"#
);
assert_eq!(sanitize_html(r#"<p class="x" style="color:red">p</p>"#), "<p>p</p>");
```

## Examples

Runnable versions of the tasks above are in [`examples/`](https://github.com/toxi-rs/toxi-security/tree/main/examples):

```sh
cargo run --example webhook_signature
cargo run --example encrypt_db_field
cargo run --example password_reset_token
cargo run --example render_user_html --features sanitize
```

[Docs](https://rust-toxi.dev/docs/toxi-security) ·
[Repo](https://github.com/toxi-rs/toxi-security) ·
[Changelog](https://github.com/toxi-rs/toxi-security/blob/main/CHANGELOG.md)

## License

MIT or Apache-2.0, at your option.
