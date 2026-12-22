# Changelog: `toxi-security`

Per-crate history extracted from the monolith changelog
([toxi-rs/toxi-security](https://github.com/toxi-rs/toxi-security/blob/main/CHANGELOG.md)),
which remains the full documentation hub.

## 4.0.0 - 2026-12-20

### Documentation

- Every public item has a doctest. The suite had four, all in the crate root; it has 38, and each one runs the primitive it documents rather than describing it.
- The README says, primitive by primitive, what it protects against and what it does not, because people build on these: GCM hides the plaintext and not its length, and a ciphertext moves anywhere unless `encrypt_with_aad` binds it; a digest is a fingerprint and authenticates nothing; HMAC proves the sender held the key and says nothing about freshness, so a timestamp goes inside the signed bytes; a sanitized fragment is safe HTML and is dangerous again in a `<script>` block or an unquoted attribute; `escape_html` is not idempotent. 106 lines to 385, every example compiled.
- Documented where the randomness comes from and where the two sources differ. `random_bytes`, `random_hex`, `secure_token`, `random_alphanumeric` and `random_range` draw from `rand::rng()`, a ChaCha12 generator seeded from the OS and reseeded every 64 KiB, which is not reseeded on fork; `AesKey::generate`, `AesKey::generate_bytes` and every GCM nonce go straight to `OsRng`, which is. Also that `random_hex` and `random_bytes` count bytes while `random_alphanumeric` counts characters at about 5.95 bits each, and that only `secure_token` enforces a floor.
- Documented what `AesKey::from_bytes` does not check. It refuses an all zero key and a wrong length and nothing else, so a passphrase padded to 32 characters is accepted and is worth the entropy of that passphrase.

### Security

**The HTML sanitizer did not work and has been replaced.** If you rendered
user submitted HTML through `sanitize_html` on 3.x or earlier, assume you had
an XSS hole. Of a 20 payload corpus taken from the usual cheat sheets, 17 got
through.

What an attacker could do before this release:

- **Run script through any attribute that was not quoted.** The handler
  stripper gave up unless the character after `=` was a quote, so
  `<img src=x onerror=alert(1)>` passed through untouched. This is the first
  payload anyone tries.
- **Run script through any handler not on a list of twelve.** `ontoggle`,
  `onpointerover`, `onbegin`, `onanimationstart` and the rest of the several
  hundred `on*` attributes were never looked for.
- **Get a payload *built* for them.** This is the worst of it. The passes
  deleted matched text from a flat string, and the deletion could join what
  was left into something dangerous that the input did not contain. Input
  that a browser treats as inert came out executable:

  | input, inert in a browser | 3.1.1 output |
  |---|---|
  | `<img src=x onerronclick="x"or=alert(1)>` | `<img src=x onerror=alert(1)>` |
  | `<a href="javascrjavascript:ipt:alert(1)">` | `<a href="javascript:alert(1)">` |
  | `<a href="vbscrvbscript:ipt:msgbox(1)">` | `<a href="vbscript:msgbox(1)">` |
  | `<scr<script>ipt>alert(1)</scr</script>ipt>alert(1)//` | `<script>alert(1)//` |

  Calling `sanitize_html` on those four inputs left you worse off than
  printing them unchanged.
- **Hide a scheme behind an entity.** `&#106;avascript:` and
  `java&#9;script:` are decoded by the browser after sanitizing, and the
  string matching never saw them.
- **Use a `data:` URL.** Only `javascript:` and `vbscript:` were looked for.
- **Reparse out of foreign content.** `<svg>` and `<math>` switch the parser
  into rules the sanitizer did not model, so the mXSS payloads worked.

  Each of these is a test in `tests/xss.rs`, and each one failed against the
  3.1.1 implementation before it passed against this one.

**`strip_tags` output could break out of an attribute.** It tracked `<` and
`>` and ignored quoting, so a `>` inside an attribute value ended the tag
early and the rest of the tag fell out as text, quotes and all.
`strip_tags(r#"<b c=">" onerror="alert(1)" d=">"#)` returned
`" onerror="alert(1)" d="`, which is a live handler as soon as it lands in an
attribute. It also kept the text inside `<script>`.

**Key material was not wiped.** `zeroize` was not in the dependency graph at
all, so AES round keys stayed in freed memory after an `AesKey` dropped,
where a later heap read or a core dump could pick them up.

**An all zero key was accepted,** and the README taught it. That is an unset
environment variable, not a key, and the ciphertext it produces is readable
by anyone who guesses that is what happened.

Audited and found correct, no change needed: `verify_hmac_sha256` was
already constant time, by way of `Mac::verify_slice` and `subtle`'s
`ConstantTimeEq` over the full tag. AES-256-GCM was already an AEAD with a
fresh OS random 96 bit nonce per message. `random_range` never had modulo
bias; `rand` rejection samples rather than taking a remainder.

### Changed

- **Breaking:** `sanitize_html` and `strip_tags` are now
  [`ammonia`](https://docs.rs/ammonia) over html5ever. They parse the way a
  browser does, which is the only way to close the gap the old passes lived
  in. The output of both changes. `sanitize_html` is allowlist based, so
  anything off ammonia's default list is dropped where the old version kept
  whatever it did not recognise, and `strip_tags` now escapes its output.
- **Breaking:** `AesKey::from_bytes` rejects an all zero key with the new
  `SecurityError::WeakKey`.
- **Breaking:** `random_range` panics on an empty range instead of returning
  `min`. Silently returning a constant from a function used to pick jitter
  or an index is worse than stopping.
- **Breaking:** `try_random_range(n, n)` is now `Err`. `n..n` is empty, and
  returning `n` was outside the documented range.
- **Breaking:** `secure_token` panics below 16 bytes. A guessable token from
  a function called `secure_token` is a lie, and the argument is almost
  always a literal, so it fails on first call.
- **Breaking:** `SecurityError::InvalidRange`'s message now reads
  `Invalid random range: 5..5 is empty`.
- AES round keys and the GHASH key are wiped on drop, through the `zeroize`
  features of `aes` and `aes-gcm`.
- `rand`'s `unbiased` feature is on. The default sampler leaves a bias under
  2^-64; it costs nothing to remove.
- `AesKey` has a `Debug` that prints `AesKey(redacted)`.
- The crate description no longer advertises CSRF, which it has never
  contained.

### Added

- `AesKey::encrypt_with_aad` and `AesKey::decrypt_with_aad`, so a ciphertext
  can be bound to the row, user or purpose it belongs to and cannot be moved
  somewhere else and still decrypt.
- `AesKey::generate_bytes`, returning 32 OS random bytes in a
  `Zeroizing<[u8; 32]>`. `AesKey::generate` gives a key you cannot export,
  which is no use if you need to decrypt after a restart.
- `hmac_sha256_bytes` and `verify_hmac_sha256_bytes`, for signatures carried
  as base64 or raw bytes, so nobody hex encodes just to be able to verify.
- `crypto::KEY_LEN`, `crypto::NONCE_LEN`, `random::MIN_TOKEN_BYTES`.
- `examples/`: signing a webhook, encrypting a database field, issuing a
  password reset token, rendering user submitted HTML.
- Known answer tests for SHA-256, SHA-512 and HMAC-SHA256. The suite only
  checked digest *lengths* before, so a wrong digest would have passed.
- `#![forbid(unsafe_code)]`.

### Removed

- The hand written sanitizer: `remove_tag_into`, `remove_tag_between`,
  `remove_event_handlers_into`, `replace_ascii_case_insensitive_into` and
  `find_ascii_case_insensitive`, all private. Patching them was not a
  winnable fight in a few hundred lines, and the attempt would have shipped a
  sanitizer people trust.

## 3.1.1 - 2026-09-28

- **toxi-security** (`3.1.1`): sanitizer passes reuse two buffers
  instead of allocating per pass; matching rules unchanged.
