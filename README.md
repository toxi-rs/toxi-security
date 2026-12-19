# toxi-security

Four security primitives for a web application, with the sharp edges
documented instead of hidden: authenticated encryption, hashing and HMAC,
random tokens, and HTML sanitizing.

```toml
[dependencies]
toxi-security = "4"
```

Part of [Toxi](https://rust-toxi.dev), usable on its own. Nothing here is
Toxi specific.

## What it does

| | |
|---|---|
| `encrypt`, `decrypt`, `AesKey` | AES-256-GCM. Fresh random nonce per message, authenticated, optional associated data |
| `sha256`, `sha512` | plain digests, hex |
| `hmac_sha256`, `verify_hmac_sha256` | message authentication, with a constant time check |
| `secure_token`, `random_bytes`, `random_hex`, `random_alphanumeric`, `random_range` | CSPRNG output for tokens, ids and keys |
| `sanitize_html`, `strip_tags`, `escape_html` | untrusted HTML into something safe to render |

## What it deliberately does not do

- **Password hashing.** `sha256` is the wrong tool and so is HMAC. Use Argon2
  or bcrypt through `toxi-auth`.
- **Key management.** You bring a 32 byte key. The crate does not generate,
  store, rotate or derive one from a passphrase, and it never touches disk.
- **Sessions, CSRF, cookies, CORS.** Those are `toxi-auth` and
  `toxi-middleware`.
- **TLS.** That is the server.
- **A configurable sanitizer.** There is one allowlist and you cannot change
  it. If you need a different one, depend on
  [`ammonia`](https://docs.rs/ammonia) directly, which is what this wraps.
- **Streaming encryption.** GCM caps a message at just under 64 GiB and this
  API wants the whole thing in memory. Encrypt fields and records, not files.

## Use cases

Runnable, and worth reading before you copy them:

| | |
|---|---|
| [`examples/webhook_signature.rs`](examples/webhook_signature.rs) | sign and verify a webhook, including replay |
| [`examples/encrypt_db_field.rs`](examples/encrypt_db_field.rs) | encrypt a column, bound to its row |
| [`examples/password_reset_token.rs`](examples/password_reset_token.rs) | a token nobody can guess, stored as a hash |
| [`examples/render_user_html.rs`](examples/render_user_html.rs) | sanitize, strip or escape, and which to pick |

```
cargo run --example webhook_signature
```

## Pitfalls, next to the function that has them

**`encrypt` / `AesKey`.** Random 96 bit nonces are safe for a bounded number
of messages. Stay under 2^32 under one key, around four billion; past that a
nonce repeat stops being unlikely, and two GCM messages sharing a nonce leak
the authentication key, which lets an attacker forge anything. Rotate keys
well before then. An all zero key is refused, because it is an unset config
value rather than a key. Use `encrypt_with_aad` whenever the ciphertext
belongs to a specific row or user; without it a valid ciphertext can be moved
somewhere it does not belong and will still decrypt.

**`hmac_sha256`.** Never check the returned string with `==`. String
comparison returns early on the first wrong byte, and that timing is enough to
recover a valid signature a byte at a time. Use `verify_hmac_sha256`, which
compares the whole tag in constant time. Sign the raw request bytes, not a
re-serialized object.

**`secure_token`.** 32 bytes unless you have a reason. Fewer than 16 panics.
`random_hex(16)` is 16 *bytes* and so 32 characters, which is the one people
misread.

**`random_range`.** Half open, `min..max`. It panics on an empty range,
including `min == max`, because there is no value to return; use
`try_random_range` if the bounds are not yours.

**`escape_html`.** Correct for text between tags and for a quoted attribute
value. Not enough for an unquoted attribute, where a space is all an attacker
needs, and useless inside a URL, a `<script>` or an event handler, which are
not HTML contexts.

**`sanitize_html`.** Allowlist based: common formatting, links and images
survive, everything else goes, including every `on*` handler and every URL
scheme that is not in a short safe list. It is for HTML you intend to render
as HTML. For the words only, use `strip_tags`; for a plain value, use
`escape_html`.

**`strip_tags`.** Returns an escaped HTML fragment, not plain text, so it is
safe to drop straight into a page. Decode the entities if you need the
characters, for a search index or a plain text mail part.

## 4.0.0

The hand written sanitizer was removed and `sanitize_html` and `strip_tags`
now run on [`ammonia`](https://docs.rs/ammonia), which parses with html5ever
the way a browser does. The old one was bypassable and in some cases built a
working payload out of input that did not contain one. If you used it, read
the [Security section of the changelog](CHANGELOG.md) and assume you were
exposed.

## License

MIT or Apache-2.0, at your option.
