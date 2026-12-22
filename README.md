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
  `toxi-middleware`. There is no CSRF code in this crate; `CsrfLayer` lives
  in `toxi-middleware`.
- **TLS.** That is the server.
- **A configurable sanitizer.** There is one allowlist and you cannot change
  it. If you need a different one, depend on
  [`ammonia`](https://docs.rs/ammonia) directly, which is what this wraps.
- **Streaming encryption.** GCM caps a message at just under 64 GiB and this
  API wants the whole thing in memory. Encrypt fields and records, not files.

## Use cases

Four worked examples, runnable, and worth reading before you copy them:

| | |
|---|---|
| [`examples/webhook_signature.rs`](examples/webhook_signature.rs) | sign and verify a webhook, including replay |
| [`examples/encrypt_db_field.rs`](examples/encrypt_db_field.rs) | encrypt a column, bound to its row |
| [`examples/password_reset_token.rs`](examples/password_reset_token.rs) | a token nobody can guess, stored as a hash |
| [`examples/render_user_html.rs`](examples/render_user_html.rs) | sanitize, strip or escape, and which to pick |

```sh
cargo run --example webhook_signature
```

The short versions follow. Each is the smallest form that is still correct.

### Sign a webhook

```rust
use toxi_security::{hmac_sha256, verify_hmac_sha256};

// shared with the sender out of band, 32 random bytes or more
let secret = b"8f3c1d9ab4e7025fc6a1b8d403e9172c";

// sign the bytes that go over the wire, with a timestamp inside them
let timestamp = 1_766_000_000u64;
let body = br#"{"event":"payment.succeeded"}"#;
let mut signed = format!("{timestamp}.").into_bytes();
signed.extend_from_slice(body);

let signature = hmac_sha256(secret, &signed);

// the receiver rebuilds the same bytes and checks in constant time
assert!(verify_hmac_sha256(secret, &signed, &signature));
```

The timestamp is inside the signed bytes on purpose. Without it a captured
request is valid forever, and the receiver has to reject anything older than
a few minutes as well as checking the signature.

### Encrypt a field

```rust
use toxi_security::AesKey;

// 32 bytes from your secrets manager, not a passphrase
let key = AesKey::from_bytes(&[0x5a; 32])?;

// bind the ciphertext to the row it belongs to
let sealed = key.encrypt_with_aad(b"4111111111111111", b"card:user:42")?;
assert_eq!(key.decrypt_with_aad(&sealed, b"card:user:42")?, b"4111111111111111");

// copied onto another row, it no longer opens
assert!(key.decrypt_with_aad(&sealed, b"card:user:43").is_err());
# Ok::<(), toxi_security::SecurityError>(())
```

### Issue a reset token

```rust
use toxi_security::{secure_token, sha256};

// 256 bits. Not a uuid, not a counter, not anything about the account.
let token = secure_token(32);

// store the hash, send the token. A stolen database holds nothing sendable.
let stored = sha256(token.as_bytes());

// on redemption, hash what arrived and look it up by that
assert_eq!(sha256(token.as_bytes()), stored);
```

A plain SHA-256 is the right hash here, unlike for a password: the input
already has 256 bits of entropy, so there is nothing to brute force. Looking
the row up **by** the hash also means no secret is ever compared in
application code, so there is no timing to leak.

### Render user HTML

```rust
use toxi_security::{escape_html, sanitize_html, strip_tags};

let untrusted = r#"<p onclick="steal()">hi <b>there</b></p>"#;

// rendering it as HTML
assert_eq!(sanitize_html(untrusted), "<p>hi <b>there</b></p>");

// a preview or a search index
assert_eq!(strip_tags(untrusted), "hi there");

// a value going into text or a quoted attribute
assert_eq!(escape_html("a <b> c"), "a &lt;b&gt; c");
```

## What each primitive protects against, and what it does not

People will build on these, so this section is exact. Each entry says what
holds, and what it never claimed to.

### `AesKey`, `encrypt`, `decrypt`

AES-256-GCM, an AEAD. A fresh 96 bit nonce is drawn from the OS for every
message and written in front of the ciphertext, and a 16 byte tag goes on
the end, so a sealed value is 28 bytes longer than the plaintext.

**Protects against:** reading the plaintext without the key, and any change
to the ciphertext. One flipped bit anywhere fails the tag and
`decrypt` returns an error rather than garbage. Encrypting the same
plaintext twice gives two unrelated ciphertexts.

**Does not protect against:**

- **Length.** GCM is a stream cipher mode. The ciphertext is exactly as long
  as the plaintext, so a short field is visibly short. Pad before encrypting
  if the length is the secret.
- **Reordering or deletion, unless you bind it.** A valid ciphertext stays
  valid wherever it is put. `encrypt_with_aad` is the fix: pass the row id,
  user id or column name as `aad`, and the same bytes have to be supplied
  again to decrypt. The associated data is neither encrypted nor stored.
- **Nonce exhaustion.** Random 96 bit nonces are safe for a bounded number
  of messages under one key. Stay under 2^32, around four billion; past that
  a repeat stops being unlikely, and two GCM messages sharing a nonce leak
  the xor of their plaintexts **and** the authentication key, which lets an
  attacker forge anything. Rotate well before then.
- **A weak key.** `from_bytes` refuses 32 zero bytes, because that is an
  unset config value rather than a key, and refuses anything that is not 32
  bytes. It checks nothing else: a passphrase padded to 32 characters is
  accepted and is worth the entropy of that passphrase. Store 32 random
  bytes, hex or base64 encoded, and decode them.
- **Key material in your own buffers.** The expanded key and the GHASH key
  are wiped when an `AesKey` drops. The slice you handed to `from_bytes` is
  still yours; wrap it in `zeroize::Zeroizing`. `AesKey::generate_bytes`
  already does.
- **Anything over 64 GiB,** which is GCM's cap for one message, and in
  practice anything that does not fit in memory, which this API requires.

`AesKey::generate()` produces a key you cannot export. It is right for a
process lifetime cache and useless for anything that has to be read back
after a restart; use `generate_bytes` for that.

The free `encrypt` and `decrypt` functions take the key bytes and hand back
base64, rebuilding the key schedule on every call. Past a handful of values,
keep an `AesKey`.

### `sha256`, `sha512`

Plain digests, lowercase hex, 64 and 128 characters.

**Protects against:** nothing by itself. A digest is a fingerprint, and
anybody can compute it from the same input.

**Good for:** content addressing, cache keys, detecting accidental
corruption, and storing a value that already has full entropy, such as a
reset token or an API key, so a stolen database holds nothing sendable.

**Never for passwords.** SHA-2 is designed to be fast, and fast is the one
property a password hash must not have. A commodity GPU runs billions of
SHA-256 per second. Use Argon2 or bcrypt, which `toxi-auth` wires up.
Neither is salting the fix: a salted fast hash is still a fast hash.

Not for integrity against an attacker either, unless the digest itself
travels somewhere they cannot reach. If they can change the data they can
change the digest. That is what HMAC is for.

### `hmac_sha256`, `verify_hmac_sha256`

HMAC-SHA256, hex out. `hmac_sha256_bytes` and `verify_hmac_sha256_bytes`
are the same thing for a signature carried as base64 or raw bytes.

**Protects against:** forgery and tampering. A valid tag says whoever made
it held the key and that the data is byte for byte what they signed.
`verify_hmac_sha256` compares through `Mac::verify_slice`, which uses
`subtle`'s `ConstantTimeEq` over the whole tag, so the time it takes does
not depend on how much of the signature was right.

**Does not protect against:**

- **Replay.** A valid signature stays valid. Put a timestamp or a nonce
  inside the signed bytes and reject anything stale.
- **A `==` comparison you write yourself.** String equality returns on the
  first wrong byte, and that timing is enough to recover a valid signature
  one byte at a time. Never compare the output of `hmac_sha256` directly.
- **Signing the wrong thing.** Sign the raw bytes that arrived. Parsing JSON
  and re-serializing it changes key order and whitespace, and the signature
  stops matching for honest senders while telling you nothing about hostile
  ones.
- **A weak key.** Any key length is accepted, because HMAC is defined for
  any key length. An empty key is accepted and authenticates nothing. Use 32
  random bytes.

`verify_hmac_sha256` returns false for a signature that is not hex or not 32
bytes. That length check is on the attacker supplied value only and leaks
nothing about the real tag.

### `secure_token`, `random_bytes`, `random_hex`, `random_alphanumeric`, `random_range`

All of these draw from `rand::rng()`, which is a ChaCha12 generator seeded
from the operating system and reseeded every 64 KiB of output. Range
sampling is rejection based rather than `%`, and the crate turns on rand's
`unbiased` feature, so there is no modulo bias at all.

**Protects against:** prediction. Output does not let an attacker work out
earlier or later output, so these are safe for session ids, reset links, API
keys and CSRF tokens.

**Does not protect against:**

- **Being too short.** `secure_token` panics below 16 bytes, because a
  guessable token from a function with that name is a lie, and the argument
  is almost always a literal so it fails on the first call. The others have
  no floor: `random_hex(4)`, `random_alphanumeric(6)` and
  `random_bytes(2)` all do as they are told.
- **The units.** `random_hex` and `random_bytes` take **bytes**.
  `random_hex(16)` is 128 bits in 32 characters. `random_alphanumeric` takes
  **characters**, at about 5.95 bits each, so `random_alphanumeric(16)` is
  about 95 bits, not 128.
- **A `fork` with no `exec`.** `rand::rng()` is not reseeded on fork, so a
  child that keeps running Rust code can repeat its parent's stream. Nothing
  in a normal server does this; if you do fork, call `ThreadRng::reseed` in
  the child. `AesKey::generate`, `AesKey::generate_bytes` and every GCM
  nonce take a different path and go straight to `OsRng`, which has no such
  caveat.
- **Being wiped.** The `Vec` from `random_bytes` is not zeroed on drop. If
  those bytes are a key, wrap them.
- **Being a token on their own.** `secure_token` returns an unguessable
  string and nothing else. It is not signed, not bound to an account, and
  carries no expiry. Whatever issues it has to store it, or a hash of it,
  next to the owner and the deadline, and delete it on use.

`random_range` is half open, `min..max`, and panics on an empty range,
`min == max` included, because there is no value to return.
`try_random_range` is the same thing with an error, for bounds that came
from outside the program.

### `sanitize_html`

Built on [`ammonia`](https://docs.rs/ammonia), which parses with html5ever,
the same parser Servo uses. That matters more than the allowlist: a
sanitizer that scans text with string matching sees a different document
than the browser does when it reparses the output, and every mutation XSS
lives in that gap.

**Use it for** HTML a user submitted that you intend to render as HTML.

**What survives:** common formatting and block tags, lists, tables,
headings, `<div>`, `<span>`, `<a>` and `<img>`; `href` and `src` when the
scheme is one of a short non scripting list, http, https, mailto, tel, ftp
and a few more; `lang` and `title` on anything, plus a per tag attribute
list. Links come back with `rel="noopener noreferrer"`.

**What does not:**

```rust
use toxi_security::sanitize_html;

// script and style lose their text with the tag
assert_eq!(sanitize_html("a<script>alert(1)</script>b"), "ab");
// everything else off the list is unwrapped, the text stays
assert_eq!(sanitize_html("<iframe src=x>inner</iframe>"), "inner");
// every on* handler, quoted or not, named or not
assert_eq!(sanitize_html("<img src=x onerror=alert(1)>"), r#"<img src="x">"#);
// scripting URLs, however they are spelled
assert_eq!(
    sanitize_html(r#"<a href="JaVaScRiPt:alert(1)">x</a>"#),
    r#"<a rel="noopener noreferrer">x</a>"#
);
// class, id and style are not on the attribute list
assert_eq!(sanitize_html(r#"<p class="x" id="y" style="color:red">p</p>"#), "<p>p</p>");
// and comments go
assert_eq!(sanitize_html("<!-- hidden -->visible"), "visible");
```

The allowlist names what is permitted rather than guessing at what is
dangerous, which is why an `on*` attribute nobody has heard of is dropped
along with the twelve everybody knows.

**Does not protect against:**

- **Your own template.** The output is a safe HTML *fragment*. Put it in a
  `<script>` block, an event handler or an unquoted attribute and it is
  dangerous again, because those are not HTML contexts.
- **Content you then re-encode.** Do not escape the output afterwards; you
  will render tags as visible text. Do not run it through another HTML
  rewriter either.
- **A link going somewhere you did not expect.** Relative URLs pass through
  unchanged. If you render user HTML on a page where a relative link means
  something, resolve it first.
- **Layout and content abuse.** A permitted `<img>` can be a tracking pixel
  and a permitted table can be enormous. The sanitizer answers "can this run
  code", not "is this a good idea".
- **A different allowlist.** There is one, and it is not configurable.

### `strip_tags`

Everything `sanitize_html` does to the markup, and then the tags go too.
`<script>` and `<style>` lose their text with them; everything else keeps
its words.

The result is an escaped HTML fragment, not plain text. `&`, `<`, `>` and
both quote characters come back as entities, which makes it safe to drop
into text **and** into a quoted attribute:

```rust
use toxi_security::strip_tags;

assert_eq!(strip_tags("a &amp; b < c"), "a &amp; b &lt; c");
assert_eq!(strip_tags(r#"<b c=">" onerror="alert(1)" d=">"#), "");
```

If you want the characters themselves, for a search index or the plain text
part of an email, decode the entities after this.

### `escape_html`

Replaces `&`, `<`, `>`, `"` and `'`.

**Correct for:** text between tags, and a value inside a `"` or `'` quoted
attribute.

**Not enough for:**

- an unquoted attribute, where a space is all an attacker needs:
  `<a href=VALUE>` with `x onmouseover=alert(1)` still breaks out
- a URL attribute, where `javascript:alert(1)` contains nothing to escape
- anything inside `<script>`, `<style>` or an `on*` handler, which are
  JavaScript and CSS contexts, not HTML ones

It is also not idempotent. Escaping twice renders `&amp;lt;`, so escape at
the point of output and only there.

## 4.0.0

`sanitize_html` and `strip_tags` run on
[`ammonia`](https://docs.rs/ammonia) over html5ever. `AesKey::from_bytes`
refuses an all zero key, key material is wiped on drop, `secure_token`
refuses fewer than 16 bytes, and `random_range` and `try_random_range` stop
on an empty range instead of returning a bound. `encrypt_with_aad`,
`generate_bytes`, `hmac_sha256_bytes` and `verify_hmac_sha256_bytes` are
new. The full list, including what an attacker could do against the old
sanitizer, is in [CHANGELOG.md](CHANGELOG.md).

## License

MIT or Apache-2.0, at your option.
