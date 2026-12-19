# Changelog: `toxi-security`

Per-crate history extracted from the monolith changelog
([toxi-rs/toxi-security](https://github.com/toxi-rs/toxi-security/blob/main/CHANGELOG.md)),
which remains the full documentation hub.

## 4.0.0 - 2026-12-20

### Changed

- **Breaking:** moved to the 4 series with the rest of the framework. No API
  change in this crate. The whole set shares one major version so a 4.x
  facade never pulls a 3.x part.

## 3.1.1 - 2026-09-28

- **toxi-security** (`3.1.1`): sanitizer passes reuse two buffers
  instead of allocating per pass; matching rules unchanged.
