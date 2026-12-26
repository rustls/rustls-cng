# Security Policy

## Supported Versions

Security fixes are made on the `dev` branch and released for the latest version published on
[crates.io](https://crates.io/crates/rustls-cng). Older release lines and pre-release (`-dev`)
versions are not supported.

## Reporting a Vulnerability

Please do not open a public issue or pull request for a security bug. Report it privately
[via GitHub](https://github.com/rustls/rustls-cng/security/advisories/new) instead.

A useful report includes:

- the `rustls-cng`, `rustls` and Windows versions,
- the key type and the key storage provider (software, TPM, smart card, etc.),
- the impact, and a minimal reproducer if you have one,
- whether AI assistance was used to find or write up the issue.

Once a report is confirmed, we will prepare a fix, publish a patch release and submit an advisory
to [rustsec/advisory-db](https://github.com/RustSec/advisory-db).

Vulnerabilities in `rustls` itself should be reported according to the
[rustls security policy](https://github.com/rustls/rustls/security/policy), and vulnerabilities in
Windows, CNG or a key storage provider to their respective vendor.

## Scope

In scope:

- memory safety or handle lifetime errors in the wrappers around the Windows API,
- unintended exposure of private keys, PINs or passwords by this crate,
- signing with the wrong key, algorithm or padding,
- presenting the wrong identity, or behavior which weakens the authentication done by `rustls`,
- panics or excessive resource usage which a remote peer can trigger through this crate.

Out of scope (please report as normal bugs):

- code in `examples` and `tests`, including the test keys in `tests/assets`,
- attacks which require control over the process or over the user account that owns the keys.

## Security Notes for Users

- **Certificate selection.** `find_by_subject_str` and `find_by_issuer_str` match substrings. The
  server name in a `ClientHello` is controlled by an unauthenticated peer, so do not use the result
  of such a search without checking that the certificate is one you intend to serve. Prefer a fixed
  mapping from server names to certificates selected by SHA-256 hash.
- **Certificate validity.** Neither the store lookups nor `as_chain_der` check that a certificate is
  trusted, unexpired or unrevoked.
- **PKCS#12 import.** Windows persists private keys imported with `CertStore::from_pkcs12` on disk
  unless `Pkcs12Flags::NO_PERSIST_KEY` is set. Versions up to 0.8 also always mark them as exportable;
  later versions do so only if `Pkcs12Flags::EXPORTABLE` is set.
- **Raw handles.** The `new_owned` and `new_borrowed` constructors trust the caller to pass a valid
  handle or pointer. See their documentation for the exact requirements.
