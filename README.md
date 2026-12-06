# Windows CNG bridge for rustls

[![github actions](https://github.com/rustls/rustls-cng/actions/workflows/ci.yml/badge.svg)](https://github.com/rustls/rustls-cng/actions)
[![crates](https://img.shields.io/crates/v/rustls-cng.svg)](https://crates.io/crates/rustls-cng)
[![license](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![license](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![docs.rs](https://docs.rs/rustls-cng/badge.svg)](https://docs.rs/rustls-cng)

This crate allows private keys stored in the Windows certificate store and managed by the
[CNG](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-portal) API to be used by
`rustls` on both the client and the server side of a TLS connection.

In many environments certificate chains are provisioned into the Windows certificate store
with non-exportable private keys (including keys backed by smart cards or TPMs), so they
cannot be loaded from an external PKCS#8 file. `rustls-cng` performs signing operations
through CNG instead, so the private key never leaves its key storage provider.

Supported key types are **RSA** and **ECDSA**, with the secp256r1 (prime256v1), secp384r1 and secp521r1 elliptic curves.

[Documentation](https://docs.rs/rustls-cng).

## License

Licensed under either of the [MIT](https://opensource.org/licenses/MIT) or [Apache 2.0](https://opensource.org/licenses/Apache-2.0) licenses, at your option.
