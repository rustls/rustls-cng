# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `NCryptKey::ecc_curve_name` to get the ECC curve name of a key.
- `Pkcs12Flags::EXPORTABLE` to import PKCS#12 private keys as exportable.
- `rustls-webpki`, `rustls-tracing`, `rustls-brotli` and `rustls-zlib` features.
- `SECURITY.md` and this changelog.

### Changed

- **Breaking:** updated `rustls` to 0.24.
- **Breaking:** `with_server_cng_credentials` returns a `Result`.
- **Breaking:** `new_owned` and `new_borrowed` constructors of `CertContext` and `NCryptKey` are `unsafe`.
- **Breaking:** `CertStore::from_pkcs12` imports private keys as non-exportable by default.
  Set `Pkcs12Flags::EXPORTABLE` to restore the previous behavior.
- `CertContext::as_chain_der` does not download missing intermediate certificates anymore. They must be
  present in the local certificate stores or in the URL cache.
- Signature schemes of ECC keys are selected by the curve name. Keys on unsupported curves of the same
  size, such as brainpoolP256r1, are not used anymore.
- The server example takes the server name and an optional certificate name as arguments.

### Removed

- **Breaking:** `aws-lc-rs`, `ring`, `fips`, `tls12` and `logging` features. The cryptography provider is
  now passed to the `rustls` config builder.

### Fixed

- `CertContext::acquire_key` failed for PKCS#12 keys imported with `Pkcs12Flags::NO_PERSIST_KEY`.
- `CertContext::acquire_key` checks whether the caller owns the returned key handle before freeing it.
- `NCryptKey::sign` trims the signature to the size reported by the key storage provider.

### Security

- `CngCredentials` with a private key which does not match the certificate are rejected, if the key storage
  provider can export the public key and the `rustls-webpki` feature is enabled.
- Temporary buffers with PINs and PKCS#12 passwords are zeroized after use.
- The server examples do not use the client-provided server name to search the certificate store.

## [0.8.0] - 2026-12-06

### Added

- `config` module with `CngCredentials` and the `WithClientCngCredentials` and `WithServerCngCredentials`
  extension traits for the `rustls` config builders.
- `NCryptKey::public_key_info`, and an implementation of `SigningKey::public_key` for `CngSigningKey`.
- Re-export of the `rustls` crate.

### Changed

- Switched to the Rust 2024 edition.
- Updated `windows-sys` to 0.101.

### Fixed

- `NCryptKey::set_pin` passed a wrong PIN length to CNG.
- Unaligned memory access when reading string properties of a key.

## [0.7.1] - 2026-08-05

### Added

- Support for ECDSA keys on the secp521r1 curve.

### Changed

- `CngSigningKey::algorithm_group` returns `AlgorithmGroup` by value, which is now `Copy`.

### Fixed

- Invalid DER encoding of ECDSA signatures with leading zeroes in the `r` or `s` values.

## [0.7.0] - 2025-12-29

### Added

- `Pkcs12Flags` to control how PKCS#12 data is imported.
- `CertContext::timestamp` to get the time when a certificate was added to the store, available with the
  `time` feature.

### Changed

- **Breaking:** `CertStore::from_pkcs12` takes an additional `flags` parameter.
- Updated `windows-sys` to 0.61.

## [0.6.0] - 2025-01-06

### Added

- `CertStore::find_by_sha256`.
- `NCryptKey::set_silent` to control whether the user can be prompted during key operations.

### Changed

- **Breaking:** `CertContext::acquire_key` takes an additional `silent` parameter.
- `CertContext::as_chain_der` excludes the root certificate, and uses the local machine chain engine for
  certificates from the local machine store.
- Hashes are computed with CNG instead of the `sha2` crate.

### Removed

- **Breaking:** `early-data` and `aws-lc-bindgen` features.

## [0.5.3] - 2024-12-10

### Fixed

- Documentation build on docs.rs.

## [0.5.2] - 2024-12-10

### Added

- `CertStore::find_by_key_id`.
- `aws-lc-bindgen` feature to support cross compilation.

## [0.5.1] - 2024-10-13

### Added

- `NCryptKey::set_pin` to set a PIN for keys on hardware tokens.

### Changed

- Updated `windows-sys` to 0.59.

## [0.5.0] - 2024-03-07

### Added

- `aws-lc-rs`, `ring`, `fips`, `tls12`, `logging` and `early-data` features.

### Changed

- **Breaking:** updated `rustls` to 0.23.

## [0.4.0] - 2023-12-02

### Added

- `Result` type alias.
- `FromStr` implementation for `AlgorithmGroup`.

### Changed

- **Breaking:** updated `rustls` to 0.22.
- **Breaking:** renamed `CngError::UnsupportedKeyAlgorithm` to `CngError::UnsupportedKeyAlgorithmGroup`.
- Updated `windows-sys` to 0.52.

### Removed

- **Breaking:** `NCryptKey::as_ncrypt_handle`, `CngError::InvalidCertificateChain` and
  `AlgorithmGroup::Other`.

## [0.3.3] - 2023-07-21

### Changed

- **Breaking:** switched from `windows` to `windows-sys`. `CngError::WindowsError` now contains a `u32`
  error code.

### Removed

- `widestring` dependency.

## [0.3.2] - 2023-05-01

### Added

- `Send` and `Sync` implementations for `CertContext`.

### Changed

- **Breaking:** updated `rustls` to 0.21.
- **Breaking:** renamed the `owned` and `borrowed` constructors of `CertContext` and `NCryptKey` to
  `new_owned` and `new_borrowed`.
- **Breaking:** `CertContext::inner` returns a reference instead of a pointer.
- **Breaking:** renamed `CngError::Windows` to `CngError::WindowsError` and `CngError::CertificateChain` to
  `CngError::InvalidCertificateChain`.

## [0.3.0] - 2022-07-24

### Added

- `CertStore::find_all`.

### Changed

- **Breaking:** renamed `CngSigningKey::from_key` to `CngSigningKey::new`.
- `CertStore::from_pkcs12` marks imported private keys as exportable.

### Removed

- Support for the secp521r1 curve, which was not supported by `rustls`.

## [0.2.0] - 2022-06-14

### Changed

- **Breaking:** renamed `CertContext::as_ptr` to `CertContext::inner`.
- **Breaking:** `CertContext::as_der` returns a slice instead of a `Vec`.

## [0.1.3] - 2022-06-13

### Fixed

- Compiler warnings in the examples, and the default docs.rs target.

## [0.1.2] - 2022-06-13

### Removed

- `Cargo.lock` from the repository.

## [0.1.1] - 2022-06-13

### Added

- docs.rs metadata.

## [0.1.0] - 2022-06-13

- Initial release.

[Unreleased]: https://github.com/rustls/rustls-cng/compare/v0.8.0...dev
[0.8.0]: https://github.com/rustls/rustls-cng/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/rustls/rustls-cng/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/rustls/rustls-cng/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/rustls/rustls-cng/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/rustls/rustls-cng/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/rustls/rustls-cng/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/rustls/rustls-cng/compare/81f26f07c3a4bd2696443d7a909fca15865fc5b9...v0.5.1
[0.5.0]: https://github.com/rustls/rustls-cng/compare/0.4.0...81f26f07c3a4bd2696443d7a909fca15865fc5b9
[0.4.0]: https://github.com/rustls/rustls-cng/compare/0.3.3...0.4.0
[0.3.3]: https://github.com/rustls/rustls-cng/compare/0.3.2...0.3.3
[0.3.2]: https://github.com/rustls/rustls-cng/compare/0.3.0...0.3.2
[0.3.0]: https://github.com/rustls/rustls-cng/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/rustls/rustls-cng/compare/0.1.3...0.2.0
[0.1.3]: https://github.com/rustls/rustls-cng/compare/0.1.2...0.1.3
[0.1.2]: https://github.com/rustls/rustls-cng/compare/0.1.1...0.1.2
[0.1.1]: https://github.com/rustls/rustls-cng/compare/0.1.0...0.1.1
[0.1.0]: https://github.com/rustls/rustls-cng/releases/tag/0.1.0
