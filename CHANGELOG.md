# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/).
<!-- and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).-->

<!-- Use this as a template
## [X.Y.Z] - YYYY-MM-DD
### Added
- for new features.

### Changed
- for changes in existing functionality.

### Deprecated
- for soon-to-be removed features.

### Removed
- for now removed features.

### Fixed
- for any bug fixes.

### Security
- in case of vulnerabilities.
-->

## [0.1.4] - 2026-12-07

### Changed

- Replaced `ring` with `aws-lc-rs` as the Rustls crypto provider

## [0.1.3] - 2026-08-22

### Changed

- Minor cosmetic fixes
- Fixes related to publication on [crates.io](https://crates.io/crates/tiny_http_client) and [docs.rs](https://docs.rs/crate/tiny_http_client)

## [0.1.0] - 2026-08-21

### Added

- Initial public release.

### Features

- synchronous HTTP/HTTPS GET
- synchronous HTTP/HTTPS POST
- HTTP request and response headers
- HTTP redirects
- chunked transfer encoding
- native TLS on Windows, macOS and optional on Linux
- rustls on Linux
- optional embedded CA certificate list
- no asynchronous runtime
