# Changelog

All notable changes to `authwerk/oauth-client` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Exception hierarchy with stable error codes, user-facing messages and log context.
- `Environment` bundling PSR-18, PSR-17, PSR-16, PSR-20, PSR-3 services, the JOSE backend and key resolution.
- HTTP transport with OAuth error response handling and response size limits.
- Key and secret references (`file://`, `env://`, `inline:`, `plain:`) with a pluggable `KeyProvider`.
- Authorization server metadata (RFC 8414) with strict type and issuer validation, discovery via RFC 8414 and
  OpenID Connect Discovery well-known URLs, PSR-16 caching and static metadata.
