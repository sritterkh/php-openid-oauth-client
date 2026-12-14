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
- Security profiles: declarative rules (allow, enforce, bounds, defaults, extension requirements, custom constraints)
  combined strictest-wins into an `EffectivePolicy`; built-in `baseline` (RFC 9700, always active unless `legacy`),
  `oauth21` and `legacy` profiles; profile registry for array configurations.
- `ClientConfiguration` with fluent builder and versioned array schema; all violations are reported at once.
- Client authentication: `none`, `client_secret_basic`, `client_secret_post`, `client_secret_jwt` and
  `private_key_jwt` (RFC 7523) with algorithm negotiation.
- Server compatibility check against configuration and profiles on first metadata use.
- Extension mechanism with pipeline stages for authorization requests, responses and token requests/responses.
- Authorization code grant with PKCE (RFC 7636), issuer identification (RFC 9207), `form_post` responses,
  transaction stores and refresh token grant.
- `TokenSet` with validation, expiry handling, refresh merging and safe serialisation.
