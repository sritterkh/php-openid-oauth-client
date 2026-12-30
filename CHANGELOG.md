# Changelog

All notable changes to `sritterkh/oauth-client` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-30

### Changed

- A `client.authentication` without `method` uses `auto` when it contains a `secret` or a `key`: the strongest
  method the credentials and the server allow is negotiated. Before, the credentials were ignored and the client
  was configured as a public client (`none`), which is still the default without credentials.

## [1.1.0] - 2026-12-29

### Added

- Error code `security.invalid_access_token`.

## [1.0.0] - 2026-12-28

First stable release.

### Added

- `OAuthClient` facade; any number of independently configured clients can coexist.
- `ClientConfiguration` with fluent builder and versioned array schema; all violations are reported at once.
- `Environment` bundling PSR-18, PSR-17, PSR-16, PSR-20 and PSR-3 services, the JOSE backend and key resolution.
- Key and secret references (`file://`, `env://`, `inline:`, `plain:`) with a pluggable `KeyProvider`; PEM keys,
  certificates and encrypted private keys.
- Authorization server metadata (RFC 8414) with strict validation, discovery via RFC 8414 and OpenID Connect
  Discovery, caching and static metadata; `mtls_endpoint_aliases`.
- Security profiles: declarative rules combined strictest-wins into an `EffectivePolicy`; `baseline` (RFC 9700,
  always active unless `legacy`), `oauth21`, `fapi2-security` (FAPI 2.0 Security Profile) and `legacy`.
- Security negotiation: the strongest combination of client authentication, assertion algorithm, PKCE, issuer
  identification and pushed authorization requests supported by configuration, profiles, credentials and server.
- `SecurityScorer` with `SecurityReport` (score, rating, grade, findings with stable IDs, translation keys and
  parameters, recommendations and references) and `OptionRatings` for configuration forms.
- Client authentication: `none`, `client_secret_basic`, `client_secret_post`, `client_secret_jwt`,
  `private_key_jwt` (RFC 7523, with `x5t#S256` for certificates), `tls_client_auth` and
  `self_signed_tls_client_auth` (RFC 8705); `auto` picks the strongest method for the available credentials.
- Authorization code grant with PKCE (RFC 7636), issuer identification (RFC 9207), `form_post`, pushed authorization
  requests (RFC 9126) and refresh tokens.
- Client credentials grant with token cache, device authorization grant (RFC 8628), token exchange (RFC 8693), JWT
  bearer grant (RFC 7523), rich authorization requests (RFC 9396), step-up challenges (RFC 9470).
- Extensions: JWT-secured authorization requests (RFC 9101, by value, by reference or pushed), DPoP (RFC 9449, with
  nonces and `dpop_jkt`), mutual TLS (RFC 8705, certificate-bound tokens).
- `TokenSet` with validation, expiry handling, refresh merging and safe serialisation.
- `ResourceClient` for protected resources with bearer (RFC 6750) or DPoP-bound tokens.
- Token revocation (RFC 7009) and introspection (RFC 7662); dynamic client registration (RFC 7591).
- JWKS retrieval with caching, key rotation and rate-limited refresh.
- Exception hierarchy with stable error codes, user-facing messages and log context.

[1.0.0]: https://github.com/sritterkh/php-openid/releases/tag/v1.0.0
