# Changelog

All notable changes to `sritterkh/oauth-client` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Finding::messageKey()`, `Finding::recommendationKey()` and `Finding::$parameters`: stable translation keys of the
  assessment texts and the values inserted into them, so user interfaces can show findings in their language.
- FAPI 2.0 Security Profile `fapi2-security` (`Profiles::fapi2Security()`): PAR, RFC 9207, PKCE, asymmetric client
  authentication, sender-constrained tokens (`TokensMustBeSenderConstrained`), PS256/ES256/EdDSA only. Passes the
  FAPI 2.0 Security Profile RP plan of the OpenID Foundation conformance suite.
- Mutual TLS (RFC 8705) as extension `mtls` with an HTTP client presenting the certificate: `TlsClientAuthentication`
  for `tls_client_auth` and `self_signed_tls_client_auth`, `mtls_endpoint_aliases` applied automatically
  (`AuthorizationServerMetadata::withMtlsEndpointAliases()`), certificate-bound tokens in the security scorer,
  `Environment::withHttpClient()`; `tls_client_auth` and `self_signed_tls_client_auth` in array configurations;
  `key_passphrase` for the signing key of `jar`.
- DPoP (RFC 9449) as extension `dpop`: key pair per authorization or a configured key, `dpop_jkt` binding of the
  authorization code, proofs for all token requests, server nonces with one repetition, token type check, proof key in
  `TokenSet` (serialised with it), new setting `dpop_signing_algorithms`. `ResourceClient` (`OAuthClient::resources()`)
  for protected resources with bearer or DPoP-bound tokens, including resource server nonces. `ProofOfPossession`
  pipeline interface; protocol errors expose their HTTP response; `BearerError` also reads `DPoP` challenges.
- JWT-secured authorization requests (RFC 9101) as extension `jar`: signed request objects by value, by reference
  (`RequestObjectPublisher`, `CacheRequestObjectPublisher`) or pushed together with PAR; algorithm negotiation with the
  new setting `request_object_signing_algorithms`; servers requiring signed request objects are detected; unsigned
  request objects only on explicit request. Metadata accessors for the request object members.

### Fixed

- A JWK Set refresh right after the regular load is no longer suppressed: a provider that rotates its signing keys
  just after the client loaded them is followed at once. Only refreshes start the rate-limit interval, so made-up key
  IDs still cause at most one request per interval. Found with the OpenID Foundation conformance suite.

### Added

- Dynamic client registration (RFC 7591) with initial access tokens; authorization response parameters in
  `AuthorizationCodeResult`.
- Client credentials grant with token cache, device authorization grant (RFC 8628), token exchange (RFC 8693),
  JWT bearer grant with assertion creation (RFC 7523), rich authorization requests (RFC 9396) for all grants,
  step-up challenges of resource servers (RFC 9470), repeated form parameters.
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
- Bearer token usage (RFC 6750) via the Authorization header only, a robust WWW-Authenticate parser and access to
  Bearer error parameters (including those of RFC 9470).
- Token revocation (RFC 7009) and token introspection (RFC 7662).
- `OAuthClient` facade; any number of independently configured clients can coexist.
- PEM keys, certificates and encrypted private keys (`KeyReference::withPassphrase()`, array key `key_passphrase`);
  client assertions carry `x5t#S256`/`x5t` when the key has a certificate (required by Microsoft Entra ID).
- Security negotiation: after discovery, the strongest combination of client authentication method, client assertion
  algorithm, PKCE method and issuer identification supported by configuration, profiles, credentials and server is
  chosen (`ClientContext::negotiated()`), based on a central `SecurityRanking`.
- `AutomaticClientAuthentication` (array method `auto`) picks the strongest method for the available credentials.
- `SecurityScorer` with `SecurityReport` (score, rating, grade, findings with stable IDs, subjects, recommendations and
  references), built-in checks and `OptionRatings` for configuration forms.
- JWKS retrieval (`RemoteKeySetProvider`) with caching and rate-limited refresh, and `KeySetVerifier` that refreshes
  once on unknown key IDs (key rotation).
- Error codes for OpenID Connect: `security.invalid_id_token`, `security.invalid_userinfo`,
  `security.authentication_requirement_not_met`.
- The security scorer reports plain HTTP on loopback addresses as local-development setup, and rates the assertion
  algorithm separately only for `private_key_jwt`.
- Pushed authorization requests (RFC 9126): negotiated automatically when the server offers PAR (settings
  `pushed_authorization_requests`, `require_pushed_authorization_requests`); always used if the server requires it.
