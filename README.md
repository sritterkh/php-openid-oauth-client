# sritterkh/oauth-client

The OAuth 2.x client for PHP: every grant, PAR, JAR, DPoP, mutual TLS and rich authorization requests, with security
profiles (OAuth 2.1, FAPI 2.0) and negotiation of the strongest options a server supports.

[![CI](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/sritterkh/php-openid/graph/badge.svg?flag=oauth-client)](https://codecov.io/gh/sritterkh/php-openid?flags[0]=oauth-client)
[![PHPStan](https://img.shields.io/badge/PHPStan-level%20max-brightgreen.svg)](https://github.com/sritterkh/php-openid/blob/main/phpstan.neon.dist)
[![Packagist Version](https://img.shields.io/packagist/v/sritterkh/oauth-client.svg)](https://packagist.org/packages/sritterkh/oauth-client)
[![Downloads](https://img.shields.io/packagist/dt/sritterkh/oauth-client.svg)](https://packagist.org/packages/sritterkh/oauth-client)
[![PHP](https://img.shields.io/packagist/dependency-v/sritterkh/oauth-client/php.svg)](https://packagist.org/packages/sritterkh/oauth-client)
[![License](https://img.shields.io/packagist/l/sritterkh/oauth-client.svg)](LICENSE)

Part of [php-openid](https://github.com/sritterkh/php-openid). This library handles the protocol, while routing,
sessions and user management stay in your framework. The OpenID Connect relying party in `sritterkh/openid-connect` is
built on top of it.

> [!NOTE]
> This is a read-only split of the php-openid monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-openid).

## Features

| Specification | Support |
|---|---|
| RFC 6749 OAuth 2.0 | Authorization code, refresh token and client credentials grants (with token cache), error responses |
| RFC 6750 Bearer tokens | Authorization header, WWW-Authenticate parsing |
| RFC 8628 Device authorization | Start, single polls for web apps, `await()` honouring `interval` and `slow_down` |
| RFC 8693 Token exchange | Impersonation and delegation, repeated `audience` and `resource` |
| RFC 7523 / RFC 7521 JWT bearer grant | Assertion creation with the configured key types and profile algorithms |
| RFC 9396 Rich authorization requests | `authorization_details` in authorization, PAR and token requests, granted details in `TokenSet` |
| RFC 7591 Dynamic client registration | Initial access tokens, protection against replaced redirect URIs |
| RFC 9470 Step-up authentication | `insufficient_user_authentication` challenges with `acr_values` and `max_age` |
| RFC 7636 PKCE | Always on (S256); verifier with 256 bits of entropy |
| RFC 8414 Metadata | Discovery (RFC 8414 and OpenID Connect locations), strict issuer check, caching |
| RFC 9207 Issuer identification | Mix-up defence, also for error responses |
| RFC 7009 Revocation | Tokens and token sets |
| RFC 7662 Introspection | Typed result |
| RFC 9126 Pushed authorization requests | Used automatically when the server offers PAR; can be required or disabled |
| RFC 9449 DPoP | Extension `dpop`: keys per authorization, `dpop_jkt`, proofs for token and resource requests, server nonces, key in `TokenSet` |
| RFC 8705 Mutual TLS | Extension `mtls`: certificate client authentication (`tls_client_auth`, `self_signed_tls_client_auth`), certificate-bound tokens, endpoint aliases |
| RFC 9101 JWT-secured authorization requests | Extension `jar`: signed request objects by value, by reference or pushed (with PAR), algorithm negotiation |
| RFC 7523 JWT client authentication | `private_key_jwt`, `client_secret_jwt` with algorithm negotiation |
| RFC 9700 Security BCP | Baseline security profile, active by default |
| FAPI 2.0 Security Profile | Profile `fapi2-security`: PAR, PKCE, RFC 9207, `private_key_jwt` or mTLS, DPoP or mTLS, PS256/ES256/EdDSA; tested with the OpenID Foundation suite |
| – | Negotiation of the strongest common options, security scorer for configuration UIs |


## Installation

```bash
composer require sritterkh/oauth-client sritterkh/jose-web-token
```

You also need a PSR-18 HTTP client, PSR-17 factories and a PSR-16 cache. Use whatever your framework already has, e.g.
`symfony/http-client`, `nyholm/psr7` and `symfony/cache`. The
[installation guide](https://sritterkh.github.io/php-openid/installation/) explains what each service is used for and
shows complete setups for Symfony HttpClient, Guzzle and the common frameworks.

## Quick start

### 1. Environment — the services, usually provided by your DI container

```php
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\OAuth\Http\Environment;

$environment = new Environment(
    httpClient: $psr18Client,
    requestFactory: $psr17Factory,
    streamFactory: $psr17Factory,
    cache: $psr16Cache,          // metadata cache, namespaced per client
    jose: new WebTokenJoseProvider(),
    // optional: clock (PSR-20), keys (KeyProvider), logger (PSR-3)
);
```

### 2. Configuration — what to talk to

```php
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\OAuthClient;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Profile\Profiles;

$configuration = ClientConfiguration::builder('frontend')
    ->issuer('https://id.example.com/realms/main')
    ->clientId('website')
    ->clientAuthentication(new PrivateKeyJwt(KeyReference::file('/etc/oauth/website.jwk.json')))
    ->redirectUri('https://www.example.com/auth/callback')
    ->scopes('api', 'offline_access')
    ->profile(Profiles::oauth21())
    ->build(); // throws if the configuration violates the active security profiles

$client = OAuthClient::create($configuration, $environment);
```

### 3. Login — in a route of your framework

```php
$redirect = $client->authorizationCode()->start();

$transactionStore->save($redirect->transaction); // e.g. in the session, see "Transactions"
return new RedirectResponse($redirect->url);
```

### 4. Callback — in the route of your redirect URI

```php
use Sritterkh\OAuth\Exception\OAuthException;

try {
    $result = $client->authorizationCode()->complete($psr7ServerRequest, $transactionStore);
    $tokens = $result->tokens; // TokenSet
} catch (OAuthException $e) {
    $logger->warning($e->getMessage(), $e->context());
    // show $e->publicMessage() to the user, or map $e->errorCode() to your own messages
}
```

### 5. Use, refresh and revoke tokens

```php
$request = $client->bearer()->authorize($apiRequest, $tokens);

if ($tokens->isExpired($clock->now(), leeway: 30)) {
    $tokens = $client->refreshTokens()->refresh($tokens);
}

$client->revocation()->revokeTokenSet($tokens);
```

## Further grants

```php
// Client credentials (confidential clients); token() reuses a cached token until shortly before it expires
$tokens = $client->clientCredentials()->token(['reports:read']);

// Device authorization (TVs, CLI tools)
$authorization = $client->deviceAuthorization()->start(['profile']);
echo "Open {$authorization->verificationUri} and enter {$authorization->userCode}";
$tokens = $client->deviceAuthorization()->await($authorization);
// Web apps: keep $authorization->toArray() and call poll() per request instead of await()

// Token exchange: a backend exchanges the user's token for a downstream API
$result = $client->tokenExchange()->exchange(
    TokenExchangeRequest::forSubject($userAccessToken)->withAudience('orders')->withScopes('orders:read'),
);

// JWT bearer grant
$assertion = $client->jwtBearer()->createAssertion(KeyReference::file('/etc/oauth/service.pem'), SignatureAlgorithm::ES256, 'service', 'alice');
$tokens = $client->jwtBearer()->request($assertion, ['api']);
```

Rich authorization requests (RFC 9396) work with every grant:

```php
$details = AuthorizationDetails::of(['type' => 'payment_initiation', 'instructedAmount' => ['currency' => 'EUR', 'amount' => '45.00']]);
$redirect = $client->authorizationCode()->start(new AuthorizationRequest()->withAuthorizationDetails($details));
// later: $tokens->authorizationDetails()?->ofType('payment_initiation') — what was actually granted
```

Resource servers asking for a stronger authentication (RFC 9470):

```php
$challenge = BearerError::fromResponse($apiResponse);
if ($challenge?->isInsufficientUserAuthentication()) {
    // sritterkh/openid-connect: $rp->authorize(AuthenticationRequest::forStepUp($challenge))
}
```

## Transactions

Between redirect and callback, the `AuthorizationTransaction` (state, PKCE verifier, issuer, …) has to stay bound to
the user agent. Don't put it in a store shared by all users; that would defeat the CSRF protection of `state`. Ways to
keep it:

- `ArrayTransactionStore` working on a session array: `new ArrayTransactionStore($_SESSION)`
- your own `TransactionStore` implementation on top of the framework session
- storing `$transaction->toArray()` yourself and calling `completeWithTransaction()`

Transactions expire (default 600 seconds, see `transaction_lifetime`) and can be used only once.

## Configuration from arrays

For configuration stored in YAML, databases or admin forms. Unknown keys are rejected.

```php
$configuration = ClientConfiguration::fromArray('frontend', [
    'schema' => 1,
    'issuer' => 'https://id.example.com/realms/main',
    'discovery' => 'auto',              // auto | oauth | openid
    'metadata_cache_ttl' => 3600,
    'client' => [
        'id' => 'website',
        'authentication' => [
            'method' => 'private_key_jwt', // auto | none | client_secret_basic | client_secret_post | client_secret_jwt | private_key_jwt
            'key' => 'file:///etc/oauth/website.pem',  // JWK, JWK Set or PEM (key, certificate, bundle)
            'key_passphrase' => 'env://KEY_PASSPHRASE',   // for encrypted PEM keys
            'algorithm' => 'ES256',        // optional
        ],
    ],
    'redirect_uris' => ['https://www.example.com/auth/callback'],
    'scopes' => ['api', 'offline_access'],
    'profiles' => ['oauth21'],
    'settings' => ['max_clock_skew' => 30],
    'extensions' => [],
]);
```

Instead of `issuer`, a `metadata` object with the complete server metadata can be given for servers without discovery.

Secrets and keys are given as references, not as values: `env://VARIABLE`, `file:///path` and, for secrets the
framework already stores securely, `plain:value` (keys: `inline:{json}`). To connect a vault, implement `KeyProvider`.

## Security profiles

Profiles restrict what a client may be configured to do and what it accepts at runtime. They are checked when the
configuration is built, when the server metadata is loaded, and when responses arrive.

| Rule | `baseline` (default) | `oauth21` | `fapi2-security` | `legacy` (explicit) |
|---|---|---|---|---|
| PKCE | required, S256 only | required, S256 only, server must advertise it | as `oauth21` | optional, `plain` allowed on request |
| TLS for endpoints and redirect URIs | required (loopback excepted) | required | required | optional |
| Algorithms (tokens, assertions, request objects, DPoP) | asymmetric only | asymmetric only | PS256, ES256, EdDSA | incl. HMAC |
| Client authentication | any | any | `private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth` | any |
| PAR / `iss` in authorization responses | when offered / when advertised | when offered / when advertised | required / required | when offered / when advertised |
| Sender-constrained tokens | optional | optional | DPoP (not optional) or mTLS with certificate-bound tokens | optional |
| Max. clock skew | 120 s | 120 s | 120 s | 600 s |

The FAPI 2.0 client is tested against the FAPI 2.0 Security Profile RP plan of the OpenID Foundation conformance suite:

```php
$builder->profile(Profiles::fapi2Security())
    ->clientAuthentication(new PrivateKeyJwt(KeyReference::file('/keys/client.json')))
    ->enable(Dpop::create());
```

`baseline` (RFC 9700) is always active unless `legacy` is chosen. When profiles are combined, the strictest rule wins;
contradictions are reported. Settings can be tightened per client:

| Setting | Type | Meaning |
|---|---|---|
| `token_signing_algorithms` | list | Accepted algorithms for server-issued JWTs |
| `client_assertion_signing_algorithms` | list | Algorithms for client assertions |
| `request_object_signing_algorithms` | list | Algorithms for request objects (JAR) |
| `dpop_signing_algorithms` | list | Algorithms for DPoP proofs, in order of preference |
| `client_authentication_methods` | list | Allowed client authentication methods |
| `pkce_methods` | list | Allowed PKCE methods |
| `require_pkce` | flag | PKCE for every request |
| `require_https` | flag | TLS for endpoints and redirect URIs |
| `require_issuer_parameter` | flag | Require `iss` in authorization responses even if not advertised |
| `pushed_authorization_requests` | flag | Use PAR when the server supports it (default: on) |
| `require_pushed_authorization_requests` | flag | PAR is mandatory; servers without PAR are incompatible |
| `max_clock_skew` | integer | Tolerated clock difference in seconds |
| `transaction_lifetime` | integer | Lifetime of pending authorizations in seconds |

### Custom profiles

```php
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Profile\{Profiles, Rule, SecurityProfile, Setting};

final class CorporateProfile implements SecurityProfile
{
    public function name(): string { return 'corporate'; }

    public function extends(): array { return [Profiles::oauth21()]; }

    public function rules(): iterable
    {
        yield Rule::allow(Setting::ClientAuthenticationMethods, [ClientAuthenticationMethod::PrivateKeyJwt]);
        yield Rule::allow(Setting::TokenSigningAlgorithms, ['PS256', 'ES256']);
        yield Rule::enforce(Setting::RequireIssuerParameter);
        yield Rule::maximum(Setting::MaxClockSkew, 30);
    }
}
```

Register it in a `ProfileRegistry` to use it by name in array configurations. `EffectivePolicy::describe()` returns
a machine-readable description, e.g. to disable forbidden options in admin interfaces.

## Negotiation and security assessment

After discovery, the client picks the strongest options supported by the configuration, the profiles, the credentials
and the server. This covers the client authentication method, the client assertion algorithm, the PKCE method, issuer
identification and pushed authorization requests:

```php
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;

// Let the client pick private_key_jwt, client_secret_jwt, client_secret_basic or client_secret_post:
$builder->clientAuthentication(new AutomaticClientAuthentication(
    secret: SecretReference::environment('CLIENT_SECRET'),
    key: KeyReference::file('/etc/oauth/client.pem'),
));

$client->context->negotiated()->describe(); // what was chosen
```

The `SecurityScorer` rates a configuration, either before it is saved or together with the server metadata and the
negotiated options. Its findings come with recommendations for administrators:

```php
use Sritterkh\OAuth\Security\{OptionRatings, SecurityScorer};

$report = (new SecurityScorer())->assessClient($client->context);
$report->grade();                                   // "A" … "F"
foreach ($report->issues() as $finding) {           // worst first
    echo $finding->subject, ': ', $finding->message, ' → ', $finding->recommendation, "\n";
}
$report->findingsFor('client.authentication');      // show next to the form field

OptionRatings::clientAuthenticationMethods();       // annotate select options
```

Finding IDs are stable and suitable as translation keys. Add your own checks with `withCheck()`.

## Error handling

Every exception implements `Sritterkh\OAuth\Exception\OAuthException`:

| Method | Purpose |
|---|---|
| `errorCode()` | Stable `ErrorCode` enum, e.g. `protocol.access_denied`; use it as translation key |
| `isUserFacing()` | Whether the user can act on it (denied consent, expired login session) |
| `publicMessage()` | A message that is safe to display |
| `context()` | Details for logging; never contains tokens, codes or secrets |

Main types: `ConfigurationException`, `ProfileViolationException`, `ProviderIncompatibleException`,
`ProtocolErrorException` (with `AccessDeniedException`, `InteractionRequiredException`, `InvalidGrantException`,
`InvalidClientException`), `IssuerMismatchException`, `InvalidResponseException`, `TransactionException` and
`TransportException`.

## Sender-constrained tokens with DPoP

Anyone who gets hold of a bearer token can use it. The `dpop` extension binds access and refresh tokens to a key of the
client (RFC 9449), so a stolen token doesn't work without the private key.

```php
use Sritterkh\OAuth\Dpop\Dpop;

$builder->enable(Dpop::create());                                  // new key pair per authorization
$builder->enable(Dpop::withKey(KeyReference::file('/keys/dpop.json'))); // one key for all tokens
$builder->enable(Dpop::optional());                                // bearer tokens where the server lacks DPoP
```

- Every authorization gets a new key pair (ES256 by default, negotiated with `dpop_signing_alg_values_supported`). The
  authorization code is bound to it with `dpop_jkt`, so only the client that started the authorization can redeem it.
- Token requests (all grants) carry a proof. Nonces of the server are handled transparently (one repetition).
- The private key travels with the `TokenSet` (`proofKey`, included in `toArray()`): store token sets as confidentially as
  the tokens themselves. Refreshes reuse the key.
- Responses that are not DPoP-bound are rejected unless the extension is optional.

Protected resources are called through the resource client, which adds `Authorization: DPoP …` and the proof (with the
`ath` hash of the token), and repeats a request once when a resource server asks for a nonce:

```php
$response = $oauth->resources()->send($requestFactory->createRequest('GET', 'https://api.example.com/orders'), $tokens);
```

Bearer tokens go through the same client, so applications don't need to care about the token type.

## Mutual TLS

With the `mtls` extension, the client presents a TLS certificate to the authorization server and to resource servers
(RFC 8705). The certificate can authenticate the client, and the server binds access tokens to it.

PSR-18 has no notion of client certificates, so pass an HTTP client configured with the certificate:

```php
use Sritterkh\OAuth\ClientAuth\TlsClientAuthentication;
use Sritterkh\OAuth\Mtls\Mtls;

// Symfony HttpClient
$client = new Psr18Client(HttpClient::create(['local_cert' => '/keys/client.crt', 'local_pk' => '/keys/client.key']));
// or Guzzle
$client = new \GuzzleHttp\Client(['cert' => '/keys/client.crt', 'ssl_key' => '/keys/client.key']);

$builder->enable(Mtls::withClient($client))
    ->clientAuthentication(new TlsClientAuthentication());           // PKI certificate ("tls_client_auth")
    // ->clientAuthentication(TlsClientAuthentication::selfSigned()) // "self_signed_tls_client_auth"
```

- All requests to the authorization server and those of the resource client use this client; the server's
  `mtls_endpoint_aliases` are applied automatically (section 5).
- Certificate authentication is optional: `private_key_jwt` and mutual TLS for token binding combine well.
- For dynamic registration, add `tls_client_auth_subject_dn` (or a SAN) respectively the certificate as JWK with `x5c` to
  the client metadata.

## JWT-secured authorization requests (JAR)

With the `jar` extension, the authorization request parameters travel in a request object signed by the client
(RFC 9101). Nobody can read or change them in the browser unnoticed, and the server knows they come from the client.

```php
use Sritterkh\OAuth\Jar\Jar;

$builder->enable(Jar::byValue());                                   // "request" parameter
$builder->enable(Jar::byReference($publisher));                     // "request_uri" (the server fetches it)
$builder->enable(Jar::byValue(KeyReference::file('/keys/jar.pem'), SignatureAlgorithm::PS256)); // own key, fixed algorithm
```

- If the server offers PAR, the request object is pushed (RFC 9126, section 3) and only a reference passes the browser.
- The request object is signed with the client's key (the one used for `private_key_jwt`) or, without key, with the
  client secret (HMAC, at least 256 bits). The algorithm is the strongest one allowed by the profiles
  (`request_object_signing_algorithms`), offered by the server (`request_object_signing_alg_values_supported`) and fitting
  the key.
- `response_type` and `scope` are repeated outside the request object for OpenID Connect providers; the server uses
  the values inside.
- Servers advertising `require_signed_request_object` are reported as incompatible until `jar` is enabled.
- `Jar::unsigned()` sends `"alg": "none"` request objects for servers that demand them. They protect nothing; the security
  scorer rates them as weak.

For passing by reference, `CacheRequestObjectPublisher` keeps request objects in a PSR-16 cache under random
identifiers; serve them in a route of your application:

```php
$publisher = new CacheRequestObjectPublisher($cache, 'https://www.example.com/request-objects/', $clock);

// GET /request-objects/{id}
$requestObject = $publisher->find($id) ?? throw new NotFoundException();
return $response->withHeader('Content-Type', CacheRequestObjectPublisher::CONTENT_TYPE)->withBody($streamFactory->createStream($requestObject));
```

In array configurations: `"extensions": {"jar": {"algorithm": "PS256", "key": "file:///keys/jar.pem"}}` (by value).

## Extensions

Extensions implement `Sritterkh\OAuth\Extension\Extension` and contribute to the protocol pipeline (authorization
request, request transport, authorization response, token request, token response). Enable them with
`$builder->enable(new MyExtension())` or, via an `ExtensionRegistry`, in array configurations.

## License

MIT, see [LICENSE](LICENSE).
