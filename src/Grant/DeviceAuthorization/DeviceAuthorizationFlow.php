<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\DeviceAuthorization;

use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\AccessDeniedException;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthErrorException;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Grant\TokenEndpoint;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\UrlPolicy;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * Device authorization grant (RFC 8628) for devices without a browser or with limited input: TVs, CLI tools, IoT.
 *
 * ```php
 * $authorization = $client->deviceAuthorization()->start(['profile']);
 * echo "Open {$authorization->verificationUri} and enter {$authorization->userCode}";
 * $tokens = $client->deviceAuthorization()->await($authorization);
 * ```
 *
 * Web applications poll with {@see poll()} instead, e.g. from JavaScript, and keep the authorization between
 * requests ({@see DeviceAuthorization::toArray()}).
 */
final class DeviceAuthorizationFlow
{
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

    public function __construct(private readonly ClientContext $context) {}

    /**
     * Requests a device and user code (section 3.1).
     *
     * @param list<string>|null     $scopes     null: the configured scopes
     * @param array<string, string> $parameters further parameters
     *
     * @throws OAuthException
     */
    public function start(?array $scopes = null, ?AuthorizationDetails $authorizationDetails = null, array $parameters = []): DeviceAuthorization
    {
        $metadata = $this->context->metadata();
        $endpoint = $metadata->deviceAuthorizationEndpoint() ?? throw new ProviderIncompatibleException(
            $metadata->issuer,
            [new Violation('configuration', 'The server has no device authorization endpoint.')],
        );

        $scopes ??= $this->context->configuration->scopes;
        if ($scopes !== []) {
            $parameters['scope'] = implode(' ', $scopes);
        }
        if ($authorizationDetails !== null) {
            $authorizationDetails->assertSupportedBy($metadata);
            $parameters['authorization_details'] = $authorizationDetails->toJson();
        }

        $request = $this->context->authenticate(new FormRequest($endpoint, ['client_id' => $this->context->configuration->clientId] + $parameters));
        $response = $this->context->transport->postForm($request, 'device authorization endpoint');
        $authorization = DeviceAuthorization::fromResponse($response->data, $this->context->environment->clock->now());

        // The user is sent to these URIs: they must be https like all endpoints.
        foreach ([$authorization->verificationUri, $authorization->verificationUriComplete] as $uri) {
            if ($uri !== null && !UrlPolicy::isSecure($uri, $this->context->configuration->policy->requireHttps())) {
                throw InvalidResponseException::create(\sprintf('The verification URI "%s" must use https.', $uri));
            }
        }

        return $authorization;
    }

    /**
     * Polls the token endpoint once (section 3.4).
     *
     * @throws AccessDeniedException if the user denied the request
     * @throws TransactionException  if the authorization expired
     * @throws OAuthException     on any other failure
     */
    public function poll(DeviceAuthorization $authorization): DevicePollResult
    {
        if ($authorization->isExpired($this->context->environment->clock->now())) {
            throw TransactionException::expired();
        }

        try {
            $tokens = new TokenEndpoint($this->context)->request(['grant_type' => self::GRANT_TYPE, 'device_code' => $authorization->deviceCode], null, null);
        } catch (OAuthErrorException $exception) {
            return match ($exception->error) {
                'authorization_pending' => DevicePollResult::pending($authorization),
                'slow_down' => DevicePollResult::pending($authorization->slowedDown()),
                'expired_token' => throw TransactionException::expired(),
                default => throw $exception,
            };
        }

        return DevicePollResult::completed($tokens, $authorization);
    }

    /**
     * Polls until the user has decided or the authorization expired, waiting the required interval between polls.
     *
     * @param (callable(int): void)|null                $sleep     waits the given number of seconds (default: sleep())
     * @param (callable(DeviceAuthorization): void)|null $onPending called after every pending poll
     *
     * @throws AccessDeniedException
     * @throws TransactionException
     * @throws OAuthException
     */
    public function await(DeviceAuthorization $authorization, ?callable $sleep = null, ?callable $onPending = null): TokenSet
    {
        $sleep ??= static function (int $seconds): void {
            sleep($seconds);
        };

        while (true) {
            $sleep($authorization->interval);
            $result = $this->poll($authorization);
            if ($result->tokens !== null) {
                return $result->tokens;
            }
            $authorization = $result->authorization;
            if ($onPending !== null) {
                $onPending($authorization);
            }
        }
    }
}
