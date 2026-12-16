<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Http;

use JsonException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Sritterkh\OAuth\Exception\ProtocolErrorException;
use Sritterkh\OAuth\Exception\TransportException;

/**
 * Sends requests to authorization server endpoints and interprets the responses.
 *
 * - 2xx with a JSON object body: success
 * - 400/401 with a JSON body containing "error": OAuth error response (RFC 6749, section 5.2)
 * - anything else: {@see TransportException}
 *
 * Response bodies are limited in size, so a malicious or broken server cannot exhaust memory.
 *
 * @internal
 */
final class Transport
{
    public const MAX_RESPONSE_SIZE = 1_048_576;

    public function __construct(private readonly Environment $environment) {}

    /**
     * @throws TransportException
     * @throws ProtocolErrorException
     */
    public function postForm(FormRequest $form, string $endpoint): JsonResponse
    {
        $request = $this->environment->requestFactory->createRequest('POST', $form->uri)
            ->withHeader('Accept', 'application/json')
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody($this->environment->streamFactory->createStream($form->body()));

        foreach ($form->headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        return $this->sendForJson($request, $endpoint);
    }

    /**
     * @throws TransportException
     * @throws ProtocolErrorException
     */
    public function getJson(string $uri, string $endpoint): JsonResponse
    {
        return $this->sendForJson(
            $this->environment->requestFactory->createRequest('GET', $uri)->withHeader('Accept', 'application/json'),
            $endpoint,
        );
    }

    /**
     * Sends a request and returns the raw response for endpoints without a JSON body (e.g. revocation).
     *
     * @throws TransportException
     */
    public function send(RequestInterface $request, string $endpoint): ResponseInterface
    {
        try {
            return $this->environment->httpClient->sendRequest($request);
        } catch (ClientExceptionInterface $e) {
            $this->environment->logger->warning('Request to the {endpoint} failed.', ['endpoint' => $endpoint, 'exception' => $e]);

            throw TransportException::requestFailed($endpoint, $e);
        }
    }

    /**
     * @throws TransportException
     * @throws ProtocolErrorException
     */
    public function sendForJson(RequestInterface $request, string $endpoint): JsonResponse
    {
        $response = $this->send($request, $endpoint);
        $status = $response->getStatusCode();
        $data = $this->decode($response, $endpoint);

        if ($status >= 200 && $status < 300) {
            if ($data === null) {
                throw TransportException::unexpectedResponse($endpoint, $status, 'the body is not a JSON object');
            }

            return new JsonResponse($data, $response);
        }

        if (\in_array($status, [400, 401], true) && $data !== null && \is_string($data['error'] ?? null)) {
            throw ProtocolErrorException::fromErrorResponse($data, $endpoint)->withResponse($response);
        }

        throw TransportException::unexpectedResponse($endpoint, $status, $response->getReasonPhrase());
    }

    /**
     * Throws if a response to a request without a JSON success body indicates an error.
     *
     * @throws TransportException
     * @throws ProtocolErrorException
     */
    public function assertSuccessful(ResponseInterface $response, string $endpoint): void
    {
        $status = $response->getStatusCode();
        if ($status >= 200 && $status < 300) {
            return;
        }

        $data = $this->decode($response, $endpoint);
        if (\in_array($status, [400, 401], true) && $data !== null && \is_string($data['error'] ?? null)) {
            throw ProtocolErrorException::fromErrorResponse($data, $endpoint)->withResponse($response);
        }

        throw TransportException::unexpectedResponse($endpoint, $status, $response->getReasonPhrase());
    }

    /**
     * @return array<string, mixed>|null the decoded JSON object, or null if the body is not a JSON object
     *
     * @throws TransportException if the body exceeds the size limit
     */
    private function decode(ResponseInterface $response, string $endpoint): ?array
    {
        $body = $response->getBody();
        $content = '';
        while (!$body->eof()) {
            $content .= $body->read(8192);
            if (\strlen($content) > self::MAX_RESPONSE_SIZE) {
                throw TransportException::unexpectedResponse($endpoint, $response->getStatusCode(), 'the response body is too large');
            }
        }

        if (!str_starts_with(ltrim($content), '{')) {
            return null;
        }

        try {
            $data = json_decode($content, true, 64, \JSON_THROW_ON_ERROR | \JSON_BIGINT_AS_STRING);
        } catch (JsonException) {
            return null;
        }

        if (!\is_array($data)) {
            return null; // @codeCoverageIgnore
        }

        /** @var array<string, mixed> $data */
        return $data;
    }
}
