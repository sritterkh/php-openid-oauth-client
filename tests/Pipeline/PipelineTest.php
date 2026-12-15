<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Pipeline;

use DateTimeImmutable;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\JsonResponse;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestBuilder;
use Sritterkh\OAuth\Pipeline\Pipeline;
use Sritterkh\OAuth\Pipeline\QueryAuthorizationRequestTransport;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;
use Sritterkh\OAuth\Tests\Fixtures\TestExtension;

#[CoversClass(Pipeline::class)]
#[CoversClass(AuthorizationRequestBuilder::class)]
#[CoversClass(QueryAuthorizationRequestTransport::class)]
final class PipelineTest extends TestCase
{
    #[Test]
    public function contributorsAreSortedByStageAndRunInOrder(): void
    {
        $recorder = new RecordingContributor();
        $test = new TestEnvironment();
        $context = TestClients::context($test, TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->enable(new TestExtension('rec', contributors: [$recorder]))));
        $pipeline = $context->pipeline();

        $builder = new AuthorizationRequestBuilder($context, ['a' => '1']);
        $pipeline->contributeToAuthorizationRequest($builder);
        $transaction = new AuthorizationTransaction('s', TestClients::ISSUER, 'test', TestClients::REDIRECT_URI, [], new DateTimeImmutable(), new DateTimeImmutable());
        $pipeline->validateAuthorizationResponse(['code' => 'x'], $transaction);
        $request = $pipeline->contributeToTokenRequest(new FormRequest('https://op.example/token', []), $transaction);
        $pipeline->validateTokenResponse(new JsonResponse([], new Response()), $transaction);

        self::assertSame(['authorization request', 'authorization response', 'token request', 'token response'], $recorder->calls);
        self::assertSame('recorded', $builder->get('recorded'));
        self::assertNotNull($builder->get('code_challenge'), 'built-in PKCE ran first');
        self::assertSame('yes', $request->parameters['recorded'] ?? null);
        self::assertInstanceOf(QueryAuthorizationRequestTransport::class, $pipeline->authorizationRequestTransport());
    }

    #[Test]
    public function theBuilderManagesParametersAndTransactionData(): void
    {
        $builder = new AuthorizationRequestBuilder(TestClients::context(new TestEnvironment()), ['a' => '1', 'b' => '2']);
        $builder->set('c', '3');
        $builder->remove('a');
        $builder->setTransactionData('nonce', 'n');

        self::assertSame(['b' => '2', 'c' => '3'], $builder->parameters());
        self::assertNull($builder->get('a'));
        self::assertSame(['nonce' => 'n'], $builder->transactionData());
    }

    #[Test]
    public function aCustomTransportReplacesTheQueryTransport(): void
    {
        $transport = new FixedTransport();

        self::assertSame($transport, new Pipeline([$transport])->authorizationRequestTransport());
    }

    #[Test]
    public function onlyOneTransportMayBeActive(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('Only one authorization request transport can be active');

        new Pipeline([new FixedTransport(), new FixedTransport()]);
    }

    #[Test]
    public function theQueryTransportAppendsParameters(): void
    {
        $url = new QueryAuthorizationRequestTransport()->createAuthorizationUrl('https://op.example/auth?tenant=1', ['a' => 'b c'], TestClients::context(new TestEnvironment()));

        self::assertSame('https://op.example/auth?tenant=1&a=b%20c', $url);
    }
}
