<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Credential;

use Authwerk\OAuth\Credential\DefaultKeyProvider;
use Authwerk\OAuth\Credential\KeyReference;
use Authwerk\OAuth\Credential\SecretReference;
use Authwerk\OAuth\Exception\ConfigurationException;
use OpenSSLAsymmetricKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[CoversClass(DefaultKeyProvider::class)]
#[CoversClass(KeyReference::class)]
#[CoversClass(SecretReference::class)]
final class DefaultKeyProviderTest extends TestCase
{
    private const JWK = '{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cLvNs1ZBEyWjQUAE6WzGvs","kid":"k1"}';

    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/authwerk-' . bin2hex(random_bytes(6));
        mkdir($this->directory);
    }

    protected function tearDown(): void
    {
        $files = glob($this->directory . '/*');
        foreach ($files === false ? [] : $files as $file) {
            unlink($file);
        }
        rmdir($this->directory);
        putenv('AUTHWERK_TEST_KEY');
        putenv('AUTHWERK_TEST_SECRET');
    }

    #[Test]
    public function itReadsKeysFromFiles(): void
    {
        file_put_contents($this->directory . '/key.json', self::JWK);
        file_put_contents($this->directory . '/set.json', '{"keys":[' . self::JWK . ',' . self::JWK . ']}');
        $provider = new DefaultKeyProvider();

        self::assertCount(1, $provider->keys(KeyReference::file($this->directory . '/key.json')));
        self::assertCount(2, $provider->keys(KeyReference::fromString('file://' . $this->directory . '/set.json')));
    }

    #[Test]
    public function itReadsKeysFromEnvironmentVariablesAndInlineJson(): void
    {
        putenv('AUTHWERK_TEST_KEY=' . self::JWK);
        $provider = new DefaultKeyProvider();

        self::assertSame('k1', $provider->keys(KeyReference::environment('AUTHWERK_TEST_KEY'))->keys()[0]?->keyId());
        self::assertSame('k1', $provider->keys(KeyReference::inline(self::JWK))->keys()[0]?->keyId());
    }

    #[Test]
    public function itReadsPemKeysAndAssignsTheThumbprintAsKeyId(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $plain = self::export($key);
        $encrypted = self::export($key, 'pass phrase');
        file_put_contents($this->directory . '/key.pem', $encrypted);
        putenv('AUTHWERK_TEST_SECRET=pass phrase');
        $provider = new DefaultKeyProvider();

        $fromInline = $provider->keys(KeyReference::inline($plain))->keys()[0] ?? null;
        $fromFile = $provider->keys(KeyReference::file($this->directory . '/key.pem')->withPassphrase(SecretReference::environment('AUTHWERK_TEST_SECRET')))->keys()[0] ?? null;

        self::assertNotNull($fromInline);
        self::assertSame($fromInline->thumbprint(), $fromInline->keyId());
        self::assertSame($fromInline->toArray(), $fromFile?->toArray());
    }

    #[Test]
    public function encryptedPemKeysWithoutPassphraseAreConfigurationErrors(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $encrypted = self::export($key, 'secret');

        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('not a valid JWK, JWK Set or PEM key');

        (new DefaultKeyProvider())->keys(KeyReference::inline($encrypted));
    }

    #[Test]
    #[TestWith(['file:///does/not/exist.json', 'does not exist'])]
    #[TestWith(['env://AUTHWERK_UNSET_VARIABLE', 'is not set'])]
    #[TestWith(['inline:{"kty":"RSA"}', 'not a valid JWK'])]
    #[TestWith(['inline:{"keys":[{"kty":"unknown"}]}', 'contains no usable key'])]
    #[TestWith(['vault://secret/key', 'not supported'])]
    public function unresolvableKeysAreConfigurationErrors(string $reference, string $message): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage($message);

        (new DefaultKeyProvider())->keys(KeyReference::fromString($reference));
    }

    #[Test]
    public function itResolvesSecrets(): void
    {
        file_put_contents($this->directory . '/secret', "file-secret\n");
        putenv('AUTHWERK_TEST_SECRET=env-secret');
        $provider = new DefaultKeyProvider();

        self::assertSame('file-secret', $provider->secret(SecretReference::file($this->directory . '/secret')));
        self::assertSame('env-secret', $provider->secret(SecretReference::environment('AUTHWERK_TEST_SECRET')));
        self::assertSame('plain-secret', $provider->secret(SecretReference::plain('plain-secret')));
        self::assertSame('plain-secret', $provider->secret(SecretReference::fromString('plain:plain-secret')));
    }

    #[Test]
    #[TestWith(['plain:', 'is empty'])]
    #[TestWith(['vault://x', 'not supported'])]
    #[TestWith(['file:///does/not/exist', 'does not exist'])]
    public function unresolvableSecretsAreConfigurationErrors(string $reference, string $message): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage($message);

        (new DefaultKeyProvider())->secret(SecretReference::fromString($reference));
    }

    #[Test]
    #[TestWith(['my-secret'])]
    #[TestWith(['env:/TYPO'])]
    public function secretReferencesRequireAScheme(string $reference): void
    {
        $this->expectException(ConfigurationException::class);

        SecretReference::fromString($reference);
    }

    #[Test]
    public function keyReferencesRequireAScheme(): void
    {
        $this->expectException(ConfigurationException::class);

        KeyReference::fromString('/etc/key.json');
    }

    #[Test]
    public function inlineMaterialIsNeverPrinted(): void
    {
        $key = KeyReference::inline(self::JWK);
        $secret = SecretReference::plain('s3cr3t');

        self::assertSame('inline:(redacted)', $key->describe());
        self::assertStringNotContainsString('jpsQ', print_r($key, true));
        self::assertStringNotContainsString('s3cr3t', print_r($secret, true));
        self::assertSame('env://X', SecretReference::environment('X')->describe());
        self::assertSame('file:///k', KeyReference::file('/k')->describe());
        self::assertSame('env', KeyReference::environment('X')->scheme());
        self::assertNull(KeyReference::file('/k')->passphrase);
        self::assertSame('env://P', KeyReference::file('/k')->withPassphrase(SecretReference::environment('P'))->passphrase?->describe());
    }

    private static function export(OpenSSLAsymmetricKey $key, ?string $passphrase = null): string
    {
        self::assertTrue(openssl_pkey_export($key, $pem, $passphrase));
        self::assertIsString($pem);

        return $pem;
    }
}
