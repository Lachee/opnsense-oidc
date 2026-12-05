<?php

namespace OPNsense\Oidc\Tests\Unit;

use OPNsense\Oidc\IdTokenPolicy;
use OPNsense\Oidc\OidcException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class IdTokenPolicyTest extends TestCase
{
    private const NOW = 1781524800;

    private static function claims(array $overrides = []): object
    {
        return (object)array_merge(['nonce' => 'n-1', 'iat' => self::NOW, 'exp' => self::NOW + 300], $overrides);
    }

    public function testMatchingStateIsAccepted(): void
    {
        IdTokenPolicy::assertExpectedState('state-1', 'state-1');

        $this->addToAssertionCount(1);
    }

    #[DataProvider('unacceptableStates')]
    public function testUnacceptableStateIsRefused(mixed $expected, mixed $given): void
    {
        $this->expectException(OidcException::class);

        IdTokenPolicy::assertExpectedState($expected, $given);
    }

    public static function unacceptableStates(): array
    {
        return [
            'different' => ['state-1', 'state-2'],
            'missing on the request' => ['state-1', null],
            'array on the request' => ['state-1', ['state-1']],
            'no login in progress' => [false, 'state-1'],
            'both empty' => ['', ''],
        ];
    }

    #[DataProvider('asymmetricAlgorithms')]
    public function testAsymmetricAlgorithmIsAccepted(string $algorithm): void
    {
        IdTokenPolicy::assertAcceptableAlgorithm($algorithm);

        $this->addToAssertionCount(1);
    }

    public static function asymmetricAlgorithms(): array
    {
        return [['RS256'], ['RS384'], ['RS512'], ['PS256'], ['PS512']];
    }

    #[DataProvider('unacceptableAlgorithms')]
    public function testUnacceptableAlgorithmIsRefused(mixed $algorithm): void
    {
        $this->expectException(OidcException::class);

        IdTokenPolicy::assertAcceptableAlgorithm($algorithm);
    }

    public static function unacceptableAlgorithms(): array
    {
        return [
            'hmac with the client secret' => ['HS256'],
            'hmac 512' => ['HS512'],
            'unsigned' => ['none'],
            'lower case' => ['rs256'],
            'missing' => [null],
            'array' => [['RS256']],
        ];
    }

    public function testAlgorithmTheProviderDoesNotAdvertiseIsRefused(): void
    {
        $this->expectException(OidcException::class);

        IdTokenPolicy::assertAcceptableAlgorithm('RS256', ['PS256']);
    }

    public function testAdvertisedAlgorithmIsAccepted(): void
    {
        IdTokenPolicy::assertAcceptableAlgorithm('RS256', ['ES256', 'RS256']);

        $this->addToAssertionCount(1);
    }

    public function testAlgorithmIsAcceptedWhenTheProviderPublishesNoList(): void
    {
        IdTokenPolicy::assertAcceptableAlgorithm('RS256', []);

        $this->addToAssertionCount(1);
    }

    public function testCompleteClaimsAreAccepted(): void
    {
        IdTokenPolicy::assertRequiredClaims(self::claims(), 'n-1', self::NOW);

        $this->addToAssertionCount(1);
    }

    #[DataProvider('unacceptableClaims')]
    public function testUnacceptableClaimsAreRefused(mixed $claims, mixed $expectedNonce): void
    {
        $this->expectException(OidcException::class);

        IdTokenPolicy::assertRequiredClaims($claims, $expectedNonce, self::NOW);
    }

    public static function unacceptableClaims(): array
    {
        $without = function (string $claim): object {
            $claims = self::claims();
            unset($claims->{$claim});
            return $claims;
        };
        return [
            'no nonce' => [$without('nonce'), 'n-1'],
            'other nonce' => [self::claims(['nonce' => 'n-2']), 'n-1'],
            'no nonce expected by the session' => [self::claims(), false],
            'no exp' => [$without('exp'), 'n-1'],
            'exp as string' => [self::claims(['exp' => (string)(self::NOW + 300)]), 'n-1'],
            'expired beyond the leeway' => [self::claims(['exp' => self::NOW - 301]), 'n-1'],
            'no iat' => [$without('iat'), 'n-1'],
            'issued in the future' => [self::claims(['iat' => self::NOW + 301]), 'n-1'],
            'not an object' => [null, 'n-1'],
        ];
    }

    public function testTokenWithinTheLeewayIsAccepted(): void
    {
        IdTokenPolicy::assertRequiredClaims(
            self::claims(['exp' => self::NOW - 300, 'iat' => self::NOW + 300]),
            'n-1',
            self::NOW
        );

        $this->addToAssertionCount(1);
    }

    public function testSigningKeysOnlyRemovesEncryptionKeys(): void
    {
        $jwks = json_encode(['keys' => [
            ['kty' => 'RSA', 'kid' => 'a', 'use' => 'enc'],
            ['kty' => 'RSA', 'kid' => 'b', 'use' => 'sig'],
            ['kty' => 'RSA', 'kid' => 'c'],
        ]]);

        $kept = array_column(json_decode(IdTokenPolicy::signingKeysOnly($jwks), true)['keys'], 'kid');

        $this->assertSame(['b', 'c'], $kept);
    }

    #[DataProvider('otherDocuments')]
    public function testSigningKeysOnlyLeavesOtherDocumentsUnchanged(string $body): void
    {
        $this->assertSame($body, IdTokenPolicy::signingKeysOnly($body));
    }

    public static function otherDocuments(): array
    {
        return [
            'userinfo' => ['{"sub":"subject-1","preferred_username":"alice"}'],
            'claim that happens to be called keys' => ['{"sub":"subject-1","keys":["a","b"]}'],
            'signed userinfo' => ['eyJhbGciOiJSUzI1NiJ9.e30.c2ln'],
            'empty' => [''],
            'not json' => ['<html>'],
        ];
    }
}
