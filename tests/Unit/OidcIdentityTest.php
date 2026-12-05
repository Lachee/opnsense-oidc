<?php

namespace OPNsense\Oidc\Tests\Unit;

use OPNsense\Oidc\OidcException;
use OPNsense\Oidc\OidcIdentity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OidcIdentityTest extends TestCase
{
    private const CLAIM = 'preferred_username';

    private static function idToken(array $claims = []): object
    {
        return (object)array_merge(['sub' => 'subject-1'], $claims);
    }

    private static function userInfo(array $claims = []): object
    {
        return (object)array_merge(['sub' => 'subject-1', 'preferred_username' => 'alice'], $claims);
    }

    public function testUsernameIsReadFromTheConfiguredClaim(): void
    {
        $identity = OidcIdentity::fromClaims(self::idToken(), self::userInfo(), self::CLAIM);

        $this->assertSame('alice', $identity->username);
    }

    public function testUsernameFallsBackToTheIdTokenClaim(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(['preferred_username' => 'bob']),
            (object)['sub' => 'subject-1'],
            self::CLAIM
        );

        $this->assertSame('bob', $identity->username);
    }

    public function testCustomUsernameClaimIsHonoured(): void
    {
        $identity = OidcIdentity::fromClaims(self::idToken(), self::userInfo(['upn' => 'asmith']), 'upn');

        $this->assertSame('asmith', $identity->username);
    }

    public function testVerifiedEmailCanBeTheUsername(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(['email' => 'alice@example.com', 'email_verified' => true]),
            'email'
        );

        $this->assertSame('alice@example.com', $identity->username);
    }

    /**
     * Regression: with the username claim set to email, an unverified address selected the local account.
     */
    #[DataProvider('unverifiedFlags')]
    public function testRegressionUnverifiedEmailCannotBeTheUsername(array $claims): void
    {
        $this->expectException(OidcException::class);

        OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(array_merge(['email' => 'admin@example.com'], $claims)),
            'email'
        );
    }

    public function testEmailUsernameFromTheIdTokenNeedsItsOwnVerifiedFlag(): void
    {
        $this->expectException(OidcException::class);

        OidcIdentity::fromClaims(
            self::idToken(['email' => 'admin@example.com']),
            (object)['sub' => 'subject-1'],
            'email'
        );
    }

    /**
     * Regression: the userinfo response was trusted without tying it to the signed ID token.
     */
    public function testRegressionUserInfoForAnotherSubjectIsRejected(): void
    {
        $this->expectException(OidcException::class);

        OidcIdentity::fromClaims(self::idToken(), self::userInfo(['sub' => 'someone-else']), self::CLAIM);
    }

    public function testUserInfoWithoutSubjectIsRejected(): void
    {
        $this->expectException(OidcException::class);

        OidcIdentity::fromClaims(self::idToken(), (object)['preferred_username' => 'alice'], self::CLAIM);
    }

    public function testSubjectComparisonIsTypeStrict(): void
    {
        $this->expectException(OidcException::class);

        OidcIdentity::fromClaims((object)['sub' => '1'], self::userInfo(['sub' => 1]), self::CLAIM);
    }

    #[DataProvider('unusableSubjects')]
    public function testIdTokenWithoutUsableSubjectIsRejected(object $idToken): void
    {
        $this->expectException(OidcException::class);

        OidcIdentity::fromClaims($idToken, self::userInfo(), self::CLAIM);
    }

    public static function unusableSubjects(): array
    {
        return [
            'missing' => [(object)[]],
            'empty' => [(object)['sub' => '']],
            'not a string' => [(object)['sub' => ['subject-1']]],
        ];
    }

    #[DataProvider('unusableUsernames')]
    public function testUnusableUsernameClaimIsRejected(mixed $username): void
    {
        $this->expectException(OidcException::class);

        OidcIdentity::fromClaims(self::idToken(), self::userInfo(['preferred_username' => $username]), self::CLAIM);
    }

    public static function unusableUsernames(): array
    {
        return [
            'missing' => [null],
            'empty' => [''],
            'array' => [['root']],
            'number' => [0],
            'boolean' => [true],
            'contains space' => ['alice smith'],
            'contains newline' => ["alice\nroot"],
            'contains nul' => ["alice\0"],
            'too long' => [str_repeat('a', 321)],
        ];
    }

    public function testEmailIsVerifiedWhenProviderSaysSo(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(['email' => 'alice@example.com', 'email_verified' => true]),
            self::CLAIM
        );

        $this->assertSame('alice@example.com', $identity->verifiedEmail());
    }

    public function testEmailVerifiedFlagSentAsStringIsAccepted(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(['email' => 'alice@example.com', 'email_verified' => 'true']),
            self::CLAIM
        );

        $this->assertSame('alice@example.com', $identity->verifiedEmail());
    }

    #[DataProvider('unverifiedFlags')]
    public function testRegressionEmailIsNotVerifiedUnlessExplicitlyFlagged(array $claims): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(array_merge(['email' => 'alice@example.com'], $claims)),
            self::CLAIM
        );

        $this->assertNull($identity->verifiedEmail());
    }

    public static function unverifiedFlags(): array
    {
        return [
            'flag missing' => [[]],
            'false' => [['email_verified' => false]],
            'string false' => [['email_verified' => 'false']],
            'truthy number' => [['email_verified' => 1]],
            'truthy string' => [['email_verified' => 'yes']],
        ];
    }

    public function testVerifiedFlagIsNotBorrowedFromTheIdTokenForAUserInfoEmail(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(['email' => 'real@example.com', 'email_verified' => true]),
            self::userInfo(['email' => 'spoofed@example.com']),
            self::CLAIM
        );

        $this->assertNull($identity->verifiedEmail());
    }

    public function testMalformedEmailIsDropped(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(['email' => 'not-an-email', 'email_verified' => true]),
            self::CLAIM
        );

        $this->assertNull($identity->email);
    }

    public function testMalformedEmailIsNeverVerified(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(['email' => 'not-an-email', 'email_verified' => true]),
            self::CLAIM
        );

        $this->assertNull($identity->verifiedEmail());
    }

    public function testDisplayNameHasControlCharactersRemoved(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(['name' => "Alice\r\n\tSmith "]),
            self::CLAIM
        );

        $this->assertSame('AliceSmith', $identity->displayName);
    }

    public function testDisplayNameIsCutToWholeCharacters(): void
    {
        $identity = OidcIdentity::fromClaims(
            self::idToken(),
            self::userInfo(['name' => str_repeat('é', 300)]),
            self::CLAIM
        );

        $this->assertSame(str_repeat('é', 255), $identity->displayName);
    }

    #[DataProvider('unusableDisplayNames')]
    public function testUnusableDisplayNameBecomesEmpty(mixed $name): void
    {
        $identity = OidcIdentity::fromClaims(self::idToken(), self::userInfo(['name' => $name]), self::CLAIM);

        $this->assertSame('', $identity->displayName);
    }

    public static function unusableDisplayNames(): array
    {
        return [
            'missing' => [null],
            'array' => [['Alice']],
            'invalid utf-8' => ["\xC3\x28"],
        ];
    }
}
