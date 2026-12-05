<?php

namespace OPNsense\Oidc\Tests\Unit;

use OPNsense\Oidc\LocalAccountPolicy;
use OPNsense\Oidc\OidcException;
use OPNsense\Oidc\OidcIdentity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class LocalAccountPolicyTest extends TestCase
{
    /* 2026-06-15 12:00:00 UTC */
    private const NOW = 1781524800;

    private static function user(string $name, array $overrides = []): array
    {
        return array_merge(
            ['name' => $name, 'uid' => '2000', 'email' => '', 'disabled' => '', 'expires' => ''],
            $overrides
        );
    }

    private static function identity(string $username, ?string $email = null, bool $verified = false): OidcIdentity
    {
        $claims = ['sub' => 'subject-1', 'preferred_username' => $username];
        if ($email !== null) {
            $claims['email'] = $email;
            $claims['email_verified'] = $verified;
        }
        return OidcIdentity::fromClaims((object)['sub' => 'subject-1'], (object)$claims, 'preferred_username');
    }

    public function testFindMatchReturnsUserWithTheSameName(): void
    {
        $users = [self::user('bob'), self::user('alice', ['uid' => '2001'])];

        $match = LocalAccountPolicy::findMatch($users, self::identity('alice'));

        $this->assertSame('2001', $match['uid']);
    }

    public function testFindMatchIsCaseSensitiveOnUsername(): void
    {
        $match = LocalAccountPolicy::findMatch([self::user('Alice')], self::identity('alice'));

        $this->assertNull($match);
    }

    public function testFindMatchReturnsNullWhenThereAreNoUsers(): void
    {
        $this->assertNull(LocalAccountPolicy::findMatch([], self::identity('alice')));
    }

    public function testFindMatchFallsBackToVerifiedEmail(): void
    {
        $users = [self::user('asmith', ['email' => 'Alice@Example.com'])];

        $match = LocalAccountPolicy::findMatch($users, self::identity('alice', 'alice@example.com', true));

        $this->assertSame('asmith', $match['name']);
    }

    /**
     * Regression: any email claim, verified or not, used to select the local account.
     */
    public function testRegressionUnverifiedEmailDoesNotMatchALocalAccount(): void
    {
        $users = [self::user('admin', ['email' => 'admin@example.com'])];

        $match = LocalAccountPolicy::findMatch($users, self::identity('mallory', 'admin@example.com', false));

        $this->assertNull($match);
    }

    public function testUsernameMatchWinsOverEmailMatch(): void
    {
        $users = [
            self::user('other', ['email' => 'alice@example.com']),
            self::user('alice', ['uid' => '2001']),
        ];

        $match = LocalAccountPolicy::findMatch($users, self::identity('alice', 'alice@example.com', true));

        $this->assertSame('alice', $match['name']);
    }

    public function testEmailMatchingMoreThanOneAccountIsRefused(): void
    {
        $users = [
            self::user('one', ['email' => 'shared@example.com']),
            self::user('two', ['email' => 'shared@example.com']),
        ];

        $this->expectException(OidcException::class);

        LocalAccountPolicy::findMatch($users, self::identity('alice', 'shared@example.com', true));
    }

    public function testLocalUserWithoutEmailNeverMatchesByEmail(): void
    {
        $match = LocalAccountPolicy::findMatch(
            [self::user('bob')],
            self::identity('alice', 'alice@example.com', true)
        );

        $this->assertNull($match);
    }

    #[DataProvider('protectedUsers')]
    public function testRegressionSuperuserCannotLogInThroughOidc(array $user): void
    {
        $this->expectException(OidcException::class);

        LocalAccountPolicy::assertLoginAllowed($user, self::NOW);
    }

    public static function protectedUsers(): array
    {
        return [
            'root by name' => [self::user('root', ['uid' => '0'])],
            'root by name with other uid' => [self::user('root')],
            'renamed uid 0' => [self::user('toor', ['uid' => '0'])],
        ];
    }

    public function testOrdinaryActiveUserMayLogIn(): void
    {
        LocalAccountPolicy::assertLoginAllowed(self::user('alice'), self::NOW);

        $this->addToAssertionCount(1);
    }

    /**
     * Regression: disabled users could still log in through OIDC.
     */
    public function testRegressionDisabledUserIsRefused(): void
    {
        $this->expectException(OidcException::class);

        LocalAccountPolicy::assertLoginAllowed(self::user('alice', ['disabled' => '1']), self::NOW);
    }

    /**
     * Regression: expired users could still log in through OIDC.
     */
    public function testRegressionExpiredUserIsRefused(): void
    {
        $this->expectException(OidcException::class);

        LocalAccountPolicy::assertLoginAllowed(self::user('alice', ['expires' => '06/01/2026']), self::NOW);
    }

    #[DataProvider('activeStates')]
    public function testIsActive(array $overrides, bool $expected): void
    {
        $this->assertSame($expected, LocalAccountPolicy::isActive(self::user('alice', $overrides), self::NOW));
    }

    public static function activeStates(): array
    {
        return [
            'no restrictions' => [[], true],
            'disabled flag zero' => [['disabled' => '0'], true],
            'disabled' => [['disabled' => '1'], false],
            'expires in the future' => [['expires' => '12/31/2026'], true],
            'expires today' => [['expires' => '06/15/2026'], true],
            'expired last month' => [['expires' => '05/15/2026'], false],
            'expired two days ago' => [['expires' => '06/13/2026'], false],
            'unreadable expiry date' => [['expires' => 'not a date'], false],
            'disabled and not expired' => [['disabled' => '1', 'expires' => '12/31/2026'], false],
        ];
    }
}
