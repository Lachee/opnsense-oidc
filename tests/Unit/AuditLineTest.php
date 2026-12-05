<?php

namespace OPNsense\Oidc\Tests\Unit;

use OPNsense\Oidc\AuditLine;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AuditLineTest extends TestCase
{
    private const CLIENT = '192.0.2.10';

    public function testSuccessLineUsesTheWordingCoreTreatsAsALogin(): void
    {
        $line = AuditLine::success('alice', 'PocketID', self::CLIENT);

        $this->assertSame("OpenID Connect: Successful login for user 'alice' via 'PocketID' from: 192.0.2.10", $line);
    }

    public function testSuccessLineResetsTheLockoutCount(): void
    {
        $this->assertTrue(AuditLine::resetsLockout(AuditLine::success('alice', 'PocketID', self::CLIENT)));
    }

    public function testRefusalLineNamesTheReasonAndTheClient(): void
    {
        $line = AuditLine::refused('This account is disabled or has expired.', self::CLIENT);

        $this->assertSame(
            'OpenID Connect: login refused (This account is disabled or has expired.) from: 192.0.2.10',
            $line
        );
    }

    /**
     * Regression: text from the callback's error_description reached the audit log, where
     * "Successful login" or "Accepted" cleared the client's failed-login count.
     */
    #[DataProvider('lockoutResetPhrases')]
    public function testRegressionRefusalLineNeverResetsTheLockoutCount(string $reason): void
    {
        $this->assertFalse(AuditLine::resetsLockout(AuditLine::refused($reason, self::CLIENT)));
    }

    #[DataProvider('lockoutResetPhrases')]
    public function testRegressionChangeLineNeverResetsTheLockoutCount(string $description): void
    {
        $this->assertFalse(AuditLine::resetsLockout(AuditLine::change($description, self::CLIENT)));
    }

    public static function lockoutResetPhrases(): array
    {
        return [
            'successful login' => ['Error: access_denied Description: Successful login'],
            'accepted' => ["created local user 'Accepted'"],
            'split over lines' => ["Successful\nlogin"],
        ];
    }

    public function testControlCharactersAreRemovedFromALine(): void
    {
        $line = AuditLine::change("created local user 'bob'\r\nforged line", self::CLIENT);

        $this->assertSame("OpenID Connect: created local user 'bob' forged line from: 192.0.2.10", $line);
    }
}
