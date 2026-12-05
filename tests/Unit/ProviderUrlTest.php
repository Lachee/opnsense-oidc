<?php

namespace OPNsense\Oidc\Tests\Unit;

use OPNsense\Oidc\OidcException;
use OPNsense\Oidc\ProviderUrl;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ProviderUrlTest extends TestCase
{
    private const TRUSTED = ['opnsense', 'fw.example.com', 'localhost'];

    /**
     * Regression: a URL without the discovery path used to be reduced to an empty string.
     */
    public function testRegressionNormalizeKeepsIssuerRootWithoutWellKnownPath(): void
    {
        $this->assertSame('https://idp.example.com', ProviderUrl::normalize('https://idp.example.com'));
    }

    public function testNormalizeStripsDiscoveryDocumentPath(): void
    {
        $this->assertSame(
            'https://idp.example.com/realms/home/',
            ProviderUrl::normalize('https://idp.example.com/realms/home/.well-known/openid-configuration')
        );
    }

    public function testNormalizeTrimsSurroundingWhitespace(): void
    {
        $this->assertSame('https://idp.example.com/', ProviderUrl::normalize("  https://idp.example.com/\n"));
    }

    public function testNormalizeReturnsEmptyStringForEmptyInput(): void
    {
        $this->assertSame('', ProviderUrl::normalize(''));
    }

    #[DataProvider('httpUrls')]
    public function testIsHttpUrlAcceptsHttpAndHttps(string $url): void
    {
        $this->assertTrue(ProviderUrl::isHttpUrl($url));
    }

    public static function httpUrls(): array
    {
        return [
            'https' => ['https://idp.example.com/icon.png'],
            'http' => ['http://10.0.0.5:8080/auth'],
            'upper case scheme' => ['HTTPS://idp.example.com'],
        ];
    }

    #[DataProvider('nonHttpUrls')]
    public function testIsHttpUrlRejectsEverythingElse(mixed $url): void
    {
        $this->assertFalse(ProviderUrl::isHttpUrl($url));
    }

    public static function nonHttpUrls(): array
    {
        return [
            'local file' => ['file:///etc/passwd'],
            'gopher' => ['gopher://127.0.0.1:25/x'],
            'ftp' => ['ftp://example.com/icon.png'],
            'javascript' => ['javascript://example.com/%0aalert(1)'],
            'no scheme' => ['idp.example.com'],
            'empty' => [''],
            'null' => [null],
            'array' => [['https://idp.example.com']],
        ];
    }

    #[DataProvider('validHosts')]
    public function testCallbackUrlIsBuiltFromSchemeHostAndPath(string $host): void
    {
        $this->assertSame(
            "https://{$host}/api/oidc/auth/callback",
            ProviderUrl::callbackUrl('https', $host, '/api/oidc/auth/callback', self::TRUSTED)
        );
    }

    public static function validHosts(): array
    {
        return [
            'hostname' => ['fw.example.com'],
            'hostname with port' => ['fw.example.com:8443'],
            'hostname in other case' => ['FW.EXAMPLE.COM'],
            'ipv4' => ['192.168.1.1'],
            'ipv4 with port' => ['192.168.1.1:8443'],
            'ipv6 with port' => ['[fd00::1]:4443'],
            'single label' => ['opnsense'],
        ];
    }

    /**
     * Regression: a login started under any host name sent that name to the provider as redirect URI.
     */
    #[DataProvider('foreignHosts')]
    public function testRegressionCallbackUrlRejectsHostNamesThatAreNotTheFirewall(string $host): void
    {
        $this->expectException(OidcException::class);

        ProviderUrl::callbackUrl('https', $host, '/api/oidc/auth/callback', self::TRUSTED);
    }

    public static function foreignHosts(): array
    {
        return [
            'other name' => ['evil.test'],
            'other name with port' => ['evil.test:443'],
            'trusted name as a prefix' => ['fw.example.com.evil.test'],
            'trusted name as a suffix' => ['evil-fw.example.com'],
            'number that is not an address' => ['12345'],
        ];
    }

    public function testNoHostNameIsTrustedWhenNoneIsConfigured(): void
    {
        $this->assertFalse(ProviderUrl::isTrustedHost('fw.example.com', ['']));
    }

    #[DataProvider('invalidHosts')]
    public function testCallbackUrlRejectsMalformedHostHeader(string $host): void
    {
        $this->expectException(OidcException::class);

        ProviderUrl::callbackUrl('https', $host, '/api/oidc/auth/callback', self::TRUSTED);
    }

    public static function invalidHosts(): array
    {
        return [
            'empty' => [''],
            'path smuggled in' => ['evil.example.com/path'],
            'userinfo' => ['fw.example.com@evil.example.com'],
            'whitespace' => ['fw.example.com evil'],
            'header injection' => ["fw.example.com\r\nX-Injected: 1"],
            'query' => ['fw.example.com?x=1'],
            'non numeric port' => ['fw.example.com:abc'],
        ];
    }

    public function testCallbackUrlRejectsUnknownScheme(): void
    {
        $this->expectException(OidcException::class);

        ProviderUrl::callbackUrl('ftp', 'fw.example.com', '/api/oidc/auth/callback', self::TRUSTED);
    }
}
