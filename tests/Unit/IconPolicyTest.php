<?php

namespace OPNsense\Oidc\Tests\Unit;

use OPNsense\Oidc\IconPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class IconPolicyTest extends TestCase
{
    public function testHttpsIconUrlIsFetchable(): void
    {
        $this->assertTrue(IconPolicy::isFetchableUrl('https://idp.example.com/logo.svg'));
    }

    /**
     * Regression: any URL scheme curl understands was accepted for the icon.
     */
    #[DataProvider('unfetchableUrls')]
    public function testRegressionNonHttpIconUrlIsNotFetchable(mixed $url): void
    {
        $this->assertFalse(IconPolicy::isFetchableUrl($url));
    }

    public static function unfetchableUrls(): array
    {
        return [
            'local file' => ['file:///conf/config.xml'],
            'gopher' => ['gopher://127.0.0.1:25/x'],
            'dict' => ['dict://127.0.0.1:11211/stats'],
            'empty' => [''],
            'null' => [null],
        ];
    }

    #[DataProvider('imageContentTypes')]
    public function testImageContentTypesAreNormalised(string $header, string $expected): void
    {
        $this->assertSame($expected, IconPolicy::allowedContentType($header));
    }

    public static function imageContentTypes(): array
    {
        return [
            'png' => ['image/png', 'image/png'],
            'svg with charset' => ['image/svg+xml; charset=utf-8', 'image/svg+xml'],
            'upper case' => ['IMAGE/JPEG', 'image/jpeg'],
            'padded' => [' image/webp ;q=1', 'image/webp'],
            'ico' => ['image/x-icon', 'image/x-icon'],
        ];
    }

    /**
     * Regression: the remote Content-Type was relayed as-is, so HTML could be served from the firewall.
     */
    #[DataProvider('otherContentTypes')]
    public function testRegressionNonImageContentTypeIsRefused(mixed $header): void
    {
        $this->assertNull(IconPolicy::allowedContentType($header));
    }

    public static function otherContentTypes(): array
    {
        return [
            'html' => ['text/html; charset=utf-8'],
            'javascript' => ['application/javascript'],
            'xml' => ['application/xml'],
            'unknown image type' => ['image/unknown'],
            'empty' => [''],
            'missing header' => [null],
            'curl failure' => [false],
        ];
    }

    public function testBodyAtTheSizeLimitIsAccepted(): void
    {
        $this->assertTrue(IconPolicy::isAcceptableBody(str_repeat('x', IconPolicy::MAX_BYTES)));
    }

    #[DataProvider('unacceptableBodies')]
    public function testUnacceptableBodyIsRefused(mixed $body): void
    {
        $this->assertFalse(IconPolicy::isAcceptableBody($body));
    }

    public static function unacceptableBodies(): array
    {
        return [
            'one byte over the limit' => [str_repeat('x', IconPolicy::MAX_BYTES + 1)],
            'empty' => [''],
            'failed fetch' => [false],
        ];
    }

    public function testContentSecurityPolicyBlocksScriptsAndSandboxesTheDocument(): void
    {
        $this->assertStringContainsString("default-src 'none'", IconPolicy::CONTENT_SECURITY_POLICY);
        $this->assertStringContainsString('sandbox', IconPolicy::CONTENT_SECURITY_POLICY);
    }
}
