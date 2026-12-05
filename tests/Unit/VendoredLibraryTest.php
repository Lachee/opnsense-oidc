<?php

namespace OPNsense\Oidc\Tests\Unit;

use PHPUnit\Framework\TestCase;

/**
 * The bundled OpenID Connect client must stay an unmodified copy of upstream, so it can be
 * replaced by a newer upstream file without losing local changes. Behaviour is adjusted in
 * OidcClient, which extends it.
 *
 * When updating the library, update both constants below (see README, "Updating the library").
 */
final class VendoredLibraryTest extends TestCase
{
    /* https://github.com/jumbojett/OpenID-Connect-PHP */
    private const UPSTREAM_COMMIT = '3ae42d80f2a83e4b805153b4925b7e60f34a4e76';
    private const UPSTREAM_SHA256 = '29f9dd76510491b77db389057a9fd744dc298eac6a10146b25c12c976579df28';

    private const LIBRARY = __DIR__ . '/../../src/opnsense/mvc/app/library/OPNsense/Oidc/OpenIDConnectClient.php';

    public function testBundledLibraryIsIdenticalToThePinnedUpstreamFile(): void
    {
        /* line endings depend on the checkout, the content must not */
        $content = str_replace("\r\n", "\n", (string)file_get_contents(self::LIBRARY));

        $this->assertSame(
            self::UPSTREAM_SHA256,
            hash('sha256', $content),
            'OpenIDConnectClient.php differs from upstream commit ' . self::UPSTREAM_COMMIT
        );
    }
}
