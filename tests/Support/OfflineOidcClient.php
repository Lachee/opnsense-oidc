<?php

namespace OPNsense\Oidc\Tests\Support;

use OPNsense\Oidc\OidcClient;

/**
 * The real client, with its network requests answered by a FakeProvider.
 */
final class OfflineOidcClient extends OidcClient
{
    public FakeProvider $provider;

    protected function httpRequest(string $url, ?string $postBody, array $headers): array
    {
        return $this->provider->respond($url);
    }
}
