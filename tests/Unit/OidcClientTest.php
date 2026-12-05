<?php

namespace OPNsense\Oidc\Tests\Unit;

use Jumbojett\OpenIDConnectClientException;
use OPNsense\Auth\OIDC;
use OPNsense\Mvc\Controller;
use OPNsense\Oidc\OidcException;
use OPNsense\Oidc\Tests\Support\FakeProvider;
use OPNsense\Oidc\Tests\Support\OfflineOidcClient;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Runs the real client and the bundled library against an in-memory provider.
 */
#[BackupGlobals(true)]
final class OidcClientTest extends TestCase
{
    private const TRUSTED_HOSTS = ['fw.example.com', 'fw'];

    private FakeProvider $provider;
    private Controller $controller;

    protected function setUp(): void
    {
        $_GET = $_POST = $_COOKIE = $_REQUEST = [];
        $this->provider = new FakeProvider();
        $this->controller = new Controller();
    }

    private function newClient(): OfflineOidcClient
    {
        $auth = new OIDC();
        $auth->oidcProviderUrl = FakeProvider::ISSUER;
        $auth->oidcClientId = FakeProvider::CLIENT_ID;
        $auth->oidcClientSecret = FakeProvider::CLIENT_SECRET;

        $client = new OfflineOidcClient($auth, $this->controller, '/api/oidc/auth/callback', self::TRUSTED_HOSTS);
        $client->provider = $this->provider;
        return $client;
    }

    /**
     * Run the first step, as the login endpoint does.
     *
     * @return array{state: string, nonce: string} what the session now expects on the callback
     */
    private function startLogin(): array
    {
        $this->assertFalse($this->newClient()->authenticate());
        return [
            'state' => unserialize($this->controller->session->get('openid_connect_state')),
            'nonce' => unserialize($this->controller->session->get('openid_connect_nonce')),
        ];
    }

    /**
     * Arrive on the callback the way the provider's redirect does.
     */
    private function arriveOnCallback(string $state, string $idToken): void
    {
        $_GET = ['code' => 'authorization-code', 'state' => $state];
        $_REQUEST = $_GET;
        $this->provider->requests = [];
        $this->provider->tokenResponse = ['id_token' => $idToken, 'access_token' => 'at', 'token_type' => 'Bearer'];
    }

    public function testLoginStepRedirectsToTheProviderWithOurCallbackAndPkce(): void
    {
        $this->startLogin();

        parse_str((string)parse_url((string)$this->controller->response->location, PHP_URL_QUERY), $query);
        $this->assertSame('https://fw.example.com/api/oidc/auth/callback', $query['redirect_uri']);
        $this->assertSame('S256', $query['code_challenge_method']);
    }

    public function testValidCallbackAuthenticates(): void
    {
        $login = $this->startLogin();
        $token = $this->provider->rsaToken(FakeProvider::validClaims($login['nonce']));
        $this->arriveOnCallback($login['state'], $token);

        $this->assertTrue($this->newClient()->authenticate());
    }

    public function testUserInfoIsReturnedAfterAValidCallback(): void
    {
        $login = $this->startLogin();
        $this->arriveOnCallback($login['state'], $this->provider->rsaToken(FakeProvider::validClaims($login['nonce'])));
        $client = $this->newClient();
        $client->authenticate();

        $this->assertSame('alice', $client->requestUserInfo()->preferred_username);
    }

    /**
     * Regression: the authorization code was redeemed before the state was compared.
     */
    #[DataProvider('badStates')]
    public function testRegressionCodeIsNotRedeemedWhenTheStateIsWrong(?string $state): void
    {
        $login = $this->startLogin();
        $this->arriveOnCallback('placeholder', $this->provider->rsaToken(FakeProvider::validClaims($login['nonce'])));
        if ($state === null) {
            unset($_GET['state'], $_REQUEST['state']);
        } else {
            $_GET['state'] = $_REQUEST['state'] = $state;
        }

        try {
            $this->newClient()->authenticate();
            $this->fail('The callback was accepted.');
        } catch (OidcException) {
            $this->assertFalse($this->provider->requested('/token'));
        }
    }

    public static function badStates(): array
    {
        return ['different state' => ['not-the-state'], 'empty state' => [''], 'no state' => [null]];
    }

    /**
     * Regression: a token signed with the client secret (HS256) was accepted.
     */
    public function testRegressionTokenSignedWithTheClientSecretIsRejected(): void
    {
        $login = $this->startLogin();
        $this->arriveOnCallback($login['state'], $this->provider->hmacToken(FakeProvider::validClaims($login['nonce'])));

        $this->expectException(OidcException::class);

        $this->newClient()->authenticate();
    }

    /**
     * Regression: tokens without nonce, exp or iat were accepted.
     */
    #[DataProvider('incompleteClaims')]
    public function testRegressionTokenWithoutRequiredClaimIsRejected(string $missingClaim): void
    {
        $login = $this->startLogin();
        $claims = FakeProvider::validClaims($login['nonce']);
        unset($claims[$missingClaim]);
        $this->arriveOnCallback($login['state'], $this->provider->rsaToken($claims));

        $this->expectException(OidcException::class);

        $this->newClient()->authenticate();
    }

    public static function incompleteClaims(): array
    {
        return ['no nonce' => ['nonce'], 'no exp' => ['exp'], 'no iat' => ['iat']];
    }

    public function testTokenForAnotherLoginIsRejected(): void
    {
        $login = $this->startLogin();
        $this->arriveOnCallback($login['state'], $this->provider->rsaToken(FakeProvider::validClaims('other-nonce')));

        $this->expectException(OpenIDConnectClientException::class);

        $this->newClient()->authenticate();
    }

    public function testExpiredTokenIsRejected(): void
    {
        $login = $this->startLogin();
        $claims = FakeProvider::validClaims($login['nonce'], ['iat' => time() - 7200, 'exp' => time() - 3600]);
        $this->arriveOnCallback($login['state'], $this->provider->rsaToken($claims));

        $this->expectException(OpenIDConnectClientException::class);

        $this->newClient()->authenticate();
    }

    /**
     * Regression: a key published for encryption verified a token signature.
     */
    public function testRegressionEncryptionKeyIsNotUsedToVerifyASignature(): void
    {
        $this->provider->keyUse = 'enc';
        $login = $this->startLogin();
        $this->arriveOnCallback($login['state'], $this->provider->rsaToken(FakeProvider::validClaims($login['nonce'])));

        $this->expectException(OpenIDConnectClientException::class);

        $this->newClient()->authenticate();
    }

    public function testTokenWithAnAlgorithmTheProviderDoesNotAdvertiseIsRejected(): void
    {
        $this->provider->advertisedAlgorithms = ['PS256'];
        $login = $this->startLogin();
        $this->arriveOnCallback($login['state'], $this->provider->rsaToken(FakeProvider::validClaims($login['nonce'])));

        $this->expectException(OidcException::class);

        $this->newClient()->authenticate();
    }

    /**
     * Regression: a cookie named like a callback parameter broke the login.
     */
    #[DataProvider('callbackParameterNames')]
    public function testRegressionCookieNamedLikeACallbackParameterDoesNotStopTheLoginStep(string $name): void
    {
        $_COOKIE = [$name => 'from-a-cookie'];
        $_REQUEST = $_COOKIE;

        $this->assertFalse($this->newClient()->authenticate());
        $this->assertStringStartsWith(FakeProvider::ISSUER . '/authorize', (string)$this->controller->response->location);
    }

    public static function callbackParameterNames(): array
    {
        return ['error' => ['error'], 'code' => ['code'], 'state' => ['state']];
    }

    public function testRegressionCookieDoesNotOverrideTheCallbackParameters(): void
    {
        $login = $this->startLogin();
        $this->arriveOnCallback($login['state'], $this->provider->rsaToken(FakeProvider::validClaims($login['nonce'])));
        $_COOKIE = ['state' => 'from-a-cookie', 'code' => 'from-a-cookie'];
        $_REQUEST = array_merge($_GET, $_COOKIE);

        $this->assertTrue($this->newClient()->authenticate());
    }

    /**
     * Regression: the redirect URI was built from any Host header.
     */
    public function testRegressionLoginFromAnUnknownHostNameIsRefused(): void
    {
        $this->controller->request->host = 'evil.test';

        $this->expectException(OidcException::class);

        $this->newClient();
    }

    #[DataProvider('ownHosts')]
    public function testLoginFromAnAddressOfTheFirewallIsAllowed(string $host): void
    {
        $this->controller->request->host = $host;

        $this->startLogin();

        parse_str((string)parse_url((string)$this->controller->response->location, PHP_URL_QUERY), $query);
        $this->assertSame("https://{$host}/api/oidc/auth/callback", $query['redirect_uri']);
    }

    public static function ownHosts(): array
    {
        return [
            'configured name' => ['fw.example.com'],
            'short name with port' => ['fw:8443'],
            'other case' => ['FW.Example.Com'],
            'ipv4' => ['192.168.1.1'],
            'ipv6' => ['[fd00::1]:4443'],
        ];
    }
}
