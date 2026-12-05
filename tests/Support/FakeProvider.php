<?php

namespace OPNsense\Oidc\Tests\Support;

/**
 * An identity provider that lives in memory: issues signed ID tokens and answers the
 * discovery, key, token and userinfo requests of the client under test.
 */
final class FakeProvider
{
    public const ISSUER = 'https://idp.example.com';
    public const CLIENT_ID = 'opnsense';
    public const CLIENT_SECRET = 'client-secret';
    public const KEY_ID = 'key-1';

    /** @var string[] URLs requested by the client, in order */
    public array $requests = [];

    /** @var array<string, mixed> what the token endpoint returns */
    public array $tokenResponse = [];

    /** @var array<string, mixed> what the userinfo endpoint returns */
    public array $userInfo = ['sub' => 'subject-1', 'preferred_username' => 'alice'];

    /** @var string intended use of the published key */
    public string $keyUse = 'sig';

    /** @var string[] */
    public array $advertisedAlgorithms = ['RS256'];

    private \OpenSSLAsymmetricKey $privateKey;

    public function __construct()
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($key === false) {
            throw new \RuntimeException('Unable to generate a test key.');
        }
        $this->privateKey = $key;
    }

    /**
     * @param array<string, mixed> $claims
     * @return array<string, mixed> claims of a token that is valid for the given nonce
     */
    public static function validClaims(string $nonce, array $claims = []): array
    {
        return array_merge([
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'sub' => 'subject-1',
            'nonce' => $nonce,
            'iat' => time(),
            'exp' => time() + 300,
        ], $claims);
    }

    /**
     * @param array<string, mixed> $claims
     */
    public function rsaToken(array $claims, string $algorithm = 'RS256'): string
    {
        $signingInput = self::signingInput(['typ' => 'JWT', 'alg' => $algorithm, 'kid' => self::KEY_ID], $claims);
        openssl_sign($signingInput, $signature, $this->privateKey, OPENSSL_ALGO_SHA256);
        return $signingInput . '.' . self::base64Url($signature);
    }

    /**
     * A token signed with the client secret, as anyone who knows that secret could make.
     *
     * @param array<string, mixed> $claims
     */
    public function hmacToken(array $claims): string
    {
        $signingInput = self::signingInput(['typ' => 'JWT', 'alg' => 'HS256'], $claims);
        return $signingInput . '.' . self::base64Url(hash_hmac('sha256', $signingInput, self::CLIENT_SECRET, true));
    }

    /**
     * @return array{0: int, 1: string|null, 2: string} status code, content type and body
     */
    public function respond(string $url): array
    {
        $this->requests[] = $url;
        $body = match ($url) {
            self::ISSUER . '/.well-known/openid-configuration' => [
                'issuer' => self::ISSUER,
                'authorization_endpoint' => self::ISSUER . '/authorize',
                'token_endpoint' => self::ISSUER . '/token',
                'userinfo_endpoint' => self::ISSUER . '/userinfo',
                'jwks_uri' => self::ISSUER . '/jwks',
                'id_token_signing_alg_values_supported' => $this->advertisedAlgorithms,
                'code_challenge_methods_supported' => ['S256'],
                'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
            ],
            self::ISSUER . '/jwks' => ['keys' => [$this->publicJwk()]],
            self::ISSUER . '/token' => $this->tokenResponse,
            self::ISSUER . '/userinfo' => $this->userInfo,
            default => throw new \RuntimeException("Unexpected request to {$url}"),
        };
        return [200, 'application/json', (string)json_encode($body)];
    }

    public function requested(string $path): bool
    {
        return in_array(self::ISSUER . $path, $this->requests, true);
    }

    /**
     * @return array<string, string>
     */
    private function publicJwk(): array
    {
        $details = openssl_pkey_get_details($this->privateKey);
        return [
            'kty' => 'RSA',
            'kid' => self::KEY_ID,
            'use' => $this->keyUse,
            'alg' => 'RS256',
            'n' => self::base64Url($details['rsa']['n']),
            'e' => self::base64Url($details['rsa']['e']),
        ];
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     */
    private static function signingInput(array $header, array $claims): string
    {
        return self::base64Url((string)json_encode($header)) . '.' . self::base64Url((string)json_encode($claims));
    }

    private static function base64Url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
