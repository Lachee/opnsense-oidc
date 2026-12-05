<?php

namespace OPNsense\Oidc;

/**
 * Checks on the login callback and the ID token that the bundled client leaves optional.
 */
final class IdTokenPolicy
{
    public const LEEWAY_SECONDS = 300;

    /*
     * Asymmetric algorithms the bundled client can verify. HMAC algorithms are left out on
     * purpose: their key is the client secret, so anyone holding it could mint tokens.
     */
    private const ASYMMETRIC_ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS512'];

    /**
     * The state of the callback must be the one this session started with, before the
     * authorization code is sent anywhere.
     *
     * @throws OidcException when the state is missing or different
     */
    public static function assertExpectedState(mixed $expected, mixed $given): void
    {
        if (!is_string($expected) || $expected === '' || !is_string($given) || !hash_equals($expected, $given)) {
            throw new OidcException('No login in progress. Please start again from the login page.');
        }
    }

    /**
     * @param mixed $algorithm the alg value of the token header
     * @param mixed $advertised the provider's id_token_signing_alg_values_supported, when published
     * @throws OidcException when the token is not signed with an acceptable algorithm
     */
    public static function assertAcceptableAlgorithm(mixed $algorithm, mixed $advertised = null): void
    {
        if (!is_string($algorithm) || !in_array($algorithm, self::ASYMMETRIC_ALGORITHMS, true)) {
            throw new OidcException('The identity provider signed its token with an unsupported algorithm.');
        }
        if (is_array($advertised) && !empty($advertised) && !in_array($algorithm, $advertised, true)) {
            throw new OidcException('The identity provider signed its token with an algorithm it does not advertise.');
        }
    }

    /**
     * Claims every ID token must carry (OIDC Core 3.1.3.7) and that must fit this login.
     *
     * @param mixed $expectedNonce the nonce stored in the session when the login started
     * @throws OidcException when a claim is missing or does not fit
     */
    public static function assertRequiredClaims(mixed $claims, mixed $expectedNonce, int $now): void
    {
        if (!is_object($claims)) {
            throw new OidcException('The identity provider returned an unusable response.');
        }

        $nonce = $claims->nonce ?? null;
        if (!is_string($expectedNonce) || $expectedNonce === '' || !is_string($nonce)
            || !hash_equals($expectedNonce, $nonce)
        ) {
            throw new OidcException('The token of the identity provider does not belong to this login.');
        }

        $expires = $claims->exp ?? null;
        if (!is_int($expires) || $expires < $now - self::LEEWAY_SECONDS) {
            throw new OidcException('The token of the identity provider has expired or has no expiry.');
        }

        $issuedAt = $claims->iat ?? null;
        if (!is_int($issuedAt) || $issuedAt > $now + self::LEEWAY_SECONDS) {
            throw new OidcException('The token of the identity provider has no usable issue time.');
        }
    }

    /**
     * Remove keys that are not meant for signatures from a JWK set.
     *
     * The bundled client picks a key by id only, so an encryption key would otherwise be
     * accepted for a signature. Anything that is not a JWK set is returned unchanged.
     */
    public static function signingKeysOnly(string $body): string
    {
        $document = json_decode($body, false);
        if (!is_object($document) || !isset($document->keys) || !is_array($document->keys)) {
            return $body;
        }
        foreach ($document->keys as $key) {
            if (!is_object($key) || !isset($key->kty)) {
                return $body;
            }
        }

        $document->keys = array_values(array_filter(
            $document->keys,
            fn(object $key) => !isset($key->use) || $key->use === 'sig'
        ));
        return (string)json_encode($document);
    }
}
