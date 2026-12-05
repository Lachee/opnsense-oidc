<?php

namespace OPNsense\Oidc;

/**
 * URL handling for the identity provider and for our own callback address.
 */
final class ProviderUrl
{
    private const WELL_KNOWN_MARKER = '.well-known/';

    /* hostname, IPv4 or bracketed IPv6, optionally followed by a port */
    private const HOST_PATTERN = '/^(?:[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?$/i';

    /**
     * Reduce a configured provider URL to the issuer base the OIDC client expects.
     *
     * Accepts either the issuer root or the full discovery document URL.
     */
    public static function normalize(string $providerUrl): string
    {
        $providerUrl = trim($providerUrl);
        $position = strpos($providerUrl, self::WELL_KNOWN_MARKER);
        if ($position === false) {
            return $providerUrl;
        }
        return substr($providerUrl, 0, $position);
    }

    /**
     * @return bool true when the value is an absolute http or https URL
     */
    public static function isHttpUrl(mixed $url): bool
    {
        if (!is_string($url) || filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }
        $scheme = strtolower((string)parse_url($url, PHP_URL_SCHEME));
        return $scheme === 'http' || $scheme === 'https';
    }

    /**
     * Build the redirect URI sent to the identity provider.
     *
     * The host comes from the request, so it is checked before it is placed in a URL.
     *
     * @throws OidcException when the scheme or host is not acceptable
     */
    public static function callbackUrl(string $scheme, string $host, string $path): string
    {
        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new OidcException('Unsupported request scheme.');
        }
        if (preg_match(self::HOST_PATTERN, $host) !== 1) {
            throw new OidcException('Invalid Host header.');
        }
        return "{$scheme}://{$host}{$path}";
    }
}
