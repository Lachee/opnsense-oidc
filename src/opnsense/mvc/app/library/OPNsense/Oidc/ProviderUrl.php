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
     * The host comes from the request, so it must be an address of this firewall: an IP
     * address, or one of the names the firewall is configured to answer to. Any other name
     * could point the provider's redirect, and with it the authorization code, elsewhere.
     *
     * @param string[] $trustedHostNames host names of this firewall
     * @throws OidcException when the scheme or host is not acceptable
     */
    public static function callbackUrl(string $scheme, string $host, string $path, array $trustedHostNames): string
    {
        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new OidcException('Unsupported request scheme.');
        }
        if (preg_match(self::HOST_PATTERN, $host) !== 1) {
            throw new OidcException('Invalid Host header.');
        }
        if (!self::isTrustedHost($host, $trustedHostNames)) {
            throw new OidcException(
                'This host name is not configured for the firewall. Open the GUI by its IP address or host name, ' .
                'or add the name under System > Settings > Administration > Alternate Hostnames.'
            );
        }
        return "{$scheme}://{$host}{$path}";
    }

    /**
     * @param string $host a syntactically valid Host header, optionally with a port
     * @param string[] $trustedHostNames
     * @return bool true for an IP address or one of the trusted names, compared without case
     */
    public static function isTrustedHost(string $host, array $trustedHostNames): bool
    {
        if (str_starts_with($host, '[')) {
            /* bracketed IPv6 literal */
            return true;
        }
        $name = strtolower(explode(':', $host)[0]);
        if (filter_var($name, FILTER_VALIDATE_IP) !== false) {
            return true;
        }
        foreach ($trustedHostNames as $trusted) {
            if ($trusted !== '' && strtolower($trusted) === $name) {
                return true;
            }
        }
        return false;
    }
}
