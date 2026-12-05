<?php

namespace OPNsense\Oidc;

/**
 * Rules for the login button icon that is fetched from a remote URL and relayed.
 */
final class IconPolicy
{
    public const MAX_BYTES = 524288;
    public const MAX_REDIRECTS = 3;

    /* The icon endpoint is public, so the relayed response must stay inert in a browser. */
    public const CONTENT_SECURITY_POLICY = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

    private const ALLOWED_CONTENT_TYPES = [
        'image/png',
        'image/jpeg',
        'image/gif',
        'image/webp',
        'image/x-icon',
        'image/vnd.microsoft.icon',
        'image/svg+xml',
    ];

    /**
     * @return bool true when the icon may be fetched from this URL
     */
    public static function isFetchableUrl(mixed $url): bool
    {
        return ProviderUrl::isHttpUrl($url);
    }

    /**
     * Map a remote Content-Type header to the exact value we are willing to send on.
     *
     * @return string|null the allowed media type, null when the response is not an image
     */
    public static function allowedContentType(mixed $contentTypeHeader): ?string
    {
        if (!is_string($contentTypeHeader)) {
            return null;
        }
        $mediaType = strtolower(trim(explode(';', $contentTypeHeader)[0]));
        return in_array($mediaType, self::ALLOWED_CONTENT_TYPES, true) ? $mediaType : null;
    }

    /**
     * @return bool true when the body is present and within the size limit
     */
    public static function isAcceptableBody(mixed $body): bool
    {
        return is_string($body) && $body !== '' && strlen($body) <= self::MAX_BYTES;
    }
}
