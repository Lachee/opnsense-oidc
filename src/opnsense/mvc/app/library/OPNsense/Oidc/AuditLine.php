<?php

namespace OPNsense\Oidc;

/**
 * Builds the lines this plugin writes to the audit log.
 *
 * OPNsense's lockout handler reads every line of that log. It takes the last IP address
 * on a line as the client and clears that client's failed-login count when the line
 * contains one of the phrases below. So only a real login may produce such a line, and
 * no text from the request or the identity provider may end up in one.
 */
final class AuditLine
{
    private const PREFIX = 'OpenID Connect: ';

    /* phrases core's lockout handler treats as a successful login */
    private const LOCKOUT_RESET_PATTERN = '/Successful login|Accepted/';

    /**
     * A completed login. Worded like core's own line, so the lockout count is cleared as usual.
     */
    public static function success(string $localUsername, string $provider, string $clientAddress): string
    {
        return self::PREFIX . sprintf(
            "Successful login for user '%s' via '%s' from: %s",
            self::printable($localUsername),
            self::printable($provider),
            $clientAddress
        );
    }

    /**
     * A refused login.
     *
     * @param string $reason one of the fixed messages of this plugin
     */
    public static function refused(string $reason, string $clientAddress): string
    {
        return self::PREFIX . sprintf('login refused (%s) from: %s', self::neutral($reason), $clientAddress);
    }

    /**
     * Something this plugin changed, such as a created user.
     */
    public static function change(string $description, string $clientAddress): string
    {
        return self::PREFIX . sprintf('%s from: %s', self::neutral($description), $clientAddress);
    }

    /**
     * @return bool true when the lockout handler would read the line as a successful login
     */
    public static function resetsLockout(string $line): bool
    {
        return preg_match(self::LOCKOUT_RESET_PATTERN, $line) === 1;
    }

    private static function neutral(string $text): string
    {
        $text = self::printable($text);
        return self::resetsLockout($text) ? 'details withheld' : $text;
    }

    private static function printable(string $text): string
    {
        return trim((string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', $text));
    }
}
