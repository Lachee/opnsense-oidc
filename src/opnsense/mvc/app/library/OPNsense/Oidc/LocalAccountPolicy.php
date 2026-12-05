<?php

namespace OPNsense\Oidc;

/**
 * Decides which local account an OIDC identity maps to and whether it may log in.
 *
 * Local users are passed as arrays with the keys name, uid, email, disabled and expires.
 */
final class LocalAccountPolicy
{
    private const SECONDS_PER_DAY = 86400;

    /**
     * Find the local user for an identity.
     *
     * The username claim is matched exactly. An email address is only used as a fallback
     * when the provider marked it as verified, and only when it identifies one account.
     *
     * @param iterable<array<string, string>> $localUsers
     * @return array<string, string>|null the matching user, null when there is none
     * @throws OidcException when the email address matches more than one account
     */
    public static function findMatch(iterable $localUsers, OidcIdentity $identity): ?array
    {
        $verifiedEmail = $identity->verifiedEmail();
        $emailMatches = [];
        foreach ($localUsers as $user) {
            if (($user['name'] ?? '') === $identity->username) {
                return $user;
            }
            $localEmail = $user['email'] ?? '';
            if ($verifiedEmail !== null && $localEmail !== '' && strcasecmp($localEmail, $verifiedEmail) === 0) {
                $emailMatches[] = $user;
            }
        }

        if (count($emailMatches) > 1) {
            throw new OidcException('The email address matches more than one local account.');
        }
        return $emailMatches[0] ?? null;
    }

    /**
     * @param array<string, string> $user
     * @throws OidcException when this account may not be logged in to through OIDC
     */
    public static function assertLoginAllowed(array $user, int $now): void
    {
        if (self::isProtected($user)) {
            throw new OidcException('This account cannot be used with OpenID Connect.');
        }
        if (!self::isActive($user, $now)) {
            throw new OidcException('This account is disabled or has expired.');
        }
    }

    /**
     * The superuser is never reachable through a claim supplied by a third party.
     *
     * @param array<string, string> $user
     */
    public static function isProtected(array $user): bool
    {
        return ($user['name'] ?? '') === 'root' || ($user['uid'] ?? '') === '0';
    }

    /**
     * Same rules as the local password login: not disabled and not past its expiry date.
     *
     * @param array<string, string> $user
     */
    public static function isActive(array $user, int $now): bool
    {
        if (!empty($user['disabled'])) {
            return false;
        }
        $expires = $user['expires'] ?? '';
        if ($expires === '') {
            return true;
        }
        $expiresAt = strtotime($expires);
        if ($expiresAt === false) {
            /* an unreadable expiry date is treated as expired */
            return false;
        }
        $expiryDayStart = strtotime(date('m/d/Y', $expiresAt));
        return ($now - self::SECONDS_PER_DAY) <= $expiryDayStart;
    }
}
