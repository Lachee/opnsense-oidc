<?php

namespace OPNsense\Oidc;

/**
 * The identity asserted by the provider, reduced to the fields this plugin acts on.
 */
final class OidcIdentity
{
    private const EMAIL_CLAIM = 'email';
    private const MAX_USERNAME_LENGTH = 320;
    private const MAX_DISPLAY_NAME_LENGTH = 255;

    private function __construct(
        public readonly string $subject,
        public readonly string $username,
        public readonly ?string $email,
        public readonly bool $emailVerified,
        public readonly string $displayName
    ) {
    }

    /**
     * Build an identity from the verified ID token claims and the userinfo response.
     *
     * Userinfo values win over ID token values, but only once the userinfo response is
     * shown to describe the same subject as the signed ID token (OIDC Core 5.3.2).
     *
     * @throws OidcException when the claims cannot be trusted or the username is unusable
     */
    public static function fromClaims(object $idTokenClaims, object $userInfo, string $usernameClaim): self
    {
        $subject = $idTokenClaims->sub ?? null;
        if (!is_string($subject) || $subject === '') {
            throw new OidcException('The identity provider did not return a subject.');
        }
        if (!isset($userInfo->sub) || $userInfo->sub !== $subject) {
            throw new OidcException('The user information does not belong to the authenticated subject.');
        }

        $username = $userInfo->{$usernameClaim} ?? $idTokenClaims->{$usernameClaim} ?? null;
        if (!self::isUsableUsername($username)) {
            throw new OidcException('The identity provider did not return a usable username claim.');
        }

        $emailSource = isset($userInfo->email) ? $userInfo : $idTokenClaims;
        $email = $emailSource->email ?? null;
        $hasValidEmail = is_string($email) && filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
        $verifiedFlag = $emailSource->email_verified ?? false;
        /* some providers send the flag as a string */
        $emailVerified = $hasValidEmail && ($verifiedFlag === true || $verifiedFlag === 'true');

        /* an email address used as the username needs the same proof as one used as a fallback */
        if ($usernameClaim === self::EMAIL_CLAIM && !($emailVerified && $username === $email)) {
            throw new OidcException('The identity provider did not mark the email address as verified.');
        }

        return new self(
            $subject,
            $username,
            $hasValidEmail ? $email : null,
            $emailVerified,
            self::cleanDisplayName($userInfo->name ?? $idTokenClaims->name ?? '')
        );
    }

    /**
     * @return string|null the email address, only when the provider vouches for it
     */
    public function verifiedEmail(): ?string
    {
        return $this->emailVerified ? $this->email : null;
    }

    private static function isUsableUsername(mixed $username): bool
    {
        return is_string($username)
            && $username !== ''
            && strlen($username) <= self::MAX_USERNAME_LENGTH
            && preg_match('/[\x00-\x20\x7F]/', $username) !== 1;
    }

    private static function cleanDisplayName(mixed $name): string
    {
        if (!is_string($name)) {
            return '';
        }
        $name = trim((string)preg_replace('/[\x00-\x1F\x7F]/', '', $name));
        if (preg_match('/^.{0,' . self::MAX_DISPLAY_NAME_LENGTH . '}/us', $name, $matches) !== 1) {
            /* not valid UTF-8 */
            return '';
        }
        return $matches[0];
    }
}
