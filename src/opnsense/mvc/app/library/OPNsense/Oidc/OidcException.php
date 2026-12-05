<?php

namespace OPNsense\Oidc;

/**
 * A login or configuration failure raised by this plugin.
 *
 * The message is always a fixed string written by this plugin, never text taken from the
 * request or the identity provider, so it is safe to show to the person logging in.
 */
class OidcException extends \RuntimeException
{
}
