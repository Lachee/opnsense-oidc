<?php

/**
 * Wrapper around Jumbojett\OpenIDConnectClient that stores its state in the OPNsense
 * session and answers through the OPNsense response object.
 */

namespace OPNsense\Oidc;

require_once(__DIR__ . '/OpenIDConnectClient.php');

use Jumbojett\OpenIDConnectClient;
use OPNsense\Auth\OIDC;
use OPNsense\Mvc\Controller;
use OPNsense\Mvc\Request;
use OPNsense\Mvc\Response;
use OPNsense\Mvc\Session;

class OidcClient extends OpenIDConnectClient
{
    private const HTTP_TIMEOUT_SECONDS = 10;

    /** @var OIDC $auth */
    protected $auth;
    /** @var Session $session */
    protected $session;
    /** @var Request $request */
    protected $request;
    /** @var Response $response */
    protected $response;

    /**
     * @throws OidcException when the provider URL or the request host is not acceptable
     */
    public function __construct(OIDC $auth, Controller $controller, string $callback = '/api/oidc/auth/callback')
    {
        $this->phpseclib_autoload('ParagonIE\ConstantTime', '/usr/local/share/phpseclib/paragonie');
        $this->phpseclib_autoload('phpseclib3', '/usr/local/share/phpseclib');

        $providerUrl = ProviderUrl::normalize((string)$auth->oidcProviderUrl);
        if (!ProviderUrl::isHttpUrl($providerUrl)) {
            throw new OidcException('The provider URL must be an http or https URL.');
        }

        parent::__construct($providerUrl, $auth->oidcClientId, $auth->oidcClientSecret);

        $this->auth = $auth;
        $this->session = $controller->session;
        $this->request = $controller->request;
        $this->response = $controller->response;

        $this->setTimeout(self::HTTP_TIMEOUT_SECONDS);
        /* only sent when the provider advertises support for it */
        $this->setCodeChallengeMethod('S256');
        $this->setRedirectURL(
            ProviderUrl::callbackUrl($this->request->getScheme(), $this->request->getHeader('HOST'), $callback)
        );
    }

    public function getWellKnownClaims()
    {
        return $this->getWellKnownConfigValue('claims_supported');
    }

    public function getWellKnownScopes()
    {
        return $this->getWellKnownConfigValue('scopes_supported');
    }

    /* The OPNsense session object owns the PHP session, the library must not start its own. */
    protected function startSession()
    {
    }

    protected function commitSession()
    {
    }

    protected function getSessionKey(string $key)
    {
        $result = $this->session->get($key, null);
        if (!is_string($result)) {
            return false;
        }
        return unserialize($result, ['allowed_classes' => false]);
    }

    protected function setSessionKey(string $key, $value)
    {
        $this->session->set($key, serialize($value));
    }

    protected function unsetSessionKey(string $key)
    {
        $this->session->remove($key);
    }

    public function redirect(string $url)
    {
        $this->response->redirect($url);
    }

    private function phpseclib_autoload($namespace, $dir)
    {
        $split = '\\';
        $ns = trim($namespace, DIRECTORY_SEPARATOR . $split);

        return spl_autoload_register(
            function ($class) use ($ns, $dir, $split) {
                $prefix = $ns . $split;
                $base_dir = $dir . DIRECTORY_SEPARATOR;
                $len = strlen($prefix);
                if (strncmp($prefix, $class, $len)) {
                    return;
                }

                $relative_class = substr($class, $len);

                $file = $base_dir .
                    str_replace($split, DIRECTORY_SEPARATOR, $relative_class) .
                    '.php';

                if (file_exists($file)) {
                    require_once $file;
                }
            }
        );
    }
}
