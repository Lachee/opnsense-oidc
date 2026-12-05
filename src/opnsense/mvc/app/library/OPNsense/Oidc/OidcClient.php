<?php

/**
 * Wrapper around Jumbojett\OpenIDConnectClient that stores its state in the OPNsense
 * session and answers through the OPNsense response object.
 */

namespace OPNsense\Oidc;

require_once(__DIR__ . '/OpenIDConnectClient.php');

use Jumbojett\OpenIDConnectClient;
use Jumbojett\OpenIDConnectClientException;
use OPNsense\Auth\OIDC;
use OPNsense\Core\Config;
use OPNsense\Mvc\Controller;
use OPNsense\Mvc\Request;
use OPNsense\Mvc\Response;
use OPNsense\Mvc\Session;

class OidcClient extends OpenIDConnectClient
{
    private const HTTP_TIMEOUT_SECONDS = 10;
    private const HTTP_CONNECT_TIMEOUT_SECONDS = 5;

    /** @var OIDC $auth */
    protected $auth;
    /** @var Session $session */
    protected $session;
    /** @var Request $request */
    protected $request;
    /** @var Response $response */
    protected $response;

    /**
     * @param string[]|null $trustedHostNames names this firewall answers to, read from the
     *                                        configuration when not given
     * @throws OidcException when the provider URL or the request host is not acceptable
     */
    public function __construct(
        OIDC $auth,
        Controller $controller,
        string $callback = '/api/oidc/auth/callback',
        ?array $trustedHostNames = null
    ) {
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
        $this->setRedirectURL(ProviderUrl::callbackUrl(
            $this->request->getScheme(),
            $this->request->getHeader('HOST'),
            $callback,
            $trustedHostNames ?? self::configuredHostNames()
        ));
    }

    /**
     * Run the login step for this request.
     *
     * Adds to the bundled client: request parameters are taken from the query string and
     * the body only, the state is checked before the authorization code is redeemed, and
     * the ID token must carry the claims and the kind of signature OIDC requires.
     *
     * @return bool true when the user is authenticated, false when the browser is being redirected
     * @throws OidcException|OpenIDConnectClientException when the provider's answer is not acceptable
     */
    public function authenticate(): bool
    {
        /*
         * The bundled client reads $_REQUEST, which on OPNsense also holds cookies. A cookie
         * named code, state or error must not be able to steer or break the login.
         */
        $_REQUEST = array_merge($_GET, $_POST);

        $expectedNonce = $this->getNonce();
        if (isset($_REQUEST['code']) && !isset($_REQUEST['error'])) {
            IdTokenPolicy::assertExpectedState($this->getState(), $_REQUEST['state'] ?? null);
        }

        if (!parent::authenticate()) {
            return false;
        }

        IdTokenPolicy::assertAcceptableAlgorithm(
            $this->getIdTokenHeader()->alg ?? null,
            $this->getProviderConfigValue('id_token_signing_alg_values_supported', [])
        );
        IdTokenPolicy::assertRequiredClaims($this->getVerifiedClaims(), $expectedNonce, time());
        return true;
    }

    /**
     * Applies to every signed response, the ID token as well as a signed userinfo response.
     *
     * @throws OidcException|OpenIDConnectClientException when the signature is not acceptable
     */
    public function verifySignatures(string $jwt)
    {
        IdTokenPolicy::assertAcceptableAlgorithm($this->decodeJWT($jwt)->alg ?? null);
        parent::verifySignatures($jwt);
    }

    /**
     * Replaces the bundled client's request function: redirects are not followed, so the
     * client secret and tokens only ever go to the endpoints the provider published.
     *
     * @throws OidcException|OpenIDConnectClientException when the request cannot be made
     */
    protected function fetchURL(string $url, ?string $post_body = null, array $headers = [])
    {
        if (!ProviderUrl::isHttpUrl($url)) {
            throw new OidcException('The identity provider published an endpoint that is not an http or https URL.');
        }

        [$statusCode, $contentType, $body] = $this->httpRequest($url, $post_body, $headers);
        $this->responseCode = $statusCode;
        $this->responseContentType = $contentType;

        return $post_body === null ? IdTokenPolicy::signingKeysOnly($body) : $body;
    }

    /**
     * @param string[] $headers
     * @return array{0: int, 1: string|null, 2: string} status code, content type and body
     * @throws OpenIDConnectClientException when the request fails
     */
    protected function httpRequest(string $url, ?string $postBody, array $headers): array
    {
        $options = [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS_STR => 'http,https',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => self::HTTP_CONNECT_TIMEOUT_SECONDS,
            CURLOPT_TIMEOUT => self::HTTP_TIMEOUT_SECONDS,
            CURLOPT_USERAGENT => $this->getUserAgent(),
        ];
        if ($postBody !== null) {
            $isJson = is_object(json_decode($postBody, false));
            $headers[] = 'Content-Type: ' . ($isJson ? 'application/json' : 'application/x-www-form-urlencoded');
            $options[CURLOPT_CUSTOMREQUEST] = 'POST';
            $options[CURLOPT_POSTFIELDS] = $postBody;
        }
        if (!empty($headers)) {
            $options[CURLOPT_HTTPHEADER] = $headers;
        }

        $ch = curl_init();
        curl_setopt_array($ch, $options);
        $body = curl_exec($ch);
        if (!is_string($body)) {
            throw new OpenIDConnectClientException('Curl error: (' . curl_errno($ch) . ') ' . curl_error($ch));
        }
        $contentType = curl_getinfo($ch, CURLINFO_CONTENT_TYPE);

        return [
            (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE),
            is_string($contentType) ? $contentType : null,
            $body,
        ];
    }

    /**
     * @return string[] the names the firewall is configured to answer to, as core's DNS rebind check uses them
     */
    private static function configuredHostNames(): array
    {
        $system = Config::getInstance()->object()->system;
        $hostname = (string)$system->hostname;
        $names = [$hostname, $hostname . '.' . (string)$system->domain, 'localhost'];
        $alternates = preg_split('/\s+/', (string)$system->webgui->althostnames, -1, PREG_SPLIT_NO_EMPTY);
        return array_merge($names, $alternates ?: []);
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
