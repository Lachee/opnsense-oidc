<?php

namespace OPNsense\Oidc\Api;

use OPNsense\Auth\AuthenticationFactory;
use OPNsense\Auth\OIDC;
use OPNsense\Auth\User;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Core\SanitizeFilter;
use OPNsense\Core\Syslog;
use OPNsense\Oidc\AuditLine;
use OPNsense\Oidc\IconPolicy;
use OPNsense\Oidc\LocalAccountPolicy;
use OPNsense\Oidc\OidcClient;
use OPNsense\Oidc\OidcException;
use OPNsense\Oidc\OidcIdentity;

/**
 * Public endpoints of the OpenID Connect login flow.
 * @package OPNsense\Oidc
 */
class AuthController extends ApiControllerBase
{
    private const SESSION_AUTH_PROVIDER = 'openid_connect_provider';
    private const SESSION_REDIRECT = 'openid_connect_redirect';

    /* parameters that only belong on the callback, never on the request that starts a login */
    private const CALLBACK_PARAMETERS = ['code', 'state', 'error', 'id_token', 'access_token'];

    private const ICON_TIMEOUT_SECONDS = 10;
    private const ICON_CONNECT_TIMEOUT_SECONDS = 5;
    private const ICON_CACHE_SECONDS = 86400;
    private const MAX_LOG_DETAIL_LENGTH = 500;

    /**
     * These endpoints are the login itself, so they are reachable without a session.
     */
    public function doAuth()
    {
        return true;
    }

    /**
     * Relay the configured provider icon, so the login page does not load third party content.
     */
    public function iconAction()
    {
        $auth = $this->getAuthProvider($this->request->getQuery('provider'));
        if ($auth === null) {
            return $this->fail(404, 'Authentication provider not found.');
        }

        $url = $auth->oidcIconUrl;
        if (!IconPolicy::isFetchableUrl($url)) {
            return $this->fail(404, 'No icon configured.');
        }

        [$body, $contentTypeHeader] = $this->fetchIcon($url);
        $contentType = IconPolicy::allowedContentType($contentTypeHeader);
        if ($contentType === null || !IconPolicy::isAcceptableBody($body)) {
            return $this->fail(404, 'Unable to fetch icon.');
        }

        $this->response->setHeader('Content-Type', $contentType);
        $this->response->setHeader('X-Content-Type-Options', 'nosniff');
        $this->response->setHeader('Content-Security-Policy', IconPolicy::CONTENT_SECURITY_POLICY);
        $this->response->setHeader('Cache-Control', 'public, max-age=' . self::ICON_CACHE_SECONDS);
        return $body;
    }

    /**
     * Start the login: remember the provider and send the browser to it.
     */
    public function loginAction()
    {
        if ($this->isLoggedIn()) {
            $this->response->redirect('/');
            return '';
        }

        foreach (self::CALLBACK_PARAMETERS as $parameter) {
            /* query string and body only: a cookie with such a name must not break the login */
            if ($this->request->hasQuery($parameter) || $this->request->hasPost($parameter)) {
                return $this->fail(400, 'Unexpected parameter.');
            }
        }

        $provider = $this->request->getQuery('provider');
        $auth = $this->getAuthProvider($provider);
        if ($auth === null) {
            return $this->fail(404, 'Authentication provider not found.');
        }

        $this->session->set(self::SESSION_AUTH_PROVIDER, $provider);
        $redirect = $this->localUri($this->request->getQuery('redir'));
        if ($redirect !== null) {
            $this->session->set(self::SESSION_REDIRECT, $redirect);
        } else {
            $this->session->remove(self::SESSION_REDIRECT);
        }

        try {
            /* without callback parameters this stores state and nonce and sets the redirect */
            $authenticated = $this->newClient($auth)->authenticate();
        } catch (\Exception $e) {
            $this->session->close();
            $message = $this->publicMessage($e, 'Unable to start authentication.');
            $this->logDetail(sprintf("unable to start login via '%s'", $provider), $e);
            return $this->fail($e instanceof OidcException ? 400 : 502, $message);
        }

        $this->session->close();
        if ($authenticated) {
            return $this->fail(400, 'Unexpected authentication state.');
        }
        return 'Redirecting...';
    }

    /**
     * Finish the login: verify the provider's answer and open the GUI session.
     */
    public function callbackAction()
    {
        if ($this->isLoggedIn()) {
            $this->response->redirect('/');
            return '';
        }

        $provider = $this->session->get(self::SESSION_AUTH_PROVIDER);
        $redirect = $this->session->get(self::SESSION_REDIRECT);
        /* single use: a second callback has to start over */
        $this->session->remove(self::SESSION_AUTH_PROVIDER);
        $this->session->remove(self::SESSION_REDIRECT);

        $auth = $this->getAuthProvider($provider);
        if ($auth === null) {
            $this->session->close();
            return $this->fail(400, 'No login in progress. Please start again from the login page.');
        }

        try {
            $identity = $this->authenticate($auth);
            $username = $this->resolveLocalUsername($auth, $identity);
        } catch (\Exception $e) {
            /* persist the removal of the one-time state, also when the login is refused */
            $this->session->close();
            $message = $this->publicMessage($e, 'Unable to authenticate.');
            $this->audit(LOG_WARNING, AuditLine::refused($message, $this->request->getClientAddress()));
            $this->logDetail(sprintf("login via '%s' refused", $provider), $e);
            return $this->fail(403, $message);
        }

        $this->regenerateSessionId();
        $this->session->set('Username', $username);
        $this->session->set('last_access', time());
        $this->session->set('protocol', (string)Config::getInstance()->object()->system->webgui->protocol);
        $this->session->close();
        $this->audit(LOG_NOTICE, AuditLine::success($username, $provider, $this->request->getClientAddress()));

        $this->response->redirect($this->localUri($redirect) ?? '/');
        return 'Redirecting...';
    }

    /**
     * @return OIDC|null the configured connector, null when the name is not an OIDC server
     *                   that is enabled for the GUI
     */
    protected function getAuthProvider(mixed $provider): ?OIDC
    {
        if (!is_string($provider) || $provider === '' || !OIDC::isEnabledForWebGui($provider)) {
            return null;
        }
        $auth = (new AuthenticationFactory())->get($provider);
        return $auth instanceof OIDC ? $auth : null;
    }

    protected function newClient(OIDC $auth): OidcClient
    {
        $client = new OidcClient($auth, $this);
        /* the library always adds openid itself */
        $client->addScope(array_values(array_diff($auth->oidcScopes, ['openid'])));
        return $client;
    }

    /**
     * Run the code exchange and return the identity the provider vouches for.
     *
     * @throws \Exception when the provider's answer cannot be verified
     */
    protected function authenticate(OIDC $auth): OidcIdentity
    {
        $client = $this->newClient($auth);
        if (!$client->authenticate()) {
            throw new OidcException('No login in progress. Please start again from the login page.');
        }

        $idTokenClaims = $client->getVerifiedClaims();
        $userInfo = $client->requestUserInfo();
        if (!is_object($idTokenClaims) || !is_object($userInfo)) {
            throw new OidcException('The identity provider returned an unusable response.');
        }
        return OidcIdentity::fromClaims($idTokenClaims, $userInfo, (string)$auth->oidcUsernameClaim);
    }

    /**
     * Map the identity to a local account that is allowed to log in, creating it when configured.
     *
     * @throws OidcException when there is no usable local account
     */
    protected function resolveLocalUsername(OIDC $auth, OidcIdentity $identity): string
    {
        $localUser = LocalAccountPolicy::findMatch($this->listLocalUsers(), $identity);
        if ($localUser === null) {
            if (empty($auth->oidcCreateUsers)) {
                throw new OidcException('No matching local account, and user creation is disabled.');
            }
            $localUser = $this->createLocalUser($identity, $auth->oidcDefaultGroups);
        }

        LocalAccountPolicy::assertLoginAllowed($localUser, time());
        return $localUser['name'];
    }

    /**
     * @return array<int, array<string, string>> local users in the shape LocalAccountPolicy expects
     */
    protected function listLocalUsers(): array
    {
        $users = [];
        $cnf = Config::getInstance()->object();
        if (!isset($cnf->system->user)) {
            return $users;
        }
        foreach ($cnf->system->user as $user) {
            $users[] = [
                'name' => (string)$user->name,
                'uid' => (string)$user->uid,
                'email' => (string)$user->email,
                'disabled' => (string)$user->disabled,
                'expires' => (string)$user->expires,
            ];
        }
        return $users;
    }

    /**
     * Create a local user for the identity and link the default groups.
     *
     * @param string[] $defaultGroups group names
     * @return array<string, string> the new user in the shape LocalAccountPolicy expects
     * @throws OidcException when the account cannot be created
     */
    protected function createLocalUser(OidcIdentity $identity, array $defaultGroups): array
    {
        Config::getInstance()->lock();
        $mdl = new User();
        $user = $mdl->user->Add();
        $user->name = $identity->username;
        $user->email = $identity->email ?? '';
        $user->descr = $identity->displayName !== '' ? $identity->displayName : $identity->username;
        $user->comment = 'Created with OpenID Connect';

        /* the account is only reachable through OIDC, so nobody needs to know this password */
        $hash = $mdl->generatePasswordHash($this->randomPassword());
        if (!is_string($hash) || !str_starts_with($hash, '$')) {
            Config::getInstance()->unlock();
            throw new OidcException('Unable to create local account.');
        }
        $user->password = $hash;

        $errors = [];
        foreach ($mdl->performValidation() as $message) {
            if (str_contains((string)$message->getField(), $user->__reference)) {
                $errors[] = (string)$message->getMessage();
            }
        }
        if (!empty($errors) || !$mdl->serializeToConfig(false, true)) {
            Config::getInstance()->unlock();
            $this->logDetail('user creation rejected: ' . implode(' ', $errors));
            throw new OidcException('Unable to create local account: the username is not acceptable.');
        }

        $username = (string)$user->name;
        $uid = (string)$user->uid;
        Config::getInstance()->save();
        Config::getInstance()->unlock();
        (new Backend())->configdpRun('auth sync user', [$username]);
        $this->auditChange(sprintf("created local user '%s'", $username));

        $this->linkGroups($username, $uid, $defaultGroups);

        return [
            'name' => $username,
            'uid' => $uid,
            'email' => $identity->email ?? '',
            'disabled' => '',
            'expires' => '',
        ];
    }

    /**
     * Add the user to each of the named groups.
     *
     * Names are compared exactly: the setting is filled from the existing group names, and
     * two groups may differ only by case.
     *
     * @param string[] $groupNames
     */
    protected function linkGroups(string $username, string $uid, array $groupNames): void
    {
        $wanted = array_filter($groupNames, fn($name) => $name !== '');
        if (empty($wanted)) {
            return;
        }

        $changed = false;
        $cnf = Config::getInstance()->lock(true)->object();
        foreach ($cnf->system->group as $group) {
            if (!in_array((string)$group->name, $wanted, true)) {
                continue;
            }
            $members = array_filter(explode(',', implode(',', (array)$group->member)), fn($member) => $member !== '');
            if (in_array($uid, $members, true)) {
                continue;
            }
            $group->member = implode(',', array_merge($members, [$uid]));
            $changed = true;
            $this->auditChange(sprintf(
                'User: policy change for %s link group %s',
                $username,
                (string)$group->name
            ));
        }

        if ($changed) {
            Config::getInstance()->save();
        }
        Config::getInstance()->unlock();
        if ($changed) {
            (new Backend())->configdpRun('auth user changed', [$username]);
        }
    }

    protected function randomPassword(): string
    {
        $password = random_bytes(50);
        /* NUL bytes are rejected by the password hashing functions */
        while (($i = strpos($password, "\0")) !== false) {
            $password[$i] = random_bytes(1);
        }
        return $password;
    }

    /**
     * Fetch the icon with the limits of IconPolicy applied.
     *
     * @return array{0: string|false, 1: mixed} body and Content-Type header, body is false on failure
     */
    protected function fetchIcon(string $url): array
    {
        /* servers that do not announce a length are cut off while downloading */
        $abortWhenTooLarge = fn($handle, $expected, $received) => $received > IconPolicy::MAX_BYTES ? 1 : 0;

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => IconPolicy::MAX_REDIRECTS,
            CURLOPT_PROTOCOLS_STR => 'http,https',
            CURLOPT_REDIR_PROTOCOLS_STR => 'http,https',
            CURLOPT_CONNECTTIMEOUT => self::ICON_CONNECT_TIMEOUT_SECONDS,
            CURLOPT_TIMEOUT => self::ICON_TIMEOUT_SECONDS,
            CURLOPT_MAXFILESIZE => IconPolicy::MAX_BYTES,
            CURLOPT_NOPROGRESS => false,
            CURLOPT_PROGRESSFUNCTION => $abortWhenTooLarge,
        ]);
        $body = curl_exec($ch);
        $status = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $contentType = curl_getinfo($ch, CURLINFO_CONTENT_TYPE);

        return [$status === 200 ? $body : false, $contentType];
    }

    /**
     * @return string|null the value when it is a path on this host, null otherwise
     */
    protected function localUri(mixed $uri): ?string
    {
        if (!is_string($uri) || $uri === '') {
            return null;
        }
        $sanitized = (new SanitizeFilter())->sanitize($uri, 'local_uri');
        return !empty($sanitized) ? (string)$sanitized : null;
    }

    protected function isLoggedIn(): bool
    {
        return !empty($this->session->get('Username'));
    }

    /**
     * Swap the session id at the moment of login, so an id known before login is worthless.
     */
    protected function regenerateSessionId(): void
    {
        if (session_status() == PHP_SESSION_NONE) {
            session_start();
        }
        session_regenerate_id(true);
        session_write_close();
    }

    /**
     * Answer with a plain text error, so nothing in it can be interpreted as markup.
     */
    protected function fail(int $statusCode, string $message): string
    {
        $this->response->setStatusCode($statusCode);
        $this->response->setContentType('text/plain', 'UTF-8');
        $this->response->setHeader('X-Content-Type-Options', 'nosniff');
        $this->response->setHeader('Cache-Control', 'no-store');
        return $message;
    }

    /**
     * Only messages written by this plugin are shown, anything else may carry request or provider data.
     */
    protected function publicMessage(\Exception $e, string $fallback): string
    {
        return $e instanceof OidcException ? $e->getMessage() : $fallback;
    }

    /**
     * Write a line built by AuditLine to the audit log, the same place the regular login reports to.
     *
     * Core's lockout handler acts on these lines, so they never contain request or provider text.
     */
    protected function audit(int $priority, string $line): void
    {
        openlog('audit', LOG_ODELAY, LOG_AUTH);
        syslog($priority, $line);
    }

    protected function auditChange(string $description): void
    {
        $this->audit(LOG_NOTICE, AuditLine::change($description, $this->request->getClientAddress()));
    }

    /**
     * Write the full reason of a failure to the system log (logger "oidc"), outside the audit log.
     */
    protected function logDetail(string $message, ?\Exception $cause = null): void
    {
        if ($cause !== null) {
            /* may contain text supplied by the client or the provider */
            $detail = (string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', $cause->getMessage());
            $message .= ': ' . substr($detail, 0, self::MAX_LOG_DETAIL_LENGTH);
        }
        (new Syslog('oidc', null, LOG_LOCAL4))->warning(
            sprintf('%s (client %s)', $message, $this->request->getClientAddress())
        );
    }
}
