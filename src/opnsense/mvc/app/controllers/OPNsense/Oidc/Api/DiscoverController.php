<?php

namespace OPNsense\Oidc\Api;

use OPNsense\Auth\AuthenticationFactory;
use OPNsense\Auth\OIDC;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Oidc\OidcClient;
use OPNsense\Oidc\OidcException;

/**
 * Administrator-only check of a provider's discovery document.
 * @package OPNsense\Oidc
 */
class DiscoverController extends ApiControllerBase
{
    /**
     * Report what the provider's discovery document offers.
     *
     * Either a saved server (query parameter provider) or the unsaved form values (POST).
     */
    public function availableAction()
    {
        $auth = null;
        if ($this->request->hasQuery('provider')) {
            $provider = $this->request->getQuery('provider');
            $auth = is_string($provider) ? (new AuthenticationFactory())->get($provider) : null;
        } elseif ($this->request->isPost() && $this->request->hasPost('oidc_provider_url')) {
            $auth = new OIDC();
            $auth->setProperties($this->request->getPost());
        }

        if (!$auth instanceof OIDC) {
            $this->response->setStatusCode(404);
            return ['errorMessage' => 'Authentication provider not found.'];
        }

        try {
            $client = new OidcClient($auth, $this);
            return [
                'issuer' => $client->getWellKnownIssuer(),
                'claims' => $client->getWellKnownClaims(),
                'scopes' => $client->getWellKnownScopes(),
            ];
        } catch (\Exception $e) {
            /* the full reason is for the log, it can contain details of internal hosts */
            $this->getLogger()->error('OpenID Connect discovery failed: ' . $e->getMessage());
            $this->response->setStatusCode(502);
            return [
                'errorMessage' => $e instanceof OidcException
                    ? $e->getMessage()
                    : 'Unable to read the discovery document from the provider. See the system log for details.',
            ];
        }
    }
}
