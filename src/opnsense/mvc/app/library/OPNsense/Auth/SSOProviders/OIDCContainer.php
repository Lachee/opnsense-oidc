<?php

namespace OPNsense\Auth\SSOProviders;

use OPNsense\Auth\OIDC as OidcConnector;
use OPNsense\Core\Config;

class OIDCContainer implements ISSOContainer
{
    public function listProviders(): \Generator
    {
        $cnf = Config::getInstance()->object();
        if (!isset($cnf->system->authserver)) {
            return;
        }

        foreach ($cnf->system->authserver as $server) {
            if ((string)$server->type !== 'oidc') {
                continue;
            }

            $name = (string)$server->name;
            if (!OidcConnector::isEnabledForWebGui($name)) {
                continue;
            }
            /* server names may contain spaces and plus signs */
            $query = '?provider=' . rawurlencode($name);
            $opts = [
                'id' => $name,
                'appcode' => 'oidc',
                'service' => 'WebGui',
                'name' => $name,
                'login_uri' => '/api/oidc/auth/login' . $query,
            ];

            $customButton = (string)$server->oidc_custom_button;
            if (!empty($customButton)) {
                /* the template is the administrator's HTML, the values placed in it are escaped */
                $opts['html_content'] = strtr($customButton, [
                    '%icon%' => htmlspecialchars('/api/oidc/auth/icon' . $query, ENT_QUOTES),
                    '%name%' => htmlspecialchars($name, ENT_QUOTES),
                    '%url%' => htmlspecialchars($opts['login_uri'], ENT_QUOTES),
                ]);
            }

            yield new OIDC($opts);
        }
    }
}
