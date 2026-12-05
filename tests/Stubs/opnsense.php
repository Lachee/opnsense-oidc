<?php

/*
 * Minimal stand-ins for the OPNsense classes OidcClient is built on, so the client can be
 * exercised without an OPNsense installation. Only the members OidcClient uses exist, with
 * the signatures of OPNsense 26.7.
 */

namespace OPNsense\Auth {
    class OIDC
    {
        public $oidcProviderUrl = null;
        public $oidcClientId = null;
        public $oidcClientSecret = null;
    }
}

namespace OPNsense\Mvc {
    class Session
    {
        private array $payload = [];

        public function get(string $name, ?string $default_value = null): string|array|null
        {
            return $this->payload[$name] ?? $default_value;
        }

        public function set($name, $value): void
        {
            $this->payload[$name] = $value;
        }

        public function remove(string $name): void
        {
            unset($this->payload[$name]);
        }
    }

    class Request
    {
        public string $host = 'fw.example.com';

        public function getScheme(): string
        {
            return 'https';
        }

        public function getHeader(string $header): string
        {
            return strtoupper($header) === 'HOST' ? $this->host : '';
        }
    }

    class Response
    {
        public ?string $location = null;

        public function redirect(string $location, bool $externalRedirect = true, int $statusCode = 302): void
        {
            $this->location = $location;
        }
    }

    class Controller
    {
        public Session $session;
        public Request $request;
        public Response $response;

        public function __construct()
        {
            $this->session = new Session();
            $this->request = new Request();
            $this->response = new Response();
        }
    }
}
