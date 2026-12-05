# OpenID Connect for OPNsense
This package will allow you and your administrators to login to the OPNsense dashboard with a OpenID Connect provider.

![img of settings](https://i.lu.je/2025/Discord_gfAMDTPfun.png)

# Installation
Download the package from releases and install on your opnsense via the console
(replace the version with the one you downloaded):
```
pkg add os-oidc-0.3.pkg
```

Written against the OPNsense 26.7 series.

## Configuration
Add a server of type *OpenID Connect* under **System > Access > Servers**, then enable it for the
GUI: select it, next to your existing server, under **System > Settings > Administration >
Authentication > Server**. The login link is only shown, and the login only works, for servers
selected there.

Open the GUI by its IP address, its configured host name (System > Settings > General) or a name
listed under **Alternate Hostnames** (System > Settings > Administration). A login started under
any other name is refused, because that name would be sent to the provider as the redirect URI.

### Provider Url
This is a link to the provider, `http` or `https`. Either the issuer root or the full
`/.well-known/openid-configuration` URL; the discovery document must be available there.

### Client ID
The provided ID from your OIDC provider

### Client Secret
The secret from your OIDC provider

### Username Claim
The claim that contains the username. See [Mapping](#mapping) for how it is matched to a local user.

### Scopes
Scopes to request from the OIDC Provider, comma separated. For example `openid,email,profile`.
`openid` is always requested.

### Automatic user creation
When a user logins and does not have a matching user account in the local database, this will create a new user.  This is to be used in conjunction with `Default Groups`

> [!WARNING]
> It is recommended to keep this disabled. Your firewall isn't a service that should readily accept new users.

### Default Groups
When a new user is created, these groups will be assigned to them (matched by their exact name). Anyone who can log in at
your provider gets these groups, so only choose groups you would give to every such person.

### Icon Url
An optional `http` or `https` URL that will be proxied for the login button. You can access it at
`/api/oidc/auth/icon?provider=<name>`. The image must be a PNG, JPEG, GIF, WebP, ICO or SVG of at most 512 KB.

### Custom Button 
When provided, the button will be replaced with the custom one. 
There are several templates available:
- `%name%` Name of the provider 
- `%url%` URL that will start the auth flow
- `%icon%` The proxied icon image (useful to avoid CORS).

The button itself is HTML you write and is placed on the login page as-is. The values put in
place of the templates are HTML-escaped.

As an example, here is one that makes a nice big icon next to the login button
```html
<a href="%url%" class="btn btn-primary"><img src="%icon%" style="height: 2em"> Login with %name%</a> 
<style>.login-sso-link-container { display: flex; justify-content: end; margin-top: 15px; margin-right: 9px; }</style>
```

| Before | After |
|--------|-------|
| ![old login](https://i.lu.je/2025/firefox_laeaoIMkWI.png) | ![new login](https://i.lu.je/2025/firefox_q6dNnOaA8b.png) |

## Mapping
A login is mapped to a local user in this order:

1. The configured username claim (default `preferred_username`) is compared, case-sensitively, with
   the local username. If the username claim is `email`, the provider must also send
   `email_verified: true`.
2. If no username matches, the `email` claim is compared with the local users' email addresses, but
   only when the provider also sends `email_verified: true`. If the address belongs to more than one
   local user the login is refused.
3. If there is still no match and *Automatic user creation* is enabled, a new local user is created.

The login is refused when:

- the matched user is `root` (or any user with uid 0). The superuser can only log in with its password.
- the matched user is disabled or has expired.
- the user information returned by the provider does not belong to the subject of the signed ID token.
- the ID token is not signed with an RSA algorithm the provider advertises (tokens signed with the
  client secret, HS256/384/512, are not accepted), or lacks `nonce`, `exp` or `iat`.

> [!IMPORTANT]
> Whoever controls the username claim at your provider controls which local user they become.
> Use a claim that users cannot edit themselves.

Logins, refusals and created users are written to the audit log (System: Log Files: Audit). The
detailed reason of a refusal, which can contain text from the request or the provider, is written to
the general system log by the `oidc` logger instead.

There is no group mapping at this stage.

## Provider Setup
### All Providers
| Property | Value |
|----------|-------|
| Callback | `https://<ip of opnsense>>/api/oidc/auth/callback` |

### PocketID
provider:
| Property | Value |
|----------|-------|
| Public Client | false |
| PKCE | optional (S256 is used when the provider advertises it) |
| Requires Re-Authentication| false |

client (opnsense):
| Setting | Value | 
|---------|-------|
| Username claim | `preferred_username` |

### Authentik
WIP

# Development
## VScode
To get VSCode to behave correctly with the OPNSense PHP, we will need to tell the language server where to find the classes we use.
I use [Intelephense](https://intelephense.com/) for work, and this is easy to configure with the `includePaths` setting. 

There are several parts we need:
1. [opnsense/core](https://github.com/opnsense/core)
   - This handles all the core functionality with OPNSense
2. [phalcon/ide-stubs](https://github.com/phalcon/ide-stubs)
   - OPNSense uses the [Phalcon](https://docs.phalcon.io/3.4/introduction/) framework, and this is a stubs library specifically for this use case. 

Once these are cloned into a repository, you can configure Intelephense to use them:
```json
{
    "intelephense.environment.includePaths": [
        "D:\\projects\\opnsense\\core\\src\\opnsense\\mvc",
        "D:\\projects\\opnsense\\core\\src\\etc\\inc",
        "D:\\projects\\opnsense\\core\\src\\www",
        "D:\\projects\\opnsense\\ide-stubs\\src"
    ],
    "explorer.compactFolders": false,
    "files.associations": {
        "*.inc": "php",
    }
}
```

## Setup on OPNSense
Here are the steps i have gotten to work with setup.

1. Clone [opnsense/plugins](https://github.com/opnsense/plugins) to `/usr/plugins`
2. Clone [opnsense/tools](https://github.com/opnsense/tools) to `/usr/tools`
3. `cd /usr/tools` and `make update`
4. `make plugins` (this might not be required. This will take a long time and tends to crash at libpam. I abort at this time )
5. Clone your project to `~/project-name`
6. Copy the project's content to `/usr/plugins/devel/project-name`
7. Build with `cd /usr/plugins/devel/project-name && make package`
8. Install `pkg add /usr/plugins/devel/project-name/work/pkg/*.pkg`

## Tests
The logic that does not depend on OPNsense itself (URL handling, claim validation, user matching,
icon rules) has unit tests. They need PHP 8.3 or newer and [Composer](https://getcomposer.org/);
PHPUnit is a development dependency only and is not part of the package.

```
composer install
composer test
```

Or without a local PHP, using Docker:
```
docker run --rm -v "$PWD:/app" -w /app composer:2 composer install
docker run --rm -v "$PWD:/app" -w /app php:8.5-cli php vendor/bin/phpunit
```

## Updating the library
`src/opnsense/mvc/app/library/OPNsense/Oidc/OpenIDConnectClient.php` is an unmodified copy of
[jumbojett/OpenID-Connect-PHP](https://github.com/jumbojett/OpenID-Connect-PHP) (Apache-2.0). Do not edit
it; behaviour is adjusted in `OidcClient.php`, which extends it. To update:

1. Replace the file with `src/OpenIDConnectClient.php` from the upstream commit you want.
2. Put that commit and the file's SHA-256 (with LF line endings) in `tests/Unit/VendoredLibraryTest.php`.
3. Run the tests.
