# OpenID Connect for OPNsense
This package will allow you and your administrators to login to the OPNsense dashboard with a OpenID Connect provider.

![img of settings](https://i.lu.je/2025/Discord_gfAMDTPfun.png)

# Installation
Download the package from releases and install on your opnsense via the console:
```
pkg add os-oidc-1.0.pkg
```

## Enabling the login
After adding the server under System > Access > Servers, two more things are needed before the login button appears and works:

1. **Select the server for the web GUI.** Add it under System > Settings > Administration > Authentication, next to your existing server. A server that is not selected there is not offered on the login page and cannot be used to log in.
2. **Open the GUI by a configured host name.** That is the host name from System > Settings > General, or a name listed under Alternate Hostnames in System > Settings > Administration. Requests under any other name (including the bare IP address, unless it is listed) are refused with an explanation. Register `https://<that name>/api/oidc/auth/callback` as the redirect URI at your provider.

## Configuration
### Provider Url
This is a link to the provider. The URL must be https and will need to have `/.well-known/openid-configuration` available for discovery. Either the root or the full discovery URL can be given.

### Client ID
The provided ID from your OIDC provider

### Client Secret
The secret from your OIDC provider

### Username Claim
The field from the user payload that contains the username.

### Scopes
Scopes to request form the OIDC Provider. For example, `openid`, `email`, `profile`.

### Match by email
Off by default. When ticked, a login whose username claim matches no local account is matched by the `email` claim instead, if exactly one local account has that address. Only an address the provider marks `email_verified` is used.

### Allow unverified email
Uses the `email` claim even when the provider does not mark it `email_verified`. This applies to "Match by email", to the address stored on new accounts, and to the username when the username claim is `email`. Only tick this for a provider where users cannot set their own address.

### Require fresh login
Sends `prompt=login`, so the provider asks the user to authenticate again instead of reusing an existing provider session.

### Subject binding
Optional. Comma-separated `localuser=subject` pairs. When set, a local account can only be signed into by the provider subject (`sub` claim) bound to it, and accounts that are not listed are refused. This stops a renamed user at the provider from ending up on another local account. The subject of each login attempt is written to the system log (`oidc` logger).

### Automatic user creation
When a user logins and does not have a matching user account in the local database, this will create a new user.  This is to be used in conjunction with `Default Groups`

> [!WARNING]
> It is recommended to keep this disabled. Your firewall isn't a service that should readily accept new users.

### Default Groups
When a new user is created, these groups will be assigned to them. Group names are matched exactly.

### Icon Url
An optional https URL that will be proxied for the login button. You can access it at `/api/oidc/auth/icon?provider=<name>`. Only PNG, JPEG, GIF, WebP and ICO images up to 256 KB are proxied, and redirects are not followed.

### Custom Button 
When provided, the button will be replaced with the custom one. 
There are several templates available:
- `%name%` Name of the provider 
- `%url%` URL that will start the auth flow
- `%icon%` The proxied icon image (useful to avoid CORS).

As an example, here is one that makes a nice big icon next to the login button
```html
<a href="%url%" class="btn btn-primary"><img src="%icon%" style="height: 2em"> Login with %name%</a> 
<style>.login-sso-link-container { display: flex; justify-content: end; margin-top: 15px; margin-right: 9px; }</style>
```

| Before | After |
|--------|-------|
| ![old login](https://i.lu.je/2025/firefox_laeaoIMkWI.png) | ![new login](https://i.lu.je/2025/firefox_q6dNnOaA8b.png) |

## Mapping
The value of the configured username claim (by default `preferred_username`) is matched against local user names. Email is only used when "Match by email" is ticked, see above.

A matching account is refused if it is `root` (or another system account), disabled or expired, or if "Subject binding" is set and does not list it with the subject of this login.

Errors shown in the browser are generic. The reason is in the system log (`oidc` logger), and the result of each login is in the audit log.

There is no group maaping at this stage.

## Provider Setup
### All Providers
| Property | Value |
|----------|-------|
| Callback | `https://<host name of opnsense>/api/oidc/auth/callback` (see [Enabling the login](#enabling-the-login)) |

### PocketID
provider:
| Property | Value |
|----------|-------|
| Public Client | false |
| PKCE | false |
| Requires Re-Authentication| false |

The plugin sends a PKCE (S256) challenge when the provider's discovery document advertises it.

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

9. 
