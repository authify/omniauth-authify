# OmniAuth::Authify

An [OmniAuth](https://github.com/omniauth/omniauth) strategy for
[Authify](https://github.com/authify/authify), a self-hosted, open-source,
multi-tenant identity provider implementing OpenID Connect on top of
OAuth 2.0.

The strategy implements the OpenID Connect authorization code flow with
PKCE (S256), verifies the returned ID token's signature against the
organization's published JWKS, validates the standard ID token claims
including the per-login nonce, and enriches the auth hash with claims from
the organization-scoped userinfo endpoint.

## Installation

```bash
gem install omniauth-authify
```

or in your `Gemfile`:

```ruby
gem "omniauth-authify"
```

## Usage

Because Authify is multi-tenant, both the server base URL (`:site`) and the
`:organization` slug are required. Register an OAuth2 application for your
client in the Authify dashboard (or via the Management API), then configure
the provider with its `client_id` and `client_secret`.

The `:site` value must exactly match the public scheme, host, and port that
Authify advertises (its `PHX_HOST`, `URL_SCHEME`, and `URL_PORT` settings).
Authify derives the OIDC issuer (`#{site}/#{organization}`) and the ID
token's `iss` claim from that advertised URL, so a mismatch (for example,
using `https://authify.example.com` when Authify advertises a different
port, or `http://localhost:4000` when Authify advertises HTTPS on port 443)
causes issuer validation to fail.

Setting the strategy up in a Rails app involves four steps:

- [Store the credentials](#store-the-credentials)
- [Create the initializer](#create-the-initializer)
- [Create the callback controller](#create-the-callback-controller)
- [Add routes](#add-routes)

### Store the credentials

Keep the Authify connection settings out of source control. Create
`config/authify.yml`:

```yaml
development:
  authify_site: "https://authify.example.com"
  authify_organization: "my-org"
  authify_client_id: <YOUR CLIENT ID>
  authify_client_secret: <YOUR CLIENT SECRET>
```

### Create the initializer

Add the OmniAuth middleware in `config/initializers/omniauth.rb`:

```ruby
AUTHIFY_CONFIG = Rails.application.config_for(:authify)

Rails.application.config.middleware.use OmniAuth::Builder do
  provider :authify,
           AUTHIFY_CONFIG["authify_client_id"],
           AUTHIFY_CONFIG["authify_client_secret"],
           site: AUTHIFY_CONFIG["authify_site"],
           organization: AUTHIFY_CONFIG["authify_organization"],
           scope: "openid profile email"
end
```

Note that OmniAuth 2.x only accepts POST requests to `/auth/:provider` by
default. In a Rails app, add `omniauth-rails_csrf_protection` to your
`Gemfile` and link with `button_to` (see [Logging in](#logging-in)).

### Create the callback controller

Create a controller to receive Authify's response — `request.env["omniauth.auth"]`
holds the full [auth hash](#auth-hash) once the strategy has verified the ID
token:

```ruby
# ./app/controllers/authify_controller.rb
class AuthifyController < ApplicationController
  def callback
    # The strategy has already verified the ID token's signature (against
    # Authify's JWKS), issuer, audience and the per-login nonce by the time
    # this runs. Store what you need from the auth hash.
    auth = request.env["omniauth.auth"]
    session[:user_info] = {
      uid: auth["uid"],
      name: auth["info"]["name"],
      email: auth["info"]["email"]
    }

    redirect_to "/dashboard"
  end

  def failure
    # Failed authentication (user denied consent, invalid state, etc.)
    @error_reason = request.params["message"]
  end
end
```

### Add routes

Point OmniAuth's callback and failure paths at the controller in
`config/routes.rb`:

```ruby
Rails.application.routes.draw do
  # ...
  post "/auth/authify"          => "authify#login",  as: :authify_login
  get  "/auth/authify/callback" => "authify#callback"
  get  "/auth/failure"          => "authify#failure"
end
```

### Logging in

Start the flow by POSTing to `/auth/authify` (POST is required by OmniAuth
2.x — a `button_to` covers CSRF protection without extra work):

```erb
<%= button_to "Sign in with Authify", authify_login_path, method: :post %>
```

If a `prompt` parameter is included in that request, the strategy forwards
it to Authify as-is. Authify currently supports only `prompt=consent`
(always show the consent screen) and `prompt=none` (auto-approve only when a
grant already exists; otherwise return `consent_required`). Note that
Authify's `prompt=none` still redirects unauthenticated users to the login
page rather than returning `login_required`, and `prompt=login` is ignored.

A `max_age` request parameter (a non-negative integer number of seconds) is
also forwarded to Authify and stored for ID-token `auth_time` validation.
Malformed `max_age` values (for example `max_age=abc` or `max_age=-1`) fail
the request phase with `invalid_request` rather than being silently
ignored. Authify v0.30.x currently ignores `max_age` and sets `auth_time` to
the token issuance time, so requesting `max_age` does not force the user to
re-authenticate. The strategy still enforces the `auth_time` claim whenever
`max_age` is requested: an ID token with a missing or non-integer
`auth_time`, or one whose `auth_time` is older than `max_age` (plus the
configured leeway), is rejected.

### Sinatra (or other Rack apps)

```ruby
require "omniauth-authify"

use OmniAuth::Builder do
  provider :authify, ENV["AUTHIFY_CLIENT_ID"], ENV["AUTHIFY_CLIENT_SECRET"],
           site: "https://authify.example.com", organization: "my-org"
end
```

Register the callback URL and handle the result in any route; `env["omniauth.auth"]`
carries the same auth hash as above.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `site` | — | **Required.** Base URL of the Authify server |
| `organization` | — | **Required.** Organization slug within Authify |
| `scope` | `openid profile email` | Requested scopes. `openid` is required for ID token issuance |
| `pkce` | `true` | Use the authorization code flow with PKCE (S256) |
| `verify_id_token` | `true` | Verify the ID token signature (via the org JWKS) and claims, and merge supplementary userinfo claims; set to `false` to use userinfo only (not recommended) |
| `leeway` | `60` | Clock skew allowance (seconds) when validating time claims |
| `client_options` | `{}` | Passed through to the underlying `OAuth2::Client` |

## Userinfo claims

When `verify_id_token` is enabled (the default), Authify's ID tokens carry
the core claims (`iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`)
plus `name`/`preferred_username` and `email`/`email_verified` (according to
the granted scopes). Profile details such as `given_name`, `family_name`,
`picture`, `locale`, `zoneinfo`, `website`, `phone_number`, and `groups`
are served by the organization-scoped `/oauth/userinfo` endpoint.

The strategy therefore calls userinfo with the access token and merges its
claims into `extra.raw_info`; `info` is populated from that merged hash with
the standard fields shown below, while all returned claims (including
`locale` and custom scope-dependent claims) remain available in
`extra.raw_info`:

- Verified ID token claims are authoritative and win on any conflicting
  claim. `extra.id_info` contains only the verified ID token claims.
- The userinfo response must be a JSON object with a non-empty string `sub`
  matching the ID token's `sub`. A mismatch, missing subject, malformed
  JSON/non-object response, HTTP error, or network failure is discarded and
  the verified ID token claims are used alone, so login still succeeds
  without unverified claims.
- With `verify_id_token: false`, userinfo is the only identity source and
  must be a valid JSON object with a non-empty string `sub`; malformed,
  non-object, or subject-less responses fail the callback with
  `invalid_credentials`.

## Auth Hash

The strategy exposes the standard OmniAuth auth hash:

```ruby
{
  provider: "authify",
  uid: "12345678",            # the user's immutable `sub` claim
  info: {
    name: "Jane User",
    email: "jane@example.com",
    email_verified: true,
    image: "https://…/avatar.png",
    nickname: "jane",          # preferred_username (username in Authify v0.27+)
    first_name: "Jane",
    last_name: "User",
    location: "America/Chicago",
    phone: "+15551234567",
    groups: ["admins"],
    urls: { website: "https://example.com/jane" }
  },
  credentials: {
    token: "ACCESS_TOKEN",
    refresh_token: "REFRESH_TOKEN",
    expires_at: 1700000000,
    expires: true,
    id_token: "eyJhbGciOiJSUzI1NiIs…"
  },
  extra: {
    raw_info: { … },   # verified ID token claims merged over userinfo claims
    id_info: { … }     # verified ID token claims only, when verification is enabled
  }
}
```

With `verify_id_token: false`, `extra.raw_info` contains the validated
userinfo response and `extra.id_info` is omitted. `email_verified` and
`groups` are exposed in `info` when Authify emits them (for example with the
`email` or `groups` scopes); all other scope-dependent and custom claims
remain available in `extra.raw_info`.

## Authify application setup

1. Sign in to your Authify organization and create an OAuth2 application.
2. Register your client's callback URL (e.g.
   `https://your.app/auth/authify/callback`) as an allowed redirect URI.
3. Grant the application at least the `openid` scope (plus `profile`,
   `email`, `groups`, or `phone` as needed).

Contributing
------------

If you're interested in contributing, please see the
[Contributing Guide](CONTRIBUTING.md) in the repository! Be sure to check out
the [Code of Conduct](CODE_OF_CONDUCT.md) as well!

License
-------

The gem is available as open source under the terms of the
[MIT License](https://opensource.org/licenses/MIT).