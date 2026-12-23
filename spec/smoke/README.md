# Smoke tests

Live end-to-end tests for the omniauth-authify strategy against a **real
Authify server**. CI runs these automatically in the `Smoke` workflow, which
starts `ghcr.io/authify/authify:v0.30.2` with a MySQL service, bootstraps a
full tenancy (global admin, organization, user, OAuth application), and
exercises the flows below. The same steps can be run locally:

## Files

- `tls_proxy.rb` — a small local TLS terminator for the published Authify
  image. Authify's production image marks its session cookie `Secure`, so the
  harness serves `https://localhost:4000` and forwards to Authify's plain HTTP
  listener on port 4001 without changing Authify's production defaults. It
  writes a self-signed certificate to `SMOKE_TLS_DIR/cert.pem`.
- `bootstrap_authify.sh` — provisions a freshly-migrated Authify from zero
  (setup wizard, org, invited user, OAuth app) and prints its credentials.
  Requires `DB_CONTAINER`/`DB_USER`/`DB_PASS` to read the invitation token
  from the database (no SMTP is configured in CI, so invitation emails are
  not sent). It submits the complete organization configuration form and
  asserts the success flash so failures are not hidden by Authify's 302
  redirects.
- `run_smoke_tests.sh` — runs the strategy through a local Sinatra app:
  the happy path (code + PKCE + nonce + `max_age`, with ID-token verification
  against the live JWKS and merged userinfo profile claims), consent denial,
  code replay, and malformed `max_age` rejection.
- `smoke_app.rb` — a minimal Rack app mounting the strategy; failures are
  rendered as JSON at `/auth/failure`.
- `smoke_helper.rb` — small Ruby helpers for form/query parsing used by the
  bash scripts.

## Local usage

The strategy's `:site` option must match Authify's advertised scheme, host,
and port (`URL_SCHEME`, `PHX_HOST`, and `URL_PORT`). Authify derives its OIDC
issuer (`https://localhost:4000/ci-org`) from those values, so keep
`URL_PORT=4000` in sync with the port the TLS proxy listens on.

```bash
# 1. Database
docker network create authify-ci
docker run -d --name authify-mysql --network authify-ci \
  -e MYSQL_ROOT_PASSWORD=ci_root_pw -e MYSQL_DATABASE=authify_prod \
  -e MYSQL_USER=authify -e MYSQL_PASSWORD=ci_db_pw mysql:8.4

# 2. Authify (advertises https://localhost:4000, listens on HTTP :4001)
docker run -d --name authify --network authify-ci -p 4001:4001 \
  -e DATABASE_URL="ecto://authify:ci_db_pw@authify-mysql:3306/authify_prod" \
  -e SECRET_KEY_BASE="$(ruby -rsecurerandom -e 'print SecureRandom.hex(64)')" \
  -e PHX_HOST=localhost -e PORT=4001 -e URL_SCHEME=https -e URL_PORT=4000 \
  ghcr.io/authify/authify:v0.30.2 sh -c "
    /app/bin/authify eval 'Authify.Release.migrate' && /app/bin/server"

# 3. Local TLS terminator on https://localhost:4000 -> http://localhost:4001
export SMOKE_TLS_DIR="$(mktemp -d)"
ruby spec/smoke/tls_proxy.rb >/tmp/authify-tls-proxy.log 2>&1 &
export CURL_CA_BUNDLE="$SMOKE_TLS_DIR/cert.pem"
export SSL_CERT_FILE="$CURL_CA_BUNDLE"
for _ in $(seq 1 50); do [ -s "$CURL_CA_BUNDLE" ] && break; sleep 0.2; done
[ -s "$CURL_CA_BUNDLE" ] || {
  echo "TLS proxy failed to start; see /tmp/authify-tls-proxy.log" >&2; exit 1;
}

# 4. Bootstrap + test
export DB_CONTAINER=authify-mysql DB_USER=root DB_PASS=ci_root_pw
export SMOKE_SITE=https://localhost:4000
eval "$(bash spec/smoke/bootstrap_authify.sh | sed \
  -e 's/^ORG_SLUG=/SMOKE_ORG=/' \
  -e 's/^CLIENT_ID=/SMOKE_CLIENT_ID=/' \
  -e 's/^CLIENT_SECRET=/SMOKE_CLIENT_SECRET=/' \
  -e 's/^USER_EMAIL=/SMOKE_USER_EMAIL=/' \
  -e 's/^USER_PASSWORD=/SMOKE_USER_PASSWORD=/' \
  | grep '^SMOKE_')"
bash spec/smoke/run_smoke_tests.sh
```

Note: `AUTHIFY_URL` defaults to `https://localhost:4000`. `CURL_CA_BUNDLE`
makes the bootstrap/smoke curls trust the local certificate, and
`SSL_CERT_FILE` makes Ruby's Net::HTTP/Faraday clients (OAuth2 token,
userinfo, and JWKS requests) trust it too. Authify v0.30.x ignores `max_age`,
so the smoke check exercises forwarding, validation, and ID-token `auth_time`
checking rather than forced re-authentication.
