#!/usr/bin/env bash
# End-to-end smoke test for the omniauth-authify strategy against a live
# Authify instance.
#
# Expects the environment produced by bootstrap_authify.sh (see that script
# for the required variables):
#   SMOKE_ORG            - organization slug
#   SMOKE_CLIENT_ID      - OAuth2 client id
#   SMOKE_CLIENT_SECRET  - OAuth2 client secret
#   SMOKE_USER_EMAIL     - a user in the org with no existing grant
#   SMOKE_USER_PASSWORD  - that user's password
# Optional:
#   SMOKE_SITE           - Authify base URL (default https://localhost:4000)
#   SMOKE_PORT           - local port for the test app (default 9292)
#
# Verifies the happy path (authorize -> PKCE -> login -> consent -> callback
# -> token exchange -> JWKS-fetched signature verification -> merged
# ID-token/userinfo auth hash), the consent-denial failure path, the
# replayed-code failure path, and malformed max_age rejection.
set -eu

: "${SMOKE_ORG:?SMOKE_ORG required}"
: "${SMOKE_CLIENT_ID:?SMOKE_CLIENT_ID required}"
: "${SMOKE_CLIENT_SECRET:?SMOKE_CLIENT_SECRET required}"
: "${SMOKE_USER_EMAIL:?SMOKE_USER_EMAIL required}"
: "${SMOKE_USER_PASSWORD:?SMOKE_USER_PASSWORD required}"

SITE="${SMOKE_SITE:-https://localhost:4000}"
SMOKE_PORT="${SMOKE_PORT:-9292}"
CALLBACK="http://127.0.0.1:${SMOKE_PORT}/auth/authify/callback"
D="$(mktemp -d)"
JAR="$D/jar.txt"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "> starting smoke test app on :$SMOKE_PORT"
env SMOKE_ORG="$SMOKE_ORG" SMOKE_CLIENT_ID="$SMOKE_CLIENT_ID" \
  SMOKE_CLIENT_SECRET="$SMOKE_CLIENT_SECRET" \
  bundle exec ruby "$SCRIPT_DIR/smoke_app.rb" >/dev/null 2>&1 &
APP_PID=$!
trap 'kill -9 "$APP_PID" 2>/dev/null || true' EXIT
for i in $(seq 1 30); do
  curl -s -o /dev/null "http://127.0.0.1:$SMOKE_PORT/" 2>/dev/null && break
  sleep 1
done

csrf_token() {
  grep -o 'name="authenticity_token" value="[^"]*"' "$1" | head -1 | sed 's/.*value="//; s/"$//'
}
csrf_field() {
  grep -o 'name="_csrf_token"[^>]*value="[^"]*"' "$1" | head -1 | sed 's/.*value="//; s/"$//'
}
location_of() {
  grep -i "^location" "$1" 2>/dev/null | sed 's/^[Ll]ocation: //; s/\r//' | head -1
}

begin_flow() { # $1 = max_age (default 300); returns authorize/failure URL via $AUTH_URL
  local max_age="${1:-300}"
  rm -f "$JAR"
  local token
  token="$(curl -s -c "$JAR" "http://127.0.0.1:$SMOKE_PORT/" | grep -o 'name="authenticity_token" value="[^"]*"' | sed 's/.*value="//; s/"$//')"
  curl -s -b "$JAR" -c "$JAR" -X POST "http://127.0.0.1:$SMOKE_PORT/auth/authify" \
    --data-urlencode "authenticity_token=$token" \
    --data-urlencode "prompt=consent" \
    --data-urlencode "max_age=$max_age" \
    -D "$D/f1.txt" -o /dev/null
  AUTH_URL="$(location_of "$D/f1.txt")"
}

login_as_user() {
  curl -s -b "$JAR" -c "$JAR" "$AUTH_URL" -D "$D/1.txt" -o /dev/null
  local loc login_loc
  loc="$(location_of "$D/1.txt")"
  curl -s -b "$JAR" -c "$JAR" "${SITE}${loc}" -o "$D/2.html"
  local cs
  cs="$(csrf_field "$D/2.html")"
  curl -s -b "$JAR" -c "$JAR" -X POST "$SITE/login" \
    --data-urlencode "_csrf_token=$cs" \
    --data-urlencode "login[organization_slug]=$SMOKE_ORG" \
    --data-urlencode "login[email]=$SMOKE_USER_EMAIL" \
    --data-urlencode "login[password]=$SMOKE_USER_PASSWORD" \
    -D "$D/3.txt" -o /dev/null
  curl -s -b "$JAR" -c "$JAR" "$AUTH_URL" -D "$D/4.txt" -o "$D/consent.html"
}

approve_consent() {
  ruby "$SCRIPT_DIR/smoke_helper.rb" consent_fields "$D/consent.html" true "$D/consent_body.txt"
  curl -s -b "$JAR" -c "$JAR" -X POST "$SITE/$SMOKE_ORG/oauth/consent" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-binary "@$D/consent_body.txt" -D "$D/5.txt" -o /dev/null
}

deny_consent() {
  ruby "$SCRIPT_DIR/smoke_helper.rb" consent_fields "$D/consent.html" false "$D/consent_body.txt"
  curl -s -b "$JAR" -c "$JAR" -X POST "$SITE/$SMOKE_ORG/oauth/consent" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-binary "@$D/consent_body.txt" -D "$D/5.txt" -o /dev/null
}

echo "> TEST 1: happy path"
begin_flow 300
login_as_user
approve_consent
CODE_URL="$(location_of "$D/5.txt")"
[[ "$CODE_URL" == *"code="* ]] || { echo "FAIL: expected code redirect, got: $CODE_URL"; exit 1; }
curl -s -b "$JAR" -c "$JAR" "$CODE_URL" -o "$D/auth.json"
ruby -rjson -e '
  d = JSON.parse(File.read(ARGV[0]))
  abort "FAIL: expected omniauth.auth, got: #{d.keys}" unless d["provider"] == "authify"
  abort "FAIL: uid missing" if d["uid"].to_s.empty?
  abort "FAIL: no nonce in id_info" unless d.dig("extra_id_info", "nonce")
  abort "FAIL: auth_time missing from id_info" unless d.dig("extra_id_info", "auth_time")
  info = d["info"] || {}
  raw = d["extra_raw_info"] || {}
  {
    "email" => ENV.fetch("SMOKE_USER_EMAIL"),
    "name" => "CI User",
    "nickname" => "ci-user",
    "first_name" => "CI",
    "last_name" => "User"
  }.each do |field, expected|
    abort "FAIL: info[#{field}]=#{info[field].inspect}, expected #{expected.inspect}" unless info[field] == expected
  end
  abort "FAIL: raw_info sub mismatch" unless raw["sub"] == d["uid"]
  abort "FAIL: userinfo given_name missing" unless raw["given_name"] == "CI"
  abort "FAIL: userinfo family_name missing" unless raw["family_name"] == "User"
  abort "FAIL: userinfo preferred_username missing" unless raw["preferred_username"] == "ci-user"
  abort "FAIL: id_info leaked userinfo-only given_name" if d.dig("extra_id_info", "given_name")
  puts "PASS: uid=#{d["uid"]} email=#{info["email"]} name=#{info["name"]} iss=#{d.dig("extra_id_info", "iss")}"
' "$D/auth.json"

echo "> TEST 2: consent denial"
begin_flow
login_as_user
deny_consent
DENY_URL="$(location_of "$D/5.txt")"
[[ "$DENY_URL" == *"error=access_denied"* ]] || { echo "FAIL: expected access_denied, got: $DENY_URL"; exit 1; }
# Following the callback should land on the app's failure endpoint,
# which the on_failure handler renders as JSON including the error
curl -sL -b "$JAR" -c "$JAR" "$DENY_URL" -o "$D/failure_body.txt"
grep -q 'access_denied' "$D/failure_body.txt" || { echo "FAIL: failure endpoint did not report access_denied"; cat "$D/failure_body.txt"; exit 1; }
echo "PASS: denial routed to failure endpoint (access_denied)"

echo "> TEST 3: replayed authorization code"
# Re-enter, approve again, capture code, then replay it
begin_flow
login_as_user
approve_consent
CODE_URL="$(location_of "$D/5.txt")"
CODE="$(ruby "$SCRIPT_DIR/smoke_helper.rb" parse_query "$CODE_URL" | sed -n 's/^code=//p')"
STATE="$(ruby "$SCRIPT_DIR/smoke_helper.rb" parse_query "$CODE_URL" | sed -n 's/^state=//p')"
curl -s -b "$JAR" -c "$JAR" "$CODE_URL" -o /dev/null
echo ">  replaying code $CODE (must fail)"
curl -s -D "$D/6.txt" -b "$JAR" -c "$JAR" "$CODE_URL" -o /dev/null
REPLAY_LOC="$(location_of "$D/6.txt")"
[[ "$REPLAY_LOC" == *"/auth/failure"* ]] || { echo "FAIL: replay did not fail cleanly: $REPLAY_LOC"; exit 1; }
echo "PASS: replay failed cleanly ($REPLAY_LOC)" | sed 's/\(.\{100\}\).*/\1.../'

echo "> TEST 4: malformed max_age rejected before redirecting to Authify"
begin_flow "not-a-number"
[[ "$AUTH_URL" == *"/auth/failure"* && "$AUTH_URL" == *"invalid_request"* ]] || {
  echo "FAIL: malformed max_age was not rejected: $AUTH_URL"; exit 1;
}
echo "PASS: malformed max_age rejected ($AUTH_URL)" | sed 's/\(.\{100\}\).*/\1.../'

# TEST 2 follow-up: verify the failure endpoint body via the smoke app.
# (TEST 2's callback response was followed to /auth/failure above through the
# on_failure redirect; assert via test 2 jar.)

echo "> all smoke tests passed"