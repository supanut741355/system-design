#!/usr/bin/env bash
# demo.sh: the 28 acceptance scenarios of DESIGN.md §12, against the running services.
#
#   cd open-api/rest-integration
#   docker compose up -d                         # Postgres
#   cd auth-server && npm run dev                # terminal 1  (:3001)
#   cd order-service && npm run dev              # terminal 2  (:3002)
#   ./demo/demo.sh                               # terminal 3
#
# Each scenario prints who does what, what DESIGN.md expects, and what came
# back, then PASS or FAIL. Exit code 0 only if all 28 pass.
#
# Safe to run again and again:
#   - it creates its OWN integrations ("ERP Sync (demo 142501)" ...) and never
#     touches the seeded ones
#   - on exit, even after Ctrl-C, it puts Alpha's role permissions back
#     (scenarios 21-23 change them) and revokes every integration it created
# Secrets are shown masked (sk_int_…AbCd). Tokens are never printed.
#
# Needs curl, jq, docker (scenario 16 runs one SQL statement) and awk/perl (timing).
# Written for the bash 3.2 that macOS ships.
#
# Settings: AUTH_URL (default http://localhost:3001), ORDER_URL (http://localhost:3002).

set -uo pipefail

AUTH=${AUTH_URL:-http://localhost:3001}
ORDER=${ORDER_URL:-http://localhost:3002}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=$(date +%H%M%S)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rest-integration-demo.XXXXXX") || exit 2
B=$WORK/body # the last response body
H=$WORK/head # the last response headers

if [[ -t 1 ]]; then
  GREEN=$'\e[32m' RED=$'\e[31m' YELLOW=$'\e[33m' DIM=$'\e[2m' BOLD=$'\e[1m' OFF=$'\e[0m'
else
  GREEN='' RED='' YELLOW='' DIM='' BOLD='' OFF=''
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# http <curl args...>: one request. Sets STATUS; body in $B, headers in $H.
http() { STATUS=$(curl -s -D "$H" -o "$B" -w '%{http_code}' "$@"); }
header() { grep -i "^$1:" "$H" | head -1 | cut -d' ' -f2- | tr -d '\r'; }
code() { jq -r '.code // .error // empty' "$B" 2>/dev/null; } # problem+json "code", or OAuth "error"
got() { echo "$STATUS $(code)"; }

jar() { echo "$WORK/$1.jar"; }
cookie() { awk -v n="$2" '$6 == n { print $7 }' "$(jar "$1")"; } # cookie <session> <name>

# login <session> <email>: a cookie jar per session (alice, bob, ...)
login() {
  http -c "$(jar "$1")" -H 'Content-Type: application/json' \
    -d "$(jq -nc --arg e "$2" --arg p "$PASSWORD" '{email: $e, password: $p}')" "$AUTH/auth/login"
  [[ $STATUS == 200 ]] || { echo "Login as $2 failed: $(got)"; exit 2; }
}

# mgmt <session> <METHOD> <path> [json]: the management API, as a logged-in
# user: cookie + X-CSRF-Token, the way the browser UI would call it.
mgmt() {
  local args=(-b "$(jar "$1")" -X "$2" -H "X-CSRF-Token: $(cookie "$1" csrf_token)")
  [[ -n ${4:-} ]] && args+=(-H 'Content-Type: application/json' -d "$4")
  http "${args[@]}" "$AUTH$3"
}

# token <client_id> <client_secret>: POST /oauth/token (client_secret_basic).
# Sets STATUS and TOKEN. Waits out a 429: the endpoint allows 10 requests a
# minute per IP, which two runs within a minute can reach.
token() {
  while :; do
    http -u "$1:$2" -d grant_type=client_credentials "$AUTH/oauth/token"
    [[ $STATUS == 429 ]] || break
    local wait; wait=$(header Retry-After)
    echo "      ${YELLOW}429${OFF} /oauth/token rate limit (brute-force protection): waiting ${wait}s as Retry-After says"
    sleep "${wait:-10}"
  done
  TOKEN=$(jq -r '.access_token // empty' "$B" 2>/dev/null)
}

# api <access token> <METHOD> <path> [json]: order-service, as an integration.
api() {
  local args=(-X "$2" -H "Authorization: Bearer $1")
  [[ -n ${4:-} ]] && args+=(-H 'Content-Type: application/json' -d "$4")
  http "${args[@]}" "$ORDER$3"
}

# create_body <name> <team_id>=<perm,perm> ...: the POST /v1/integrations body
create_body() {
  local name=$1; shift
  printf '%s\n' "$@" | jq -Rnc --arg name "$name" \
    '{name: $name, grants: [inputs | split("=") | {team_id: .[0], permissions: (.[1] | split(","))}]}'
}

claims() { # the JWT payload, decoded (base64url -> JSON). Never printed whole.
  jq -R 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | . + (["", "", "==", "="][length % 4]) | @base64d | fromjson' <<<"$1"
}
mask() { [[ -n ${1:-} ]] && echo "sk_int_…${1: -4}" || echo "(none)"; }
team_name() { case $1 in "$ALPHA") echo Alpha ;; "$BETA") echo Beta ;; *) echo "$1" ;; esac; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }

# wait_refused <access token> <start time>: poll order-service until it refuses
# this token (it polls the revocation feed every 10 s). Sets ELAPSED, counted
# from <start> (when the rotate/revoke returned). Gives up after 15 s.
wait_refused() {
  while :; do
    api "$1" GET /v1/me
    ELAPSED=$(awk -v a="$2" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }')
    [[ $STATUS != 200 ]] && return 0
    awk -v e="$ELAPSED" 'BEGIN { exit !(e < 15) }' || return 1
    sleep 0.2
  done
}
within() { awk -v e="$1" -v max="$2" 'BEGIN { exit !(e <= max) }'; }

# Reporting
PASSED=0 FAILED=''
section() { printf '\n%s== %s%s\n' "$BOLD" "$1" "$OFF"; }
scenario() { # scenario <n> <actor> <action> <expected>
  NUM=$1
  printf '\n%s#%-3s%s %-10s %s\n' "$BOLD" "$1" "$OFF" "$2" "$3"
  printf '     %sexpect%s %s\n' "$DIM" "$OFF" "$4"
}
result() { # [[ condition ]]; result $? "what came back"
  if [[ $1 == 0 ]]; then
    PASSED=$((PASSED + 1)); printf '     %sPASS%s   %s\n' "$GREEN" "$OFF" "$2"
  else
    FAILED="$FAILED #$NUM"; printf '     %sFAIL%s   %s\n' "$RED" "$OFF" "$2"
  fi
}

# ---------------------------------------------------------------------------
# Cleanup: runs on exit, also after Ctrl-C or a failed precondition
# ---------------------------------------------------------------------------
CREATED='' ADMIN_ORIG='' OWNER_ORIG=''
cleanup() {
  trap - EXIT INT TERM
  if [[ -f $(jar setup) && -n $ADMIN_ORIG ]]; then
    printf '\n%scleanup:%s ' "$DIM" "$OFF"
    mgmt setup PUT "/v1/teams/$ALPHA/roles/admin/permissions" "{\"permissions\":$ADMIN_ORIG}"; local a=$STATUS
    mgmt setup PUT "/v1/teams/$ALPHA/roles/owner/permissions" "{\"permissions\":$OWNER_ORIG}"; local o=$STATUS
    printf "Alpha's admin and owner roles put back (%s, %s)" "$a" "$o"
    local id n=0
    for id in $CREATED; do
      mgmt setup POST "/v1/integrations/$id/revoke" '{"reason":"demo cleanup"}'
      [[ $STATUS == 200 ]] && n=$((n + 1))
    done
    printf '; %s demo integrations revoked (revoking twice is a no-op)\n' "$n"
  fi
  case $WORK in */rest-integration-demo.*) rm -rf -- "$WORK" ;; esac
}
trap cleanup EXIT
trap 'echo; echo "Interrupted."; exit 130' INT TERM

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
for tool in curl jq docker perl awk; do
  command -v "$tool" >/dev/null || { echo "This demo needs $tool."; exit 2; }
done
http "$AUTH/health"
[[ $STATUS == 200 ]] || { echo "auth-server is not answering at $AUTH/health. Start it: cd auth-server && npm run dev"; exit 2; }
http "$ORDER/health"
[[ $STATUS == 200 ]] || { echo "order-service is not answering at $ORDER/health. Start it: cd order-service && npm run dev"; exit 2; }

# The four demo users share the dev password written in the seed file's header.
PASSWORD=$(sed -n 's/^-- DEMO USERS (dev only). All four share the password: //p' "$ROOT/db/auth/02_seed.sql")
[[ -n $PASSWORD ]] || { echo "Could not read the demo password from db/auth/02_seed.sql"; exit 2; }
login alice alice@example.com
login bob bob@example.com
login carol carol@example.com
login dave dave@example.com
login setup alice@example.com # a second alice session, used only by the cleanup

# Ids come from the API, not hard-coded.
mgmt alice GET /v1/me
ALPHA=$(jq -r '.teams[] | select(.name == "Alpha") | .id' "$B")
BETA=$(jq -r '.teams[] | select(.name == "Beta") | .id' "$B")
ALICE_ID=$(jq -r .user.id "$B")
mgmt alice GET "/v1/teams/$ALPHA/members"
BOB_ID=$(jq -r '.members[] | select(.user.email == "bob@example.com") | .user.id' "$B")
mgmt alice GET "/v1/teams/$ALPHA/roles"
ADMIN_ORIG=$(jq -c '[.roles[] | select(.role == "admin") | .permissions[]] | sort' "$B")
OWNER_ORIG=$(jq -c '[.roles[] | select(.role == "owner") | .permissions[]] | sort' "$B")
[[ -n $ALPHA && -n $BETA && -n $BOB_ID && $ADMIN_ORIG == '['* ]] || { echo "Unexpected seed data (teams, members or roles)."; exit 2; }

printf '%sREST integration demo%s, run %s: auth-server %s, order-service %s\n' "$BOLD" "$OFF" "$RUN" "$AUTH" "$ORDER"
printf "%sAlpha's admin role now: %s%s\n" "$DIM" "$ADMIN_ORIG" "$OFF"
START=$(now)

# ===========================================================================
section 'Create integrations (DESIGN.md §8.2)'
# ===========================================================================

scenario 1 alice 'Create ERP Sync: Alpha [read, write, cancel], Beta [read]' '201 + a client secret, shown once'
mgmt alice POST /v1/integrations "$(create_body "ERP Sync (demo $RUN)" "$ALPHA=orders:read,orders:write,orders:cancel" "$BETA=orders:read")"
ERP_ID=$(jq -r '.id // empty' "$B") ERP_CLIENT=$(jq -r '.client_id // empty' "$B") ERP_SECRET1=$(jq -r '.client_secret // empty' "$B")
[[ -n $ERP_ID ]] && CREATED="$CREATED $ERP_ID"
[[ $STATUS == 201 && $ERP_SECRET1 == sk_int_* ]]; result $? "$STATUS, $ERP_CLIENT, secret $(mask "$ERP_SECRET1")"

scenario 2 alice 'Create with Beta [orders:cancel]' '403 grant_exceeds_ceiling (alice is only an admin in Beta)'
mgmt alice POST /v1/integrations "$(create_body "Too much (demo $RUN)" "$BETA=orders:cancel")"
[[ $STATUS == 403 && $(code) == grant_exceeds_ceiling ]]; result $? "$(got)"

scenario 3 bob 'Create with a grant on Beta' '403 (bob is not a member of Beta)'
mgmt bob POST /v1/integrations "$(create_body "Not my team (demo $RUN)" "$BETA=orders:read")"
[[ $STATUS == 403 ]]; result $? "$(got)"

scenario 4 bob 'Create with Alpha [orders:cancel]' '403 grant_exceeds_ceiling (admins have no orders:cancel)'
mgmt bob POST /v1/integrations "$(create_body "Cancel (demo $RUN)" "$ALPHA=orders:cancel")"
[[ $STATUS == 403 && $(code) == grant_exceeds_ceiling ]]; result $? "$(got)"

scenario 5 bob 'Create POS Alpha: Alpha [orders:read]' '201'
mgmt bob POST /v1/integrations "$(create_body "POS Alpha (demo $RUN)" "$ALPHA=orders:read")"
POS_ID=$(jq -r '.id // empty' "$B") POS_CLIENT=$(jq -r '.client_id // empty' "$B") POS_SECRET=$(jq -r '.client_secret // empty' "$B")
[[ -n $POS_ID ]] && CREATED="$CREATED $POS_ID"
[[ $STATUS == 201 && $POS_SECRET == sk_int_* ]]; result $? "$STATUS, $POS_CLIENT, secret $(mask "$POS_SECRET")"

# ===========================================================================
section 'Tokens and the data API (§6.2, §9)'
# ===========================================================================

scenario 6 'ERP Sync' 'POST /oauth/token (client_credentials)' '200, the token holds teams {Alpha, Beta}'
token "$ERP_CLIENT" "$ERP_SECRET1"; ERP_TOKEN1=$TOKEN
if [[ $STATUS == 200 ]]; then
  C=$(claims "$ERP_TOKEN1")
  TEAMS=$(jq -c '.teams | keys | sort' <<<"$C")
  SHOW=$(jq -r --arg a "$ALPHA" --arg b "$BETA" '.teams | to_entries | map((if .key == $a then "Alpha" elif .key == $b then "Beta" else .key end) + " " + (.value | join(","))) | join("; ")' <<<"$C")
  [[ $TEAMS == "$(jq -nc --arg a "$ALPHA" --arg b "$BETA" '[$a, $b] | sort')" && $(jq -r .aud <<<"$C") == order-service ]]
  result $? "200, aud $(jq -r .aud <<<"$C"), teams: $SHOW, expires in $(jq -r .expires_in "$B")s"
else
  result 1 "$(got)"
fi

scenario 7 'ERP Sync' 'GET /v1/teams/Alpha/orders' "200, Alpha's orders only"
api "$ERP_TOKEN1" GET "/v1/teams/$ALPHA/orders"; S_A=$STATUS; ALPHA_ORDERS=$(jq -c '[.orders[]?.id]' "$B")
api "$ERP_TOKEN1" GET "/v1/teams/$BETA/orders"; BETA_ORDERS=$(jq -c '[.orders[]?.id]' "$B")
OVERLAP=$(jq -n --argjson a "$ALPHA_ORDERS" --argjson b "$BETA_ORDERS" '[$a[] | select(. as $x | $b | index($x))] | length')
[[ $S_A == 200 && $(jq length <<<"$ALPHA_ORDERS") -gt 0 && $OVERLAP == 0 ]]
result $? "$S_A, $(jq length <<<"$ALPHA_ORDERS") orders; $OVERLAP of them are among Beta's $(jq length <<<"$BETA_ORDERS")"

scenario 8 'ERP Sync' 'POST /v1/teams/Beta/orders' '403 insufficient_scope (Beta granted only orders:read)'
api "$ERP_TOKEN1" POST "/v1/teams/$BETA/orders" '{"customer_name":"Demo","total_amount":"10.00"}'
[[ $STATUS == 403 && $(code) == insufficient_scope ]]; result $? "$(got)"

scenario 9 'POS Alpha' 'GET /v1/teams/Beta/orders' '403 team_not_granted'
token "$POS_CLIENT" "$POS_SECRET"; POS_TOKEN=$TOKEN; T=$STATUS
api "$POS_TOKEN" GET "/v1/teams/$BETA/orders"
[[ $T == 200 && $STATUS == 403 && $(code) == team_not_granted ]]; result $? "token $T, then $(got)"

scenario 10 'POS Alpha' 'GET /v1/teams/Alpha/orders/<a Beta order id>' '404 (IDOR blocked)'
BETA_ORDER=$(jq -r '.[0] // empty' <<<"$BETA_ORDERS")
api "$POS_TOKEN" GET "/v1/teams/$ALPHA/orders/$BETA_ORDER"
[[ -n $BETA_ORDER && $STATUS == 404 ]]; result $? "$(got) for Beta's order ${BETA_ORDER:0:8}…, asked for under Alpha"

# ===========================================================================
section 'Rotate the secret (§8.3)'
# ===========================================================================

scenario 11 carol 'Rotate ERP Sync' '403 (rotate needs integrations:rotate in EVERY team; carol is not in Alpha)'
mgmt carol POST "/v1/integrations/$ERP_ID/rotate-secret" '{}'
[[ $STATUS == 403 ]]; result $? "$(got)"

scenario 12 alice 'Rotate ERP Sync, grace 3600 s' 'old and new secrets both work'
mgmt alice POST "/v1/integrations/$ERP_ID/rotate-secret" '{"grace_period_seconds":3600}'; R=$STATUS
ERP_SECRET2=$(jq -r '.client_secret // empty' "$B")
token "$ERP_CLIENT" "$ERP_SECRET1"; T1=$STATUS
token "$ERP_CLIENT" "$ERP_SECRET2"; T2=$STATUS; ERP_TOKEN_OLD=$TOKEN
[[ $R == 200 && $T1 == 200 && $T2 == 200 ]]
result $? "rotate $R; old secret $(mask "$ERP_SECRET1") -> $T1, new $(mask "$ERP_SECRET2") -> $T2"

scenario 13 alice 'Rotate ERP Sync, grace 0 (the secret leaked)' 'old secrets -> invalid_client; older tokens -> 401 within 10 s'
mgmt alice POST "/v1/integrations/$ERP_ID/rotate-secret" '{"grace_period_seconds":0}'; R=$STATUS; AT=$(now)
ERP_SECRET3=$(jq -r '.client_secret // empty' "$B")
# Watch the old token FIRST, so the time measured is rotate -> refused (and a
# 429 wait in the token calls below can't inflate it).
wait_refused "$ERP_TOKEN_OLD" "$AT"; OLD="$(got) after ${ELAPSED}s"; OLD_OK=$([[ $STATUS == 401 && $(code) == token_revoked ]] && within "$ELAPSED" 11 && echo y)
token "$ERP_CLIENT" "$ERP_SECRET1"; O1="$STATUS $(code)"
token "$ERP_CLIENT" "$ERP_SECRET2"; O2="$STATUS $(code)"
token "$ERP_CLIENT" "$ERP_SECRET3"; T3=$STATUS; ERP_TOKEN_NEW=$TOKEN
api "$ERP_TOKEN_NEW" GET /v1/me; NEW=$STATUS # order-service now has the entry, and still accepts it
[[ $R == 200 && $O1 == '401 invalid_client' && $O2 == '401 invalid_client' && $T3 == 200 && $OLD_OK == y && $NEW == 200 ]]
result $? "rotate $R; both old secrets: $O2; new secret -> $T3. A token from before: $OLD. A token from after: $NEW"

# ===========================================================================
section 'Revoke (§8.4)'
# ===========================================================================

scenario 14 bob 'Revoke POS Alpha' '403 (admins have no integrations:revoke)'
mgmt bob POST "/v1/integrations/$POS_ID/revoke" '{}'
[[ $STATUS == 403 ]]; result $? "$(got)"

scenario 15 carol 'Revoke ERP Sync (revoke in ANY one team is enough)' '200; new token -> invalid_client; existing token -> 401 within 10 s'
mgmt carol POST "/v1/integrations/$ERP_ID/revoke" '{"reason":"demo: scenario 15"}'; R=$STATUS; AT=$(now); RS=$(jq -r '.status // empty' "$B")
wait_refused "$ERP_TOKEN_NEW" "$AT"; EX="$(got) after ${ELAPSED}s"; EX_OK=$([[ $STATUS == 401 && $(code) == token_revoked ]] && within "$ELAPSED" 11 && echo y)
token "$ERP_CLIENT" "$ERP_SECRET3"; T="$STATUS $(code)"
[[ $R == 200 && $RS == revoked && $T == '401 invalid_client' && $EX_OK == y ]]
result $? "revoke $R ($RS); new token: $T; the existing token: $EX"

# ===========================================================================
section 'Grants are immutable (§5)'
# ===========================================================================

scenario 16 alice 'PATCH /v1/integrations/:id, then SQL UPDATE integration_grants' '404 / a database error'
mgmt alice PATCH "/v1/integrations/$POS_ID" '{"grants":[]}'; P="$(got)"
SQL=$(docker compose -f "$ROOT/docker-compose.yml" exec -T postgres psql -U auth_app -d auth_db -qAt -v ON_ERROR_STOP=1 \
  -c "UPDATE integration_grants SET permission = 'orders:cancel' WHERE integration_id = '$POS_ID'" 2>&1)
SQL_EXIT=$?
[[ $P == 404* && $SQL_EXIT != 0 && $SQL == *immutable* ]]
result $? "PATCH: $P; SQL: $(grep -m1 ERROR <<<"$SQL")"

# ===========================================================================
section 'Audiences: a user token is not an integration token (§6.1)'
# ===========================================================================

scenario 17 'user JWT' "Copy alice's JWT out of the cookie, send it to order-service as Bearer" '401 (wrong audience)'
api "$(cookie alice access_token)" GET "/v1/teams/$ALPHA/orders"
[[ $STATUS == 401 ]]; result $? "$(got)"

# ===========================================================================
section 'Team governance: only the primary owner changes roles (§4, §8.5)'
# ===========================================================================

scenario 18 dave "Change bob's role in Alpha (dave: owner, not primary)" '403 primary_owner_required'
mgmt dave PATCH "/v1/teams/$ALPHA/members/$BOB_ID" '{"role":"owner"}'
[[ $STATUS == 403 && $(code) == primary_owner_required ]]; result $? "$(got)"

scenario 19 dave "Edit Alpha's admin permissions" '403 primary_owner_required'
mgmt dave PUT "/v1/teams/$ALPHA/roles/admin/permissions" "{\"permissions\":$ADMIN_ORIG}"
[[ $STATUS == 403 && $(code) == primary_owner_required ]]; result $? "$(got)"

scenario 20 alice 'Change her own role in Alpha to admin' '409 cannot_change_own_role'
mgmt alice PATCH "/v1/teams/$ALPHA/members/$ALICE_ID" '{"role":"admin"}'
[[ $STATUS == 409 && $(code) == cannot_change_own_role ]]; result $? "$(got)"

scenario 21 alice "Add orders:cancel to Alpha's admin role" '200; bob can now create Alpha [orders:cancel] without logging in again (compare #4)'
ADMIN_PLUS=$(jq -c '. + ["orders:cancel"] | unique' <<<"$ADMIN_ORIG")
mgmt alice PUT "/v1/teams/$ALPHA/roles/admin/permissions" "{\"permissions\":$ADMIN_PLUS}"; R=$STATUS
mgmt bob POST /v1/integrations "$(create_body "Cancel (demo $RUN)" "$ALPHA=orders:cancel")"; C=$STATUS
CANCEL_ID=$(jq -r '.id // empty' "$B"); [[ -n $CANCEL_ID ]] && CREATED="$CREATED $CANCEL_ID"
[[ $R == 200 && $C == 201 ]]; result $? "role $R; bob's create (same session as #4) $C"

scenario 22 alice "Remove integrations:create from Alpha's admin role" "bob's create -> 403; POS Alpha keeps working (its grants are a snapshot)"
ADMIN_MINUS=$(jq -c 'map(select(. != "integrations:create"))' <<<"$ADMIN_PLUS")
mgmt alice PUT "/v1/teams/$ALPHA/roles/admin/permissions" "{\"permissions\":$ADMIN_MINUS}"; R=$STATUS
mgmt bob POST /v1/integrations "$(create_body "Too late (demo $RUN)" "$ALPHA=orders:read")"; C="$(got)"
token "$POS_CLIENT" "$POS_SECRET"; T=$STATUS
api "$TOKEN" GET "/v1/teams/$ALPHA/orders"; D=$STATUS
[[ $R == 200 && $C == 403* && $T == 200 && $D == 200 ]]
result $? "role $R; bob's create: $C; POS Alpha (created by bob): token $T, Alpha orders $D"

scenario 23 alice "Remove integrations:revoke from Alpha's owner role" "dave's revoke of POS Alpha -> 403; alice's -> 200 (the primary owner has every permission)"
OWNER_MINUS=$(jq -c 'map(select(. != "integrations:revoke"))' <<<"$OWNER_ORIG")
mgmt alice PUT "/v1/teams/$ALPHA/roles/owner/permissions" "{\"permissions\":$OWNER_MINUS}"; R=$STATUS
mgmt dave POST "/v1/integrations/$POS_ID/revoke" '{"reason":"demo: scenario 23"}'; DV="$(got)"
mgmt alice POST "/v1/integrations/$POS_ID/revoke" '{"reason":"demo: scenario 23"}'; AL=$STATUS; AS=$(jq -r '.status // empty' "$B")
[[ $R == 200 && $DV == 403* && $AL == 200 && $AS == revoked ]]
result $? "role $R; dave: $DV; alice: $AL ($AS)"

scenario 24 carol "Edit Alpha's roles (carol: primary owner of Beta)" '404 (carol is not a member of Alpha)'
mgmt carol PUT "/v1/teams/$ALPHA/roles/admin/permissions" "{\"permissions\":$ADMIN_ORIG}"
[[ $STATUS == 404 ]]; result $? "$(got)"

# ===========================================================================
section 'Browser protections on the management API (§6.4)'
# ===========================================================================

scenario 25 alice 'POST /v1/integrations with the cookie but no X-CSRF-Token' '403 csrf_token_invalid'
http -b "$(jar alice)" -H 'Content-Type: application/json' -d "$(create_body "No CSRF (demo $RUN)" "$ALPHA=orders:read")" "$AUTH/v1/integrations"
[[ $STATUS == 403 && $(code) == csrf_token_invalid ]]; result $? "$(got)"

scenario 26 alice 'POST /v1/integrations with Origin: http://evil.example' '403 origin_not_allowed'
http -b "$(jar alice)" -H "X-CSRF-Token: $(cookie alice csrf_token)" -H 'Origin: http://evil.example' \
  -H 'Content-Type: application/json' -d "$(create_body "Evil (demo $RUN)" "$ALPHA=orders:read")" "$AUTH/v1/integrations"
[[ $STATUS == 403 && $(code) == origin_not_allowed ]]; result $? "$(got)"

scenario 27 alice 'Send the JWT as Authorization: Bearer, no cookie, to the management API' '401 (it reads only the cookie)'
http -H "Authorization: Bearer $(cookie alice access_token)" "$AUTH/v1/me"
[[ $STATUS == 401 ]]; result $? "$(got)"

scenario 28 alice 'POST /auth/logout, then GET /v1/me' 'cookies cleared -> 401'
http -b "$(jar alice)" -c "$(jar alice)" -X POST -H "X-CSRF-Token: $(cookie alice csrf_token)" "$AUTH/auth/logout"; L=$STATUS
LEFT=$(cookie alice access_token)
mgmt alice GET /v1/me
[[ $L == 204 && -z $LEFT && $STATUS == 401 ]]
result $? "logout $L; access_token cookie $([[ -z $LEFT ]] && echo gone || echo 'still there'); /v1/me: $(got)"

# ---------------------------------------------------------------------------
TOOK=$(awk -v a="$START" -v b="$(now)" 'BEGIN { printf "%.0f", b - a }')
if [[ -z $FAILED ]]; then
  printf '\n%s%s%s of 28 scenarios passed%s in %ss\n' "$BOLD" "$GREEN" "$PASSED" "$OFF" "$TOOK"
  exit 0
fi
printf '\n%s%s%s of 28 passed; FAILED:%s%s in %ss\n' "$BOLD" "$RED" "$PASSED" "$FAILED" "$OFF" "$TOOK"
exit 1
