# Build steps

The design is in [DESIGN.md](DESIGN.md). We build it in small steps. After each step we stop, check that it works, and only then move on.

From step 3 on, each step has its own branch (`step-NN-…`) and its own pull request into `main`.

Each step lists what it adds and how to check it.

---

## A. Database

- [x] **1. Postgres in Docker: one database and one login role per service**
  Adds `docker-compose.yml` and `db/00_init.sh`.
  Check: `auth_db` and `order_db` exist, and `order_app` **cannot** connect to `auth_db`.
- [x] **2. auth_db schema**
  Adds `db/auth/01_schema.sql`: tables, keys, and the triggers that keep grants immutable and protect the primary owner.
  Check: `db/checks/auth_schema.sql` tries to break each rule (20 checks) and then rolls back.
- [x] **3. auth_db seed data**
  Adds `db/auth/02_seed.sql`: the permission catalog, roles, teams Alpha and Beta, users alice, bob, carol and dave, and each team's role matrix.
  Check: `db/checks/auth_seed.sql` shows each member's effective permissions per team.
- [x] **4. order_db schema + seed**
  Adds `db/order/01_schema.sql` and `02_seed.sql`: the `orders` table, order numbers counted per team, and 3 Alpha + 2 Beta orders.
  Check: `db/checks/order_db.sql` covers per-team numbering, a team-scoped lookup, and the rules.

## B. auth-server basics

- [x] **5. auth-server skeleton**
  Adds TypeScript, Express 5, typed config, a pg pool, problem+json errors and `/health`.
  Check: `/health` returns 200 when the database is up and 503 when it's down. An unknown route returns 404, bad JSON returns 400, a bad config exits on startup, and Ctrl+C shuts down cleanly.
- [x] **6. Signing key, JWKS and discovery**
  Generates an RS256 key on first boot and reuses it after restarts.
  Check: the JWKS has public fields only, and a token signed with the stored private key verifies through the JWKS URL. Two instances starting at once share one key.
- [x] **7. Login and logout with HttpOnly cookies**
  Check: login sets an HttpOnly `access_token` (the user JWT, `aud=management-api`) and a readable `csrf_token`. A wrong password and an unknown email look the same (401, same body, same timing). Logout clears both cookies.
- [x] **8. Cookie authentication, CSRF, Origin and CORS middleware, plus `/v1/me`**
  Check: `/v1/me` lists effective permissions (they match the seed matrix), and a `POST` without a CSRF token gets 403. The management API reads only the cookie, an unknown `Origin` gets 403, and CORS never allows an origin outside `ALLOWED_ORIGINS`.

## C. Team governance

- [x] **9. Team read endpoints: team, members, roles**
  Check: members read the team, its members and its role matrix. A non-member gets 404 with exactly the same body as an unknown or malformed team id.
- [x] **10. Primary-owner actions: change a member's role, change a role's permissions**
  Check: scenarios 18–20 and 24 are refused (403, 409, 404). For 21–23, the permission changes reach members on their next request, and the primary owner keeps every permission. The integration side of 21–23 is re-checked once integrations exist (steps 12 and 18). Every change and every denied attempt is in `audit_logs`.

## D. Integrations

- [x] **11. Secret helpers**
  Generates `client_id` and `client_secret`, hashes with SHA-256 and compares in constant time.
  Check: `npm test` (11 tests) round-trips a secret, checks the formats against the DB constraints, and checks that every base62 char is equally likely.
- [x] **12. Create integration**
  Adds validation, the ALL-teams and permission-ceiling policy, and a single transaction.
  Check: scenarios 1–5, as unit tests (`policy.test.ts`) and over HTTP. The secret is returned once, and only its hash is stored. A failure partway through the transaction leaves nothing behind.
- [x] **13. List and detail endpoints for integrations**
  Check: secrets never appear (no stored hash or `sk_int_` in any response), and outsiders get 404. A member without `integrations:read` gets 403, and `integrations:read` in any one granted team is enough to read an integration.

## E. OAuth

- [x] **14. `POST /oauth/token`**
  Adds client authentication, the `teams` claim, `typ: at+jwt` and a rate limit.
  Check: scenario 6, plus decoding the token. A wrong secret, an unknown or malformed client_id, an expired secret and a revoked integration all get the same `401 invalid_client`. The token verifies through the JWKS only with `aud=order-service`, and is refused by the management API.

## F. order-service

- [x] **15. order-service skeleton + JWT verification through JWKS**
  Check: a valid token passes, and a user JWT gets 401. Tampered, expired, unsigned (`alg: none`), foreign-key and wrong-issuer tokens also get 401. The JWKS is fetched once and cached. With auth-server down, order-service keeps verifying with the keys it has, and answers 503 only if it never had any.
- [x] **16. Team guard, permission guard, and orders endpoints scoped by `team_id`**
  Check: scenarios 7–10 and 17. An order id from another team gets the same 404 as a missing one, for reads and for cancel. A body `team_id` is refused (400). Concurrent creates get unique per-team numbers, and concurrent cancels cancel once.

## G. Lifecycle

- [x] **17. Rotate secret with a grace period**
  Check: scenarios 11–12, plus the old secret dying when grace is 0. Rotating again during a grace period kills the older secret, so at most 2 are ever valid, even with 10 rotations at once (`FOR UPDATE`). A token issued right after a grace-0 rotation still has `iat` after `tokens_valid_after`.
- [x] **18. Revoke integration**
  Check: scenario 14, and the token endpoint returns `invalid_client`. Also scenarios 15 and 23. A repeat revoke returns the same 200 body and writes no new audit row, and rotating afterwards gives 409. Racing 5 rotates against 5 revokes ends revoked, with no working secret.
- [x] **19. Revocation feed + denylist poller in order-service**
  Check: scenarios 13 and 15, where an existing token gets 401 within 10 seconds. Measured 9.2 s (revoke) and 6.6 s (rotate with grace 0), and a token issued right after the rotate still works. With auth-server down, the last list is kept. With no list yet (wrong key), requests get 503. An entry leaves the feed only after the token it blocks has expired.

## H. Demo

- [x] **20. Demo script covering all 28 scenarios in DESIGN.md §12**
  `demo/demo.sh`: 28 of 28 pass in about 20 s. It can run again right away (back-to-back runs wait out the `/oauth/token` rate limit), and it cleans up even after an interrupt. Against an order-service that polls every 30 s, #13 fails as it should.

---

## How to run

```bash
docker compose up -d
```

auth-server, first time only:

```bash
cd auth-server && npm install && cp .env.example .env
```

auth-server, every time (restarts on file changes):

```bash
cd auth-server && npm run dev
```

order-service (a second terminal; same first-time setup in `order-service/`):

```bash
cd order-service && npm install && cp .env.example .env
```

Both `.env.example` files hold the same dev `INTERNAL_API_KEY`: the shared secret order-service sends to read auth-server's revocation feed. Both services refuse to start without it. If your `.env` files are from before step 19, copy that line into both. To use your own key, put the same value in both files:

```bash
K=$(openssl rand -base64 32) && sed -i '' "s|^INTERNAL_API_KEY=.*|INTERNAL_API_KEY=$K|" auth-server/.env order-service/.env && unset K
```

```bash
cd order-service && npm run dev
```

**The demo**: all 28 scenarios of DESIGN.md §12 against the two running services (a third terminal). It prints what it expects and what came back for each, and exits 0 only if all 28 pass:

```bash
./demo/demo.sh
```

It creates its own integrations ("ERP Sync (demo 142501)" …). On exit, even after Ctrl-C, it puts Alpha's role permissions back and revokes what it created, so it can run again and again. Needs `curl`, `jq`, `docker` (scenario 16 runs one SQL statement) and `perl`. Two runs within a minute hit the `/oauth/token` rate limit (10 a minute per IP); the script then waits as `Retry-After` says.

Unit tests (no server or database needed):

```bash
cd auth-server && npm test
```

```bash
cd order-service && npm test
```

```bash
curl -i localhost:3001/health
```

```bash
curl -s localhost:3001/.well-known/jwks.json | jq
```

```bash
curl -s localhost:3001/.well-known/oauth-authorization-server | jq
```

Log in. The cookies go into `jar.txt`, and the demo password is in the header of `db/auth/02_seed.sql`:

```bash
curl -s -c jar.txt -X POST localhost:3001/auth/login -H 'content-type: application/json' -d '{"email":"alice@example.com","password":"<demo password>"}' | jq
```

Who am I, and what may I do in each team? (`GET` needs only the cookie.)

```bash
curl -s -b jar.txt localhost:3001/v1/me | jq
```

A team, its members and its role matrix (Alpha's id; Beta is `be7a0000-0000-4000-8000-00000000000b`):

```bash
curl -s -b jar.txt localhost:3001/v1/teams/a1fa0000-0000-4000-8000-00000000000a/members | jq
```

Create an integration (scenario 1, as alice). The response holds `client_secret`: **save it now**, because only its hash is stored:

```bash
curl -s -b jar.txt -X POST localhost:3001/v1/integrations -H 'content-type: application/json' -H "X-CSRF-Token: $(awk '$6=="csrf_token"{print $7}' jar.txt)" -d '{"name":"ERP Sync","grants":[{"team_id":"a1fa0000-0000-4000-8000-00000000000a","permissions":["orders:read","orders:write","orders:cancel"]},{"team_id":"be7a0000-0000-4000-8000-00000000000b","permissions":["orders:read"]}]}' | jq
```

List the integrations that can reach Alpha, then open one (`<id>` from the list). The detail shows secret hints, never secrets:

```bash
curl -s -b jar.txt localhost:3001/v1/teams/a1fa0000-0000-4000-8000-00000000000a/integrations | jq '.integrations[] | {id, name, grants}'
```

```bash
curl -s -b jar.txt localhost:3001/v1/integrations/<id> | jq
```

The integration trades its `client_id` and `client_secret` (from the create response) for a 5-minute access token. No cookie is involved: this is machine to machine.

```bash
curl -s -u '<client_id>:<client_secret>' -d grant_type=client_credentials localhost:3001/oauth/token | jq
```

Look inside it: the payload has `aud: order-service` and the `teams` map. Add `-d scope=orders:read` to the request above for a down-scoped token.

```bash
curl -s -u '<client_id>:<client_secret>' -d grant_type=client_credentials localhost:3001/oauth/token | jq -r .access_token | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null; echo
```

Use the token on order-service. `/v1/me` shows what order-service read from it. A user JWT, or no token at all, gets 401 there:

```bash
TOKEN=$(curl -s -u '<client_id>:<client_secret>' -d grant_type=client_credentials localhost:3001/oauth/token | jq -r .access_token)
```

```bash
curl -s -H "Authorization: Bearer $TOKEN" localhost:3002/v1/me | jq
```

Orders, with the same `$TOKEN` (ERP Sync's grants: Alpha read/write/cancel, Beta read). Beta (`be7a0000-0000-4000-8000-00000000000b`) gives 403 for anything but reads:

```bash
curl -s -H "Authorization: Bearer $TOKEN" localhost:3002/v1/teams/a1fa0000-0000-4000-8000-00000000000a/orders | jq
```

```bash
curl -s -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{"customer_name":"Lotus Tea","total_amount":"12.50"}' localhost:3002/v1/teams/a1fa0000-0000-4000-8000-00000000000a/orders | jq
```

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" localhost:3002/v1/teams/a1fa0000-0000-4000-8000-00000000000a/orders/<order id>/cancel | jq
```

Rotate a secret (`<id>` of the integration). The response holds the new `client_secret` once. The old secret keeps working for `grace_period_seconds` (default 3600; `0` kills it, and every token already issued, at once):

```bash
curl -s -b jar.txt -X POST localhost:3001/v1/integrations/<id>/rotate-secret -H 'content-type: application/json' -H "X-CSRF-Token: $(awk '$6=="csrf_token"{print $7}' jar.txt)" -d '{"grace_period_seconds":3600}' | jq
```

Revoke an integration. This is final: new tokens get `invalid_client` at once, and tokens already issued get `401 token_revoked` on order-service within 10 s (its next poll of the revocation feed):

```bash
curl -s -b jar.txt -X POST localhost:3001/v1/integrations/<id>/revoke -H 'content-type: application/json' -H "X-CSRF-Token: $(awk '$6=="csrf_token"{print $7}' jar.txt)" -d '{"reason":"key leaked"}' | jq
```

The revocation feed that order-service polls (needs the shared key; a user cookie doesn't work):

```bash
curl -s localhost:3001/internal/v1/revocations -H "X-Internal-Key: $(sed -n 's/^INTERNAL_API_KEY=//p' auth-server/.env)" | jq
```

As alice (the primary owner of Alpha), give Alpha's admin role `orders:cancel`. A `PUT` replaces the whole set, so send all of it:

```bash
curl -s -b jar.txt -X PUT localhost:3001/v1/teams/a1fa0000-0000-4000-8000-00000000000a/roles/admin/permissions -H 'content-type: application/json' -H "X-CSRF-Token: $(awk '$6=="csrf_token"{print $7}' jar.txt)" -d '{"permissions":["integrations:create","integrations:read","integrations:rotate","orders:read","orders:write","orders:cancel"]}' | jq
```

Every `POST`/`PUT`/`PATCH`/`DELETE` also needs `X-CSRF-Token`: the `csrf_token` value from the login response, which is also in the jar. Log out:

```bash
curl -s -i -b jar.txt -c jar.txt -X POST localhost:3001/auth/logout -H "X-CSRF-Token: $(awk '$6=="csrf_token"{print $7}' jar.txt)"
```

```bash
docker compose exec postgres psql -U postgres -c '\l'
```

Reset the database. You need this whenever a file in `db/` changes, because init scripts only run on an empty volume:

```bash
docker compose down -v && docker compose up -d --wait
```

Show each member's effective permissions (read-only):

```bash
docker compose exec -T postgres psql -U auth_app -d auth_db -f /docker-entrypoint-initdb.d/checks/auth_seed.sql
```

Run the auth_db rule checks. They save nothing:

```bash
docker compose exec -T postgres psql -U auth_app -d auth_db -q -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/checks/auth_schema.sql 2>&1 | grep -oE '(PASS|FAIL|ALL).*'
```

Run the order_db checks. They save nothing:

```bash
docker compose exec -T postgres psql -U order_app -d order_db -q -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/checks/order_db.sql
```
