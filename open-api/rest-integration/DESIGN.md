# Open API: REST Integration POC (Design)

> Status: **design only, no code yet.**
> Stack: Node.js 22, Express 5, TypeScript, PostgreSQL (`pg`), `jose`.

---

## 1. Goal

A team creates an **integration**: a machine client for a partner system such as an ERP or POS. The integration calls our public REST API with OAuth 2.0 `client_credentials`. auth-server signs the JWT access tokens. order-service verifies them through JWKS. One integration can access **one or more teams**, with a **fixed** set of permissions per team.

The POC proves three things:

1. `client_credentials` + JWKS work end to end.
2. Multi-tenant authorization works: humans get per-team roles, integrations get per-team permissions.
3. The integration lifecycle works: **create → rotate secret → revoke**, and a revoke takes effect.

---

## 2. Scope

### From your brief
- OAuth `client_credentials`, JWKS, auth-server, order-service
- Lifecycle: create integration, rotate client secret, revoke integration
- Multi-tenancy: 2 teams, roles `owner` / `admin` per team, permissions per role
- Create, rotate and revoke each need a permission
- Create input: `name`, the teams the integration can access, and the permissions for each team
- Permissions **cannot be updated** after create
- Each team has one **primary owner**
- Only the primary owner can change members' roles and each role's permissions

### Added (the gaps)

| #   | Addition | Why |
| --- | --- | --- |
| A1  | **Human login for the management plane** | Someone has to call create, rotate and revoke. That caller has a user JWT, stored in an HttpOnly cookie, with its own audience. |
| A2  | `integrations:read` + list/detail endpoints | Owners need to see what exists before they rotate or revoke it. |
| A3  | **Permission ceiling**: you can grant only the API permissions you hold in that team | Stops an admin from creating an integration that is more powerful than the admin. |
| A4  | **Multi-team rule**: create and rotate need **ALL** granted teams, revoke needs **ANY** | A rotation hands out a secret that works for every team. A revoke only removes access. |
| A5  | Secrets are hashed, shown once, and prefixed (`sk_int_…`) | A DB leak does not leak secrets, and the prefix makes leaked secrets easy to scan for. |
| A6  | Rotation with a **grace period** (`0` = compromise mode) | The partner can roll the secret with zero downtime. |
| A7  | `last_used_at` per secret | Shows when the old secret is safe to kill. |
| A8  | **Revocation reaches order-service** (short TTL + denylist) | JWTs are stateless. Without this, a revoked integration keeps working until `exp`. |
| A9  | **Tenant guard** in order-service | The team comes from the URL and is checked against the token. Every query filters by `team_id`. |
| A10 | Grants are immutable **at the DB level** (trigger) | Enforces "can't update permission" even if the app has a bug. |
| A11 | Audit log | Records who created, rotated or revoked what, plus denied attempts. |
| A12 | Token endpoint hardening | Constant-time compare, a generic `invalid_client` error, and rate limiting. |
| A13 | Discovery metadata + a JWKS that can hold several keys | Lets standard OAuth clients configure themselves, and supports signing-key rotation later. |
| A14 | The primary owner **always has every permission** in the team | A bad edit to the owner role can't lock the team out, so the revoke kill switch always exists. |
| A15 | Role edits **don't change existing integrations** | Grants are a snapshot taken at create time. Tightening a role must not silently break a partner. |
| A16 | **CSRF protection + a strict CORS allowlist** for the cookie-based management API | The browser sends cookies automatically, so every state-changing call must prove it came from our own UI. |
| A17 | `Cache-Control: no-store` on any response that carries a secret or token | Stops a `client_secret` or access token from landing in a browser or proxy cache. |

### Out of scope (later)
Transferring primary ownership (see the known gap in §10), adding and removing team members (seeded instead), custom roles, per-user permission overrides, editing the permission catalog, MFA or step-up auth for primary-owner actions, user refresh tokens, server-side logout (a `jti` denylist), a management UI (the demo uses curl with a cookie jar), automated signing-key rotation, `private_key_jwt` / mTLS client authentication, per-integration rate limits and quotas, webhooks, integration expiry, IP allowlists, Postgres RLS.

---

## 3. Architecture

```mermaid
flowchart LR
    subgraph Clients
        U["Team user<br/>(owner / admin)"]
        I["Integration client<br/>(partner system)"]
    end

    subgraph AS["auth-server :3001"]
        MGMT["Management API<br/>/auth/login, /v1/teams, /v1/integrations"]
        TOK["OAuth token endpoint<br/>/oauth/token"]
        JWKS["JWKS + discovery<br/>/.well-known/*"]
        REV["Internal revocation feed<br/>/internal/v1/revocations"]
    end

    subgraph OS["order-service :3002"]
        MW["Verify JWT (cached JWKS)<br/>Revocation check<br/>Team + permission guard"]
        ORD["Orders API<br/>/v1/teams/:teamId/orders"]
    end

    PG1[("auth_db")]
    PG2[("order_db")]

    U -- "HttpOnly cookie (user JWT) + X-CSRF-Token" --> MGMT
    I -- "client_id + client_secret" --> TOK
    I -- "Bearer token (aud=order-service)" --> MW --> ORD
    MW -. "public keys (cached)" .-> JWKS
    MW -. "poll every 10s" .-> REV
    MGMT --> PG1
    TOK --> PG1
    REV --> PG1
    ORD --> PG2
```

| Component | Port | Responsibility |
| --- | --- | --- |
| **auth-server** | 3001 | User login, management API (team governance, integration lifecycle), OAuth token endpoint, JWKS, discovery, internal revocation feed. Owns `auth_db`. |
| **order-service** | 3002 | Resource server. Verifies JWTs with JWKS, enforces team and permission, serves orders. Owns `order_db` and **never reads `auth_db`**. |
| **postgres** | 5433 (host) | One container with two databases: `auth_db` and `order_db`. Each service has its own login role (`auth_app`, `order_app`), which can connect only to its own database. |

There are two planes:
- **Management plane**: a human, through a browser UI or curl with a cookie jar, calls auth-server. The *user JWT* (`aud=management-api`) travels in an **HttpOnly cookie**.
- **Data plane**: an integration calls order-service with an *integration token* (`aud=order-service`).

Separate audiences mean neither token is accepted on the other plane.

---

## 4. Multi-tenancy & permissions

### 4.1 Concepts
- **Team** = tenant.
- Each team has exactly **one primary owner**: a member with role `owner` who also governs the team (§4.5). Being primary owner is not a third role.
- A **user** has exactly one **role** per team (`team_members`): `owner` or `admin`.
- **Role → permissions is per team** (`team_role_permissions`). Each team starts from the defaults in §4.2, and only that team's primary owner can change it. auth-server reads it on every management request, so a change applies on the member's next request with no re-login. This is the same idea as the earlier "dynamic permissions" POCs.
- Each **permission** has a `kind`:
  - `management`: what a *user* can do to integrations.
  - `api`: what can be *granted to an integration* and checked by order-service. Users hold these too; they set the **ceiling** for what a user can grant.

A user's effective permissions in a team:

```
effective(user, team) =
  user is team.primary_owner      → every permission in the catalog
  user is a member with role R    → team_role_permissions(team, R)
  otherwise                       → nothing (not a member)
```

### 4.2 Permission catalog & default role matrix

Every team starts with this matrix. The primary owner can change the **owner** and **admin** columns for their own team. The primary owner column and the governance rows are fixed.

| Permission | Kind | primary owner | owner | admin |
| --- | --- | :---: | :---: | :---: |
| `integrations:read`   | management | ✅ always | ✅ | ✅ |
| `integrations:create` | management | ✅ always | ✅ | ✅ |
| `integrations:rotate` | management | ✅ always | ✅ | ✅ |
| `integrations:revoke` | management | ✅ always | ✅ | ❌ |
| `orders:read`   | api | ✅ always | ✅ | ✅ |
| `orders:write`  | api | ✅ always | ✅ | ✅ |
| `orders:cancel` | api | ✅ always | ✅ | ❌ |
| *Change member roles*        | governance (not a permission) | ✅ only | ❌ | ❌ |
| *Change role permissions*    | governance (not a permission) | ✅ only | ❌ | ❌ |

The two ❌ cells in the admin column exist so the demo can show 403s.

### 4.3 Seed data (2 teams)

| User | Team **Alpha** | Team **Beta** |
| --- | --- | --- |
| alice | **owner (primary)** | admin |
| bob   | admin | — |
| carol | — | **owner (primary)** |
| dave  | owner | — |

dave is an owner of Alpha but not its primary owner, so the demo can show that `owner` alone cannot change roles.

order_db seeds a few orders per team.

### 4.4 Authorization rules for the integration lifecycle

| Action | Caller must have… | Why |
| --- | --- | --- |
| **Create** | `integrations:create` in **every** team in `grants`, **and** each granted permission in that team (ceiling) | Without it, an admin of Alpha could grant access to Beta, or grant more than the admin holds. |
| **Read / list** | `integrations:read` in **any** granted team | Each team can see who has access to its data. |
| **Rotate secret** | `integrations:rotate` in **every** granted team | The new secret works for all teams. A Beta-only owner who could rotate would gain access to Alpha. |
| **Revoke** | `integrations:revoke` in **any** granted team | A kill switch: any team can cut off access to its data. Revoking removes access and never grants it. |
| **Update grants** | **Nobody** | No endpoint exists, and a DB trigger blocks UPDATE and DELETE. To change permissions, create a new integration and revoke the old one. |

Rule of thumb: **giving access needs ALL teams. Removing access needs ANY team.**

Notes:
- An integration belongs to its **teams**, not to its creator. `created_by` is history only. If alice leaves Alpha, the integration keeps working.
- Grants are **not re-checked** when the creator's role, or a role's permissions, change later (§4.5).
- Visibility: if the caller is not a member of any granted team, the API returns **404**, so outsiders cannot learn the integration exists. If the caller is a member but lacks the permission, it returns **403**.

### 4.5 Team governance: the primary owner

| Action | Who | Rules |
| --- | --- | --- |
| **Change a member's role** (owner ↔ admin) | Primary owner only | Cannot change their own role (`cannot_change_own_role`). |
| **Change a role's permissions** in this team | Primary owner only | Replaces the whole set for `owner` or `admin`. Any catalog permission, of either kind, can be assigned. Applies on each member's next request. |
| View the team, its members and its role matrix | Any member | Non-members get 404. |

Rules:
- **Governance actions are not permissions.** auth-server checks them as `teams.primary_owner_user_id = caller` and never through `team_role_permissions`. If they were a permission such as `roles:update`, the primary owner could add it to the owner role, and "only the primary owner" would stop being true.
- **The primary owner always has every permission in their team**, whatever the owner role holds. If the primary owner removes `integrations:revoke` from the owner role, other owners lose it, but the primary owner keeps it. The team can never lock itself out of the kill switch.
- **Role edits never change integration access.** An integration's grants are a snapshot taken at create time (§4.4). Tightening a role limits only what members can do from now on. Existing integrations keep their grants until someone revokes them.
  - Humans have **dynamic** permissions: role-based and editable by the primary owner.
  - Integrations have **static** permissions: fixed at create and removable only by revoking.
- Roles themselves are fixed (`owner`, `admin`); only their permission sets can be edited. The permission catalog is defined by the platform (seed data).

---

## 5. Data model

```mermaid
erDiagram
    TEAMS ||--o{ TEAM_MEMBERS : has
    USERS ||--o{ TEAM_MEMBERS : "member of"
    USERS ||--o{ TEAMS : "primary owner of"
    ROLES ||--o{ TEAM_MEMBERS : "role"
    TEAMS ||--o{ TEAM_ROLE_PERMISSIONS : configures
    ROLES ||--o{ TEAM_ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ TEAM_ROLE_PERMISSIONS : "in"
    USERS ||--o{ INTEGRATIONS : "created_by"
    INTEGRATIONS ||--|{ INTEGRATION_GRANTS : "can access"
    TEAMS ||--o{ INTEGRATION_GRANTS : "accessed by"
    PERMISSIONS ||--o{ INTEGRATION_GRANTS : "permission"
    INTEGRATIONS ||--|{ INTEGRATION_SECRETS : has
    INTEGRATIONS ||--o{ AUDIT_LOGS : target

    TEAMS {
        uuid id PK
        text name
        uuid primary_owner_user_id FK "exactly one, must be an owner member"
        timestamptz created_at
    }
    USERS {
        uuid id PK
        citext email UK
        text name
        text password_hash "scrypt"
    }
    ROLES {
        text name PK "owner | admin"
    }
    PERMISSIONS {
        text key PK "orders:read"
        text kind "management | api"
        text description
    }
    TEAM_ROLE_PERMISSIONS {
        uuid team_id PK, FK
        text role PK, FK
        text permission PK, FK
    }
    TEAM_MEMBERS {
        uuid team_id PK, FK
        uuid user_id PK, FK
        text role FK
    }
    INTEGRATIONS {
        uuid id PK
        text client_id UK "int_..."
        text name
        text status "active | revoked"
        uuid created_by FK
        timestamptz created_at
        timestamptz revoked_at
        uuid revoked_by FK
        text revoke_reason
        timestamptz tokens_valid_after "reject tokens with iat at or before this"
    }
    INTEGRATION_GRANTS {
        uuid integration_id PK, FK
        uuid team_id PK, FK
        text permission PK, FK "kind must be api"
        timestamptz created_at
    }
    INTEGRATION_SECRETS {
        uuid id PK
        uuid integration_id FK
        text secret_hash "sha256 hex"
        text secret_hint "last 4 chars"
        uuid created_by FK
        timestamptz created_at
        timestamptz expires_at "null = current"
        timestamptz revoked_at
        timestamptz last_used_at
    }
    AUDIT_LOGS {
        bigint id PK
        timestamptz occurred_at
        text actor_type "user | integration | system"
        uuid actor_id
        text action
        text outcome "success | denied"
        uuid integration_id
        uuid[] team_ids
        jsonb metadata
    }
```

Table notes:
- **`teams.primary_owner_user_id`** is `NOT NULL`, so every team has exactly one primary owner. It is set when the team is created and never changes, because there is no transfer.
  - A composite FK `(id, primary_owner_user_id) → team_members(team_id, user_id)` guarantees the primary owner is a member. It is `DEFERRABLE INITIALLY DEFERRED`, so a team and its first member can be inserted in one transaction.
  - A trigger on `team_members` blocks changing the primary owner's role away from `owner` and blocks deleting their membership.
- **`team_role_permissions`** gives each team its own copy of the role matrix, seeded from the defaults in §4.2. It replaces a single global `role_permissions` table, which couldn't work here: Alpha's primary owner would be editing Beta's permissions too.
- **`integration_grants`** has one row per (integration, team, permission). It is the only source of truth for what an integration can do. A trigger raises `integration grants are immutable` on `BEFORE UPDATE OR DELETE`.
- **`integration_secrets`** has **at most 2 valid secrets** per integration: the *current* one (`expires_at IS NULL`) and one *in grace* (`expires_at > now()`). A secret is valid when `revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())`.
- **`integrations.tokens_valid_after`** is set on revoke and on rotation with grace `0`. order-service uses it to reject tokens issued earlier (§8.4).
- **`signing_keys`** (`kid`, `alg`, `public_jwk`, `private_key_pem`, `status`, `created_at`) holds the JWT signing keys. For the POC the private key is stored in plain text; production would use a KMS or HSM.
- **`order_db.orders`**: `id`, `team_id` (logical reference, no cross-DB FK), `number`, `customer_name`, `total_amount`, `status` (`pending | paid | cancelled`), `created_by_integration_id`, `created_at`. Indexed on `(team_id, created_at)`.

---

## 6. Credentials & tokens

### 6.1 Client credentials

| Item | Format | Stored as |
| --- | --- | --- |
| `client_id` | `int_` + 22 base62 chars (public) | Plain text, unique |
| `client_secret` | `sk_int_` + 43 base62 chars (~256 bits) | `sha256` hex + last-4 hint. Shown **once** in the create or rotate response. |

- **Why SHA-256 and not bcrypt/argon2?** The secret is 256 random bits, so brute force is infeasible and a slow hash adds nothing except latency on every token request. Slow hashes protect *low-entropy* human passwords, so user passwords use `scrypt`.
- Secrets are compared with `crypto.timingSafeEqual` against each valid secret (at most 2).
- The `sk_int_` prefix lets GitHub secret scanning or a grep find leaked secrets.

### 6.2 Token endpoint: `POST /oauth/token`

```http
POST /oauth/token
Authorization: Basic base64(client_id:client_secret)
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
```

```json
{ "access_token": "eyJ…", "token_type": "Bearer", "expires_in": 300 }
```

- Client authentication: `client_secret_basic` (preferred) or `client_secret_post`.
- **No refresh token.** RFC 6749 §4.4.3 says not to issue one for client_credentials, because the client can request a new token at any time.
- Errors follow RFC 6749 §5.2. Unknown client, wrong secret and revoked integration all return the **same** `401 invalid_client`, which prevents enumeration. A dummy hash compare keeps the timing equal. Other errors are `unsupported_grant_type` and `invalid_scope`.
- Rate limit: about 10 requests per minute per `client_id` and per IP, kept in memory for the POC.
- On success the endpoint updates `integration_secrets.last_used_at`.
- The response carries `Cache-Control: no-store`, as RFC 6749 §5.1 requires.
- *Optional:* a `scope=orders:read` parameter **down-scopes** the token. Each team's permissions are intersected with the requested scopes, and teams left with no permissions are dropped.

### 6.3 Integration access token (JWT)

```jsonc
// header
{ "alg": "RS256", "kid": "key-2026-12", "typ": "at+jwt" }
// payload
{
  "iss": "http://localhost:3001",
  "aud": "order-service",
  "sub": "6f1c…",                // integration id
  "client_id": "int_3kT9…",
  "iat": 1765530000,
  "exp": 1765530300,             // 5 min
  "jti": "uuid",
  "teams": {
    "<alpha-uuid>": ["orders:read", "orders:write", "orders:cancel"],
    "<beta-uuid>":  ["orders:read"]
  }
}
```

- The token carries a **`teams` map and deliberately no flat `scope` claim.** With a flat scope, a resource server could check `orders:read` without checking *which team*, which is a cross-tenant bug waiting to happen. RFC 9396 `authorization_details` is the standardized shape for this kind of claim.
- `typ: at+jwt` (RFC 9068) stops another kind of JWT from being replayed as an access token.
- The 5-minute TTL is short because revocation matters for integrations (§8.4).

### 6.4 User token (management plane): HttpOnly cookie
- `POST /auth/login` (email + password) creates an RS256 JWT with `aud=management-api`, `sub=userId`, `jti`, a 15-minute TTL, and a `csrf_hash` claim (see CSRF below).
  - The JWT is placed **only in an HttpOnly cookie** and never in a response body, so page JavaScript cannot read it, and neither can an XSS payload.
  - The response body is `{ "user": { … }, "csrf_token": "…" }`.
- The token holds **no roles**. auth-server reads memberships, primary ownership and permissions from the DB on each request, so a role or permission edit by the primary owner applies on the member's next request.
- The management API reads the user JWT **only from the cookie** and ignores `Authorization` headers. That leaves one way in, and the CSRF check can't be bypassed by sending a header instead.
- **Integrations still use `Authorization: Bearer`.** A partner's server has no cookie jar, and order-service never reads cookies.

**Cookies set by login**

| Cookie | Value | Attributes | Why |
| --- | --- | --- | --- |
| `access_token` | user JWT | `HttpOnly; SameSite=Strict; Path=/; Max-Age=900; Secure`* | JavaScript can't read it, and `Strict` keeps the browser from sending it on requests started by other sites |
| `csrf_token` | 32 random bytes (base64url) | `SameSite=Strict; Path=/; Max-Age=900; Secure`*, **not** HttpOnly | The UI reads it and sends it back in the `X-CSRF-Token` header |

\* `Secure` is controlled by `COOKIE_SECURE` (`false` on `http://localhost`, as in the earlier POC).

Production hardening: rename the cookie to `__Host-access_token`. With the `__Host-` prefix, the browser accepts the cookie only if it is `Secure`, has `Path=/` and has no `Domain`, so a subdomain can't overwrite it. Both cookies are host-only, with no `Domain` attribute.

**CSRF protection.** The browser attaches cookies automatically, so every state-changing management request (`POST`/`PUT`/`PATCH`/`DELETE`, including `/auth/logout`) must pass three checks:
1. **`SameSite=Strict`** on the cookie. This is the first layer. It does not stop a sibling subdomain, which counts as "same-site".
2. **Origin check.** If an `Origin` header is present, it must be in `ALLOWED_ORIGINS`; otherwise the request gets 403 `origin_not_allowed`. `/auth/login` also gets this check, which blocks login CSRF (logging a victim into the attacker's account).
3. **CSRF token bound to the JWT.** The `X-CSRF-Token` header must be present, and `sha256(header)` must equal `jwt.csrf_hash`; otherwise the request gets 403 `csrf_token_invalid`.
   - The hash sits inside the signed, HttpOnly JWT. An attacker who manages to plant their own `csrf_token` cookie still can't make it match.
   - This is a variant of OWASP's signed double-submit cookie that needs no extra server secret.

`GET` requests never change state, so they need no CSRF token.

**CORS.** auth-server allows only the origins in `ALLOWED_ORIGINS` (for example `http://localhost:5173` for a future UI), with `credentials: true`. It **never reflects** an arbitrary `Origin`: a reflected origin combined with credentials would let any site read responses, including a freshly created `client_secret`. order-service has no CORS because it isn't browser-facing.

**Logout.** `POST /auth/logout` clears both cookies. The JWT is stateless, so a copy taken before logout still works until `exp` (at most 15 min). That's acceptable for the POC, because HttpOnly makes taking a copy hard. A `jti` denylist would close the gap (out of scope).

**Localhost note.** Cookies ignore ports, so on localhost the browser also sends `access_token` to order-service on :3002. order-service ignores cookies, and its `aud` check would reject the token anyway.

**No refresh token.** After 15 minutes the user logs in again. The refresh-token rotation from the earlier `jwks-auth-httponlycookie-refreshtoken` POC can be added later.

**Demo with curl.** `curl -c jar -b jar` keeps the cookies. Login also returns `csrf_token` in the body, so scripts can send `X-CSRF-Token` without parsing the cookie jar.

### 6.5 Signing keys, JWKS, discovery
- RS256 with a `kid`. On first boot, auth-server generates one key pair into `signing_keys`.
- `/.well-known/jwks.json` publishes every key whose status is `active` or `retiring`. Key rotation therefore becomes: publish the new key → wait for caches to refresh → sign with the new key → keep the old key until `max token TTL` has passed → remove it. (Stretch goal.)
- order-service uses `jose.createRemoteJWKSet`, which caches keys and refetches when it sees an unknown `kid` (at most once per 30 s cooldown).
- If a refetch fails because auth-server is down, order-service keeps verifying with the **last keys it fetched** and logs a warning. It answers `503 jwks_unavailable` (with `Retry-After`) only when it has never fetched any keys. This is the same choice as the revocation feed in §8.4. `/health` doesn't depend on auth-server.
- `/.well-known/oauth-authorization-server` (RFC 8414) publishes `issuer`, `token_endpoint`, `jwks_uri`, `grant_types_supported: ["client_credentials"]` and `token_endpoint_auth_methods_supported`.

---

## 7. API

### 7.1 auth-server: management (user JWT in an HttpOnly cookie)

Every `POST`/`PUT`/`PATCH`/`DELETE` below also needs the `X-CSRF-Token` header and an allowed `Origin`, if one is sent (§6.4).

| Method | Path | Required permission | Notes |
| --- | --- | --- | --- |
| POST | `/auth/login` | — | email + password. Sets the `access_token` and `csrf_token` cookies. Body: `{ user, csrf_token }`. Origin check only, since there is no JWT yet. |
| POST | `/auth/logout` | Logged in | Clears both cookies |
| GET  | `/v1/me` | — | Memberships, `is_primary_owner` and effective permissions per team |
| GET  | `/v1/teams/:teamId` | Any member | Team and its primary owner |
| GET  | `/v1/teams/:teamId/members` | Any member | Members and their roles |
| PATCH | `/v1/teams/:teamId/members/:userId` | **Primary owner** | Body: `{ "role": "admin" }` (or `"owner"`). Not allowed on yourself. |
| GET  | `/v1/teams/:teamId/roles` | Any member | Each role's permissions in this team |
| PUT  | `/v1/teams/:teamId/roles/:role/permissions` | **Primary owner** | Body: `{ "permissions": ["…"] }`. Replaces the role's whole set. |
| GET  | `/v1/teams/:teamId/integrations` | `integrations:read` @ teamId | Integrations with a grant on this team |
| POST | `/v1/integrations` | `integrations:create` @ **every** team in grants, plus the ceiling | Returns `client_secret` once |
| GET  | `/v1/integrations/:id` | `integrations:read` @ **any** granted team | Metadata, grants and secret hints. Never the secret. |
| POST | `/v1/integrations/:id/rotate-secret` | `integrations:rotate` @ **every** granted team | Body: `{ "grace_period_seconds": 0..86400 }`, default 3600 |
| POST | `/v1/integrations/:id/revoke` | `integrations:revoke` @ **any** granted team | Body: `{ "reason": "…" }`. Idempotent and terminal. |
| GET  | `/v1/teams/:teamId/audit-logs` | `integrations:read` @ teamId | Stretch goal |

There is **no `PUT`/`PATCH`/`DELETE`** on integrations. Revoke is a `POST` state transition rather than a `DELETE` because the record stays for auditing.

### 7.2 auth-server: OAuth & public
| Method | Path | Notes |
| --- | --- | --- |
| POST | `/oauth/token` | §6.2 |
| GET  | `/.well-known/jwks.json` | Public keys |
| GET  | `/.well-known/oauth-authorization-server` | Discovery |

### 7.3 auth-server: internal
| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| GET | `/internal/v1/revocations` | `X-Internal-Key` header (shared secret for the POC; mTLS or network policy in production). Missing or wrong → `401 internal_key_invalid`. | `{ "window_seconds": 360, "revocations": [{ integration_id, tokens_valid_after }] }` for entries where `tokens_valid_after > now() - window`. The window is the token TTL plus 60 s for clock skew and poll delay. `Cache-Control: no-store`; no CORS. |

### 7.4 order-service (Bearer integration token)
| Method | Path | Required permission on `:teamId` |
| --- | --- | --- |
| GET  | `/v1/me` | Any valid token. Returns what order-service read from it: integration id, client_id, `teams`, and the token's id and expiry. A debugging aid for partner developers. |
| GET  | `/v1/teams/:teamId/orders` | `orders:read` |
| GET  | `/v1/teams/:teamId/orders/:orderId` | `orders:read` |
| POST | `/v1/teams/:teamId/orders` | `orders:write` |
| POST | `/v1/teams/:teamId/orders/:orderId/cancel` | `orders:cancel` |

- **List**: newest first, with optional `?status=pending|paid|cancelled` and `?limit=1..100` (default 50). No pagination in the POC.
- **Create**: `{ "customer_name": "…", "total_amount": "12.50" }`. Unknown fields are a 400, so a body `team_id` or `status` is refused rather than ignored. Responses always send `total_amount` as a string (Postgres `numeric`), never a float. `201` + `Location`; the number (`ORD-0004`) comes from the per-team counter.
- **Cancel**: `pending → cancelled` in one conditional `UPDATE`. Cancelling an already-cancelled order returns 200 unchanged, so a client can retry safely. A paid order gives `409 order_not_cancellable`.
- An order id that is malformed, missing or in **another team** gets the same `404 order_not_found`.

### 7.5 Create integration

```http
POST /v1/integrations
Cookie: access_token=<alice user JWT>; csrf_token=<t>
X-CSRF-Token: <t>
Origin: http://localhost:5173
Content-Type: application/json

{
  "name": "ERP Sync",
  "grants": [
    { "team_id": "<alpha>", "permissions": ["orders:read", "orders:write", "orders:cancel"] },
    { "team_id": "<beta>",  "permissions": ["orders:read"] }
  ]
}
```

```jsonc
// 201 Created, Cache-Control: no-store
{
  "id": "6f1c…",
  "client_id": "int_3kT9…",
  "client_secret": "sk_int_Vx…",      // only ever returned here (and on rotate)
  "name": "ERP Sync",
  "status": "active",
  "grants": [ … same as request … ],
  "created_at": "2026-12-12T10:00:00Z"
}
```

Validation, in order:
1. `name` is 1–100 characters after trimming.
2. `grants` has 1–10 entries, and each `team_id` appears once.
3. Each `permissions` list is non-empty with no duplicates, and every key exists with `kind = 'api'`.
4. The policy in §4.4 holds for each team. If it fails, the call returns 403 naming the first failing team and permission, and **writes nothing**.
5. One transaction inserts the integration, its grants, the secret hash and the audit row.

### 7.6 Error format
- Management and order APIs return **RFC 9457** `application/problem+json` with a machine-readable `code`. Examples: `insufficient_team_permission`, `grant_exceeds_ceiling`, `team_not_granted`, `integration_revoked`, `primary_owner_required`, `cannot_change_own_role`, `csrf_token_invalid`, `origin_not_allowed`.
- `/oauth/token` returns the RFC 6749 shape: `{ "error": "invalid_client", "error_description": "…" }`.
- order-service 401 and 403 responses also set `WWW-Authenticate: Bearer error="invalid_token"` or `error="insufficient_scope"` (RFC 6750).

---

## 8. Lifecycle

In every diagram below, a management call by a user carries the `access_token` cookie plus `X-CSRF-Token` and passes the checks in §6.4 first. Responses that contain a `client_secret` are sent with `Cache-Control: no-store`.

### 8.0 States

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Active: create (grants fixed forever)
    Active --> Active: rotate secret
    Active --> Revoked: revoke
    Revoked --> [*]
```

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Current: created / rotated in
    Current --> Grace: rotated out (grace > 0)
    Current --> Expired: rotated out (grace = 0)
    Grace --> Expired: expires_at passed or rotated again
    Current --> Revoked: integration revoked
    Grace --> Revoked: integration revoked
```

### 8.1 Create integration

```mermaid
sequenceDiagram
    autonumber
    actor U as alice
    participant A as auth-server
    participant DB as auth_db
    U->>A: POST /auth/login
    A-->>U: Set-Cookie access_token (HttpOnly) and csrf_token
    U->>A: POST /v1/integrations (cookie + X-CSRF-Token)
    A->>A: verify cookie JWT, Origin, sha256(X-CSRF-Token) = csrf_hash
    A->>DB: memberships + role permissions for every team in grants
    A->>A: policy: create @ EVERY team, permissions within ceiling
    alt any check fails
        A-->>U: 403 problem+json (team, permission)
    else ok
        A->>DB: BEGIN, integration, grants, secret hash, audit, COMMIT
        A-->>U: 201 client_id + client_secret (shown once)
    end
```

### 8.2 Get token & call the API

```mermaid
sequenceDiagram
    autonumber
    participant C as Integration client
    participant A as auth-server
    participant DB as auth_db
    participant O as order-service
    C->>A: POST /oauth/token (Basic client_id:secret)
    A->>DB: integration by client_id (active) + valid secrets
    A->>A: sha256 + timingSafeEqual
    A->>DB: load grants, set last_used_at
    A-->>C: access_token (RS256, kid, 5 min)
    C->>O: GET /v1/teams/alpha/orders (Bearer)
    O->>A: GET /.well-known/jwks.json (cold cache or unknown kid only)
    O->>O: verify signature, iss, aud, exp, typ
    O->>O: revocation check (sub, iat)
    O->>O: teams[alpha] includes orders:read?
    O-->>C: 200 orders WHERE team_id = alpha
```

### 8.3 Rotate secret

```mermaid
sequenceDiagram
    autonumber
    actor U as alice
    participant A as auth-server
    participant DB as auth_db
    U->>A: POST /v1/integrations/:id/rotate-secret (grace_period_seconds)
    A->>DB: BEGIN, SELECT integration FOR UPDATE (must be active)
    A->>A: policy: rotate @ EVERY granted team
    A->>DB: expire any secret already in grace
    A->>DB: current secret expires_at = now + grace
    A->>DB: insert new secret hash
    opt grace = 0 (secret compromised)
        A->>DB: tokens_valid_after = now
    end
    A->>DB: audit integration.secret_rotated, COMMIT
    A-->>U: 200 new client_secret (shown once) + old_secret_expires_at
```

```jsonc
// 200, Cache-Control: no-store
{
  "id": "6f1c…", "client_id": "int_3kT9…",
  "client_secret": "sk_int_Nw…",                                // the NEW secret, shown once
  "grace_period_seconds": 3600,
  "previous_secret": { "hint": "oLl0", "expires_at": "…" },     // when the old one stops working
  "tokens_valid_after": null                                    // set only when grace = 0
}
```

- With grace > 0, the partner deploys the new secret while the old one still works, then watches `last_used_at` on the old secret.
- With grace = 0, the old secret stops working immediately, **and** tokens already minted with it are rejected.
- Rotating again while a secret is still in grace expires that secret at once, so there are never more than 2 valid secrets.
- `FOR UPDATE` serializes concurrent rotate and revoke calls on the same integration. Without it, 10 concurrent rotations left 9 valid secrets and one 500 from the one-current unique index.
- 403 names the first granted team where the caller lacks `integrations:rotate` (a denied audit row is written). Someone in none of its teams gets the detail endpoint's 404. A revoked integration gives `409 integration_revoked`.
- **`iat` vs `tokens_valid_after`.** `iat` has 1-second resolution, but `tokens_valid_after` has microseconds. A token issued in the same second as a grace-0 rotation would otherwise look older than the rotation and be refused. So `/oauth/token` gives it `iat = floor(tokens_valid_after) + 1 s` (at most 1 s ahead of the clock). Tokens from before the rotation keep their real `iat` and stay refused.

### 8.4 Revoke & propagation

```mermaid
sequenceDiagram
    autonumber
    actor U as carol (owner of Beta)
    participant A as auth-server
    participant DB as auth_db
    participant O as order-service
    participant C as Integration client
    U->>A: POST /v1/integrations/:id/revoke (reason)
    A->>A: policy: revoke @ ANY granted team
    A->>DB: status=revoked, tokens_valid_after=now, revoke all secrets, audit
    A-->>U: 200
    C->>A: POST /oauth/token
    A-->>C: 401 invalid_client
    loop every 10s
        O->>A: GET /internal/v1/revocations
        A-->>O: integration_id + tokens_valid_after
    end
    C->>O: GET /v1/teams/alpha/orders (old, unexpired token)
    O-->>C: 401 invalid_token
```

The revoke itself (auth-server):
- `POST /v1/integrations/:id/revoke` with `{ "reason": "…" }` (optional, at most 500 characters). The integration row is locked with `FOR UPDATE`, like rotate. One `UPDATE` sets `status`, `revoked_at/by`, `revoke_reason` and `tokens_valid_after`, because the `integrations_revoked_is_final` trigger refuses any later change. The valid secrets get `revoked_at`; expired ones keep their history. An audit row records the reason and the revoked secret hints.
- **Idempotent.** Revoking a revoked integration changes nothing, writes no audit row, and returns the same 200 body (the integration as the detail endpoint shows it, plus `tokens_valid_after`). A rotate after a revoke gets `409 integration_revoked`.
- **ANY team.** Someone in none of its teams gets the detail endpoint's 404. A member with `integrations:revoke` in none of them gets 403 and a denied audit row.

How propagation works:
- order-service keeps an in-memory map `integration_id → tokens_valid_after` and rejects any token where `iat ≤ tokens_valid_after`.
- **The denylist only needs to cover one token TTL.** After 5 minutes every older token has expired anyway, so the feed returns only recent entries and the map prunes itself.
- Each answer **replaces** order-service's list, so entries that age out of the window disappear without any pruning code. An entry stays in the feed about a minute longer than the last token it blocks: in the step 19 check, the token expired at 01:57:13 and its entry left at 01:58:10.
- The check is `iat ≤ tokens_valid_after`: whole seconds against milliseconds. A token from the same second as the revoke was issued before it. Tokens issued after it get an `iat` in the next second (§8.3), so they pass.
- Worst-case revocation delay is the poll interval (10s). If auth-server is unreachable, order-service keeps its last list and logs a warning, so the worst case becomes the token TTL (5 min). This is a deliberate choice: keep serving with a slightly stale list rather than fail every request.
- **No list yet** (just restarted and the feed is unreachable or refuses the key) → `503 revocations_unavailable` with `Retry-After`. Accepting every token then would undo every revocation of the last 5 minutes. A cold JWKS cache gets the same answer (§6.5).
- The per-request cost is one in-memory `Map` lookup: no call to auth-server and no DB query.

### 8.5 Change a role's permissions (primary owner)

```mermaid
sequenceDiagram
    autonumber
    actor P as alice (primary owner of Alpha)
    actor B as bob (admin of Alpha)
    participant A as auth-server
    participant DB as auth_db
    P->>A: PUT /v1/teams/alpha/roles/admin/permissions (adds orders:cancel)
    A->>DB: is alice the primary owner of Alpha?
    alt not the primary owner
        A-->>P: 403 primary_owner_required
    else ok
        A->>DB: BEGIN, replace admin permissions for Alpha, audit with before and after, COMMIT
        A-->>P: 200 new permission set
    end
    B->>A: POST /v1/integrations (Alpha: orders:cancel)
    A->>DB: read bob's permissions (no cache, no re-login)
    A-->>B: 201, the ceiling went up immediately
    Note over A,DB: Existing integrations' grants are never touched
```

Changing a member's role follows the same shape: a primary-owner check, then one transaction plus an audit row. The audit actions are `team.member_role_changed` and `team.role_permissions_changed`.

---

## 9. order-service request pipeline

1. **Extract** `Authorization: Bearer …`. If missing → 401.
2. **Verify** with `jwtVerify(token, JWKS, { issuer, audience: "order-service", algorithms: ["RS256"], typ: "at+jwt" })`. If invalid → 401. Pinning the algorithm blocks alg-confusion attacks.
3. **Revocation check**: `iat ≤ revoked[sub]` → 401 `token_revoked` (`WWW-Authenticate: Bearer error="invalid_token"`). No list loaded yet → 503 `revocations_unavailable` (§8.4).
4. **Team guard**: take `teamId` from the path. If `payload.teams[teamId]` is missing → 403 `team_not_granted`.
5. **Permission guard**: `requirePermission("orders:read")` against `payload.teams[teamId]`. If missing → 403 `insufficient_scope`.
6. **Handler**: every SQL statement includes `WHERE team_id = $teamId`, using the *verified* path value and never a value from the body. Lookups by ID use `(id, team_id)`, so an Alpha token cannot read a Beta order by guessing its ID (IDOR).

---

## 10. Threats → mitigations

| Threat | Mitigation |
| --- | --- |
| Privilege escalation when creating | Create needs the permission in ALL teams, plus the per-team ceiling (§4.4) |
| Gaining another team's access through rotation | Rotate needs ALL teams |
| DB dump leaks secrets | Only SHA-256 hashes are stored |
| Secret leaks in the wild | Rotate with grace 0 + `tokens_valid_after`. The `sk_int_` prefix makes leaks scannable. |
| Brute force on `/oauth/token` | 256-bit secrets, rate limit, generic `invalid_client`, constant-time compare |
| Token used after revoke | 5-minute TTL + denylist poll every 10s |
| User token used on the data API, or the reverse | Different `aud`, plus a `typ` check. order-service never reads cookies. |
| XSS steals the user JWT | HttpOnly cookie, and the JWT never appears in a response body. XSS can still *act* as the user while the page is open; production would add a strict CSP. |
| CSRF: another site triggers create, rotate or revoke | `SameSite=Strict`, Origin allowlist, and an `X-CSRF-Token` bound to the JWT (§6.4) |
| Login CSRF (victim gets logged into the attacker's account) | Origin check on `/auth/login` |
| A misconfigured CORS lets any site read responses, such as a new `client_secret` | A fixed `ALLOWED_ORIGINS` list with `credentials: true`, and the `Origin` is never reflected |
| A secret or token is left in a browser or proxy cache | `Cache-Control: no-store` |
| A subdomain overwrites the session cookie | Production: the `__Host-` cookie prefix |
| Cross-team data access (IDOR) | Team taken from the verified path, and every query scoped by `team_id` |
| Grants changed after create | No endpoint + DB trigger |
| Algorithm confusion / `alg: none` | `algorithms: ["RS256"]` pinned |
| A regular owner promotes people or edits permissions | Governance is checked against `teams.primary_owner_user_id`, not against a role permission |
| The primary owner delegates governance by mistake | Governance actions aren't in the permission catalog, so no role can be given them |
| A bad permission edit locks the team out | The primary owner always holds every permission |
| The primary owner leaves | **Known gap.** The primary owner is fixed when the team is created and there is no transfer, so nobody can change roles in that team again. Production would need a platform-admin recovery flow. |
| A role edit silently widens or narrows a partner's access | Integration grants are a snapshot, and role edits never touch them |
| No trail of who did what | `audit_logs` records lifecycle events and denied attempts |

---

## 11. Planned project layout

```
open-api/rest-integration/
├── DESIGN.md
├── docker-compose.yml            # postgres:17, host port 5433, mounts db/ into initdb
├── .env.example
├── db/
│   ├── 00_init.sh                # roles + DBs, then runs auth/*.sql and order/*.sql
│   ├── auth/  01_schema.sql  02_seed.sql
│   └── order/ 01_schema.sql  02_seed.sql
├── demo/demo.sh                  # the 28 scenarios of §12 against the running services: PASS/FAIL, exit code
├── auth-server/                  # :3001
│   ├── package.json  tsconfig.json
│   └── src/
│       ├── index.ts  config.ts  db.ts
│       ├── signing/         signing-keys.ts, jwks.route.ts, discovery.route.ts
│       ├── middleware/      authenticate-user.ts (reads cookie), csrf.ts, origin-check.ts, require-team-member.ts (non-member → 404), require-permission.ts (member without it → 403), error-handler.ts
│       ├── modules/
│       │   ├── auth/            auth.route.ts (login, logout), user-token.ts (sign + verify)
│       │   ├── me/              me.route.ts
│       │   ├── teams/           teams.route.ts, teams.repo.ts, policy.ts (primary-owner checks)
│       │   ├── integrations/    integrations.route.ts, integrations.repo.ts, policy.ts (+ policy.test.ts), schemas.ts
│       │   ├── oauth/           token.route.ts, client-auth.ts, integration-token.ts (teams claim + sign), oauth.repo.ts, oauth-error.ts (+ oauth.test.ts)
│       │   └── internal/        revocations.route.ts
│       └── lib/             secrets.ts (generate/hash/compare), audit.ts, permissions.ts (effective permissions), cookies.ts (names + attributes), rate-limit.ts (in-memory fixed window), internal-key.ts (X-Internal-Key check)
├── order-service/                # :3002
│   ├── package.json  tsconfig.json
│   └── src/
│       ├── index.ts  app.ts  config.ts  db.ts
│       ├── auth/            jwks.ts (cached keys + last-known-good fallback), verify-token.ts, authenticate.ts, team-guard.ts (teamGuard + requirePermission), revocation-cache.ts
│       ├── routes/          health.route.ts, me.route.ts
│       ├── middleware/      request-log.ts, error-handler.ts
│       ├── lib/             problem.ts
│       └── orders/          routes.ts, repo.ts (every query has team_id = $1), schemas.ts
└── demo/
    └── scenarios.http            # or demo.sh with curl, runs §12 in order
```

| Concern | Choice | Why |
| --- | --- | --- |
| Runtime | Node 22 + TypeScript (`tsx` in dev) | |
| HTTP | Express 5 | Async errors reach the error handler natively |
| JWT / JWKS | `jose` | Same library as the earlier POCs |
| DB | `pg` + raw SQL | You can see every query; no ORM magic |
| Migrations | SQL files in `docker-entrypoint-initdb.d` | Zero tooling for a POC |
| Validation | `zod` | Request schemas are also the TypeScript types |
| Cookies / CORS | `cookie-parser`, `cors` | Same as the earlier cookie POCs |
| Hashing | `node:crypto` (`scrypt` for passwords, `sha256` for secrets) | No native dependencies |

The two services stay **independent**, with no shared package. The few permission constants are duplicated on purpose, so each service stays deployable on its own.

---

## 12. Demo scenarios (acceptance tests)

`demo/demo.sh` runs all 28 against the running services and prints PASS or FAIL for each (STEPS.md, "How to run").

| # | Actor | Action | Expected |
| --- | --- | --- | --- |
| 1  | alice | Create **ERP Sync**: Alpha `[read, write, cancel]`, Beta `[read]` | 201 + secret |
| 2  | alice | Create with Beta `[orders:cancel]` | 403 `grant_exceeds_ceiling` (alice is an admin in Beta) |
| 3  | bob   | Create with a grant on Beta | 403 (bob is not a member of Beta) |
| 4  | bob   | Create with Alpha `[orders:cancel]` | 403 `grant_exceeds_ceiling` |
| 5  | bob   | Create **POS Alpha**: Alpha `[orders:read]` | 201 |
| 6  | ERP Sync | `POST /oauth/token` | 200, token holds `teams{alpha, beta}` |
| 7  | ERP Sync | `GET /v1/teams/alpha/orders` | 200, Alpha orders only |
| 8  | ERP Sync | `POST /v1/teams/beta/orders` | 403 `insufficient_scope` |
| 9  | POS Alpha | `GET /v1/teams/beta/orders` | 403 `team_not_granted` |
| 10 | POS Alpha | `GET /v1/teams/alpha/orders/<a Beta order id>` | 404 (IDOR blocked) |
| 11 | carol | Rotate ERP Sync | 403 (also needs rotate in Alpha) |
| 12 | alice | Rotate ERP Sync, grace 3600 | Old and new secrets both work |
| 13 | alice | Rotate ERP Sync, grace 0 | Old secret → `invalid_client`; older tokens → 401 within 10s |
| 14 | bob   | Revoke POS Alpha | 403 (admins have no revoke) |
| 15 | carol | Revoke ERP Sync | 200. New token → `invalid_client`; existing token → 401 within 10s |
| 16 | anyone | `PATCH /v1/integrations/:id`, or SQL `UPDATE integration_grants` | 404 / DB error |
| 17 | user JWT | Copy the JWT out of the cookie and call order-service with it as a Bearer token | 401 (wrong audience) |
| 18 | dave (owner, not primary) | Change bob's role in Alpha | 403 `primary_owner_required` |
| 19 | dave | Edit Alpha's admin permissions | 403 `primary_owner_required` |
| 20 | alice | Change her own role in Alpha to admin | 409 `cannot_change_own_role` |
| 21 | alice | Add `orders:cancel` to Alpha's admin role | 200. bob can now create Alpha `[orders:cancel]` without logging in again (compare #4). |
| 22 | alice | Remove `integrations:create` from Alpha's admin role | bob's create → 403. **POS Alpha keeps working**, because its grants are a snapshot. |
| 23 | alice | Remove `integrations:revoke` from Alpha's owner role | dave's revoke of POS Alpha → 403. alice's revoke → 200, because the primary owner always has every permission. |
| 24 | carol (primary owner of Beta) | Edit Alpha's roles | 404 (carol is not a member of Alpha) |
| 25 | alice | `POST /v1/integrations` with the cookie but no `X-CSRF-Token` | 403 `csrf_token_invalid` |
| 26 | alice | `POST /v1/integrations` with `Origin: http://evil.example` | 403 `origin_not_allowed` |
| 27 | alice | Send the JWT as `Authorization: Bearer` with no cookie, to the management API | 401 (the management API reads only the cookie) |
| 28 | alice | `POST /auth/logout`, then `GET /v1/me` | Cookies cleared → 401 |

---

## 13. Build order

1. **Infra**: docker compose, schemas and seed data for both DBs.
2. **auth-server base**: config, DB pool, error handler, signing keys, JWKS, discovery, `/auth/login` and `/auth/logout` (cookies), the CSRF, Origin and CORS middleware, and `/v1/me` with effective permissions.
3. **Team governance**: members, roles, primary-owner checks.
4. **Create integration**: policy, transaction, audit, list and detail endpoints.
5. **`/oauth/token`**.
6. **order-service**: JWKS verification, team guard, permission guard, orders endpoints.
7. **Rotate + revoke**: revocation feed and the order-service poller.
8. **Demo**: `demo/scenarios.http` covering §12.

---

## 14. Decisions to confirm before coding

| # | Decision (chosen) | Alternative |
| --- | --- | --- |
| D1 | **One token covers all granted teams**, and the client picks the team in the URL | One token per team (the client passes the team at `/oauth/token`). That gives a smaller blast radius, but the client must manage more tokens. |
| D2 | **Revoke = the whole integration**, by any granted team that holds `integrations:revoke` | Per-team "detach". That is a permission update, which the brief rules out. |
| D3 | Admins **cannot revoke** and **cannot grant `orders:cancel`** (shows the 403s) | Any matrix; it is only seed data |
| D4 | The management API lives **inside auth-server** | A separate integration-service in front of the token issuer |
| D5 | Rotation grace defaults to 1h, max 24h | Stripe-like 7 days |
| D6 | **Decided:** the user JWT is stored in an **HttpOnly cookie** (`SameSite=Strict`), with CSRF protection. Integrations keep using Bearer tokens. | — |
| D7 | The primary owner is a **column on `teams`**, which guarantees exactly one | A `primary_owner` role, or an `is_primary` flag on `team_members`. Both need extra constraints to guarantee exactly one per team. |
| D8 | The primary owner **always has every permission** in the team | The primary owner gets only what the owner role holds, and can lock themselves out |
| D9 | "Update permission" means editing a **role's** permissions **per team**. There are no per-user overrides. | Per-user permissions, which would need a `member_permissions` table and more complicated effective-permission logic |
| D10 | **Role edits don't change existing integrations** | Re-check grants against the creator's new ceiling and flag or revoke. That gets messy, because integrations belong to teams, not people. |