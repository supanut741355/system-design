-- auth_db schema. Applied by db/00_init.sh as auth_app (so auth_app owns everything).
-- Design: DESIGN.md §5.
--
-- Rule of thumb used here:
--   the APP checks rules first and returns friendly errors (403 / 409 ...);
--   the DATABASE enforces the same invariants again, as a safety net against bugs.

CREATE EXTENSION IF NOT EXISTS citext;   -- case-insensitive text, for emails

-- ---------------------------------------------------------------------------
-- Helpers
-- ---------------------------------------------------------------------------

-- Generic "this change is not allowed" trigger function. The message is the
-- trigger's first argument, so one function serves several triggers.
CREATE FUNCTION forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '%', TG_ARGV[0] USING ERRCODE = 'restrict_violation';
END $$;

-- ---------------------------------------------------------------------------
-- Catalog: roles and permissions (rows are inserted by the seed, step 3)
-- ---------------------------------------------------------------------------

CREATE TABLE roles (
  name text PRIMARY KEY                               -- 'owner' | 'admin'
);

CREATE TABLE permissions (
  key         text PRIMARY KEY CHECK (key ~ '^[a-z_]+:[a-z_]+$'),   -- e.g. orders:read
  kind        text NOT NULL CHECK (kind IN ('management', 'api')),
  description text NOT NULL
);

-- ---------------------------------------------------------------------------
-- Tenancy: users, teams, memberships, per-team role matrix
-- ---------------------------------------------------------------------------

CREATE TABLE users (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email         citext NOT NULL UNIQUE,
  name          text NOT NULL,
  password_hash text NOT NULL,                       -- scrypt, written by auth-server
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE teams (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name                  text NOT NULL,
  primary_owner_user_id uuid NOT NULL,                -- exactly one per team
  created_at            timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE team_members (
  team_id    uuid NOT NULL REFERENCES teams (id),
  user_id    uuid NOT NULL REFERENCES users (id),
  role       text NOT NULL REFERENCES roles (name),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_members_user_idx ON team_members (user_id);   -- "which teams am I in?"

-- The primary owner must be a member of the team.
-- teams -> team_members and team_members -> teams point at each other, so this
-- FK is DEFERRED: it is checked at COMMIT, which lets one transaction insert
-- the team first and its first member second.
ALTER TABLE teams
  ADD CONSTRAINT teams_primary_owner_is_member
  FOREIGN KEY (id, primary_owner_user_id) REFERENCES team_members (team_id, user_id)
  DEFERRABLE INITIALLY DEFERRED;

-- No transfer of primary ownership in this POC.
CREATE TRIGGER teams_primary_owner_is_fixed
  BEFORE UPDATE OF primary_owner_user_id ON teams
  FOR EACH ROW
  WHEN (NEW.primary_owner_user_id IS DISTINCT FROM OLD.primary_owner_user_id)
  EXECUTE FUNCTION forbid_change('the primary owner is fixed when the team is created (no transfer)');

CREATE FUNCTION is_primary_owner(p_team uuid, p_user uuid) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM teams WHERE id = p_team AND primary_owner_user_id = p_user)
$$;

-- The primary owner's membership can't be removed, and their role must stay 'owner'.
CREATE FUNCTION protect_primary_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND (NEW.team_id, NEW.user_id) IS DISTINCT FROM (OLD.team_id, OLD.user_id) THEN
    RAISE EXCEPTION 'a membership cannot move to another team or user'
      USING ERRCODE = 'restrict_violation';
  END IF;

  IF TG_OP = 'DELETE' THEN
    IF is_primary_owner(OLD.team_id, OLD.user_id) THEN
      RAISE EXCEPTION 'the primary owner cannot be removed from the team'
        USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN OLD;
  END IF;

  -- INSERT or UPDATE
  IF NEW.role <> 'owner' AND is_primary_owner(NEW.team_id, NEW.user_id) THEN
    RAISE EXCEPTION 'the primary owner must have role owner'
      USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER team_members_protect_primary_owner
  BEFORE INSERT OR UPDATE OR DELETE ON team_members
  FOR EACH ROW EXECUTE FUNCTION protect_primary_owner();

-- Which permissions each role has, per team. Only the primary owner edits this (app rule).
CREATE TABLE team_role_permissions (
  team_id    uuid NOT NULL REFERENCES teams (id),
  role       text NOT NULL REFERENCES roles (name),
  permission text NOT NULL REFERENCES permissions (key),
  PRIMARY KEY (team_id, role, permission)
);

-- ---------------------------------------------------------------------------
-- Integrations
-- ---------------------------------------------------------------------------

CREATE TABLE integrations (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id          text NOT NULL UNIQUE CHECK (client_id ~ '^int_[0-9A-Za-z]{22}$'),
  name               text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
  status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  created_by         uuid NOT NULL REFERENCES users (id),
  created_at         timestamptz NOT NULL DEFAULT now(),
  revoked_at         timestamptz,
  revoked_by         uuid REFERENCES users (id),
  revoke_reason      text,
  tokens_valid_after timestamptz,       -- reject access tokens with iat <= this (revoke / rotate with grace 0)

  -- revoked_* columns are filled exactly when status is 'revoked'
  CONSTRAINT integrations_revoked_fields CHECK (
       (status = 'active'  AND revoked_at IS NULL     AND revoked_by IS NULL)
    OR (status = 'revoked' AND revoked_at IS NOT NULL AND revoked_by IS NOT NULL)
  )
);

-- Revoked is a final state.
CREATE TRIGGER integrations_revoked_is_final
  BEFORE UPDATE ON integrations
  FOR EACH ROW
  WHEN (OLD.status = 'revoked')
  EXECUTE FUNCTION forbid_change('a revoked integration cannot change');

-- One row per (integration, team, permission). The ONLY source of truth for
-- what an integration may do. Written once at create; never updated or deleted.
CREATE TABLE integration_grants (
  integration_id uuid NOT NULL REFERENCES integrations (id),
  team_id        uuid NOT NULL REFERENCES teams (id),
  permission     text NOT NULL REFERENCES permissions (key),
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (integration_id, team_id, permission)
);
CREATE INDEX integration_grants_team_idx ON integration_grants (team_id);   -- "integrations on my team"

CREATE TRIGGER integration_grants_immutable
  BEFORE UPDATE OR DELETE ON integration_grants
  FOR EACH ROW
  EXECUTE FUNCTION forbid_change('integration grants are immutable: revoke the integration and create a new one');

-- Only kind = 'api' permissions can be granted to an integration.
CREATE FUNCTION check_grant_is_api() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM permissions WHERE key = NEW.permission AND kind = 'api') THEN
    RAISE EXCEPTION 'permission % cannot be granted to an integration (kind must be api)', NEW.permission
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER integration_grants_api_only
  BEFORE INSERT ON integration_grants
  FOR EACH ROW EXECUTE FUNCTION check_grant_is_api();

-- Client secrets: only the SHA-256 hash is stored, plus the last 4 chars as a hint.
--   current secret : expires_at IS NULL
--   in grace       : expires_at > now()
--   dead           : expires_at <= now() or revoked_at IS NOT NULL
CREATE TABLE integration_secrets (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  integration_id uuid NOT NULL REFERENCES integrations (id),
  secret_hash    text NOT NULL UNIQUE CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
  secret_hint    text NOT NULL CHECK (length(secret_hint) = 4),
  created_by     uuid NOT NULL REFERENCES users (id),
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz,
  revoked_at     timestamptz,
  last_used_at   timestamptz
);
CREATE INDEX integration_secrets_integration_idx ON integration_secrets (integration_id);

-- At most ONE current secret per integration. (A partial unique index: the
-- uniqueness only applies to rows matching the WHERE.)
CREATE UNIQUE INDEX integration_secrets_one_current
  ON integration_secrets (integration_id)
  WHERE expires_at IS NULL AND revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- Audit log (append-only)
-- ---------------------------------------------------------------------------

CREATE TABLE audit_logs (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at    timestamptz NOT NULL DEFAULT now(),
  actor_type     text NOT NULL CHECK (actor_type IN ('user', 'integration', 'system')),
  actor_id       uuid,
  action         text NOT NULL,                       -- e.g. integration.created
  outcome        text NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'denied')),
  integration_id uuid REFERENCES integrations (id),
  team_ids       uuid[] NOT NULL DEFAULT '{}',
  metadata       jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_logs_team_ids_idx    ON audit_logs USING gin (team_ids);   -- WHERE team_ids @> ARRAY[...]
CREATE INDEX audit_logs_integration_idx ON audit_logs (integration_id);

CREATE TRIGGER audit_logs_append_only
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION forbid_change('audit_logs is append-only');

-- ---------------------------------------------------------------------------
-- JWT signing keys (step 6 generates the first one)
-- ---------------------------------------------------------------------------

CREATE TABLE signing_keys (
  kid             text PRIMARY KEY,
  alg             text NOT NULL CHECK (alg = 'RS256'),
  public_jwk      jsonb NOT NULL,                     -- published at /.well-known/jwks.json
  private_key_pem text NOT NULL,                      -- POC ONLY. Production: KMS / HSM.
  status          text NOT NULL CHECK (status IN ('active', 'retiring', 'retired')),
  created_at      timestamptz NOT NULL DEFAULT now()
);

-- Exactly one key signs new tokens at a time.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (status) WHERE status = 'active';
