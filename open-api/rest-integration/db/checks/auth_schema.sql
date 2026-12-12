-- Tries to break every rule in db/auth/01_schema.sql.
-- Everything runs in ONE transaction that is rolled back at the end, so it
-- leaves no data behind. Safe to run any time (also after the seed).
--
-- Run:
--   docker compose exec -T postgres psql -U auth_app -d auth_db -q -v ON_ERROR_STOP=1 \
--     -f /docker-entrypoint-initdb.d/checks/auth_schema.sql 2>&1 | grep -oE '(PASS|FAIL|ALL).*'
--
-- Fixture ids (easy to spot):
--   alice (primary owner) a11ce000-0000-0000-0000-000000000000
--   bob   (admin)         b0b00000-0000-0000-0000-000000000000
--   team                  7ea70000-0000-0000-0000-000000000000
--   integration           1a7e0000-0000-0000-0000-000000000000

\o /dev/null
-- ^ hide query results; the PASS / FAIL lines are NOTICEs and still show

BEGIN;

-- The statement MUST fail. Prints PASS with the database's own message.
CREATE FUNCTION pg_temp.expect_error(label text, stmt text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    EXECUTE stmt;
  EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'PASS  blocked  %  ->  %', label, SQLERRM;
    RETURN;
  END;
  RAISE EXCEPTION 'FAIL  % (should have been blocked)', label;
END $$;

-- The statement MUST succeed.
CREATE FUNCTION pg_temp.expect_ok(label text, stmt text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE stmt;
  RAISE NOTICE 'PASS  allowed  %', label;
END $$;

-- ---------------------------------------------------------------- fixture
INSERT INTO roles (name) VALUES ('owner'), ('admin') ON CONFLICT DO NOTHING;
INSERT INTO permissions (key, kind, description) VALUES
  ('orders:read',         'api',        'read orders'),
  ('integrations:create', 'management', 'create integrations')
ON CONFLICT DO NOTHING;

INSERT INTO users (id, email, name, password_hash) VALUES
  ('a11ce000-0000-0000-0000-000000000000', 'check-alice@example.test', 'alice', 'x'),
  ('b0b00000-0000-0000-0000-000000000000', 'check-bob@example.test',   'bob',   'x');

-- team first, members second: allowed because the FK is deferred
INSERT INTO teams (id, name, primary_owner_user_id) VALUES
  ('7ea70000-0000-0000-0000-000000000000', 'check-team', 'a11ce000-0000-0000-0000-000000000000');
INSERT INTO team_members (team_id, user_id, role) VALUES
  ('7ea70000-0000-0000-0000-000000000000', 'a11ce000-0000-0000-0000-000000000000', 'owner'),
  ('7ea70000-0000-0000-0000-000000000000', 'b0b00000-0000-0000-0000-000000000000', 'admin');

INSERT INTO integrations (id, client_id, name, created_by) VALUES
  ('1a7e0000-0000-0000-0000-000000000000', 'int_AAAAAAAAAAAAAAAAAAAAAA', 'check-integration',
   'a11ce000-0000-0000-0000-000000000000');
INSERT INTO integration_grants (integration_id, team_id, permission) VALUES
  ('1a7e0000-0000-0000-0000-000000000000', '7ea70000-0000-0000-0000-000000000000', 'orders:read');
INSERT INTO integration_secrets (integration_id, secret_hash, secret_hint, created_by) VALUES
  ('1a7e0000-0000-0000-0000-000000000000', repeat('a', 64), 'aaaa', 'a11ce000-0000-0000-0000-000000000000');
INSERT INTO audit_logs (actor_type, actor_id, action) VALUES
  ('user', 'a11ce000-0000-0000-0000-000000000000', 'check.fixture');

-- Run the deferred FK check NOW instead of at COMMIT (we never commit).
-- From here on, every constraint is checked immediately.
SELECT pg_temp.expect_ok('fixture passes every constraint, including the deferred FK',
  'SET CONSTRAINTS ALL IMMEDIATE');

-- ---------------------------------------------------------------- primary owner
SELECT pg_temp.expect_error('demote the primary owner', $$
  UPDATE team_members SET role = 'admin' WHERE user_id = 'a11ce000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_error('remove the primary owner from the team', $$
  DELETE FROM team_members WHERE user_id = 'a11ce000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_error('transfer primary ownership', $$
  UPDATE teams SET primary_owner_user_id = 'b0b00000-0000-0000-0000-000000000000'
  WHERE id = '7ea70000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_error('create a team whose primary owner is not a member', $$
  INSERT INTO teams (name, primary_owner_user_id)
  VALUES ('ghost', 'b0b00000-0000-0000-0000-000000000000') $$);

SELECT pg_temp.expect_ok('promote a regular member to owner', $$
  UPDATE team_members SET role = 'owner' WHERE user_id = 'b0b00000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_ok('demote that member back to admin', $$
  UPDATE team_members SET role = 'admin' WHERE user_id = 'b0b00000-0000-0000-0000-000000000000' $$);

-- ---------------------------------------------------------------- integration grants
SELECT pg_temp.expect_error('UPDATE a grant', $$
  UPDATE integration_grants SET permission = 'orders:read'
  WHERE integration_id = '1a7e0000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_error('DELETE a grant', $$
  DELETE FROM integration_grants WHERE integration_id = '1a7e0000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_error('grant a management permission to an integration', $$
  INSERT INTO integration_grants (integration_id, team_id, permission)
  VALUES ('1a7e0000-0000-0000-0000-000000000000', '7ea70000-0000-0000-0000-000000000000',
          'integrations:create') $$);

-- ---------------------------------------------------------------- secrets
SELECT pg_temp.expect_error('add a second CURRENT secret', $$
  INSERT INTO integration_secrets (integration_id, secret_hash, secret_hint, created_by)
  VALUES ('1a7e0000-0000-0000-0000-000000000000', repeat('b', 64), 'bbbb',
          'a11ce000-0000-0000-0000-000000000000') $$);

SELECT pg_temp.expect_ok('rotation part 1: the current secret gets an expiry (grace period)', $$
  UPDATE integration_secrets SET expires_at = now() + interval '1 hour'
  WHERE integration_id = '1a7e0000-0000-0000-0000-000000000000' AND expires_at IS NULL $$);

SELECT pg_temp.expect_ok('rotation part 2: now a new current secret fits', $$
  INSERT INTO integration_secrets (integration_id, secret_hash, secret_hint, created_by)
  VALUES ('1a7e0000-0000-0000-0000-000000000000', repeat('b', 64), 'bbbb',
          'a11ce000-0000-0000-0000-000000000000') $$);

-- ---------------------------------------------------------------- revoke
SELECT pg_temp.expect_error('mark revoked without revoked_at / revoked_by', $$
  UPDATE integrations SET status = 'revoked' WHERE id = '1a7e0000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_ok('revoke properly', $$
  UPDATE integrations
  SET status = 'revoked', revoked_at = now(), tokens_valid_after = now(),
      revoked_by = 'a11ce000-0000-0000-0000-000000000000'
  WHERE id = '1a7e0000-0000-0000-0000-000000000000' $$);

SELECT pg_temp.expect_error('un-revoke', $$
  UPDATE integrations SET status = 'active', revoked_at = NULL, revoked_by = NULL
  WHERE id = '1a7e0000-0000-0000-0000-000000000000' $$);

-- ---------------------------------------------------------------- audit log
SELECT pg_temp.expect_error('edit an audit row', $$
  UPDATE audit_logs SET action = 'tampered' WHERE action = 'check.fixture' $$);

SELECT pg_temp.expect_error('delete an audit row', $$
  DELETE FROM audit_logs WHERE action = 'check.fixture' $$);

-- ---------------------------------------------------------------- signing keys
SELECT pg_temp.expect_error('two active signing keys', $$
  INSERT INTO signing_keys (kid, alg, public_jwk, private_key_pem, status) VALUES
    ('check-1', 'RS256', '{}', 'x', 'active'),
    ('check-2', 'RS256', '{}', 'x', 'active') $$);

DO $$ BEGIN RAISE NOTICE 'ALL CHECKS PASSED (rolling back, nothing is saved)'; END $$;
ROLLBACK;
