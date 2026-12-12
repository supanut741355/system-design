-- auth_db seed data. Applied by db/00_init.sh after 01_schema.sql.
-- Design: DESIGN.md §4.2 (permission catalog + default role matrix) and §4.3 (seed data).
--
-- DEMO USERS (dev only). All four share the password: password123
--   alice@example.com  Alpha: owner (PRIMARY)   Beta: admin
--   bob@example.com    Alpha: admin
--   carol@example.com                           Beta: owner (PRIMARY)
--   dave@example.com   Alpha: owner (not primary)
--
-- Ids are FIXED (not random) because:
--   * order_db (step 4) stores team_id with no cross-database FK, so it must use
--     the same team ids;
--   * the demo (step 20) can use them in URLs.
-- They use the 4xxx / 8xxx digits of a v4 UUID so strict UUID validators accept them.

-- One transaction: teams.primary_owner FK is DEFERRED, so a team can be inserted
-- before its members as long as both are in by COMMIT. Without BEGIN, psql would
-- auto-commit each INSERT and the team insert would fail on its own.
BEGIN;

-- ---------------------------------------------------------------- catalog
INSERT INTO roles (name) VALUES ('owner'), ('admin');

INSERT INTO permissions (key, kind, description) VALUES
  ('integrations:read',   'management', 'See integrations that can access this team'),
  ('integrations:create', 'management', 'Create integrations that can access this team'),
  ('integrations:rotate', 'management', 'Rotate the client secret of an integration'),
  ('integrations:revoke', 'management', 'Revoke an integration (kill switch)'),
  ('orders:read',         'api',        'Read orders'),
  ('orders:write',        'api',        'Create orders'),
  ('orders:cancel',       'api',        'Cancel orders');

-- ---------------------------------------------------------------- users
-- password_hash format: scrypt$N$r$p$<salt base64url>$<hash base64url>
-- Same password, different random salt per user -> different hashes.
INSERT INTO users (id, email, name, password_hash) VALUES
  ('a11ce000-0000-4000-8000-000000000001', 'alice@example.com', 'Alice',
   'scrypt$16384$8$1$4XC14NZud9CaQhE15O7nPg$60YE_2JPswsWRwJAfFPhH0xos8dgo3eUvkFNrPG0EEygAgQsYhUSQGdHFf0o75ntq1QkIQ7tyaoI6aR6G8OUUg'),
  ('b0b00000-0000-4000-8000-000000000002', 'bob@example.com', 'Bob',
   'scrypt$16384$8$1$Yk0PBg1ooqEdHzFC_IUSeg$dF4yxyEGe8eo4m3uR6uN_MMFe2UjFeKlpPsZhefZlqtOZacY7kPUV0DF9bYD1zx2dFHKEP6aTyOyB5Ifn7pUgg'),
  ('ca201000-0000-4000-8000-000000000003', 'carol@example.com', 'Carol',
   'scrypt$16384$8$1$j1sX4Zfecu2f3nh8My4PlQ$504P4noFTMxbP4ldR54Q1p4SP_FU8sYDyv_aPQ5Jg6Ey0JzmlZ5VVBByr958FWz7t82gpIOHkq4m2JSFn1WXHw'),
  ('da7e0000-0000-4000-8000-000000000004', 'dave@example.com', 'Dave',
   'scrypt$16384$8$1$ms8E9Pi3jrZbrbuawIcYjA$V9i90FK988aFAK5AN7XpJojNZ-9IU64xmruV3IGOdcTR_M4B8bmsv0ehK5NLwgthO4gZoPNY3uixsYl4EYPpdw');

-- ---------------------------------------------------------------- teams + members
INSERT INTO teams (id, name, primary_owner_user_id) VALUES
  ('a1fa0000-0000-4000-8000-00000000000a', 'Alpha', 'a11ce000-0000-4000-8000-000000000001'),  -- alice
  ('be7a0000-0000-4000-8000-00000000000b', 'Beta',  'ca201000-0000-4000-8000-000000000003');  -- carol

INSERT INTO team_members (team_id, user_id, role) VALUES
  -- Alpha
  ('a1fa0000-0000-4000-8000-00000000000a', 'a11ce000-0000-4000-8000-000000000001', 'owner'),  -- alice (primary)
  ('a1fa0000-0000-4000-8000-00000000000a', 'b0b00000-0000-4000-8000-000000000002', 'admin'),  -- bob
  ('a1fa0000-0000-4000-8000-00000000000a', 'da7e0000-0000-4000-8000-000000000004', 'owner'),  -- dave
  -- Beta
  ('be7a0000-0000-4000-8000-00000000000b', 'ca201000-0000-4000-8000-000000000003', 'owner'),  -- carol (primary)
  ('be7a0000-0000-4000-8000-00000000000b', 'a11ce000-0000-4000-8000-000000000001', 'admin');  -- alice

-- ---------------------------------------------------------------- role matrix, per team
-- Every team gets its own copy of the DEFAULT matrix (DESIGN.md §4.2).
-- Later the primary owner can change their team's copy without touching other teams.
-- (The primary owner is not in this table: they always get every permission.)
INSERT INTO team_role_permissions (team_id, role, permission)
SELECT t.id, d.role, d.permission
FROM teams t
CROSS JOIN (VALUES
  ('owner', 'integrations:read'),
  ('owner', 'integrations:create'),
  ('owner', 'integrations:rotate'),
  ('owner', 'integrations:revoke'),
  ('owner', 'orders:read'),
  ('owner', 'orders:write'),
  ('owner', 'orders:cancel'),
  ('admin', 'integrations:read'),
  ('admin', 'integrations:create'),
  ('admin', 'integrations:rotate'),
  -- admin: no integrations:revoke  (demo: 403 on revoke)
  ('admin', 'orders:read'),
  ('admin', 'orders:write')
  -- admin: no orders:cancel        (demo: 403 grant_exceeds_ceiling)
) AS d (role, permission);

COMMIT;
