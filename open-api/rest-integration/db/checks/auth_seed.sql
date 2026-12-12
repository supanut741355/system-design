-- Shows every member's EFFECTIVE permissions in every team, using the formula
-- from DESIGN.md §4.1:
--   primary owner        -> every permission in the catalog
--   member with role R   -> team_role_permissions(team, R)
--   not a member         -> nothing (no row)
--
-- Read-only. Run:
--   docker compose exec -T postgres psql -U auth_app -d auth_db -f /docker-entrypoint-initdb.d/checks/auth_seed.sql

SELECT t.name                                                        AS team,
       u.name                                                        AS member,
       m.role,
       CASE WHEN t.primary_owner_user_id = u.id THEN 'yes' ELSE '' END AS primary_owner,
       count(*)                                                      AS n,
       string_agg(ep.permission, ', ' ORDER BY ep.permission)        AS effective_permissions
FROM team_members m
JOIN teams t ON t.id = m.team_id
JOIN users u ON u.id = m.user_id
CROSS JOIN LATERAL (
  -- primary owner: the whole catalog
  SELECT p.key AS permission
  FROM permissions p
  WHERE t.primary_owner_user_id = m.user_id
  UNION                                   -- UNION also removes duplicates
  -- everyone: what their role has in THIS team
  SELECT trp.permission
  FROM team_role_permissions trp
  WHERE trp.team_id = m.team_id AND trp.role = m.role
) AS ep
GROUP BY t.name, u.name, u.id, m.role, t.primary_owner_user_id
ORDER BY t.name, u.name;
