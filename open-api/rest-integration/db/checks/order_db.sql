-- Checks for order_db (db/order/01_schema.sql + 02_seed.sql).
-- Runs in ONE transaction that is rolled back, so it leaves no data behind.
--
-- Run:
--   docker compose exec -T postgres psql -U order_app -d order_db -q -v ON_ERROR_STOP=1 \
--     -f /docker-entrypoint-initdb.d/checks/order_db.sql

\set alpha '''a1fa0000-0000-4000-8000-00000000000a'''
\set beta  '''be7a0000-0000-4000-8000-00000000000b'''

BEGIN;

\echo
\echo '== 1. Seeded orders, per team (numbers count per team)'
SELECT CASE team_id WHEN :alpha THEN 'Alpha' WHEN :beta THEN 'Beta' END AS team,
       number, customer_name, total_amount, status
FROM orders
ORDER BY team, number;

\echo '== 2. One new order for each team: each continues ITS OWN counter'
INSERT INTO orders (team_id, customer_name, total_amount) VALUES
  (:alpha, 'check: new Alpha order', 10),
  (:beta,  'check: new Beta order',  20);
SELECT CASE team_id WHEN :alpha THEN 'Alpha' WHEN :beta THEN 'Beta' END AS team,
       number AS new_number
FROM orders
WHERE customer_name LIKE 'check:%'
ORDER BY team;

\echo '== 3. Tenant-scoped lookup of a BETA order id: WHERE id = $id AND team_id = $team'
SELECT 'asked under Alpha (expect 0 -> 404)' AS lookup, count(*) AS rows_found
FROM orders WHERE id = 'be7a0d00-0000-4000-8000-000000000001' AND team_id = :alpha
UNION ALL
SELECT 'asked under Beta  (expect 1)', count(*)
FROM orders WHERE id = 'be7a0d00-0000-4000-8000-000000000001' AND team_id = :beta;

\echo '== 4. Rules'
\o /dev/null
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

SELECT pg_temp.expect_error('negative total', $$
  INSERT INTO orders (team_id, customer_name, total_amount)
  VALUES ('a1fa0000-0000-4000-8000-00000000000a', 'x', -1) $$);

SELECT pg_temp.expect_error('cancelled without cancelled_at', $$
  UPDATE orders SET status = 'cancelled' WHERE id = 'a1fa0d00-0000-4000-8000-000000000002' $$);

SELECT pg_temp.expect_error('two orders with the same number in one team', $$
  INSERT INTO orders (team_id, number, customer_name, total_amount)
  VALUES ('a1fa0000-0000-4000-8000-00000000000a', 'ORD-0001', 'x', 1) $$);
\o

DO $$ BEGIN RAISE NOTICE 'ALL CHECKS PASSED (rolling back, nothing is saved)'; END $$;
ROLLBACK;
