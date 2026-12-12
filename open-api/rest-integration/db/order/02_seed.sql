-- order_db seed data. Applied by db/00_init.sh after 01_schema.sql.
--
-- team_id values are the SAME fixed ids as in db/auth/02_seed.sql:
--   Alpha  a1fa0000-0000-4000-8000-00000000000a
--   Beta   be7a0000-0000-4000-8000-00000000000b
-- Order ids are fixed too, so the demo can try to read a Beta order with an
-- Alpha token (scenario 10, expect 404):
--   a1fa0d00-...  = Alpha orders      be7a0d00-...  = Beta orders
--
-- "number" is left out: the orders_set_number trigger fills it per team,
-- in insert order (ORD-0001, ORD-0002, ...).

BEGIN;

INSERT INTO orders (id, team_id, customer_name, total_amount, status, cancelled_at, created_at) VALUES
  -- Alpha
  ('a1fa0d00-0000-4000-8000-000000000001', 'a1fa0000-0000-4000-8000-00000000000a',
   'Northwind Cafe',  1250.00, 'paid',      NULL,                             now() - interval '3 days'),
  ('a1fa0d00-0000-4000-8000-000000000002', 'a1fa0000-0000-4000-8000-00000000000a',
   'Riverside Books',  480.50, 'pending',   NULL,                             now() - interval '2 days'),
  ('a1fa0d00-0000-4000-8000-000000000003', 'a1fa0000-0000-4000-8000-00000000000a',
   'Blue Lotus Spa',  3200.00, 'cancelled', now() - interval '20 hours',      now() - interval '1 day'),
  -- Beta
  ('be7a0d00-0000-4000-8000-000000000001', 'be7a0000-0000-4000-8000-00000000000b',
   'Siam Garden',      990.00, 'paid',      NULL,                             now() - interval '2 days'),
  ('be7a0d00-0000-4000-8000-000000000002', 'be7a0000-0000-4000-8000-00000000000b',
   'Mango Bistro',     150.25, 'pending',   NULL,                             now() - interval '5 hours');

COMMIT;
