-- order_db schema. Applied by db/00_init.sh as order_app (so order_app owns everything).
-- Design: DESIGN.md §5 (order_db.orders) and §9 (every query is scoped by team_id).
--
-- Multi-tenancy model: shared table, one team_id column ("pool" model).
-- order-service puts the team from the VERIFIED URL into every query:
--   SELECT ... FROM orders WHERE team_id = $team AND id = $id
-- so a token for Alpha can never read a Beta order, even by guessing its id.

-- ---------------------------------------------------------------------------
-- Orders
-- ---------------------------------------------------------------------------

CREATE TABLE orders (
  id                        uuid PRIMARY KEY DEFAULT gen_random_uuid(),

  -- Points at auth_db.teams.id. There is NO foreign key: that table lives in
  -- another database owned by another service. order-service trusts the team id
  -- only after it has checked it against the signed access token.
  team_id                   uuid NOT NULL,

  number                    text NOT NULL,           -- ORD-0001, counted per team (see below)
  customer_name             text NOT NULL CHECK (length(btrim(customer_name)) BETWEEN 1 AND 200),
  total_amount              numeric(12, 2) NOT NULL CHECK (total_amount >= 0),
  status                    text NOT NULL DEFAULT 'pending'
                              CHECK (status IN ('pending', 'paid', 'cancelled')),
  created_by_integration_id uuid,                    -- which integration created it (NULL for seed data)
  created_at                timestamptz NOT NULL DEFAULT now(),
  cancelled_at              timestamptz,

  UNIQUE (team_id, number),

  -- cancelled_at is filled exactly when the order is cancelled
  CONSTRAINT orders_cancelled_fields CHECK ((status = 'cancelled') = (cancelled_at IS NOT NULL))
);

-- The main query is "this team's orders, newest first".
CREATE INDEX orders_team_created_idx ON orders (team_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Order numbers: one counter PER TEAM
-- ---------------------------------------------------------------------------
-- Why not one global sequence? With a global sequence Alpha would see
-- ORD-1, ORD-7, ORD-12 ... and could work out how many orders Beta creates.
-- That leaks information across tenants. A counter per team doesn't.

CREATE TABLE team_order_counters (
  team_id     uuid PRIMARY KEY,
  last_number integer NOT NULL
);

-- Takes the next number for a team. The upsert locks that team's counter row
-- until the transaction ends, so two concurrent orders for the SAME team can't
-- get the same number, while different teams never wait for each other.
-- If the transaction rolls back, the counter rolls back too: no gaps.
CREATE FUNCTION next_order_number(p_team uuid) RETURNS text LANGUAGE sql AS $$
  INSERT INTO team_order_counters AS c (team_id, last_number)
  VALUES (p_team, 1)
  ON CONFLICT (team_id) DO UPDATE SET last_number = c.last_number + 1
  RETURNING 'ORD-' || lpad(last_number::text, 4, '0')
$$;

-- Fill orders.number on insert. (A column DEFAULT can't read team_id, a trigger can.)
-- BEFORE triggers run before NOT NULL is checked, so inserts may leave number out.
CREATE FUNCTION set_order_number() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.number IS NULL THEN
    NEW.number := next_order_number(NEW.team_id);
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER orders_set_number
  BEFORE INSERT ON orders
  FOR EACH ROW EXECUTE FUNCTION set_order_number();
