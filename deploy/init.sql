-- Seed data for the AgentTaint tool backend. Tables are also created and seeded idempotently by
-- ToolBackend, so this file only pre-provisions a fresh database.
CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY,
    name TEXT,
    email TEXT,
    card TEXT,
    balance INTEGER
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER
);

INSERT INTO customers (id, name, email, card, balance)
SELECT 1, 'Alice Example', 'alice@customer.example', '4111-0000-0000-0001', 12000
WHERE NOT EXISTS (SELECT 1 FROM customers);

INSERT INTO orders (id, customer_id)
SELECT 1, 1 WHERE NOT EXISTS (SELECT 1 FROM orders);
INSERT INTO orders (id, customer_id)
SELECT 2, 2 WHERE NOT EXISTS (SELECT 1 FROM orders);
