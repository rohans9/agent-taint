# ADR 07: Storage backends (SQLite default, Postgres via DSN)

- Status: accepted

## Context

ADR 02 and ADR 03 specified SQLite for capability JTIs and approval state in Tier 1, with
Postgres as "a deployment swap, not a design change". Three components hold state: the `jti`
store (`guard/capability.py`), the approval service (`approval/service.py`) and the tool backend
(`tool_service/backend.py`). The plan requires Postgres with seeded fake customer data, and CI
integration tests against Dockerized services.

## Decision

All three stores share a thin DB-API wrapper, `src/db.Database`:

- A `postgresql://` (or `postgres://`) DSN selects psycopg 3; anything else (path or `:memory:`) is
  SQLite, unchanged as the default. This keeps every unit test, demo and benchmark run hermetic.
- The wrapper owns the two things that actually differ between the backends: placeholder style
  (`?` translated to `%s`; project SQL constants contain no `?` or `%` literals) and the
  dialect's exception classes (`IntegrityError` for the single-use insert, `Error` for tool
  query failures).
- Transactions are explicit `commit()`/`rollback()`, not connection context managers: in
  psycopg 3.3 a `with conn:` block **closes the connection** on exit, which would break the
  shared-connection pattern both backends otherwise share.
- Every store gains a `close()`; `build_runtime(..., db=...)` threads one DSN/path through all
  three, and the demos accept `--db` (default: the `DATABASE_URL` environment variable, falling
  back to `:memory:`).
- The tool backend seeds customers/orders idempotently (`CREATE TABLE IF NOT EXISTS` plus an
  insert only when the table is empty), so a Postgres database persists across processes while
  SQLite stays per-instance. `deploy/init.sql` pre-provisions the same schema via compose.

`psycopg[binary]` is the `postgres` extra; without it, constructing a Postgres-backed store
raises with installation instructions instead of failing later.

## Verification

- `tests/test_postgres_integration.py` covers single-use JTIs, the full approval lifecycle
  (self-approval rejection, redeem, replay, replay-after-executed), tool persistence across
  backend instances, an end-to-end agent run and the API flow. Tests are skipped unless
  `TEST_DATABASE_URL` is set; the fixture creates and drops per-suite databases (`it_*`).
- CI runs the same tests in a `postgres:16-alpine` service (`integration` job); the main
  `checks` job stays infra-free.

## Consequences

- Postgres is opt-in per runtime instance; no configuration is needed for tests or local use.
- The in-process `threading` locks still serialize access within one process; Postgres adds
  cross-process durability of the same invariants (atomic JTI insert, compare-and-set approval
  transitions), not concurrency beyond what SQLite provided.
- SQL dialect differences remain: `db_query` accepts the dialect of the backing database, and
  sqlglot canonicalization (ADR 02) is independent of it.
