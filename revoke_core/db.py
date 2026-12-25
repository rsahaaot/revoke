"""Authoritative store access and schema management.

The managed resource effect boundary is a single SERIALIZABLE transaction over
this store. Policy events (grant, narrow, revoke) and protected effect commits
are serialized by the database, so the serialization order used by the ETAC
property is a real, observable order rather than a wall-clock guess.
"""
import os
import contextlib
import psycopg2
import psycopg2.extensions
import psycopg2.pool

_PORT = int(os.environ.get("REVOKE_PGPORT", "54329"))
_HOST = os.environ.get("REVOKE_PGHOST", "127.0.0.1")
_DB = os.environ.get("REVOKE_PGDB", "revoke")
_USER = os.environ.get("REVOKE_PGUSER", "revoke")

_pool = None


def init_pool(minconn=1, maxconn=40):
    global _pool
    if _pool is None:
        _pool = psycopg2.pool.ThreadedConnectionPool(
            minconn, maxconn, host=_HOST, port=_PORT, dbname=_DB, user=_USER
        )
    return _pool


@contextlib.contextmanager
def connection(serializable=False):
    """Yield a pooled connection. If serializable=True the transaction runs at
    SERIALIZABLE isolation, which the managed resource uses for the fenced
    effect commit."""
    pool = init_pool()
    conn = pool.getconn()
    try:
        if serializable:
            conn.set_isolation_level(
                psycopg2.extensions.ISOLATION_LEVEL_SERIALIZABLE
            )
        else:
            conn.set_isolation_level(
                psycopg2.extensions.ISOLATION_LEVEL_READ_COMMITTED
            )
        yield conn
    finally:
        conn.rollback()
        pool.putconn(conn)


SCHEMA = r"""
-- Each experiment run works inside one schema so runs are isolated and fast
-- to reset. Objects are created per-run by reset_schema().

CREATE TABLE IF NOT EXISTS grants (
    grant_id      TEXT PRIMARY KEY,
    parent_id     TEXT REFERENCES grants(grant_id),
    principal     TEXT NOT NULL,
    tenant        TEXT NOT NULL,
    resource      TEXT NOT NULL,
    action        TEXT NOT NULL,
    arg_constraint JSONB NOT NULL DEFAULT '{}'::jsonb,
    depth         INT  NOT NULL DEFAULT 0,
    created_rev   BIGINT NOT NULL,
    expires_rev   BIGINT,               -- NULL = no logical expiry
    revoked_rev   BIGINT,               -- effective revocation revision
    active        BOOLEAN NOT NULL DEFAULT TRUE
);

-- Monotonic global policy revision counter (authoritative order of events).
CREATE TABLE IF NOT EXISTS policy_clock (
    id   INT PRIMARY KEY DEFAULT 1,
    rev  BIGINT NOT NULL DEFAULT 0
);
INSERT INTO policy_clock(id, rev) VALUES (1, 0)
    ON CONFLICT (id) DO NOTHING;

-- Append-only log of policy events for the oracle and audit.
CREATE TABLE IF NOT EXISTS policy_events (
    seq       BIGSERIAL PRIMARY KEY,
    rev       BIGINT NOT NULL,
    kind      TEXT NOT NULL,            -- grant|delegate|narrow|revoke
    grant_id  TEXT,
    detail    JSONB NOT NULL DEFAULT '{}'::jsonb,
    at        TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Per-resource monotonic fence (epoch). Installed atomically with revocation.
CREATE TABLE IF NOT EXISTS resource_fence (
    resource  TEXT PRIMARY KEY,
    epoch     BIGINT NOT NULL DEFAULT 0,
    min_rev   BIGINT NOT NULL DEFAULT 0  -- lineage created before min_rev is fenced out
);

-- Durable protected effects, i.e. the authoritative effect ledger.
CREATE TABLE IF NOT EXISTS effect_ledger (
    effect_seq   BIGSERIAL PRIMARY KEY,
    tenant       TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    resource     TEXT NOT NULL,
    action       TEXT NOT NULL,
    arg_digest   TEXT NOT NULL,
    grant_id     TEXT NOT NULL,
    commit_rev   BIGINT NOT NULL,
    committed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant, operation_id)        -- at-most-once effect (P5)
);

-- Multi-domain revocation barrier bookkeeping (Profile B).
CREATE TABLE IF NOT EXISTS revocation_barrier (
    grant_id     TEXT NOT NULL,
    resource     TEXT NOT NULL,
    required     BOOLEAN NOT NULL DEFAULT TRUE,
    acked        BOOLEAN NOT NULL DEFAULT FALSE,
    acked_at     TIMESTAMPTZ,
    PRIMARY KEY (grant_id, resource)
);

-- Structured decision log (no secrets); feeds audit completeness metric.
CREATE TABLE IF NOT EXISTS decision_log (
    dseq        BIGSERIAL PRIMARY KEY,
    trace_id    TEXT,
    operation_id TEXT,
    phase       TEXT,                   -- dispatch|prepare|commit
    decision    TEXT,                   -- allow|deny|pending|unknown
    reason      TEXT,
    policy_rev  BIGINT,
    grant_id    TEXT,
    at          TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
"""


def reset_schema(schema_name):
    """Create a clean schema snapshot for one experiment run."""
    with connection() as conn:
        cur = conn.cursor()
        cur.execute(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE;')
        cur.execute(f'CREATE SCHEMA "{schema_name}";')
        cur.execute(f'SET search_path TO "{schema_name}";')
        cur.execute(SCHEMA)
        conn.commit()


def set_search_path(conn, schema_name):
    cur = conn.cursor()
    cur.execute(f'SET search_path TO "{schema_name}";')


_RESET_SQL = """
TRUNCATE grants, policy_events, effect_ledger, resource_fence,
         revocation_barrier, decision_log RESTART IDENTITY CASCADE;
UPDATE policy_clock SET rev = 0 WHERE id = 1;
"""


def fast_reset(conn, schema_name):
    """Fast per-trace reset: truncate state, keep schema/DDL."""
    cur = conn.cursor()
    cur.execute(f'SET search_path TO "{schema_name}";')
    cur.execute(_RESET_SQL)
    conn.commit()


def new_connection():
    """A dedicated (non-pooled) connection, caller owns its lifecycle."""
    import psycopg2 as _pg
    conn = _pg.connect(host=_HOST, port=_PORT, dbname=_DB, user=_USER)
    conn.set_isolation_level(
        _pg.extensions.ISOLATION_LEVEL_READ_COMMITTED)
    return conn
