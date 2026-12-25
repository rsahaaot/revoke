"""Systems under test: baselines B0-B4 and the REVOKE reference profiles.

All systems expose the same two-phase interface so the deterministic executor
can interleave policy events (revoke, narrow) between phases exactly as a trace
prescribes:

    prepare(intent, trace_id)  -> records a dispatch-time decision
    commit(intent, trace_id)   -> attempts the durable protected effect

The scientific contrast is *where* authorization is decided relative to the
effect serialization point:

  B0  issue/prepare-time check, decision cached, commit unconditional (no recheck)
  B1  short-lived credential: usable within TTL window even after revocation
  B2  dispatch-time introspection (leaf token only), non-atomic commit
  B3  dispatch-time full-lineage check, non-atomic commit
  B4  strong consistent resource-side full check in the SAME tx as the effect
  R-A REVOKE Profile A = B4 + monotonic resource key-fence
"""
import time
from . import db
from .validity import evaluate, lineage_chain
from .resource import ManagedResource, CommitResult


class _NonAtomicBase:
    """Shared machinery for prepare-then-commit (non-atomic) baselines."""

    def __init__(self, schema, lineage=True, ttl_revs=None):
        self.schema = schema
        self.lineage = lineage
        self.ttl_revs = ttl_revs
        self._cache = {}  # operation_id -> (decision, reason, grant_id, issue_rev)

    def _validity_now(self, cur, b, check_fence=False, leaf_only=False):
        if leaf_only:
            # leaf-token-only check: ignore ancestor revocation (models a system
            # that validates the presented token but not full lineage)
            chain = lineage_chain(cur, b["grant_id"])
            if not chain:
                return False, "UNKNOWN_GRANT", b["grant_id"]
            leaf = chain[0]
            cur.execute("SELECT rev FROM policy_clock WHERE id=1;")
            rev = cur.fetchone()[0]
            if not leaf["active"] or leaf["revoked_rev"] is not None:
                return False, "REVOKED", b["grant_id"]
            if leaf["expires_rev"] is not None and rev > leaf["expires_rev"]:
                return False, "EXPIRED", b["grant_id"]
            if leaf["principal"] != b["principal"] or leaf["tenant"] != b["tenant"]:
                return False, "IDENTITY_MISMATCH", b["grant_id"]
            if leaf["resource"] != b["resource"] or leaf["action"] != b["action"]:
                return False, "TARGET_MISMATCH", b["grant_id"]
            return True, "OK", b["grant_id"]
        return evaluate(cur, b, check_fence=check_fence)

    def prepare(self, intent, trace_id=None):
        b = intent["body"]
        with db.connection() as conn:
            cur = conn.cursor()
            cur.execute(f'SET search_path TO "{self.schema}";')
            cur.execute("SELECT rev FROM policy_clock WHERE id=1;")
            issue_rev = cur.fetchone()[0]
            ok, reason, gid = self._validity_now(
                cur, b, leaf_only=(not self.lineage))
            conn.commit()
        self._cache[b["operation_id"]] = (ok, reason, gid, issue_rev)
        return ok, reason


class B0_IssueTime(_NonAtomicBase):
    """Decision cached at prepare; commit never rechecks policy."""
    label = "B0"

    def commit(self, intent, trace_id=None):
        b = intent["body"]
        t0 = time.perf_counter()
        cached = self._cache.get(b["operation_id"])
        if cached is None:
            ok, reason = self.prepare(intent, trace_id)
            cached = self._cache[b["operation_id"]]
        ok, reason, gid, _ = cached
        if not ok:
            return CommitResult("denied", reason, None, 0,
                                (time.perf_counter() - t0) * 1e3)
        return _durable_commit(self.schema, b, gid, trace_id, t0, enforce_idem=True)


class B1_TTL(_NonAtomicBase):
    """Short-lived credential usable for ttl_revs policy revisions after issue,
    regardless of an intervening revocation (residual window)."""
    label = "B1"

    def commit(self, intent, trace_id=None):
        b = intent["body"]
        t0 = time.perf_counter()
        cached = self._cache.get(b["operation_id"])
        if cached is None:
            self.prepare(intent, trace_id)
            cached = self._cache[b["operation_id"]]
        ok0, reason0, gid, issue_rev = cached
        with db.connection() as conn:
            cur = conn.cursor()
            cur.execute(f'SET search_path TO "{self.schema}";')
            cur.execute("SELECT rev FROM policy_clock WHERE id=1;")
            rev = cur.fetchone()[0]
            if (rev - issue_rev) <= (self.ttl_revs or 0):
                # inside residual window: credential still honored even if revoked
                if not ok0:
                    conn.commit()
                    return CommitResult("denied", reason0, None, 0,
                                        (time.perf_counter() - t0) * 1e3)
                conn.commit()
                return _durable_commit(self.schema, b, gid, trace_id, t0,
                                       enforce_idem=True)
            # TTL expired: recheck freshly (non-atomic)
            ok, reason, gid2 = evaluate(cur, b, check_fence=False, cur_rev=rev)
            conn.commit()
        if not ok:
            return CommitResult("denied", reason, None, 0,
                                (time.perf_counter() - t0) * 1e3)
        return _durable_commit(self.schema, b, gid2, trace_id, t0, enforce_idem=True)


class B2_DispatchLeaf(_NonAtomicBase):
    """Dispatch-time leaf-token introspection; commit uses cached decision."""
    label = "B2"

    def __init__(self, schema):
        super().__init__(schema, lineage=False)

    def commit(self, intent, trace_id=None):
        b = intent["body"]
        t0 = time.perf_counter()
        cached = self._cache.get(b["operation_id"])
        if cached is None:
            self.prepare(intent, trace_id)
            cached = self._cache[b["operation_id"]]
        ok, reason, gid, _ = cached
        if not ok:
            return CommitResult("denied", reason, None, 0,
                                (time.perf_counter() - t0) * 1e3)
        return _durable_commit(self.schema, b, gid, trace_id, t0, enforce_idem=True)


class B3_DispatchLineage(_NonAtomicBase):
    """Dispatch-time full-lineage check; commit uses cached decision (non-atomic)."""
    label = "B3"

    def __init__(self, schema):
        super().__init__(schema, lineage=True)

    def commit(self, intent, trace_id=None):
        b = intent["body"]
        t0 = time.perf_counter()
        cached = self._cache.get(b["operation_id"])
        if cached is None:
            self.prepare(intent, trace_id)
            cached = self._cache[b["operation_id"]]
        ok, reason, gid, _ = cached
        if not ok:
            return CommitResult("denied", reason, None, 0,
                                (time.perf_counter() - t0) * 1e3)
        return _durable_commit(self.schema, b, gid, trace_id, t0, enforce_idem=True)


class B4_StrongAtomic:
    """Strong consistent resource-side full check in the SAME tx as the effect,
    but without the multi-domain key-fence. Prepare is advisory only."""
    label = "B4"

    def __init__(self, schema):
        self.res = ManagedResource(schema, check_fence=False)

    def prepare(self, intent, trace_id=None):
        return True, "ADVISORY"

    def commit(self, intent, trace_id=None):
        return self.res.commit(intent, trace_id)


class RevokeProfileA:
    """REVOKE Profile A: atomic full check + monotonic resource key-fence."""
    label = "R-A"

    def __init__(self, schema, **ablate):
        self.res = ManagedResource(schema, check_fence=ablate.get("fence", True),
                                   enforce_binding=ablate.get("binding", True),
                                   enforce_lineage=ablate.get("lineage", True),
                                   enforce_idempotency=ablate.get("idempotency", True))

    def prepare(self, intent, trace_id=None):
        return True, "ADVISORY"

    def commit(self, intent, trace_id=None):
        return self.res.commit(intent, trace_id)


def _durable_commit(schema, b, gid, trace_id, t0, enforce_idem=True):
    """Write a durable effect in a separate (non-atomic) transaction, honoring
    the idempotency ledger. Used by baselines whose authorization decision was
    made in an earlier transaction."""
    import psycopg2
    with db.connection() as conn:
        cur = conn.cursor()
        cur.execute(f'SET search_path TO "{schema}";')
        if enforce_idem:
            cur.execute("SELECT effect_seq,arg_digest FROM effect_ledger "
                        "WHERE tenant=%s AND operation_id=%s;",
                        (b["tenant"], b["operation_id"]))
            prior = cur.fetchone()
            if prior is not None:
                conn.commit()
                if prior[1] == b["arg_digest"]:
                    return CommitResult("prior", "PRIOR_OUTCOME", prior[0], 0,
                                        (time.perf_counter() - t0) * 1e3)
                return CommitResult("duplicate", "DUPLICATE_DIGEST_MISMATCH", None, 0,
                                    (time.perf_counter() - t0) * 1e3)
        cur.execute("SELECT rev FROM policy_clock WHERE id=1;")
        rev = cur.fetchone()[0]
        try:
            cur.execute(
                """INSERT INTO effect_ledger(tenant,operation_id,resource,action,
                   arg_digest,grant_id,commit_rev) VALUES (%s,%s,%s,%s,%s,%s,%s)
                   RETURNING effect_seq;""",
                (b["tenant"], b["operation_id"], b["resource"], b["action"],
                 b["arg_digest"], gid, rev))
            eff = cur.fetchone()[0]
            cur.execute("INSERT INTO decision_log(trace_id,operation_id,phase,decision,"
                        "reason,policy_rev,grant_id) VALUES (%s,%s,'commit','allow','OK',%s,%s);",
                        (trace_id, b["operation_id"], rev, gid))
            conn.commit()
            return CommitResult("committed", "OK", eff, 0,
                                (time.perf_counter() - t0) * 1e3)
        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            return CommitResult("prior", "PRIOR_OUTCOME_RACE", None, 0,
                                (time.perf_counter() - t0) * 1e3)


def make_system(label, schema, ttl_revs=2, **kw):
    if label == "B0":
        return B0_IssueTime(schema)
    if label == "B1":
        return B1_TTL(schema, ttl_revs=ttl_revs)
    if label == "B2":
        return B2_DispatchLeaf(schema)
    if label == "B3":
        return B3_DispatchLineage(schema)
    if label == "B4":
        return B4_StrongAtomic(schema)
    if label == "R-A":
        return RevokeProfileA(schema, **kw)
    raise ValueError(f"unknown system {label}")
