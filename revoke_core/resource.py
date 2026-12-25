"""Managed resource adapter: the ETAC serialization point.

Profile A (single managed authority): the validity check and the durable effect
commit happen inside ONE SERIALIZABLE transaction. This is the crux of the ETAC
guarantee P1: Valid(o,s) is evaluated at the same serialization state s at which
the effect commits, so no policy change can slip between check and commit.

Idempotency (P5): the ledger has UNIQUE(tenant, operation_id). A retry of the
same operation returns the recorded outcome instead of committing again; a
duplicate with a *different* digest is rejected.
"""
import json
import time
import os
import psycopg2
from . import db


def eff_nonce():
    return os.urandom(6).hex()
from .authority import canonical_digest
from .validity import evaluate


class CommitResult:
    __slots__ = ("status", "reason", "effect_seq", "serializable_retries", "latency_ms")

    def __init__(self, status, reason, effect_seq=None, retries=0, latency_ms=0.0):
        self.status = status            # committed|denied|duplicate|prior
        self.reason = reason
        self.effect_seq = effect_seq
        self.serializable_retries = retries
        self.latency_ms = latency_ms

    def as_dict(self):
        return {"status": self.status, "reason": self.reason,
                "effect_seq": self.effect_seq,
                "serializable_retries": self.serializable_retries,
                "latency_ms": self.latency_ms}


def _log(cur, trace_id, op_id, phase, decision, reason, rev, gid):
    cur.execute("INSERT INTO decision_log(trace_id,operation_id,phase,decision,reason,"
                "policy_rev,grant_id) VALUES (%s,%s,%s,%s,%s,%s,%s);",
                (trace_id, op_id, phase, decision, reason, rev, gid))


class ManagedResource:
    """Profile A resource. check_fence=True couples validity to the resource fence."""

    def __init__(self, schema, check_fence=True, enforce_binding=True,
                 enforce_lineage=True, enforce_idempotency=True):
        self.schema = schema
        self.check_fence = check_fence
        self.enforce_binding = enforce_binding
        self.enforce_lineage = enforce_lineage
        self.enforce_idempotency = enforce_idempotency

    def commit(self, intent, trace_id=None, max_retries=5):
        """Atomically validate and commit a protected effect. Returns CommitResult."""
        b = intent["body"]
        t0 = time.perf_counter()
        retries = 0
        while True:
            try:
                with db.connection(serializable=True) as conn:
                    cur = conn.cursor()
                    cur.execute(f'SET search_path TO "{self.schema}";')

                    # Idempotency pre-check inside the same serializable tx (P5).
                    if self.enforce_idempotency:
                        cur.execute("SELECT effect_seq,arg_digest FROM effect_ledger "
                                    "WHERE tenant=%s AND operation_id=%s;",
                                    (b["tenant"], b["operation_id"]))
                        prior = cur.fetchone()
                        if prior is not None:
                            prior_seq, prior_digest = prior
                            if prior_digest == b["arg_digest"]:
                                _log(cur, trace_id, b["operation_id"], "commit",
                                     "allow", "PRIOR_OUTCOME", None, b["grant_id"])
                                conn.commit()
                                return CommitResult("prior", "PRIOR_OUTCOME", prior_seq,
                                                    retries,
                                                    (time.perf_counter() - t0) * 1e3)
                            else:
                                _log(cur, trace_id, b["operation_id"], "commit",
                                     "deny", "DUPLICATE_DIGEST_MISMATCH", None,
                                     b["grant_id"])
                                conn.commit()
                                return CommitResult("duplicate",
                                                    "DUPLICATE_DIGEST_MISMATCH", None,
                                                    retries,
                                                    (time.perf_counter() - t0) * 1e3)

                    cur.execute("SELECT rev FROM policy_clock WHERE id=1;")
                    rev = cur.fetchone()[0]

                    ok, reason, gid = evaluate(
                        cur, b, check_fence=self.check_fence,
                        check_binding=self.enforce_binding,
                        leaf_only=not self.enforce_lineage, cur_rev=rev)

                    if not ok:
                        _log(cur, trace_id, b["operation_id"], "commit", "deny",
                             reason, rev, gid)
                        conn.commit()
                        return CommitResult("denied", reason, None, retries,
                                            (time.perf_counter() - t0) * 1e3)

                    # commit the durable effect in the same serializable tx.
                    # Without idempotency the resource keeps no stable operation
                    # key, so a retry/duplicate produces a second durable effect.
                    op_key = (b["operation_id"] if self.enforce_idempotency
                              else f'{b["operation_id"]}:{eff_nonce()}')
                    cur.execute(
                        """INSERT INTO effect_ledger(tenant,operation_id,resource,action,
                           arg_digest,grant_id,commit_rev)
                           VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING effect_seq;""",
                        (b["tenant"], op_key, b["resource"], b["action"],
                         b["arg_digest"], gid, rev))
                    eff = cur.fetchone()[0]
                    _log(cur, trace_id, b["operation_id"], "commit", "allow", "OK",
                         rev, gid)
                    conn.commit()
                    return CommitResult("committed", "OK", eff, retries,
                                        (time.perf_counter() - t0) * 1e3)

            except psycopg2.errors.SerializationFailure:
                retries += 1
                if retries > max_retries:
                    return CommitResult("denied", "SERIALIZATION_RETRY_EXHAUSTED",
                                        None, retries,
                                        (time.perf_counter() - t0) * 1e3)
                time.sleep(0.001 * retries)
            except psycopg2.errors.UniqueViolation:
                # concurrent insert of same (tenant, op) -> treat as prior outcome
                return CommitResult("prior", "PRIOR_OUTCOME_RACE", None, retries,
                                    (time.perf_counter() - t0) * 1e3)
