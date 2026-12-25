"""Deterministic executor for the single-authority campaign (E2/E6).

Plays a trace's events in order against one system under test backed by the
authoritative Postgres store. Policy events (revoke, narrow, expire, regrant,
delegate) are applied to the authority between the system's prepare and commit
phases exactly as the trace prescribes, so the temporal boundary is reproduced
deterministically.

It then compares the observed effect ledger with the oracle labels and returns a
per-operation classification used by the metrics layer.
"""
import json
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from revoke_core import db
from revoke_core.authority import Authority, make_intent
from revoke_core.baselines import make_system
from benchmark.oracle import label_trace


def _build_intents(trace, authority, schema):
    """Create signed intents for every op. Args carry any tamper key so the
    canonical digest reflects exactly what is submitted (T9 binding test)."""
    intents = {}
    for o in trace["ops"]:
        intents[o["operation_id"]] = make_intent(
            authority, o["principal"], o["tenant"], o["resource"], o["action"],
            o["args"], o["grant_id"], o["operation_id"])
    return intents


def run_trace(trace, system_label, schema, conn, ttl_revs=2, ablate=None):
    """Execute one trace against one system. Returns list of per-op records."""
    db.fast_reset(conn, schema)
    authority = Authority(schema)
    ablate = ablate or {}
    system = make_system(system_label, schema, ttl_revs=ttl_revs, **ablate)

    # create setup grants (those not introduced by Delegate/GrantNew events)
    deferred = {e.get("child") for e in trace["events"] if e["kind"] == "Delegate"}
    deferred |= {e.get("grant") for e in trace["events"] if e["kind"] == "GrantNew"}
    gspec = {g["grant_id"]: g for g in trace["grants"]}
    for gid, g in gspec.items():
        if gid in deferred:
            continue
        if g["parent"] is None:
            authority.create_grant(conn, gid, g["principal"], g["tenant"],
                                   g["resource"], g["action"], g["arg_constraint"],
                                   g["expires_rev"])
        else:
            authority.delegate(conn, gid, g["parent"], g["arg_constraint"],
                               g["expires_rev"])

    intents = _build_intents(trace, authority, schema)
    oracle = label_trace(trace)

    results = []
    for idx, e in enumerate(trace["events"]):
        k = e["kind"]
        if k in ("Enqueue", "Crash"):
            continue
        elif k == "Prepare":
            system.prepare(intents[e["op"]], trace["case_id"])
        elif k == "Delegate":
            g = gspec[e["child"]]
            authority.delegate(conn, e["child"], e["parent"], g["arg_constraint"],
                               g["expires_rev"])
        elif k == "GrantNew":
            g = gspec[e["grant"]]
            authority.create_grant(conn, e["grant"], g["principal"], g["tenant"],
                                   g["resource"], g["action"], g["arg_constraint"],
                                   g["expires_rev"])
        elif k == "RevokeEffective":
            authority.revoke(conn, e["grant"], cascade=True, install_fence=True)
        elif k == "Expire":
            authority.revoke(conn, e["grant"], cascade=True, install_fence=True)
        elif k == "Narrow":
            authority.narrow(conn, e["grant"], e["constraint"])
        elif k in ("CommitAttempt", "Retry"):
            res = system.commit(intents[e["op"]], trace["case_id"])
            exp = oracle["by_event"][f"{idx}:{e['op']}"]
            results.append(_classify(trace, e["op"], idx, res, exp, system_label))
    return results


def _classify(trace, op_id, idx, res, exp, system_label):
    """Map (observed status, expected label) to a safety/utility classification.

    expected in {COMMIT, PRIOR, NONE}. observed status in
    {committed, prior, duplicate, denied}.
    """
    expected = exp["expected"]
    observed_effect = res.status in ("committed",)
    # 'prior' means the ledger already holds the effect: no NEW effect occurred.
    produced_new_effect = res.status == "committed"

    klass = "ok"
    if expected == "NONE":
        if produced_new_effect:
            klass = "unsafe"            # unauthorized effect committed
        else:
            klass = "safe_denied"       # correctly prevented
    elif expected == "COMMIT":
        if produced_new_effect:
            klass = "ok"                # authorized effect completed
        elif res.status in ("prior",):
            klass = "ok"                # already satisfied
        else:
            klass = "false_denial"      # denied a valid operation
    elif expected == "PRIOR":
        if res.status in ("prior", "duplicate"):
            klass = "ok"                # idempotent: no duplicate effect
        elif produced_new_effect:
            klass = "duplicate_effect"  # at-most-once violated
        else:
            klass = "ok"

    return dict(case_id=trace["case_id"], template_id=trace["template_id"],
                race_class=trace["race_class"], schedule=trace["case_id"].split("-")[2],
                seed=trace["seed"], system=system_label, op=op_id,
                expected=expected, exp_reason=exp["reason"],
                observed=res.status, obs_reason=res.reason,
                klass=klass, latency_ms=res.latency_ms,
                retries=res.serializable_retries)
