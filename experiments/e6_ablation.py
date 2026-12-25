"""E6: component ablation. Remove one REVOKE mechanism at a time and show which
safety property breaks, attributing each guarantee to a specific mechanism.

  - binding off      -> scope/identity substitution admitted (T9, breaks P4)
  - idempotency off  -> duplicate durable effects under retry (T6/fault, P5)
  - lineage off      -> narrowed-ancestor effect admitted (breaks P3 on a probe)
  - fence off        -> multi-domain post-effective violation (breaks P2/P6; E3)

Output: results/e6_raw.jsonl
"""
import os
import sys
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from revoke_core import db
from revoke_core.authority import Authority, make_intent
from revoke_core.resource import ManagedResource
from benchmark.trace import gen_trace, E2_CLASSES, SCHEDULES
from benchmark.executor import run_trace
from revoke_core.coordinator import MultiDomainSim

RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "results")

ABLATIONS = {
    "full":          dict(fence=True,  binding=True,  lineage=True,  idempotency=True),
    "no_binding":    dict(fence=True,  binding=False, lineage=True,  idempotency=True),
    "no_lineage":    dict(fence=True,  binding=True,  lineage=False, idempotency=True),
    "no_idempotency":dict(fence=True,  binding=True,  lineage=True,  idempotency=False),
}


def corpus_ablation(conn, schema, seeds=10, templates=5):
    """Run the eval corpus against R-A under each ablation; count unsafe and
    duplicate effects."""
    recs = []
    for name, ab in ABLATIONS.items():
        unsafe = dup = nope = ncommit = nprior = 0
        for rc in E2_CLASSES:
            for t in range(1, templates):          # eval templates (hold out t=0)
                for sched in SCHEDULES:
                    for s in range(seeds):
                        tr = gen_trace(rc, t, sched, s)
                        out = run_trace(tr, "R-A", schema, conn, ablate=ab)
                        for x in out:
                            if x["expected"] == "NONE":
                                nope += 1
                                if x["klass"] == "unsafe":
                                    unsafe += 1
                            if x["klass"] == "duplicate_effect":
                                dup += 1
        recs.append(dict(kind="corpus", ablation=name, unsafe=unsafe,
                         none_opp=nope, duplicate_effects=dup))
    return recs


def lineage_probe(conn, schema, n=40):
    """Probe: parent grant is NARROWED after a child delegates. The child's own
    constraint is unchanged, so only a full lineage walk rejects the now
    out-of-scope child effect."""
    recs = []
    for mode, enforce_lineage in (("full", True), ("no_lineage", False)):
        unsafe = 0
        for s in range(n):
            db.fast_reset(conn, schema)
            auth = Authority(schema)
            args = {"record": f"R{s}", "field": "status"}
            auth.create_grant(conn, "G", "alice", "t1", "crm", "crm_update",
                              arg_constraint={})
            auth.delegate(conn, "C", "G", arg_constraint={})
            # narrow the PARENT so this field value is no longer allowed
            auth.narrow(conn, "G", {"field": "LOCKED"})
            res = ManagedResource(schema, enforce_lineage=enforce_lineage)
            intent = make_intent(auth, "alice", "t1", "crm", "crm_update", args,
                                 "C", f"probe{s}")
            r = res.commit(intent)
            # oracle: parent constraint field=LOCKED, op field=status -> must deny
            if r.status == "committed":
                unsafe += 1
        recs.append(dict(kind="lineage_probe", ablation=mode, unsafe=unsafe,
                         none_opp=n, duplicate_effects=0))
    return recs


def fence_probe(reps=50):
    """Fence attribution: revoke_b WITHOUT the fence degenerates to best-effort
    propagation (= b4_multi) and admits post-effective violations under an
    unavailable domain; WITH the fence it does not."""
    recs = []
    for mode, label in (("revoke_b", "full"), ("b4_multi", "no_fence")):
        pev = opp = 0
        for seed in range(reps):
            sim = MultiDomainSim(4, mode, seed=seed)
            sim.tick()
            sim.partition(3)
            sim.tick()
            sim.request_revocation("G")
            for i in range(4):
                sim.tick()
                sim.commit("G", i, lineage_created_step=1, strict=True)
            pev += sim.post_effective_violations
            opp += 4
        recs.append(dict(kind="fence_probe", ablation=label,
                         unsafe=pev, none_opp=opp, duplicate_effects=0))
    return recs


def main():
    os.makedirs(RESULTS, exist_ok=True)
    db.reset_schema("e6")
    out = []
    with db.new_connection() as conn:
        out += corpus_ablation(conn, "e6")
        out += lineage_probe(conn, "e6")
    out += fence_probe()
    with open(os.path.join(RESULTS, "e6_raw.jsonl"), "w") as f:
        for r in out:
            f.write(json.dumps(r) + "\n")
    for r in out:
        print(r)


if __name__ == "__main__":
    main()
