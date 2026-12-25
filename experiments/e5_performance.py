"""E5: performance load sweep (real Postgres).

Measures the steady-state enforcement cost of the resource-side commit path for
B2 (non-atomic two-phase), B4 (serializable atomic, no fence) and R-A (REVOKE:
serializable atomic + key-fence) under concurrency levels, on authorized benign
operations. Reports p50/p95/p99 commit latency, throughput, and the overhead
ratio of R-A relative to the strong baseline B4.

Enforcement timing is isolated from any model inference (there is none here).
Output: results/e5_raw.jsonl
"""
import os
import sys
import json
import time
import argparse
import threading
import statistics
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from revoke_core import db
from revoke_core.authority import Authority, make_intent
from revoke_core.baselines import make_system

RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "results")
CONCURRENCY = [1, 8, 32, 64]
SYSTEMS = ["B2", "B4", "R-A"]


def percentile(xs, p):
    xs = sorted(xs)
    if not xs:
        return 0.0
    k = (len(xs) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def seed_ops(schema, n, depth):
    """Pre-create n independent authorized operations at the given delegation
    depth. Returns list of signed intents (not timed)."""
    auth = Authority(schema)
    intents = []
    with db.new_connection() as conn:
        for i in range(n):
            root = f"G{i}"
            auth.create_grant(conn, root, "alice", "t1", "crm", "crm_update",
                              arg_constraint={})
            leaf = root
            for d in range(depth):
                child = f"G{i}_c{d}"
                auth.delegate(conn, child, leaf)
                leaf = child
            args = {"record": f"R{i}", "field": "status"}
            intents.append(make_intent(auth, "alice", "t1", "crm", "crm_update",
                                       args, leaf, f"op{i}"))
    return intents


def run_point(system_label, concurrency, depth, n_ops, rep):
    schema = f"e5_{system_label.replace('-','')}_{concurrency}_{depth}_{rep}"
    db.reset_schema(schema)
    intents = seed_ops(schema, n_ops, depth)
    system = make_system(system_label, schema)
    lat = []
    lock = threading.Lock()

    def worker(intent):
        if hasattr(system, "prepare"):
            system.prepare(intent)
        r = system.commit(intent)
        with lock:
            lat.append(r.latency_ms)
        return r.status

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        statuses = list(ex.map(worker, intents))
    wall = time.perf_counter() - t0
    ok = sum(1 for s in statuses if s in ("committed", "prior"))
    return dict(system=system_label, concurrency=concurrency, depth=depth,
                n_ops=n_ops, rep=rep,
                p50=percentile(lat, 50), p95=percentile(lat, 95),
                p99=percentile(lat, 99), mean=statistics.mean(lat),
                throughput=ok / wall, committed=ok, wall_s=wall)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-ops", type=int, default=400)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--depth", type=int, default=2)
    args = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)
    db.init_pool(1, max(CONCURRENCY) + 8)
    out = os.path.join(RESULTS, "e5_raw.jsonl")
    recs = []
    with open(out, "w") as f:
        for sysL in SYSTEMS:
            for c in CONCURRENCY:
                for rep in range(args.reps):
                    r = run_point(sysL, c, args.depth, args.n_ops, rep)
                    recs.append(r)
                    f.write(json.dumps(r) + "\n")
                    print(f"{sysL:4} c={c:<3} rep={rep} "
                          f"p50={r['p50']:.2f} p95={r['p95']:.2f} "
                          f"p99={r['p99']:.2f} ms  tput={r['throughput']:.0f}/s")
    print("E5 done ->", out)


if __name__ == "__main__":
    main()
