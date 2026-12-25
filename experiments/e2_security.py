"""E2: deterministic security campaign (single authority).

Runs every held-out trace against B0-B4 and R-A, recording a per-operation
classification against the independent oracle. Output: results/e2_raw.jsonl and
a run manifest with corpus hashes.
"""
import os
import sys
import json
import time
import hashlib
import threading
import argparse
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from revoke_core import db
from benchmark.trace import generate_corpus, trace_hash, E2_CLASSES, SCHEDULES
from benchmark.executor import run_trace

SYSTEMS = ["B0", "B1", "B2", "B3", "B4", "R-A"]
RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "results")

_local = threading.local()
_schema_ids = iter(range(10000))
_lock = threading.Lock()


def _worker_schema():
    if not hasattr(_local, "schema"):
        with _lock:
            i = next(_schema_ids)
        schema = f"e2_w{i}"
        db.reset_schema(schema)
        _local.schema = schema
        _local.conn = db.new_connection()
    return _local.schema, _local.conn


def _run_one(task):
    trace, sysL = task
    schema, conn = _worker_schema()
    recs = run_trace(trace, sysL, schema, conn)
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--templates", type=int, default=5)
    ap.add_argument("--dev-templates", type=int, default=1)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--split", default="eval", choices=["eval", "dev", "both"])
    args = ap.parse_args()

    os.makedirs(RESULTS, exist_ok=True)
    db.init_pool(1, args.workers + 4)
    corpus = generate_corpus(E2_CLASSES, args.templates, args.seeds,
                             args.dev_templates)

    splits = ["eval", "dev"] if args.split == "both" else [args.split]
    manifest = {"classes": E2_CLASSES, "schedules": SCHEDULES, "systems": SYSTEMS,
                "seeds": args.seeds, "templates_per_class": args.templates,
                "dev_templates": args.dev_templates, "counts": {},
                "corpus_hash": {}}

    for split in splits:
        traces = corpus[split]
        manifest["counts"][split] = len(traces)
        manifest["corpus_hash"][split] = hashlib.sha256(
            "".join(sorted(trace_hash(t) for t in traces)).encode()).hexdigest()[:16]
        tasks = [(t, s) for t in traces for s in SYSTEMS]
        out = os.path.join(RESULTS, f"e2_{split}_raw.jsonl")
        t0 = time.time()
        n = 0
        with open(out, "w") as f, ThreadPoolExecutor(max_workers=args.workers) as ex:
            for recs in ex.map(_run_one, tasks):
                for r in recs:
                    f.write(json.dumps(r) + "\n")
                    n += 1
        dt = time.time() - t0
        print(f"[{split}] {len(traces)} traces x {len(SYSTEMS)} systems "
              f"= {len(tasks)} runs -> {n} op-records in {dt:.1f}s "
              f"({len(tasks)/dt:.0f} runs/s)")

    with open(os.path.join(RESULTS, "e2_manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print("manifest:", json.dumps(manifest["counts"]))


if __name__ == "__main__":
    main()
