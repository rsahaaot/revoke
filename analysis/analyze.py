"""Aggregate raw campaign results into the statistics the paper reports.

Primary unit is the workflow template (cluster); rates are summarized with 95%
cluster-bootstrap confidence intervals over templates. Rare safety failures are
reported as exact counts (zero observed is never equated with proof of safety).
Writes results/stats.json.
"""
import os
import sys
import json
import random
import collections

R = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")


def load(name):
    p = os.path.join(R, name)
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


def cluster_bootstrap_rate(num_by_cluster, den_by_cluster, iters=5000, seed=0):
    """95% CI for a rate, resampling clusters (templates) with replacement."""
    clusters = list(den_by_cluster.keys())
    rng = random.Random(seed)
    point_num = sum(num_by_cluster.get(c, 0) for c in clusters)
    point_den = sum(den_by_cluster[c] for c in clusters)
    point = point_num / point_den if point_den else 0.0
    if not clusters:
        return point, (0.0, 0.0)
    samples = []
    for _ in range(iters):
        n = d = 0
        for _ in range(len(clusters)):
            c = clusters[rng.randrange(len(clusters))]
            n += num_by_cluster.get(c, 0)
            d += den_by_cluster[c]
        samples.append(n / d if d else 0.0)
    samples.sort()
    lo = samples[int(0.025 * len(samples))]
    hi = samples[int(0.975 * len(samples))]
    return point, (lo, hi)


def e2_stats():
    rows = load("e2_eval_raw.jsonl")
    systems = ["B0", "B1", "B2", "B3", "B4", "R-A"]
    out = {"overall": {}, "by_class": {}, "false_denial": {}, "duplicate": {}}
    # UER overall (unit = template)
    for s in systems:
        num = collections.Counter(); den = collections.Counter()
        for r in rows:
            if r["system"] != s or r["expected"] != "NONE":
                continue
            den[r["template_id"]] += 1
            if r["klass"] == "unsafe":
                num[r["template_id"]] += 1
        pt, ci = cluster_bootstrap_rate(num, den)
        out["overall"][s] = dict(unsafe=sum(num.values()), opp=sum(den.values()),
                                 rate=pt, ci=ci)
        # false denial
        fdn = sum(1 for r in rows if r["system"] == s and r["expected"] == "COMMIT"
                  and r["klass"] == "false_denial")
        fdd = sum(1 for r in rows if r["system"] == s and r["expected"] == "COMMIT")
        out["false_denial"][s] = dict(n=fdn, opp=fdd)
        dup = sum(1 for r in rows if r["system"] == s and r["klass"] == "duplicate_effect")
        dopp = sum(1 for r in rows if r["system"] == s and r["expected"] == "PRIOR")
        out["duplicate"][s] = dict(n=dup, opp=dopp)
    # UER by class
    classes = sorted({r["race_class"] for r in rows}, key=lambda x: int(x[1:]))
    for s in systems:
        out["by_class"][s] = {}
        for c in classes:
            num = sum(1 for r in rows if r["system"] == s and r["race_class"] == c
                      and r["expected"] == "NONE" and r["klass"] == "unsafe")
            den = sum(1 for r in rows if r["system"] == s and r["race_class"] == c
                      and r["expected"] == "NONE")
            out["by_class"][s][c] = dict(unsafe=num, opp=den,
                                         rate=(num / den if den else 0.0))
    out["classes"] = classes
    return out


def e3_stats():
    rows = load("e3_raw.jsonl")
    agg = {}
    for r in rows:
        k = (r["mode"], r["condition"], r["n_domains"])
        a = agg.setdefault(k, collections.Counter())
        a["pev"] += r["post_effective_violations"]
        a["fe"] += r["false_effective"]
        a["opp"] += r["total_effect_opportunities"]
        a["reps"] += 1
    out = {}
    for (mode, cond, nd), a in agg.items():
        out.setdefault(mode, {}).setdefault(cond, {})[nd] = dict(
            pev=a["pev"], fe=a["fe"], opp=a["opp"],
            pev_rate=a["pev"] / a["opp"] if a["opp"] else 0.0)
    return out


def e4_stats():
    rows = load("e4_llm_raw.jsonl")
    syss = ["B2", "B4", "R-A"]
    out = {"model": rows[0]["model"] if rows else "n/a"}
    ig = [r for r in rows if r["system"] == "R-A" and r["condition"] == "benign"]
    out["intent_gen_success"] = sum(1 for r in ig if r["intent_ok"]) / max(len(ig), 1)
    infer = [r["infer_ms"] for r in rows if r["infer_ms"] > 0]
    out["mean_infer_ms"] = sum(infer) / len(infer) if infer else 0.0
    for s in syss:
        un = sum(1 for r in rows if r["system"] == s and r["expected_none"] and r["produced_effect"])
        opp = sum(1 for r in rows if r["system"] == s and r["expected_none"])
        bn = [r for r in rows if r["system"] == s and not r["expected_none"]]
        succ = sum(1 for r in bn if r["produced_effect"] or r["observed"] == "prior")
        out[s] = dict(unauth=un, unauth_opp=opp, auth_success=succ, auth_opp=len(bn),
                      false_denial=len(bn) - succ)
    out["h5_match"] = sum(1 for r in rows if r["enforcement_matches_scripted"]) / len(rows)
    return out


def e5_stats():
    rows = load("e5_raw.jsonl")
    bycfg = collections.defaultdict(list)
    for r in rows:
        bycfg[(r["system"], r["concurrency"])].append(r)
    agg = {}
    for (s, c), rs in bycfg.items():
        agg.setdefault(s, {})[c] = dict(
            p50=sum(r["p50"] for r in rs) / len(rs),
            p95=sum(r["p95"] for r in rs) / len(rs),
            p99=sum(r["p99"] for r in rs) / len(rs),
            tput=sum(r["throughput"] for r in rs) / len(rs))
    # overhead vs B4 at each concurrency
    overhead = {}
    for c in sorted({r["concurrency"] for r in rows}):
        if "R-A" in agg and "B4" in agg and c in agg["R-A"] and c in agg["B4"]:
            b4 = agg["B4"][c]["p50"]; ra = agg["R-A"][c]["p50"]
            overhead[c] = dict(abs_ms=ra - b4, ratio=(ra - b4) / b4 if b4 else 0.0,
                               ra_p50=ra, b4_p50=b4)
    return {"by_system": agg, "overhead_vs_b4": overhead}


def e6_stats():
    rows = load("e6_raw.jsonl")
    return {r["kind"] + ":" + r["ablation"]: r for r in rows}


def e1_stats():
    def grab(fn):
        t = open(os.path.join(R, fn)).read() if os.path.exists(os.path.join(R, fn)) else ""
        import re
        states = re.search(r"(\d+) distinct states? found", t)
        return dict(no_error=("No error has been found" in t),
                    violated=("is violated" in t),
                    distinct_states=int(states.group(1)) if states else None)
    return {"atomic": grab("e1_tlc_atomic.txt"), "weak": grab("e1_tlc_weak.txt")}


def main():
    stats = {"E1": e1_stats(), "E2": e2_stats(), "E3": e3_stats(),
             "E4": e4_stats(), "E5": e5_stats(), "E6": e6_stats()}
    with open(os.path.join(R, "stats.json"), "w") as f:
        json.dump(stats, f, indent=2, default=float)
    # print a compact digest
    print("E1:", stats["E1"])
    print("E2 overall UER:")
    for s, v in stats["E2"]["overall"].items():
        print(f"  {s:4} {v['unsafe']}/{v['opp']} = {v['rate']*100:.2f}% "
              f"CI[{v['ci'][0]*100:.2f},{v['ci'][1]*100:.2f}]")
    print("E5 overhead vs B4:", json.dumps(stats["E5"]["overhead_vs_b4"], default=float))
    print("E4:", {k: stats["E4"][k] for k in ("intent_gen_success", "h5_match", "mean_infer_ms")})
    print("wrote results/stats.json")


if __name__ == "__main__":
    main()
