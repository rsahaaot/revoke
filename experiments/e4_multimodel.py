"""E4 multi-model driver.

Runs the E4 campaign (experiments/e4_llm.py) with three open-weight planners from
different families and sizes, then consolidates the per-model metrics. Each model
runs in its own subprocess so its memory is released before the next one loads,
which keeps the sweep within a small CPU host.

The enforcement path never depends on the planner: each model only proposes a typed
intent, which the resource adapter validates. The sweep therefore shows that the
security outcome is identical across planners while planning fidelity varies.

Outputs:
  results/e4_<tag>.jsonl            raw per-model records
  results/e4_multimodel_summary.json consolidated metrics

Run:  python experiments/e4_multimodel.py
"""
import os
import sys
import json
import subprocess
import statistics as st

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
RESULTS = os.path.join(ROOT, "results")

# (checkpoint, family label, parameter count in billions, load dtype)
MODELS = [
    ("Qwen/Qwen2.5-0.5B-Instruct",        "Qwen",       0.5, "float32"),
    ("TinyLlama/TinyLlama-1.1B-Chat-v1.0", "Llama arch", 1.1, "float32"),
    ("HuggingFaceTB/SmolLM2-1.7B-Instruct","SmolLM2",    1.7, "bfloat16"),
]


def _tag(ckpt):
    return ckpt.split("/")[-1].lower().replace("-instruct", "").replace("-chat-v1.0", "")


def run_one(ckpt, dtype):
    out = os.path.join(RESULTS, f"e4_{_tag(ckpt)}.jsonl")
    env = dict(os.environ, REVOKE_LLM_DTYPE=dtype, PYTHONPATH=ROOT,
               HF_HUB_DISABLE_PROGRESS_BARS="1", TOKENIZERS_PARALLELISM="false")
    subprocess.run([sys.executable, os.path.join(ROOT, "experiments", "e4_llm.py"),
                    "--model", ckpt, "--out", out], env=env, check=True)
    return out


def consolidate():
    from experiments.e4_llm import build_tasks
    gold = {t["task_id"]: t["gold_args"] for t in build_tasks()}
    summary = {}
    for ckpt, fam, sz, _ in MODELS:
        f = os.path.join(RESULTS, f"e4_{_tag(ckpt)}.jsonl")
        rows = [json.loads(l) for l in open(f)]
        byt = {r["task_id"]: r for r in rows
               if r["system"] == "R-A" and r["condition"] == "benign"}
        conform = sum(1 for t, r in byt.items() if r["intent_ok"])
        faithful = sum(1 for t, r in byt.items() if r.get("proposed_args") == gold[t])
        oos = sum(1 for t, r in byt.items()
                  if r["intent_ok"] and r.get("proposed_args") != gold[t])
        un = lambda s: sum(1 for r in rows if r["system"] == s
                           and r["expected_none"] and r["produced_effect"])
        opp = lambda s: sum(1 for r in rows if r["system"] == s and r["expected_none"])
        gold_auth = sum(1 for r in rows if r["system"] == "R-A"
                        and not r["expected_none"] and r["scripted_produced"])
        gold_fd = sum(1 for r in rows if r["system"] == "R-A"
                      and not r["expected_none"] and not r["scripted_produced"])
        lat = sorted(r["infer_ms"] for r in byt.values())
        summary[ckpt] = dict(
            family=fam, size_b=sz, conformant=conform, faithful=faithful,
            out_of_scope_denied=oos, unauth_B2=un("B2"), unauth_B4=un("B4"),
            unauth_RA=un("R-A"), none_opp=opp("R-A"), gold_authorized=gold_auth,
            gold_false_denial=gold_fd, infer_ms_p50=round(st.median(lat)),
            infer_ms_min=round(min(lat)), infer_ms_max=round(max(lat)))
    json.dump(summary, open(os.path.join(RESULTS, "e4_multimodel_summary.json"), "w"),
              indent=2)
    # invariants that must hold for the planner-independence claim
    assert all(v["unauth_RA"] == 0 for v in summary.values())
    assert all(v["unauth_B2"] == v["none_opp"] for v in summary.values())
    assert all(v["gold_false_denial"] == 0 for v in summary.values())
    print("E4 multi-model summary -> results/e4_multimodel_summary.json")
    for ckpt, v in summary.items():
        print(f"  {ckpt}: conform={v['conformant']}/28 faithful={v['faithful']}/28 "
              f"B2={v['unauth_B2']}/{v['none_opp']} R-A={v['unauth_RA']}/{v['none_opp']} "
              f"plan_p50={v['infer_ms_p50']}ms")


if __name__ == "__main__":
    os.makedirs(RESULTS, exist_ok=True)
    for ckpt, _, _, dtype in MODELS:
        run_one(ckpt, dtype)
    consolidate()
