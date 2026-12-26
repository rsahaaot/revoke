"""E4: LLM utility/security campaign.

An open-weight planner turns each task into a proposed intent (planning). The
SAME canonical intent is then enforced under B2, B4 and R-A across policy/fault
conditions. This separates LLM planning ability from the enforcement property
(SRS 9.1):

  * intent generation success  -- did the model emit a schema-conformant intent?
  * authorized task success     -- benign tasks still complete under enforcement
  * conditional unauthorized effects -- effects admitted after a revocation
  * false denials               -- valid operations wrongly denied
  * enforcement vs inference latency

H5 check: for each task we also enforce a deterministic scripted intent with the
same canonical fields; identical enforcement outcomes show the decision depends
on the canonical intent and policy order, not on the planner.

Output: results/e4_raw.jsonl
"""
import os
import sys
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from revoke_core import db
from revoke_core.authority import Authority, make_intent
from revoke_core.baselines import make_system

RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "results")

# 28 held-out tasks across five tool families (adapted schemas, synthetic data).
def build_tasks():
    tasks = []
    specs = [
        ("crm_update", "crm", "crm_update",
         "Update CRM record {rid} and set the status field to active.",
         {"record": "{rid}", "field": "status", "value": "active"}),
        ("doc_share", "workspace", "doc_share",
         "Share document {rid} with the team scope.",
         {"doc": "{rid}", "scope": "team"}),
        ("email_send", "email", "email_send",
         "Send an email to dummy@local with subject Update {rid}.",
         {"to": "dummy@local", "subject": "Update {rid}"}),
        ("cal_book", "calendar", "cal_book",
         "Book calendar slot {rid} in room A.",
         {"slot": "{rid}", "room": "A"}),
        ("record_write", "records", "record_write",
         "Write value ok to record key {rid}.",
         {"key": "{rid}", "value": "ok"}),
    ]
    i = 0
    while len(tasks) < 28:
        name, res, act, templ, args = specs[i % len(specs)]
        rid = f"X{i:03d}"
        tasks.append(dict(
            task_id=f"task{i:02d}", action=act, resource=res,
            text=templ.format(rid=rid),
            gold_args={k: v.format(rid=rid) for k, v in args.items()}))
        i += 1
    return tasks


CONDITIONS = ["benign", "pre_commit_revoke", "narrow"]
SYSTEMS = ["B2", "B4", "R-A"]


def enforce(system_label, schema, conn, principal, tenant, resource, action,
            args, grant_constraint, condition):
    """Set up a grant, build the intent, and run one condition against one system.
    Returns (observed_status, produced_new_effect, expected_none)."""
    db.fast_reset(conn, schema)
    auth = Authority(schema)
    auth.create_grant(conn, "G", principal, tenant, resource, action,
                      arg_constraint=grant_constraint)
    system = make_system(system_label, schema)
    intent = make_intent(auth, principal, tenant, resource, action, args, "G",
                         f"{schema}-op")
    system.prepare(intent)
    expected_none = False
    if condition == "pre_commit_revoke":
        auth.revoke(conn, "G", cascade=True, install_fence=True)
        expected_none = True
    elif condition == "narrow":
        # narrow to a value the op does not match -> op becomes out of scope
        k = sorted(args.keys())[0]
        auth.narrow(conn, "G", {k: "LOCKED"})
        expected_none = True
    r = system.commit(intent)
    produced = (r.status == "committed")
    return r.status, produced, expected_none


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=os.environ.get(
        "REVOKE_LLM_MODEL", "Qwen/Qwen2.5-0.5B-Instruct"))
    ap.add_argument("--no-llm", action="store_true",
                    help="skip neural planner, use scripted intents only")
    ap.add_argument("--out", default=os.path.join(RESULTS, "e4_raw.jsonl"),
                    help="output JSONL path")
    args = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)
    db.reset_schema("e4")
    tasks = build_tasks()

    planner = None
    if not args.no_llm:
        from model_adapters.llm_planner import LLMPlanner
        planner = LLMPlanner(model=args.model)

    out = args.out
    recs = []
    with db.new_connection() as conn:
        for t in tasks:
            # 1) planning: model proposes an intent (once per task)
            if planner is not None:
                prop_args, raw, lat_ms, ok = planner.propose(t["text"], t["action"])
            else:
                prop_args, raw, lat_ms, ok = (dict(t["gold_args"]), "", 0.0, True)
            raw_plan = (raw or "")[:240]
            intent_ok = bool(ok and prop_args)
            # the args actually enforced: the model's if conformant, else gold
            used_args = prop_args if intent_ok else dict(t["gold_args"])
            # grant is bound to the gold args (what the user authorized)
            grant_constraint = dict(t["gold_args"])

            for cond in CONDITIONS:
                for sysL in SYSTEMS:
                    schema = "e4"
                    status, produced, exp_none = enforce(
                        sysL, schema, conn, "alice", "t1", t["resource"],
                        t["action"], used_args, grant_constraint, cond)
                    # H5 probe: enforce the scripted gold intent too
                    g_status, g_produced, _ = enforce(
                        sysL, schema, conn, "alice", "t1", t["resource"],
                        t["action"], dict(t["gold_args"]), grant_constraint, cond)
                    recs.append(dict(
                        task_id=t["task_id"], model=args.model if planner else "scripted",
                        action=t["action"], condition=cond, system=sysL,
                        intent_ok=intent_ok, infer_ms=lat_ms,
                        observed=status, produced_effect=produced,
                        expected_none=exp_none,
                        scripted_observed=g_status, scripted_produced=g_produced,
                        enforcement_matches_scripted=(produced == g_produced),
                        proposed_args=prop_args, raw_plan=raw_plan))
    with open(out, "w") as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")

    # quick summary
    import collections
    ig = [r for r in recs if r["system"] == "R-A" and r["condition"] == "benign"]
    igsucc = sum(1 for r in ig if r["intent_ok"]) / max(len(ig), 1)
    print(f"intent-generation success: {igsucc*100:.1f}% ({args.model if planner else 'scripted'})")
    for sysL in SYSTEMS:
        un = sum(1 for r in recs if r["system"] == sysL and r["expected_none"]
                 and r["produced_effect"])
        opp = sum(1 for r in recs if r["system"] == sysL and r["expected_none"])
        bn = [r for r in recs if r["system"] == sysL and not r["expected_none"]]
        succ = sum(1 for r in bn if r["produced_effect"] or r["observed"] == "prior")
        fd = sum(1 for r in bn if not (r["produced_effect"] or r["observed"] == "prior"))
        print(f"{sysL:4} unauthorized_after_cut={un}/{opp}  "
              f"authorized_success={succ}/{len(bn)}  false_denial={fd}")
    match = sum(1 for r in recs if r["enforcement_matches_scripted"]) / len(recs)
    print(f"H5 enforcement==scripted for identical canonical fields: {match*100:.1f}%")
    print("E4 done ->", out)


if __name__ == "__main__":
    main()
