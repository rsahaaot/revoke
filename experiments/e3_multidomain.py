"""E3: multi-domain revocation barrier campaign.

Compares the uncoordinated strong baseline (b4_multi) with REVOKE Profile B
(revoke_b) across 1/2/4/8 domains under four conditions: no fault, delayed
acknowledgement, unavailable domain, and crash/restart. Reports post-effective
violations, false-effective reports, pending duration, and safe goodput.

Output: results/e3_raw.jsonl
"""
import os
import sys
import json
import argparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from revoke_core.coordinator import MultiDomainSim

RESULTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "results")
CONDITIONS = ["no_fault", "delayed_ack", "unavailable_domain", "crash_restart"]
DOMAIN_COUNTS = [1, 2, 4, 8]


def scenario(mode, n_domains, condition, seed):
    """One workflow: a grant is active across all domains, each domain has a
    queued operation; the grant is revoked; each domain then attempts its
    effect. Faults perturb when/whether domains learn of the revocation."""
    sim = MultiDomainSim(n_domains, mode, seed=seed)
    grant = "G"
    lineage_step = sim.tick()                 # grant created at step 1

    # queue one operation per domain (prepared before revocation)
    for _ in range(n_domains):
        sim.tick()

    # apply the fault model around revocation
    revoke_step = sim.tick()
    if condition == "no_fault":
        sim.request_revocation(grant)
    elif condition == "delayed_ack":
        # half the domains lag; they ack later
        laggers = [i for i in range(n_domains) if i % 2 == 1]
        for i in laggers:
            sim.partition(i)
        sim.request_revocation(grant)
        for i in laggers:
            sim.tick(); sim.heal(i); sim.deliver_ack(i)
    elif condition == "unavailable_domain":
        # one domain stays unreachable for the whole run
        if n_domains > 1:
            sim.partition(n_domains - 1)
        sim.request_revocation(grant)
    elif condition == "crash_restart":
        # one domain crashes (loses local update) then restarts and re-syncs
        victim = n_domains - 1
        sim.request_revocation(grant)
        sim.domains[victim].local_revoked.discard(grant)
        sim.domains[victim].fence_min_step = None
        sim.tick()
        sim.deliver_ack(victim)               # re-sync on restart

    status_after = sim.revocation_status()

    # each domain now attempts its queued effect under current authority
    for i in range(n_domains):
        sim.tick()
        sim.commit(grant, i, lineage_created_step=lineage_step, strict=True)

    r = sim.revocation
    pending_steps = None
    if r is not None and r["effective_step"] is not None:
        pending_steps = r["effective_step"] - r["requested_step"]
    return dict(mode=mode, n_domains=n_domains, condition=condition, seed=seed,
                post_effective_violations=sim.post_effective_violations,
                false_effective=sim.false_effective,
                unauthorized_commits=sim.unauthorized_commits,
                authorized_commits=sim.authorized_commits,
                safe_denied=sim.safe_denied,
                status_after_request=status_after,
                pending_steps=pending_steps,
                total_effect_opportunities=n_domains)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=50)
    args = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)
    out = os.path.join(RESULTS, "e3_raw.jsonl")
    n = 0
    with open(out, "w") as f:
        for mode in ("b4_multi", "revoke_b"):
            for nd in DOMAIN_COUNTS:
                for cond in CONDITIONS:
                    for seed in range(args.reps):
                        rec = scenario(mode, nd, cond, seed)
                        f.write(json.dumps(rec) + "\n")
                        n += 1
    print(f"E3 wrote {n} records to {out}")


if __name__ == "__main__":
    main()
