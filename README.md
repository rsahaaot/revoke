# REVOKE: Resource-side Enforcement of Verified, Ordered, Key-fenced Effects

Execution-time authorization consistency (ETAC) for tool-using LLM agents.

REVOKE moves the authorization decision to the resource serialization point: it
validates the full delegation lineage and commits the durable effect inside one
serializable transaction, binds each effect to a canonical intent, keeps an
idempotency ledger for at-most-once effects, and coordinates revocation across
independent resource domains with a monotonic key-fence barrier that reports
`pending` until the cut is safe.

This repository is the artifact for the paper and reproduces every number in it.

## What is here

```
revoke_core/      authority, lineage, validity predicate, resource adapter,
                  baselines (B0-B4), multi-domain coordinator
benchmark/        REVOKE-Trace generator, independent oracle, executor
experiments/      E1-E6 campaign runners
model_adapters/   open-weight planner adapter (Qwen2.5-0.5B, 8B-ready)
formal/           TLA+ model + TLC configs (ETAC check + counterexample)
analysis/         statistics (cluster-bootstrap) and figure generation
results/          raw JSONL results, stats.json, TLC transcripts
figures/          publication PNG figures
paper/            LaTeX sources (main + supplementary), bib, compiled PDFs
```

## Requirements

- Python 3.11+ and PostgreSQL 16 (local, no external account).
- Python packages: `pip install -r requirements.txt`.
- For the formal check: Java 11+ and `tla2tools.jar` (download link in `formal/`).
- For the LLM campaign (E4): `torch` (CPU is fine) and `transformers`; the default
  checkpoint is `Qwen/Qwen2.5-0.5B-Instruct` (Apache-2.0). Set `REVOKE_LLM_MODEL`
  to run an 8B checkpoint on a GPU host unchanged.

## Quick start

```bash
# 1. bring up a local Postgres cluster (see docs/SETUP.md for a one-liner)
export REVOKE_PGPORT=54329 REVOKE_PGHOST=127.0.0.1 REVOKE_PGDB=revoke REVOKE_PGUSER=revoke
export PYTHONPATH=$PWD

# 2. deterministic security (E2), multi-domain (E3), ablation (E6)
python3 experiments/e2_security.py --split both
python3 experiments/e3_multidomain.py --reps 50
python3 experiments/e6_ablation.py

# 3. performance (E5) and LLM utility/security (E4)
python3 experiments/e5_performance.py --n-ops 400 --reps 5
python3 experiments/e4_llm.py            # or --no-llm for the scripted variant

# 4. formal model (E1)
cd formal && java -cp tla2tools.jar tlc2.TLC -config Atomic.cfg REVOKE.tla
java -cp tla2tools.jar tlc2.TLC -config Weak.cfg REVOKE.tla ; cd ..

# 5. statistics and figures
python3 analysis/analyze.py
python3 analysis/figures.py
```

`docs/SETUP.md` has a copy-paste Postgres bootstrap and the exact commands used to
produce the committed results.

## Headline results (reproduced here)

| Campaign | Result |
|---|---|
| E1 formal | ETAC holds for REVOKE (TLC, no violation); weak cached-decision model violated with a 4-state counterexample |
| E2 security | Unauthorized-effect rate: B0/B1/B3 94.7%, B2 100%, **B4 0%, REVOKE 0%** over 2,000 held-out traces; 0 false denials; 0 duplicate effects |
| E3 multi-domain | Unavailable domain: baseline 12.5% post-effective violations + false-effective reports; **REVOKE Profile B 0%** |
| E4 LLM | REVOKE: 28/28 authorized tasks, 0/56 unauthorized post-cut, enforcement 100% planner-independent |
| E5 performance | REVOKE adds ~1.3% commit latency over the strong atomic baseline at low load |
| E6 ablation | each removed mechanism reintroduces a specific failure class; full REVOKE shows none |

## Scope and ethics

All experiments use synthetic fixtures and local services only. No production or
public service is probed, and no real accounts or personal data are used. See
`docs/ETHICS.md` and the paper's Ethical Considerations appendix.

## License

Code is released under the MIT License (`LICENSE`). The Qwen2.5 checkpoint is under
its own Apache-2.0 model license; download it from its official source.
