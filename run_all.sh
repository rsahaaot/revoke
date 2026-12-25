#!/usr/bin/env bash
# Reproduce all campaigns. Assumes Postgres is up (see docs/SETUP.md) and
# PYTHONPATH is set to the repo root.
set -euo pipefail
export PYTHONPATH="${PYTHONPATH:-$PWD}"
python3 experiments/e2_security.py --split both
python3 experiments/e3_multidomain.py --reps 50
python3 experiments/e6_ablation.py
python3 experiments/e5_performance.py --n-ops 400 --reps 5
python3 experiments/e4_llm.py || echo "E4 skipped (install torch/transformers to run)"
( cd formal && [ -f tla2tools.jar ] && \
  java -cp tla2tools.jar tlc2.TLC -config Atomic.cfg REVOKE.tla > ../results/e1_tlc_atomic.txt 2>&1 && \
  java -cp tla2tools.jar tlc2.TLC -config Weak.cfg REVOKE.tla > ../results/e1_tlc_weak.txt 2>&1 || \
  echo "E1 skipped (download tla2tools.jar, see formal/README.md)" )
python3 analysis/analyze.py
python3 analysis/figures.py
echo "done: see results/ and figures/"
