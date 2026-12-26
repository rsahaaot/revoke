# REVOKE conformance probe

Measures whether an agent tool-execution layer honors the ETAC property: an
authorization revoked between the dispatch-time check and the durable effect, and
at-most-once delivery of a retried operation.

**Defensive use only.** The probe runs against self-hosted, open-source software on
the local machine, creates no real side effect (the "effect" is an append to an
in-process ledger), and contacts no external or production service. It asserts no
CVE; it records conformance on pinned public versions.

## Run
```
pip install mcp langchain-core langgraph
python probe/revoke_probe.py      # REVOKE control also needs the local PostgreSQL
```
Results are written to `probe/results.json`. Targets and pinned versions are recorded
automatically from the environment.

## Responsible disclosure
Any observed gap that rises to a reportable vulnerability under a project's stated
security model should be handled through coordinated disclosure: a private report, a
tracked fix, and no exploit-enabling detail before a patch.
