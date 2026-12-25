"""REVOKE: Resource-side Enforcement of Verified, Ordered, Key-fenced Effects.

Reference implementation for execution-time authorization consistency (ETAC)
in tool-using LLM agent workflows. See the accompanying paper and SRS.

This package deliberately keeps security on the protocol boundaries
(authority, lineage, resource-side fenced commit, idempotency) rather than on
any particular language or queue. The authoritative store is PostgreSQL with
SERIALIZABLE transactions, which is where the ETAC serialization point lives.
"""
__version__ = "1.0.0"
