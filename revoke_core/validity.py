"""Validity predicate Valid(o, s): is effect o authorized in serialization state s?

Valid(o,s) is true only if every referenced grant/edge on the lineage is active,
unexpired under the trusted policy revision, bound to the principal/tenant,
properly attenuated, matches the canonical effect parameters, and belongs to the
current valid fence state. This is evaluated inside the resource transaction.
"""
import json
from .authority import canonical_digest


def lineage_chain(cur, grant_id):
    """Return the full parent chain [leaf, ..., root] with needed columns."""
    cur.execute("""
        WITH RECURSIVE up AS (
            SELECT grant_id,parent_id,principal,tenant,resource,action,arg_constraint,
                   depth,created_rev,expires_rev,revoked_rev,active, 0 AS lvl
            FROM grants WHERE grant_id=%s
            UNION ALL
            SELECT g.grant_id,g.parent_id,g.principal,g.tenant,g.resource,g.action,
                   g.arg_constraint,g.depth,g.created_rev,g.expires_rev,g.revoked_rev,
                   g.active, up.lvl+1
            FROM grants g JOIN up ON g.grant_id = up.parent_id
        )
        SELECT grant_id,parent_id,principal,tenant,resource,action,arg_constraint,
               depth,created_rev,expires_rev,revoked_rev,active FROM up ORDER BY lvl;
    """, (grant_id,))
    cols = ["grant_id", "parent_id", "principal", "tenant", "resource", "action",
            "arg_constraint", "depth", "created_rev", "expires_rev", "revoked_rev",
            "active"]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _args_satisfy(constraint, args):
    """Every constrained key must match exactly. Missing constraint => allowed."""
    for k, v in (constraint or {}).items():
        if k not in args or args[k] != v:
            return False
    return True


def evaluate(cur, intent_body, *, check_fence=True, check_binding=True,
             leaf_only=False, cur_rev=None):
    """Return (ok: bool, reason: str, grant_id). Pure read over authoritative state.

    Flags select which mechanisms are active (used by baselines and ablations):
      check_fence   : couple validity to the resource key-fence (multi-domain cut)
      check_binding : enforce canonical digest + identity/target + argument scope
      leaf_only     : check only the presented grant, not its ancestor lineage
    """
    b = intent_body
    gid = b["grant_id"]

    if check_binding:
        # P4 binding: recompute canonical digest and compare
        recomputed = canonical_digest(b["action"], b["resource"], b["tenant"],
                                      b["args"])
        if recomputed != b["arg_digest"]:
            return False, "BINDING_DIGEST_MISMATCH", gid

    chain = lineage_chain(cur, gid)
    if not chain:
        return False, "UNKNOWN_GRANT", gid
    leaf = chain[0]

    if check_binding:
        # identity / target binding (P4)
        if leaf["principal"] != b["principal"] or leaf["tenant"] != b["tenant"]:
            return False, "IDENTITY_MISMATCH", gid
        if leaf["resource"] != b["resource"] or leaf["action"] != b["action"]:
            return False, "TARGET_MISMATCH", gid

    if cur_rev is None:
        cur.execute("SELECT rev FROM policy_clock WHERE id=1;")
        cur_rev = cur.fetchone()[0]

    # which grants to validate: full lineage (default) or leaf only (ablation)
    to_check = [chain[0]] if leaf_only else chain
    for i, g in enumerate(to_check):
        if not g["active"] or g["revoked_rev"] is not None:
            return False, "REVOKED", gid
        if g["expires_rev"] is not None and cur_rev > g["expires_rev"]:
            return False, "EXPIRED", gid
        if check_binding and not _args_satisfy(g["arg_constraint"], b["args"]):
            return False, "SCOPE_VIOLATION", gid
        # P3: child scope subset of parent (depths strictly decreasing toward root)
        if not leaf_only and i + 1 < len(chain):
            parent = chain[i + 1]
            if g["depth"] != parent["depth"] + 1:
                return False, "LINEAGE_DEPTH_ANOMALY", gid

    if check_fence:
        cur.execute("SELECT epoch, min_rev FROM resource_fence WHERE resource=%s;",
                    (b["resource"],))
        row = cur.fetchone()
        if row is None:
            return False, "NO_FENCE_STATE", gid
        _, min_rev = row
        # lineage root created before the fence cut is fenced out (P2 key-fence)
        root = chain[-1]
        if root["created_rev"] < min_rev:
            return False, "FENCED_OUT", gid

    return True, "OK", gid
