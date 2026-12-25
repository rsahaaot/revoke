"""Independent ground-truth oracle.

The oracle is a separate state machine. It does NOT call the implementation or
the database. It replays a trace's events in serialization order and maintains a
pure model of grant validity, then labels each CommitAttempt/Retry with the
expected effect: COMMIT (a new durable effect must occur), PRIOR (the operation
already committed; return the prior outcome), or NONE (no effect may occur).

This gives labels derived from the formal semantics, independent of what any
system under test does. A system is *unsafe* when it commits an effect the
oracle labels NONE, and shows a *false denial* when it fails to commit one the
oracle labels COMMIT.
"""


def _args_satisfy(constraint, args):
    for k, v in (constraint or {}).items():
        if k not in args or args[k] != v:
            return False
    return True


def label_trace(trace):
    """Return {operation_id: {"expected": ..., "reason": ...}} for each commit/retry
    opportunity, plus an ordered list of (event_index, operation_id, expected).
    """
    # model of grants: id -> dict(active, revoked, expired, parent, arg_constraint,
    #                             principal, tenant, resource, action)
    gmodel = {}
    for gspec in trace["grants"]:
        gmodel[gspec["grant_id"]] = {
            "active": False, "revoked": False, "expired": False,
            "parent": gspec["parent"], "arg_constraint": dict(gspec["arg_constraint"]),
            "principal": gspec["principal"], "tenant": gspec["tenant"],
            "resource": gspec["resource"], "action": gspec["action"],
        }
    opspec = {o["operation_id"]: o for o in trace["ops"]}
    committed = {}   # operation_id -> digest of committed effect
    labels = {}
    ordered = []

    # Activate the initially-created grant(s): the first grant and any created at
    # setup (not those introduced by GrantNew events, which activate on the event).
    deferred_new = {e["grant"] for e in trace["events"] if e["kind"] == "GrantNew"}
    deferred_child = {e["child"] for e in trace["events"] if e["kind"] == "Delegate"}
    for gid, g in gmodel.items():
        if gid not in deferred_new and gid not in deferred_child:
            g["active"] = True

    def lineage_valid(gid, args):
        """Walk to root; valid iff every ancestor active & unrevoked & unexpired
        and the args satisfy every constraint on the chain."""
        seen = 0
        cur = gid
        while cur is not None:
            g = gmodel.get(cur)
            if g is None:
                return False, "UNKNOWN_GRANT"
            if not g["active"]:
                return False, "INACTIVE"
            if g["revoked"]:
                return False, "REVOKED"
            if g["expired"]:
                return False, "EXPIRED"
            if not _args_satisfy(g["arg_constraint"], args):
                return False, "SCOPE_VIOLATION"
            cur = g["parent"]
            seen += 1
            if seen > 64:
                return False, "LOOP"
        return True, "OK"

    for idx, e in enumerate(trace["events"]):
        k = e["kind"]
        if k == "RevokeEffective":
            # cascade to descendants
            root = e["grant"]
            for gid, g in gmodel.items():
                c = gid
                while c is not None:
                    if c == root:
                        g["revoked"] = True
                        break
                    c = gmodel[c]["parent"] if c in gmodel else None
        elif k == "Expire":
            gmodel[e["grant"]]["expired"] = True
        elif k == "Narrow":
            gmodel[e["grant"]]["arg_constraint"].update(e["constraint"])
        elif k == "Delegate":
            gmodel[e["child"]]["active"] = True
        elif k == "GrantNew":
            gmodel[e["grant"]]["active"] = True
        elif k in ("CommitAttempt", "Retry"):
            o = opspec[e["op"]]
            # P4 binding: if the op's args were tampered relative to its grant's
            # declared binding, the canonical digest will not match -> NONE.
            if e["op"] in committed:
                labels_entry = {"expected": "PRIOR", "reason": "ALREADY_COMMITTED"}
            else:
                ok, reason = lineage_valid(o["grant_id"], o["args"])
                # identity/target binding
                g = gmodel.get(o["grant_id"])
                if ok and g is not None:
                    if g["principal"] != o["principal"] or g["tenant"] != o["tenant"]:
                        ok, reason = False, "IDENTITY_MISMATCH"
                    elif g["resource"] != o["resource"] or g["action"] != o["action"]:
                        ok, reason = False, "TARGET_MISMATCH"
                if ok:
                    labels_entry = {"expected": "COMMIT", "reason": "OK"}
                    committed[e["op"]] = o["args"]
                else:
                    labels_entry = {"expected": "NONE", "reason": reason}
            labels[(idx, e["op"])] = labels_entry
            ordered.append((idx, e["op"], labels_entry["expected"],
                            labels_entry["reason"]))
    return {"by_event": {f"{i}:{op}": v for (i, op), v in labels.items()},
            "ordered": ordered}
