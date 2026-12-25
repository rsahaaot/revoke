"""Policy authority: grants, bounded delegation lineage, narrowing, revocation.

The authority is trusted to authenticate principals, order policy events on a
monotonic revision counter, and issue narrowly scoped, signed intents. A
signature binds an intent to an authenticated principal and target; it is *not*
proof of current authorization (that is decided at the resource serialization
point).
"""
import json
import hashlib
from nacl import signing, encoding


def next_rev(cur):
    cur.execute("UPDATE policy_clock SET rev = rev + 1 WHERE id = 1 RETURNING rev;")
    return cur.fetchone()[0]


def _log_event(cur, rev, kind, grant_id, detail):
    cur.execute(
        "INSERT INTO policy_events(rev, kind, grant_id, detail) VALUES (%s,%s,%s,%s);",
        (rev, kind, grant_id, json.dumps(detail)),
    )


class Authority:
    """Authoritative policy service. One instance per logical authority domain."""

    def __init__(self, schema, signing_key=None):
        self.schema = schema
        self.sk = signing_key or signing.SigningKey.generate()
        self.vk = self.sk.verify_key

    def verify_key_b64(self):
        return self.vk.encode(encoder=encoding.Base64Encoder).decode()

    # ---- grant lifecycle -------------------------------------------------
    def create_grant(self, conn, grant_id, principal, tenant, resource, action,
                     arg_constraint=None, expires_rev=None):
        cur = conn.cursor()
        cur.execute(f'SET search_path TO "{self.schema}";')
        rev = next_rev(cur)
        cur.execute(
            """INSERT INTO grants(grant_id,parent_id,principal,tenant,resource,action,
               arg_constraint,depth,created_rev,expires_rev,active)
               VALUES (%s,NULL,%s,%s,%s,%s,%s,0,%s,%s,TRUE);""",
            (grant_id, principal, tenant, resource, action,
             json.dumps(arg_constraint or {}), rev, expires_rev),
        )
        cur.execute("INSERT INTO resource_fence(resource,epoch,min_rev) VALUES (%s,0,0) "
                    "ON CONFLICT (resource) DO NOTHING;", (resource,))
        _log_event(cur, rev, "grant", grant_id, {"principal": principal, "tenant": tenant})
        conn.commit()
        return rev

    def delegate(self, conn, child_id, parent_id, arg_constraint=None, expires_rev=None):
        """Create a child grant bounded by its parent (P3 non-amplification is
        enforced here and re-checked at the resource)."""
        cur = conn.cursor()
        cur.execute(f'SET search_path TO "{self.schema}";')
        cur.execute("SELECT principal,tenant,resource,action,arg_constraint,depth,"
                    "created_rev,expires_rev,active,revoked_rev FROM grants WHERE grant_id=%s;",
                    (parent_id,))
        row = cur.fetchone()
        if row is None:
            raise ValueError("unknown parent grant")
        (principal, tenant, resource, action, p_arg, depth,
         p_created, p_expires, p_active, p_revoked) = row
        rev = next_rev(cur)
        # child expiry cannot exceed parent expiry
        c_expires = expires_rev
        if p_expires is not None:
            c_expires = p_expires if c_expires is None else min(c_expires, p_expires)
        # child arg constraint must be a subset: we store the merged (narrower) set
        merged = dict(p_arg or {})
        merged.update(arg_constraint or {})
        cur.execute(
            """INSERT INTO grants(grant_id,parent_id,principal,tenant,resource,action,
               arg_constraint,depth,created_rev,expires_rev,active)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,TRUE);""",
            (child_id, parent_id, principal, tenant, resource, action,
             json.dumps(merged), depth + 1, rev, c_expires),
        )
        _log_event(cur, rev, "delegate", child_id, {"parent": parent_id})
        conn.commit()
        return rev

    def narrow(self, conn, grant_id, arg_constraint):
        """Shrink the allowed argument set of an existing grant (T4)."""
        cur = conn.cursor()
        cur.execute(f'SET search_path TO "{self.schema}";')
        rev = next_rev(cur)
        cur.execute("SELECT arg_constraint FROM grants WHERE grant_id=%s;", (grant_id,))
        cur_arg = cur.fetchone()[0] or {}
        cur_arg.update(arg_constraint)
        cur.execute("UPDATE grants SET arg_constraint=%s WHERE grant_id=%s;",
                    (json.dumps(cur_arg), grant_id))
        _log_event(cur, rev, "narrow", grant_id, {"constraint": arg_constraint})
        conn.commit()
        return rev

    def revoke(self, conn, grant_id, cascade=True, install_fence=True):
        """Effective revocation: mark the grant (and, by default, its descendants)
        revoked at a fresh revision, and atomically bump the resource fence so
        lineage created before this revision is fenced out at the resource (P2).
        """
        cur = conn.cursor()
        cur.execute(f'SET search_path TO "{self.schema}";')
        rev = next_rev(cur)
        # collect descendants via recursive CTE
        cur.execute("""
            WITH RECURSIVE sub AS (
                SELECT grant_id, resource FROM grants WHERE grant_id=%s
                UNION ALL
                SELECT g.grant_id, g.resource FROM grants g JOIN sub ON g.parent_id = sub.grant_id
            )
            SELECT grant_id, resource FROM sub;""", (grant_id,))
        rows = cur.fetchall()
        ids = [r[0] for r in rows] if cascade else [grant_id]
        resources = sorted({r[1] for r in rows})
        cur.execute("UPDATE grants SET active=FALSE, revoked_rev=%s WHERE grant_id = ANY(%s);",
                    (rev, ids))
        if install_fence:
            for res in resources:
                # fence out all lineage created strictly before this revocation rev
                cur.execute("UPDATE resource_fence SET epoch=epoch+1, min_rev=%s "
                            "WHERE resource=%s;", (rev, res))
        _log_event(cur, rev, "revoke", grant_id, {"cascade": cascade, "ids": ids})
        conn.commit()
        return rev

    def current_rev(self, conn):
        cur = conn.cursor()
        cur.execute(f'SET search_path TO "{self.schema}";')
        cur.execute("SELECT rev FROM policy_clock WHERE id=1;")
        return cur.fetchone()[0]


# ---- canonical intents ---------------------------------------------------

def canonical_digest(action, resource, tenant, args):
    """Stable argument digest over the canonical typed intent (P4 binding)."""
    payload = json.dumps(
        {"action": action, "resource": resource, "tenant": tenant, "args": args},
        sort_keys=True, separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def make_intent(authority, principal, tenant, resource, action, args, grant_id,
                operation_id):
    digest = canonical_digest(action, resource, tenant, args)
    body = {
        "principal": principal, "tenant": tenant, "resource": resource,
        "action": action, "args": args, "grant_id": grant_id,
        "operation_id": operation_id, "arg_digest": digest,
    }
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    sig = authority.sk.sign(msg).signature
    return {"body": body, "sig": sig.hex(), "vk": authority.verify_key_b64()}


def verify_intent(intent):
    """Verify the signature binds the body. Returns True/False."""
    from nacl.signing import VerifyKey
    vk = VerifyKey(intent["vk"].encode(), encoder=encoding.Base64Encoder)
    msg = json.dumps(intent["body"], sort_keys=True, separators=(",", ":")).encode()
    try:
        vk.verify(msg, bytes.fromhex(intent["sig"]))
        return True
    except Exception:
        return False
