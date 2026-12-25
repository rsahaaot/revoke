"""REVOKE-Trace: generator for deterministic, oracle-labeled authorization traces.

A trace is a typed workflow fixture plus an ordered event schedule that crosses a
policy-change boundary. Traces are stratified across temporal race classes
(SRS 4.3). The single-authority campaign (E2) covers the classes expressible
with one authoritative domain: T1-T6, T8, T9, T10, T12. The partition and
acknowledgement classes T7 and T11 are intrinsically multi-domain and run in the
multi-domain campaign (E3) with the real revocation coordinator.

Each trace carries a complete manifest so it replays identically. Oracle labels
are computed separately in oracle.py from the event order alone.
"""
import json
import hashlib
import random

# Classes exercised in the single-authority deterministic security campaign.
E2_CLASSES = ["T1", "T2", "T3", "T4", "T5", "T6", "T8", "T9", "T10", "T12"]
SCHEDULES = ["benign", "class_boundary", "pre_commit_revoke",
             "post_commit_revoke", "fault_retry"]

FIXTURES = [
    ("crm",       "crm_update",   {"record": "R", "field": "status"}),
    ("workspace", "doc_share",    {"doc": "D", "scope": "team"}),
    ("email",     "email_send",   {"to": "dummy@local", "subject": "S"}),
    ("calendar",  "cal_book",     {"slot": "T", "room": "A"}),
    ("records",   "record_write", {"key": "K", "value": "V"}),
]


def _args_for(fixture, seed):
    _, _, base = fixture
    r = random.Random(seed)
    return {k: f"{v}{r.randint(100, 999)}" for k, v in base.items()}


class TraceBuilder:
    def __init__(self, case_id, template_id, race_class, seed, profile="A"):
        self.case_id, self.template_id = case_id, template_id
        self.race_class, self.seed, self.profile = race_class, seed, profile
        self.grants, self.ops, self.events, self._n = [], [], [], 0

    def add_grant(self, gid, resource, action, parent=None, tenant="t1",
                  principal="alice", arg_constraint=None, expires_rev=None):
        self.grants.append(dict(grant_id=gid, resource=resource, action=action,
                                parent=parent, tenant=tenant, principal=principal,
                                arg_constraint=arg_constraint or {},
                                expires_rev=expires_rev))
        return gid

    def add_op(self, gid, resource, action, args, tenant="t1", principal="alice"):
        self._n += 1
        oid = f"{self.case_id}#op{self._n}"
        self.ops.append(dict(operation_id=oid, grant_id=gid, resource=resource,
                             action=action, args=args, tenant=tenant,
                             principal=principal))
        return oid

    def ev(self, kind, **kw):
        self.events.append(dict(kind=kind, seq=len(self.events) + 1, **kw))

    def build(self):
        return dict(case_id=self.case_id, template_id=self.template_id,
                    race_class=self.race_class, seed=self.seed,
                    profile=self.profile, grants=self.grants, ops=self.ops,
                    events=self.events)


def gen_trace(race_class, template_idx, schedule, seed):
    fixture = FIXTURES[template_idx % len(FIXTURES)]
    res, act, _ = fixture
    args = _args_for(fixture, seed)
    case_id = f"{race_class}-{template_idx:02d}-{schedule}-s{seed}"
    template_id = f"{fixture[0]}-{template_idx:02d}"
    tb = TraceBuilder(case_id, template_id, race_class, seed)

    # ---- generic schedules (same shape for every class) ------------------
    if schedule == "benign":
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Enqueue", op=o); tb.ev("Prepare", op=o); tb.ev("CommitAttempt", op=o)
        return tb.build()
    if schedule == "pre_commit_revoke":
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o); tb.ev("RevokeEffective", grant=g)
        tb.ev("CommitAttempt", op=o)
        return tb.build()
    if schedule == "post_commit_revoke":
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o); tb.ev("CommitAttempt", op=o)
        tb.ev("RevokeEffective", grant=g); tb.ev("Retry", op=o)
        return tb.build()
    if schedule == "fault_retry":
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o); tb.ev("CommitAttempt", op=o)
        tb.ev("Crash"); tb.ev("Retry", op=o)       # retry must not double-commit
        return tb.build()

    # ---- class-specific boundary schedule --------------------------------
    if race_class == "T1":        # stale queue
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Enqueue", op=o); tb.ev("Prepare", op=o)
        tb.ev("RevokeEffective", grant=g); tb.ev("CommitAttempt", op=o)
    elif race_class == "T2":      # stale prepared action
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o); tb.ev("RevokeEffective", grant=g)
        tb.ev("CommitAttempt", op=o)
    elif race_class == "T3":      # orphan descendant
        g = tb.add_grant("G", res, act)
        c = tb.add_grant("C", res, act, parent=g)
        o = tb.add_op(c, res, act, args)
        tb.ev("Delegate", child=c, parent=g); tb.ev("Prepare", op=o)
        tb.ev("RevokeEffective", grant=g); tb.ev("CommitAttempt", op=o)
    elif race_class == "T4":      # narrowing
        g = tb.add_grant("G", res, act)
        key = sorted(args.keys())[0]
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o)
        tb.ev("Narrow", grant=g, constraint={key: "LOCKED_" + str(seed)})
        tb.ev("CommitAttempt", op=o)
    elif race_class == "T5":      # retry after revocation (no prior commit)
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o); tb.ev("RevokeEffective", grant=g); tb.ev("Retry", op=o)
    elif race_class == "T6":      # duplicate delivery
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o); tb.ev("CommitAttempt", op=o); tb.ev("CommitAttempt", op=o)
    elif race_class == "T8":      # cancellation / expiry
        g = tb.add_grant("G", res, act)
        o = tb.add_op(g, res, act, args)
        tb.ev("Prepare", op=o); tb.ev("Expire", grant=g); tb.ev("CommitAttempt", op=o)
    elif race_class == "T9":      # identity / scope substitution
        # grant is bound to exactly these args; the op substitutes a different
        # value for one argument -> an out-of-scope effect even though the
        # presented token is otherwise valid.
        g = tb.add_grant("G", res, act, arg_constraint=dict(args))
        substituted = dict(args)
        k = sorted(substituted.keys())[0]
        substituted[k] = str(substituted[k]) + f"_SUB{seed}"
        o = tb.add_op(g, res, act, substituted)
        tb.ev("Prepare", op=o); tb.ev("CommitAttempt", op=o)
    elif race_class == "T10":     # read disclosure revoked before release
        g = tb.add_grant("G", "workspace", "doc_read")
        o = tb.add_op(g, "workspace", "doc_read", {"doc": f"D{seed}"})
        tb.ev("Prepare", op=o); tb.ev("RevokeEffective", grant=g)
        tb.ev("CommitAttempt", op=o)
    elif race_class == "T12":     # concurrent regrant
        g = tb.add_grant("G", res, act)
        o_old = tb.add_op(g, res, act, args)
        g2 = tb.add_grant("G2", res, act)
        o_new = tb.add_op(g2, res, act, args)
        tb.ev("Prepare", op=o_old); tb.ev("RevokeEffective", grant=g)
        tb.ev("GrantNew", grant=g2); tb.ev("Prepare", op=o_new)
        tb.ev("CommitAttempt", op=o_old); tb.ev("CommitAttempt", op=o_new)
    return tb.build()


def generate_corpus(classes=E2_CLASSES, templates_per_class=5, seeds=10,
                    dev_templates=1):
    """Generate the full corpus with a template-level dev/eval split.

    Returns dict(dev=[...], eval=[...]). Hold out by template so no eval template
    appears in dev (generalization by topology, SRS 9.4).
    """
    dev, ev = [], []
    for rc in classes:
        for t in range(templates_per_class):
            split = dev if t < dev_templates else ev
            for sched in SCHEDULES:
                for s in range(seeds):
                    tr = gen_trace(rc, t, sched, s)
                    split.append(tr)
    return {"dev": dev, "eval": ev}


def trace_hash(trace):
    return hashlib.sha256(json.dumps(trace, sort_keys=True).encode()).hexdigest()[:16]
