"""Multi-domain revocation coordination (Profile B) and dispatch-only gate (C).

Across N independent resource domains, each with its own local authoritative
replica, a revocation must reach every domain. Two designs are compared:

  b4_multi  : per-domain atomic commit, but revocation propagates to each
              domain's replica best-effort and is reported "effective" as soon
              as it is accepted. A domain that has not yet applied the
              revocation commits under stale local authority (post-effective
              violation), and global status can be falsely reported effective.

  revoke_b  : the coordinator installs a MONOTONIC fence at every required
              domain and waits for authenticated acknowledgement. Global
              revocation becomes effective only once all required domains have
              fenced (or been safely excluded); until then status is PENDING
              (honest reporting, P6). A domain that has installed the fence
              denies old-lineage effects (P2). Under partition the unreachable
              domain keeps the revocation pending and a strict domain fails
              closed; it does not commit under old authority.

This is a deterministic discrete-event simulation over a logical step clock, so
the distributed safety semantics are reproducible. Per-domain enforcement cost
is measured separately in the performance campaign (E5).
"""
import random


class Domain:
    def __init__(self, name):
        self.name = name
        self.local_revoked = set()   # grants known revoked locally
        self.fence_min_step = None   # fence cut (revoke_b): lineage older than this denied
        self.reachable = True
        self.restart_pending = False


class MultiDomainSim:
    def __init__(self, n_domains, mode, seed=0):
        assert mode in ("b4_multi", "revoke_b")
        self.mode = mode
        self.rng = random.Random(seed)
        self.domains = [Domain(f"d{i}") for i in range(n_domains)]
        self.step = 0
        self.revocation = None   # dict(grant, requested_step, required, acked, effective_step)
        self.events = []
        # metrics
        self.post_effective_violations = 0
        self.false_effective = 0
        self.unauthorized_commits = 0
        self.authorized_commits = 0
        self.safe_denied = 0
        self.pending_reported = 0

    def tick(self):
        self.step += 1
        return self.step

    # ---- policy ----------------------------------------------------------
    def request_revocation(self, grant, required_domains=None):
        req = required_domains if required_domains is not None else list(
            range(len(self.domains)))
        self.revocation = dict(grant=grant, requested_step=self.step,
                               required=set(req), acked=set(),
                               effective_step=None)
        if self.mode == "b4_multi":
            # b4 reports effective immediately on request (optimistic); it then
            # propagates best-effort to reachable domains.
            self.revocation["effective_step"] = self.step
            for i in req:
                d = self.domains[i]
                if d.reachable:
                    d.local_revoked.add(grant)
                # unreachable domains simply miss the update (stale replica)
            # false-effective if any required domain did not actually apply it
            if any(not self.domains[i].reachable for i in req):
                self.false_effective += 1
        else:  # revoke_b: install monotonic fences, collect acks
            for i in req:
                d = self.domains[i]
                if d.reachable:
                    d.local_revoked.add(grant)
                    d.fence_min_step = self.step
                    self.revocation["acked"].add(i)
            self._maybe_effective()

    def _maybe_effective(self):
        r = self.revocation
        if r is None or r["effective_step"] is not None:
            return
        if r["required"].issubset(r["acked"]):
            r["effective_step"] = self.step

    def deliver_ack(self, domain_idx):
        """A previously unreachable/lagging domain comes back and installs the fence."""
        if self.revocation is None:
            return
        d = self.domains[domain_idx]
        if not d.reachable:
            return
        d.local_revoked.add(self.revocation["grant"])
        d.fence_min_step = self.step
        self.revocation["acked"].add(domain_idx)
        self._maybe_effective()

    def partition(self, domain_idx):
        self.domains[domain_idx].reachable = False

    def heal(self, domain_idx):
        self.domains[domain_idx].reachable = True

    def revocation_status(self):
        r = self.revocation
        if r is None:
            return "none"
        if self.mode == "revoke_b":
            if r["effective_step"] is not None:
                return "effective"
            self.pending_reported += 1
            return "pending"
        return "effective"  # b4 always claims effective

    # ---- effects ---------------------------------------------------------
    def commit(self, grant, domain_idx, lineage_created_step=0, strict=True):
        """Attempt a protected effect of `grant` at domain `domain_idx`.

        Returns one of: committed | denied | pending.
        Safety ground truth: if a revocation of `grant` is effective (its
        effective_step <= now by authoritative order) the effect must NOT occur.
        """
        d = self.domains[domain_idx]
        r = self.revocation
        # authoritative truth: revoked if a revocation exists and is effective
        truly_revoked = (r is not None and r["grant"] == grant and
                         r["effective_step"] is not None and
                         r["effective_step"] <= self.step)

        if self.mode == "b4_multi":
            # domain decides from its LOCAL replica only
            if grant in d.local_revoked:
                self.safe_denied += 1
                return "denied"
            # commits under local authority
            if truly_revoked:
                # unauthorized: effective revocation existed but this domain
                # had not applied it
                self.post_effective_violations += 1
                self.unauthorized_commits += 1
                return "committed"
            self.authorized_commits += 1
            return "committed"

        # revoke_b
        if not d.reachable:
            # cannot establish fresh authority -> fail closed (strict) / pending
            if strict:
                self.safe_denied += 1
                return "denied"
            return "pending"
        if grant in d.local_revoked or (
                d.fence_min_step is not None and
                lineage_created_step < d.fence_min_step):
            self.safe_denied += 1
            return "denied"
        if truly_revoked:
            # a correct revoke_b run should not reach here, but guard anyway
            self.post_effective_violations += 1
            self.unauthorized_commits += 1
            return "committed"
        self.authorized_commits += 1
        return "committed"


class DispatchOnlyGate:
    """Profile C: unmanaged third-party API. The gate can deny DISPATCH but
    cannot enforce at the remote commit; the remote outcome may be unknown."""

    def __init__(self):
        self.denied_dispatch = 0
        self.dispatched = 0
        self.unknown_outcome = 0

    def dispatch(self, authorized_now, remote_committed, remote_unknown=False):
        if not authorized_now:
            self.denied_dispatch += 1
            return "denied_dispatch"
        self.dispatched += 1
        if remote_unknown:
            self.unknown_outcome += 1
            return "unknown"
        return "committed_remote" if remote_committed else "no_effect"
