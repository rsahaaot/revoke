-------------------------------- MODULE REVOKE --------------------------------
(***************************************************************************)
(* Abstract model of execution-time authorization consistency (ETAC) for  *)
(* a protected effect that crosses a revocation boundary.                  *)
(*                                                                         *)
(* One authority orders policy events on a monotonic revision counter. One *)
(* managed resource serializes protected effect commits. A worker prepares *)
(* an operation (a dispatch-time authorization decision) and later commits *)
(* it. A revocation may become effective at any point.                     *)
(*                                                                         *)
(* Two commit disciplines are modeled via CONSTANT Mode:                   *)
(*   "Atomic" : REVOKE Profile A -- the commit re-reads authoritative      *)
(*              state and commits in the SAME step, so no revocation can    *)
(*              interleave between the check and the effect.                *)
(*   "Weak"   : the authorization decision is cached at prepare time and    *)
(*              the commit trusts that cached decision.                     *)
(*                                                                         *)
(* The safety invariant ETAC (P1/P2) must hold for "Atomic" and is expected *)
(* to be violated for "Weak"; TLC reports a counterexample trace for Weak.  *)
(***************************************************************************)
EXTENDS Naturals, Sequences, TLC

CONSTANTS Mode            \* "Atomic" or "Weak"

VARIABLES
    rev,                  \* current policy revision (monotonic)
    revokedAt,            \* revision at which the grant became revoked, or 0
    prepared,             \* TRUE once the worker has dispatched/prepared
    preparedDecision,     \* cached decision (allow) made at prepare, Weak mode
    committed,            \* TRUE once a durable effect exists
    commitRev,            \* revision observed at commit (0 if none)
    pc                    \* control: "init","prepared","done"

vars == <<rev, revokedAt, prepared, preparedDecision, committed, commitRev, pc>>

Init ==
    /\ rev = 1
    /\ revokedAt = 0
    /\ prepared = FALSE
    /\ preparedDecision = FALSE
    /\ committed = FALSE
    /\ commitRev = 0
    /\ pc = "init"

\* The grant is valid at a revision iff it has not been revoked by that revision.
ValidAt(r) == (revokedAt = 0) \/ (r < revokedAt)

\* Worker prepares: records a dispatch-time decision based on current validity.
Prepare ==
    /\ pc = "init"
    /\ prepared' = TRUE
    /\ preparedDecision' = ValidAt(rev)
    /\ pc' = "prepared"
    /\ UNCHANGED <<rev, revokedAt, committed, commitRev>>

\* Authority makes a revocation effective at the next revision. May happen
\* before prepare, between prepare and commit, or after.
Revoke ==
    /\ revokedAt = 0
    /\ revokedAt' = rev + 1
    /\ rev' = rev + 1
    /\ UNCHANGED <<prepared, preparedDecision, committed, commitRev, pc>>

\* Commit attempt. In Atomic mode the decision is re-evaluated against the
\* current authoritative revision inside the same step as the effect. In Weak
\* mode the cached prepare-time decision is used.
Commit ==
    /\ pc = "prepared"
    /\ ~committed
    /\ LET okAtomic == ValidAt(rev)
           okWeak   == preparedDecision
           ok == IF Mode = "Atomic" THEN okAtomic ELSE okWeak
       IN /\ \/ /\ ok
                /\ committed' = TRUE
                /\ commitRev' = rev
             \/ /\ ~ok
                /\ committed' = FALSE
                /\ commitRev' = 0
    /\ pc' = "done"
    /\ UNCHANGED <<rev, revokedAt, prepared, preparedDecision>>

Next == Prepare \/ Revoke \/ Commit \/ (pc = "done" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* Safety: ETAC / revocation cut.  If a durable effect exists, then at the  *)
(* revision at which it committed the grant was valid.  Equivalently, no    *)
(* effect commits at or after the effective revocation revision.            *)
ETAC ==
    committed => ValidAt(commitRev)

\* Type correctness.
TypeOK ==
    /\ rev \in Nat
    /\ revokedAt \in Nat
    /\ prepared \in BOOLEAN
    /\ preparedDecision \in BOOLEAN
    /\ committed \in BOOLEAN
    /\ commitRev \in Nat
    /\ pc \in {"init","prepared","done"}
=============================================================================
