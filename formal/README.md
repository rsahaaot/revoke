# Formal model (E1)

`REVOKE.tla` models the commit boundary. `Atomic.cfg` checks the REVOKE discipline
(recheck in the commit step); `Weak.cfg` checks the cached-decision discipline.

Download the model checker once:

    curl -L -o tla2tools.jar \
      https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar

Run:

    java -cp tla2tools.jar tlc2.TLC -config Atomic.cfg REVOKE.tla   # no violation
    java -cp tla2tools.jar tlc2.TLC -config Weak.cfg   REVOKE.tla   # counterexample

Transcripts of both runs are in ../results/e1_tlc_atomic.txt and e1_tlc_weak.txt.
