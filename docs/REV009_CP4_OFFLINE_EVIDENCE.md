# REV-009 CP4: offline evidence and lock-handoff fixture

This is a dependency-free host model for the CLOSED phase of a transition.
It runs on artificial data; it does not start a service, write the Audit journal,
change the updater, or exercise the production protocol.

```sh
tmp=$(mktemp -d)
rustc --edition 2021 --test crates/yrl/tests/rev009_cp4_lock_handoff.rs -o "$tmp/cp4-test"
"$tmp/cp4-test"
rustc --edition 2021 -O --test crates/yrl/tests/rev009_cp4_lock_handoff.rs -o "$tmp/cp4-opt"
"$tmp/cp4-opt"
```

The test holds a single transaction owner across the external observation
without keeping either short lock. It refuses to open on missing evidence or
after a context mismatch. Even with the correct ticket and record position, an
independently observed event digest must match the one expected by the pending
ticket. The digest of the chain record does not substitute for the digest of the
canonical event. A matching observation only records evidence; it does not
reopen the gate. The regression fails if the event comparison is removed.

The fixture supplies both digests as stand-ins. It does not derive evidence
from real records, verify signatures or a trusted floor, prove publication
durability, or settle post-crash recovery. The legacy updater is unchanged.
CP2 and CP4 remain open; REV-009 stays RED. See the [CP0 specification](REV009_R2_CP0_SPECIFICATION.md).
