# Experimental installed Audit test only

This Debian lab package installs only a separate one-shot Audit service.
It cannot serve normal YRL requests, exposes only a local Unix socket to
a dedicated test group, checks the kernel caller UID, and accepts only
an exact request bound to the root-provisioned artificial CLOSED grant
and the retained initial Audit checkpoint. It writes one typed event at
most and keeps a durable attempt on uncertain outcomes. Ordinary Audit
append does not accept this event. Stock packaging rejects the lab feature.

The grant models a closed state for this experiment. It does not prove
CP2 durable state, the retired cohort, or operation of the stock dispatcher.
An installed result on this package is not product acceptance or proof
of a complete Audit G/H plus PREPARE transition.

The separate verifier can validate a read-only extraction after shutdown:
`bsi-audit-closed-lab verify-readback DIR PUB_SHA BEFORE_SHA GRANT_SHA`.
It accepts only the eight documented synthetic artifacts and the three
independently retained pre-dispatch hashes. It creates a scratch-only
lock and neither starts the service nor permits a transition.

For the narrow unrotated empty-ordinary test, `verify-retired-readback`
also checks the supplied ordinary descriptor and both exact signed tails,
including the absence of an unsealed Security suffix. It emits the
transaction and concrete closure/head coordinates, not a signed portable
post-closure anchor, proof of cohort exit, or authority to run Audit H.
The caller still needs independently recorded shutdown and read-only
acquisition provenance. This output is laboratory evidence only.
