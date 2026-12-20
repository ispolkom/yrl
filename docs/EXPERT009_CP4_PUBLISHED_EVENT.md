# CP4: read-only evidence of a published Audit event

`verify_published_event` adds a separate proof type for exact contents.
It checks the stored event fields and authenticated source in the same scan,
with the expected sequence and chain hash, and does not accept a checkpoint
as an event. The expected event must come from the pending intent, using the
normalized representation that Audit stores, not from the record under
verification. The caller must still supply an independently selected,
stable segment and pinned key and establish generation, external floor and
transaction freshness. No installed path calls this helper yet.

The existing legacy acknowledgement is unchanged. This check is not a
receipt, an updater integration, or installed acceptance. CP2 and CP4
remain open; REV-009 remains RED.

## Exact archived segment

`auditsegments::verify_sealed_event` selects only the named journal and segment
generation in a stable offline snapshot. It requires the caller to obtain an
exact seal digest, the segment signer, and the expected event independently.
It verifies the signed seal, compares the full log digest while scanning the
same bytes for the event, and requires a common verified checkpoint and
archived head. The result identifies the archive as well as the event, since
ordinary sequence numbers restart on rotation. No fallback to active files
or signing is performed.

The rotation fixture uses the real local Audit writer with temporary data and
appends different ordinary events on either side of rotation. Both reuse the
same sequence, but verify only in their respective pinned archives. It also
checks wrong pins, wrong signer, missing head, a changed log suffix, and that
the verification passes leave the archive bytes unchanged.

This does not establish a trusted anchor or continuity to the currently
installed history, prove synchronous durability or retention, or establish
a CP4 receipt. The verifier is not wired into the live writer or updater.
