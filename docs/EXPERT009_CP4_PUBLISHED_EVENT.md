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
