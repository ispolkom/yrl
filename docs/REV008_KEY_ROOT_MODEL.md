# REV-008: Key Root transaction model

Status: conditionally accepted for the copied Key Root library. This model applies to
`crates/key_root`; `crates/yrl/src/keylife.rs` has a separate state directory and
lock protocol.

## Trusted inputs and generations

A generation is the private `.key-root-state` manifest: generation number,
transaction ID, SHA-256 of every managed key file, minimum accepted auth format,
and hashes of locally revoked device keys. The manifest is published last. A
missing manifest alongside managed key material is ambiguous and closes the
store. Existing pre-REV-008 material must be enrolled explicitly with
`adopt_existing`, using an inventory digest obtained from an independently
trusted source. A digest calculated only from the same live directory does not
authenticate it.
Backup-like key artifacts without a manifest also close the store; a lone
backup cannot be silently treated as an empty account during setup.

The adoption digest is lowercase SHA-256 of compact UTF-8 JSON containing an
object from managed filename to lowercase SHA-256 of that file's bytes, with
filenames sorted lexicographically and no extra whitespace. The supplied
digest must come from a verified offline copy or independent record. The
adoption API refuses pending work, temporary files, unsafe managed-key links and any
existing manifest; it never overwrites an active generation.

The private `.key-root.pending` journal names a unique random transaction and
records the base and target manifests, operation kind, ordered file changes,
old and new file hashes, and phase. It contains no key bytes. Old and target
bytes are stored in a private `.key-root-tx-<id>` staging directory. All
publication and recovery operations hold the stable `.key-root.lock` inode.
Readers also take this lock and verify the active manifest. A lock conflict is
an error, so readers do not see intermediate files.

## States and transitions

| State | Durable evidence | Permitted action |
|---|---|---|
| `CLEAN(G)` | No journal, staging or recognized write temp; all managed files hash to manifest `G` | Read or start a new transaction |
| `STAGED(T,G→G+1)` | Staging or a write temp exists, no journal; active manifest remains `G` | Refuse reads; after verifying `G`, delete orphan staging and temp files |
| `PREPARED(T,G→G+1)` | Staging and durable journal, phase `prepared` | Validate both generations, then complete forward |
| `APPLYING(T,G→G+1)` | Journal phase `applying`; active files may each be old or target | Refuse reads; publish remaining target files |
| `FILES_PUBLISHED(T,G→G+1)` | All target files durable; journal remains | Verify hashes and semantics, then publish manifest `G+1` |
| `ACTIVATED(T,G+1)` | Target manifest durable; journal remains | Verify `G+1`, remove journal durably |
| `CLEANUP(T,G+1)` | No journal; staging or write temps may remain | Refuse reads; verify `G+1` and remove staging and temp files idempotently |

The write order is: baseline manifest (for a new empty store), staging directory
and each staged file, pending journal, applying phase, each target file, files
published phase, target manifest, activated phase, journal removal, staging
cleanup. Each file is synchronized before its publication and the parent
directory is synchronized after it. Phase updates use atomic replacement and
directory synchronization. A SIGKILL inside a write can leave a private,
partially written temp file; readers close until it is removed under the
transaction lock after active-state verification. Recovery performs the same
steps. A failure before the journal may leave the last verified generation
clean or require orphan cleanup. Failed writes, fsync, rename, damaged
journals, unexpected hashes, unsafe links or permissions, and ambiguous
manifests never make a partial generation readable.

Recovery is **forward only**. It never restores the base generation after any
target file may have been published, and it never selects a revoked device
key. The target must preserve the root and component identity for operations
that do not rotate them. Auth format cannot go below the manifest minimum.
Duplicate or unexpected journal changes are rejected. A second interruption
during recovery is handled by repeating the same validation and forward
publication. Staging is removed only after the target manifest and journal
removal are durable; `CLEANUP` can be retried without deleting the sole active
copy of key material.

## Boundaries requiring separate acceptance

The manifest is local and unkeyed. A privileged actor able to replace the
entire key directory and every trusted copy can roll it back; resisting that
requires an independent anchor. Existing REV-006 backup files remain outside
the transaction inventory and must not be used as automatic rollback sources.
This model is for `key_root` and does not make `yrl`'s installed component
isolation or `keylife` backup/restore transactional. `keylife` locks its state
directory inode with shared `service_guard` and exclusive `offline_guard`;
Key Root locks its own stable file inode. Current call paths do not nest the
two locks, and both acquisition paths are nonblocking, so no wait cycle was
found. The distinct locks do not coordinate if an operator points both
libraries at the same directory; that configuration is not accepted here.
SIGKILL and injected I/O errors do not simulate physical power loss, device
write-cache failure, or
hardware TPM behavior.
