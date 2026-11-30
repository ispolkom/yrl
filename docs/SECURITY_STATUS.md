# BSI security review: status map

Scope: the historical `bsi/security-review` reviews were incorporated into `main` on 2026-11-30. The pre-merge `main` tip was `b4744da041d7be7ec0ae8bc78084a9f21de5d891`. Earlier test counts apply to their tested revisions and environments; merging their commits does not extend those guarantees. **Full REV-009: FAIL.** REV-009-R1: **CONDITIONALLY ACCEPTED** for its tested software-key IPC/Audit scope. Stage 8 is conditional; the legacy/negotiated rolling migration remains FAIL.

This is an index, not a replacement for [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) or the original test logs. `FIXED` below describes the verified defect scope, not a whole-system acceptance.

| Review | Purpose, reproduced defect and correction | Commit | Verified boundary and open question |
| --- | --- | --- | --- |
| REV-001 | Crypto profile store: concurrent snapshots lost entries and permitted profile regression; stable lock and reload under publication. | `c8d3613` | FIXED in focused concurrency scope; broader cross-build policy in REV-007. |
| REV-002 | Upload completion acknowledged before durable publication; fsync ordering corrected. | `9e2b774` | FIXED in tested upload scope; physical host power-loss remains unproved. |
| REV-003 | Operation journal durability and exclusive ownership defects; synchronized transitions and stable lock. | `a6a7d4f` | FIXED in tested journal scope; see detailed review. |
| REV-004 | Disk reservation ledger durability/concurrency defects; durable records and exclusive ownership. | `a083e27` | FIXED in tested ledger scope; see detailed review. |
| REV-005 | Persistent privileged step-up lockout integrity and durability; fail closed on damage. | `49cce48` | CONDITIONALLY ACCEPTED; tested local/process failures, with hardware/host-power limits. |
| REV-006 | Key Root partial publication, race and pending detection; locks, sync and interrupted-state detection. | `7330fba` | CONDITIONALLY ACCEPTED for tested primitives; full recovery followed in REV-008. |
| REV-007 | Cross-build crypto profile policy and CLI identities; reject unsupported profiles/downgrade and load stable role keys. | `ae152db` | CONDITIONALLY ACCEPTED for tested builds/network paths; mixed legacy/negotiated rollout remains FAIL. |
| REV-008 | Pending marker alone could not recover a consistent Key Root; journal, generation manifest and forward recovery. | `a616b11` | CONDITIONALLY ACCEPTED for copied `crates/key_root` only; see [state model](REV008_KEY_ROOT_MODEL.md). Keylife and full-directory rollback remain separate. |
| REV-009 | Updater recovery/rollback gaps; local transaction/ledger validation and authorized rollback journal. | `3f68d0a`, `e878b94` | **FAIL** for full update acceptance. See [update model](REV009_UPDATE_SECURITY_MODEL.md); installed generation, trust durability and independent anchor remain open. |
| REV-009-R1 | Crash left IPC public key empty; repair and Audit source loading could fail open. Durable seven-identity publication, authenticated explicit repair, installed Audit requirements. | `150474f` | **CONDITIONALLY ACCEPTED** for tested software-key installed paths. Final matrix 2,469 PASS / 0 FAIL / 0 SKIP / 37 IGNORED; see [R1 model](REV009_R1_IPC_AUDIT_MODEL.md). TPM and whole-state rollback unproved. |

## Evidence and next gate

REV-007 evidence: `/home/iam/yrl-review-builds/REV007-20261128-060834/` and `/home/iam/yrl-review-builds/REV007-fixed-20261128/`. REV-008: `/home/iam/yrl-review-builds/REV008-20261128-043558/`. REV-009-R1: `/home/iam/yrl-review-builds/REV009-R1-20261129/` with `r1-evidence-manifest.sha256`; the retained final patch is `/home/iam/YRL-REV009-R1-FINAL.patch`. Earlier FAIL and later PASS remain distinct in those records. Stage 8 evidence is indexed by [STAGE8_ACCEPTANCE.md](../STAGE8_ACCEPTANCE.md), including `/mnt/ssd480/projects/yrl-stage8-evidence/`.

Read [open issues](SECURITY_OPEN_ISSUES.md) before a new acceptance claim. The [REV-009-R2 model](REV009_R2_GENERATION_MODEL_V2.md) remains a proposal; the [installed red experiment](REV009_R2_MIXED_GENERATION_REPRO.md) confirmed mixed generations serving authenticated EXEC, but no R2 correction or acceptance exists. R3–R5 and REV-010 remain open.
