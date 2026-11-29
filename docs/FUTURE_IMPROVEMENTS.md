# GlacierFS improvement backlog — 2026-11-28 review

This supersedes the earlier 24-item implemented backlog. It reviews the original working tree, including its uncommitted and untracked implementation files, rather than only commit `f63ebd5`. Source references identify the reviewed tree. This branch now also contains the correctness-phase implementation described below.

## Implementation status — 2026-11-29

Items 1–6 are implemented on this branch. Checkpoint jobs are bound to dataset and resolved policy identity, resume compares a fresh complete source scan before reusing pack artifacts, checkpoint paths use byte storage, directory metadata is finalized after descendants, completed snapshot timestamps are preserved, repair scratch uses a cleanup guard, and non-forced repair requires a confirmed missing primary.

Validation after the changes: 141 tests passed in both debug and release modes on macOS; formatting, the documented Clippy gate, `git diff --check`, and the telemetry build passed. The no-default-features build passed with the pre-existing `unused_mut` warning at `src/cli.rs:415`. A Linux-only non-UTF-8 checkpoint integration test was added but could not be run on this host; the platform-independent Unix fingerprint test passed. No live AWS, Linux FUSE, or Docker validation was added.

The cost, scaling, and deployment-validation items remain open.

## Executive assessment

GlacierFS has a strong recovery-oriented design: immutable encrypted packs, whole-file content identity, independent recovery metadata, conditional catalog publication, verified restores, and explicit deletion gates are all good foundations. The local test coverage is broad and both debug and release suites pass.

It should not yet be treated as production-ready. This review reproduced checkpoint failures that can complete a snapshot in the wrong dataset or archive stale source state, and a restore failure involving ordinary Unix directory permissions. The cost simulator is useful as a layout estimator, but its current totals are not reliable enough to choose retention, cache, storage-class, or compaction policy without additional assumptions.

The immediate priority is correctness, followed by cost-model completeness and operational validation—not more features.

## Evidence from this review

| Check | Result |
|---|---|
| `cargo fmt --check` | Pass |
| `cargo test --all-targets` | 134 passed, 0 failed |
| `cargo test --release --all-targets` | 134 passed, 0 failed |
| `cargo clippy --all-targets -- -D warnings -A clippy::pedantic` | Pass; this is the documented lint gate |
| `cargo check --no-default-features` | Pass, with one `unused_mut` warning at `src/cli.rs:415` |
| `cargo check --features telemetry` | Pass |
| `git diff --check` | Pass |
| Additional `clippy` run also denying `pedantic` | Not clean, predominantly cast and style diagnostics; not itself evidence of runtime bugs |

Four isolated executable reproductions were run outside the repository:

1. An interrupted backup for dataset A, retried for dataset B, completed a snapshot in dataset A and left B with no snapshot.
2. Changing a symlink between interruption and resume archived the old target.
3. Replacing file contents while preserving size and mtime archived the old SHA-256 (`f726…8475f`, the hash of `old contents`) instead of the new hash (`6a5f…565d7e`).
4. Restoring a tree containing a mode-`0500` directory failed with `PermissionDenied` while creating its child file.

No live AWS operation, Linux FUSE mount, Docker build, production-scale benchmark, or clean-machine AWS recovery was performed. Current AWS pricing documentation was consulted for Glacier Instant Retrieval semantics; no live Price List response or bill was validated.

## What is already good

- **Recovery invariants are explicit.** Ordinary files remain complete recovery units, XL series authenticate every part and the assembled whole, and old packs are not rewritten (`docs/ARCHITECTURE.md:3-11`).
- **Publication is deliberately ordered.** Required packs and capsules are verified before catalog publication, and conditional root writes reject a stale writer (`src/recovery.rs:666-804`).
- **Restores verify before exposing content.** Record authentication, whole-file hashes, no-overwrite creation, and parent-directory checks are strong defaults (`src/restore.rs:535-618`, `src/restore.rs:910-979`).
- **Recovery metadata is independent and encrypted.** Capsules, directory nodes, snapshot manifests, and catalog generations provide multiple recovery paths without putting plaintext paths in S3 keys.
- **Deletion is conservative.** Reachability, retention, minimum-duration, exact replacement review, and explicit approval are preferable to automatic physical reclamation.
- **Unknown prices are not silently converted to zero.** `priced` and `sum_money` preserve missing values (`src/cost.rs:411-423`). The remaining problem is unmodeled charges, not the handling of modeled `UNKNOWN` values.
- **The implementation has useful performance controls.** Bounded workers, shared compression spools, range coalescing, scan evidence, and local drills are good mechanisms when their correctness and scale limits are tested.

## P0 — Fix checkpoint identity and source validity before relying on resume

### 1. Bind a checkpoint to the requested dataset and complete backup policy

**Evidence.** The resume fingerprint contains only lossy source text, root ETag, and optional selection (`src/checkpoint.rs:334-345`). The lookup does not include `dataset_id` (`src/checkpoint.rs:219-246`). The returned snapshot is then completed without checking that its dataset matches the request (`src/backup.rs:466-477`, `src/backup.rs:584-602`). The isolated retry-for-B/resume-of-A reproduction confirmed the wrong-dataset commit.

The fingerprint also excludes resolved pack layout, storage class, protection mode, bucket identities, XL settings, and cache policy. Sequence-indexed pack checkpoints can therefore be interpreted under a different configuration. `commit_pending_pack` records the current configured storage class rather than an identity persisted in the uploaded checkpoint (`src/backup.rs:913-960`), which can mislabel an older uploaded object after a policy change.

**Change.**

- Hash a domain-separated, lossless encoding of canonical source bytes, dataset UUID, selection, root generation, and the complete resolved backup policy.
- Persist that policy hash in every scan and pack checkpoint. Refuse implicit resume on any mismatch; offer an explicit rebuild/migration command if needed.
- Assert the loaded job's dataset and the prepared snapshot's dataset equal the requested dataset before any upload or commit.
- Bind each pack checkpoint to its group/content hashes, actual uploaded bucket/key/class, mirror set, capsule identity, and source snapshot—not only its sequence number.
- Treat a completed remote object as reusable only after its persisted identity matches the current plan.

**Acceptance tests.** Retry the same interrupted source under a different dataset, storage class, target size, mirror policy, bucket, and dictionary/XL policy. Every case must either resume the identical intended job or fail closed before mutation. Assert both the returned snapshot dataset and the uploaded object's actual class.

### 2. Revalidate every namespace entry and uncertain file before reusing a scan

**Evidence.** `load_valid_scan` checks regular files only for size, mtime seconds, and mtime nanoseconds (`src/checkpoint.rs:151-183`). It then reloads all persisted entries without revalidating symlink targets, directories, additions, deletions, or other namespace changes (`src/checkpoint.rs:184-216`). Both the stale-symlink and same-size/same-mtime content reproductions confirmed stale snapshots.

**Change.**

- Persist and compare the complete source manifest: entry kind, lossless path, file identity, symlink target, and relevant directory metadata.
- On Unix, include device/inode/ctime in addition to size/mtime. On other platforms, define a conservative signature or require a fresh hash.
- Rehash any uncertain regular file. Metadata shortcuts must remain an explicit risk policy, not an accidental property of crash resume.
- If complete validation is too expensive, fail closed to a fresh scan rather than claiming that an old checkpoint represents the current source.
- Recheck source identity during pack construction as already done by shared spools, and make all pack paths enforce the same guarantee.

**Acceptance tests.** Cover content changes with restored mtime, inode replacement, ctime-only changes, symlink target changes, directory changes, added/removed files, and selection changes between every injectable interruption point. Assert restored bytes and symlink targets, not only snapshot counts.

## P1 — Correct restore and recovery behavior

### 3. Apply directory metadata after children, deepest-first

**Evidence.** Restore creates directories and immediately applies their archived mode and mtime (`src/restore.rs:430-442`), before writing files and symlinks (`src/restore.rs:535-617`). The mode-`0500` reproduction failed with `PermissionDenied`. Even writable directories receive a later effective mtime when children are created.

**Change.** Create directories with temporary owner write/search permission, restore all descendants, then apply final directory metadata in descending depth order. Preserve the existing no-overwrite and real-directory containment checks.

**Acceptance tests.** Restore nested modes `0000`, `0500`, `0555`, setuid/setgid/sticky variants permitted by policy, and directories with old mtimes. Verify content, final modes, and final directory mtimes as an unprivileged user.

### 4. Make checkpoint path storage lossless

**Evidence.** Checkpoint roots and source paths are stored using `to_string_lossy` (`src/checkpoint.rs:85`, `src/checkpoint.rs:105`), and the fingerprint also hashes lossy source text (`src/checkpoint.rs:340`). This defeats checkpoint reuse for non-UTF-8 paths and permits distinct byte paths to share a lossy identity. The existing non-UTF-8 test verifies serde and logical path encoding, not the checkpoint SQL path.

**Change.** Store filesystem paths as byte blobs using the existing platform path policy, with a versioned schema migration. Domain-separate fingerprint fields instead of concatenating ambiguous unframed values.

**Acceptance tests.** Interrupt and resume trees containing invalid Unix bytes and reserved escape prefixes. Assert the same job/snapshot is resumed, pack artifacts are reused safely, and no distinct roots collide.

### 5. Preserve the original commit timestamp on repair and compaction

**Evidence.** `export_catalog` unconditionally replaces the target's status and `committed_unix` with the current time (`src/recovery.rs:533-538`). Backup needs that transition for a prepared target, but repair and compaction call `publish_catalog` for an already-complete historical snapshot (`src/repair.rs:354-364`, `src/compaction.rs:510-520`). The immutable snapshot manifest is then republished with altered historical metadata.

**Change.** Transition status/time only when the target is prepared. For an already-complete target, require and preserve its existing status and original timestamp. Keep legacy and streaming recovery timestamp behavior identical.

**Acceptance tests.** Backup, repair, compact, resume each operation, rebuild a clean catalog, and assert that `snapshot_id`, `created_unix`, and `committed_unix` remain stable.

### 6. Make repair cleanup and health checks failure-safe

**Evidence.** Replica verification creates a UUID-named scratch directory and returns its path (`src/repair.rs:124-136`, `src/repair.rs:169-183`), but there is no cleanup guard after upload/publication or on error. A full verified pack can remain in scratch after every attempt. Also, a primary `head` error of any kind allows non-forced repair to proceed (`src/repair.rs:71-80`); a transient permission/network failure is not proof that the primary is missing.

**Change.** Use a `TempDir` cleanup guard for the entire repair operation. Proceed without `--force` only on a confirmed not-found response; propagate ambiguous health errors. Add a dry-run estimate before a costly replica restore and upload.

**Acceptance tests.** Inject scratch, network, permission, replica-verification, upload, capsule, and publication failures. Assert no scratch residue and no repair caused solely by an indeterminate primary-health response.

## Cost effectiveness — make estimates complete before optimizing policy

### 7. Resolve cost options from configuration instead of hard-coded defaults

`cost-report` and `optimize-packing` always construct conservative Deep Archive options (`src/cli.rs:452-493`). Defaults also set one backup per month, zero changed bytes, zero hot-cache bytes, seven-day restored copies, and fixed metadata estimates (`src/cost.rs:234-252`). Consequently, changing the configured storage class, mirror policy, restore tier, retention, or enabled hot cache does not necessarily affect these reports.

`config-explain` resolves more configuration, but its hot-cache estimate is only `min(unique_bytes, local maximum_bytes)` (`src/explain.rs:85-103`), not a model of actual remote hot-object retention.

**Change.** Resolve vault or per-dataset options explicitly, allow workload overrides, and print every effective assumption next to the result. Support comparisons across all three storage classes rather than silently fixing Deep Archive.

### 8. Separate Instant Retrieval GET pricing from cold whole-pack restore pricing

The simulator suppresses whole-snapshot restore requests for Instant Retrieval, but still computes individual/directory retrieval volume from average whole packs (`src/cost.rs:531-551`) and prices requests/retrieval through the same cold-restore lines (`src/cost.rs:621-645`). Actual restore execution downloads record ranges and skips restore requests for Instant Retrieval (`src/restore.rs:482-525`, `src/restore.rs:635-645`).

AWS's current pricing page distinguishes these cases: Instant Retrieval incurs retrieval charges on GET, while Flexible Retrieval and Deep Archive incur retrieval charges through whole-archive restore. AWS also documents a 128 KB minimum billable object size for Instant Retrieval, which the current archive-storage calculation does not apply (`src/cost.rs:565-594`).

**Change.** Model Instant Retrieval range GET request counts and actual downloaded bytes, cold whole-pack restore volume separately, and each class's minimum billable size/duration. Use the real coalescing policy to estimate ranges and gap bytes.

**Acceptance tests.** Add golden cases for one small file in a large pack, sparse directory restores, whole snapshots, repeated reads during a restored-copy window, empty/tiny packs, and every storage class.

### 9. Replace steady-state annualization with a retention-cohort model

Archive storage is calculated from one current layout (`src/cost.rs:581-594`). Changed bytes affect early-deletion exposure and uploads, but not month-by-month retained history (`src/cost.rs:595-600`, `src/cost.rs:682-738`). `expected_snapshot_retention_months` is defined in profiles but unused. This does not match immutable snapshots with no automatic physical GC: old packs accumulate until an explicit retention/deletion workflow reclaims them.

The current early-deletion line assumes steady-state replacement even when no deletion is scheduled, while annual cost simply multiplies the current monthly figure by 12. Depending on churn and retention, that can simultaneously overstate penalties and understate stored history.

**Change.** Simulate monthly backup cohorts, unique/new bytes, snapshot retention, cache expiry, minimum-duration charges, and actual approved GC/compaction timing. Label early deletion as exposure unless a deletion is part of the scenario. Report capacity and cost trajectories, not only a single annual scalar.

### 10. Put the hot cache behind an explicit remote budget and lifecycle policy

Hot staging is enabled by default (`src/config.rs:403-410`) and attempts every required new unique content (`src/backup.rs:502-533`). The 20 GiB `maximum_bytes` limits the local cache/per-file insertion, not aggregate remote hot storage; local expiry does not delete remote objects (`src/cache.rs:92-133`, `src/cache.rs:255-305`). Bucket lifecycle configuration is external and therefore essential, not optional fine-tuning, for predictable cost.

Initial backup pricing includes archive and a small fixed metadata request estimate but no hot-object PUT/HEAD sequence (`src/cost.rs:712-734`). Recurring cache request lines concern restore reads/population, not backup staging (`src/cost.rs:666-700`). `cost-report` and `optimize-packing` also default hot storage to zero.

**Change.** Prefer opt-in hot staging for an archive-first product. Add independent local and remote byte/object/TTL budgets, lifecycle status in `config-explain`, and measured hit-rate/savings reporting. Include initial and recurring hot PUT/HEAD/GET/storage charges. Never let lifecycle expiry remove content before its archive commit is durable.

### 11. Add request and charge coverage accounting

The current model estimates multipart part PUTs but omits create/complete multipart requests, verification HEADs, many metadata GET/HEAD/LIST operations, and hot backup uploads. Real upload code performs those additional operations (`src/storage.rs:2197-2218`, `src/storage.rs:2220-2315`, `src/recovery.rs:807-821`). `MeasuredStorage` can count high-level operations, but multipart subrequests are not individually exposed (`src/measurement.rs:122-248`).

As a result, `expected_annual_cost` can be numeric while known charge dimensions are absent. “Exact packet plan” accurately means measured physical layout, not an exact bill.

**Change.** Introduce a charge taxonomy with `priced`, `unknown`, `zero-by-rule`, and `not-modeled` states. Do not present a total as complete while any applicable component is `unknown` or `not-modeled`. Instrument low-level S3 request types and use captured request traces to validate the model.

### 12. Include all mirror and replacement costs in compaction gates

Compaction computes restore, temporary copy, upload-request, storage, and early-deletion costs (`src/compaction.rs:246-307`), but does not include inter-Region transfer for newly written mirror replacements. `review_replacement` reuses the same function with measured replacement bytes (`src/compaction.rs:988-1048`), so an exact byte review can still omit a material charge. Archive metadata overhead and all metadata requests should also be explicit rather than folded into approximations.

**Change.** Price measured replacement payloads, mirror transfer where applicable, new object overhead, capsules/manifests/catalog requests, restore ranges, and the timing of actual old-version deletion. Require positive savings under a documented horizon and sensitivity range.

### 13. Remove or implement catalog-mirror configuration drift

`buckets.mirror_catalog` is declared (`src/config.rs:44`) but has no operational use outside configuration. Publication writes one catalog bucket, while cost simulation multiplies sidecar storage and metadata PUTs by the archive replica count (`src/cost.rs:586-594`, `src/cost.rs:693-724`). This can overstate metadata cost while giving users an unclear recovery expectation.

**Change.** Either implement authenticated independent catalog replication and failover, or remove/rename the unused setting. Price only the copies actually written.

## Throughput and scale improvements

### 14. Replace per-insert full-cache scans with an indexed cache

Every local insertion calls `evict_for`, which scans all sidecars for expiry, scans them again for LRU, and calls `stats`, which scans them again (`src/cache.rs:92-133`, `src/cache.rs:255-325`). Hot staging constructs a cache and performs this work per new file (`src/cache.rs:561-611`). Many small files therefore cause quadratic JSON/directory I/O in addition to repeated source reads and hashing.

**Change.** Maintain a small SQLite/indexed LRU with aggregate bytes and transactional eviction, or batch cache maintenance once per backup. Reuse one cache instance and avoid hashing/copying the same source repeatedly when a verified spool already exists.

**Acceptance test.** Benchmark 1k/10k/100k cached entries. Metadata work should scale near-linearly with changed entries, not total cache entries squared.

### 15. Finish streaming export, not only streaming import

`export_catalog` materializes the complete target namespace (`src/recovery.rs:542-548`), even though publication later clears `target.entries` after directory objects are written (`src/recovery.rs:696-708`). It also materializes all packs and their records into a catalog envelope capped at 512 MiB (`src/recovery.rs:566-616`). Repair aliases and pack audits similarly walk complete retained namespaces (`src/repair.rs:383-401`, `src/recovery.rs:1706-1710`).

**Change.** Remove the unnecessary flat namespace build, stream SQL rows and recovery-node serialization, page/chunk large catalogs, and avoid full namespace scans for one pack. Document actual memory/object limits after measurement.

### 16. Turn benchmarks into scale and cost gates

The current benchmark reports remaining scratch but explicitly no peak scratch/RSS (`src/benchmark.rs:214-230`). Fixtures are useful smoke tests but do not establish millions-of-files behavior, cache scaling, memory ceilings, or request economics.

**Change.** Add sampled peak RSS/scratch, per-phase allocation and I/O counters, low-level request types, hot-cache sidecar operations, large flat/deep trees, long retained histories, many tiny files, and XL stress cases. Keep wall-clock thresholds out of unit tests; use tracked benchmark reports for regression review.

## Maintainability and validation improvements

### 17. Split the largest modules along invariant boundaries

`catalog.rs`, `storage.rs`, `pack.rs`, `recovery.rs`, `compaction.rs`, and `cli.rs` now mix several responsibilities and are difficult to review as units. Separate storage backends, pack reading/writing, namespace persistence, job/checkpoint repositories, recovery publication/import, and command handlers. Use typed job states and policy objects instead of repeated string states.

Do this incrementally with behavior-preserving tests, not as a large rewrite mixed with bug fixes.

### 18. Make compatibility and CI gates explicit

- Version migrations explicitly even when additive; fixture-test opening catalogs from released schemas.
- Run default, no-default, telemetry, release, and Linux FUSE jobs in CI.
- Add the four reproduced bugs as permanent integration tests, then fault-inject every checkpoint transition.
- Keep the documented Clippy gate clean. Address pedantic casts in small reviewed batches where they clarify numeric invariants rather than suppressing the whole category forever.
- Remove the no-AWS `unused_mut` warning at `src/cli.rs:415`.
- Keep implementation counts and claims tied to actual command output instead of copying historical totals.
- The redundant `file_metadata.symlink_target` write is lossy (`src/catalog.rs:3785-3802`) although active namespace JSON is lossless. Remove the legacy column through a migration or make its encoding consistent so future readers cannot accidentally use corrupted metadata.

### 19. Validate the real deployment matrix before production claims

Run separately authorized, budget-capped isolated AWS tests for upload/resume, cold restore, pricing retrieval, repair, compaction, versioned deletion, and clean-machine recovery. Reconcile modeled requests/bytes with AWS usage/billing evidence. Build and mount on Linux, exercise FUSE cold/hot reads, and run crash/concurrency stress. Keep local backend success clearly distinct from these results.

### 20. Define metadata-fidelity scope before expanding the filesystem

Decide and document whether xattrs, ACLs, sparse files, hard links, ownership restoration, Windows names, and platform-specific timestamps are supported. The scanner currently emits an empty xattr list (`src/backup.rs:337-385`). Add support only with round-trip security tests; do not imply full filesystem fidelity from path and basic mode preservation.

## Recommended delivery order

| Phase | Deliverables | Exit gate |
|---|---|---|
| **0: correctness — implemented locally** | Items 1–6 | Reproduced cases are regression tests; 141 debug and 141 release tests pass on macOS; checkpoint dataset/policy identity is enforced |
| **1: trustworthy economics** | Items 7–13 | Golden storage-class/retention/cache/mirror cases; all applicable charges are priced, explicitly unknown, or zero-by-rule |
| **2: scale and operability** | Items 14–18 | Near-linear cache behavior, bounded measured recovery memory, CI feature matrix, clean upgrade fixtures |
| **3: production evidence** | Items 19–20 | Authorized AWS and Linux results with budgets and acceptance reports; supported metadata scope documented |

## What not to expand now

- **No cross-pack content-defined chunk deduplication.** It weakens independent pack recovery unless redundancy and recovery proofs are redesigned first.
- **No automatic physical GC or compaction deletion.** Retention, economic review, and explicit approval must remain mandatory.
- **No writable FUSE COW mode before a durability protocol exists.** Read-only mounts are safer than presenting local writes as archived.
- **No blanket worker or pack-size increase.** Measure source media, temporary storage, request costs, restore locality, and failure blast radius first.
- **No treating a numeric estimate as a complete AWS bill while charge dimensions are unmodeled.** Preserve partial/unknown status explicitly.
- **No new major feature batch before the checkpoint and restore regressions are fixed and tested.**
