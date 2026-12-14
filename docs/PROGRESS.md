# GlacierFS implementation progress

This report tracks verified implementation status. Unchecked items are not claimed complete.

## Stage 1 — Core safety architecture

- [x] Empty workspace and Rust toolchain inspected (stable Rust 1.98.1, macOS development host).
- [x] Initial dependency and key-separation design established.
- [x] GPK v1 framing and recovery invariants documented.
- [x] Pack builder, embedded SQLCipher index, sequential scanner, extractor, and verification implemented and tested.
- [x] Real-file creation/extraction demonstration run (14 pack integration tests, independently rerun with 14 passed / 0 failed).

## Stage 2 — Deduplication and catalog

- [x] Local SQLCipher catalog, COW directories, snapshots, whole-file deduplication, and immutable modifications: 13 integration tests passed on 2026-11-26.
- [x] Original-identity dataset/snapshot import hooks added for recovery; baseline build passed.
- [x] Executable scan/pack/upload/snapshot workflow validated end to end on the test-only local backend: duplicate aliases, incremental modification, and immutable old packs passed on 2026-11-26.

## Stage 3 — S3 archive backend

- [x] Existing AWS and explicitly test-only local object backends compile with default features; 6 direct storage tests cover multipart limits/resume, conditional writes, streamed ranges, versioning, restore states, and faults.
- [x] Encrypted, Zstandard-compressed per-pack capsule format implemented: 4 tests passed, including wrong-key, tamper, truncation, and malformed-size cases.
- [x] Encrypted snapshot/catalog generation and conditional root-pointer commit implemented; capsule-upload fault injection leaves the snapshot prepared, and stale-root writers cannot overwrite newer generations (8 workflow tests total).
- [x] Real CLI binary tested end to end with the explicitly test-only local backend: init, backup, snapshots, find, restore-plan, restore, pack-audit, catalog deletion/rebuild, profile, and optimize-packing (2 CLI tests passed).
- [ ] Isolated-bucket integration test executed (requires explicit AWS configuration and authorization).

## Stage 4 — Restore and disaster recovery

- [x] Clean remote-catalog import preserves snapshot identity and namespace checksums; capsule-only rebuild is explicitly physical-only (covered by the 3 passing workflow tests).
- [x] Restore planner/manager tested on the local backend: fail-fast cold read, Glacier request, standalone record-range extraction, deduplicated download, and no-overwrite behavior passed (5 workflow tests total).
- [x] Metadata pack audit maps missing packs to affected paths; verified mirror failover restores after primary loss and survives catalog reimport (7 workflow tests total). Verified replica repair is covered separately below.
- [ ] Clean-machine AWS disaster-recovery exercise executed.

## Stage 5 — S3 hot cache

- [x] Local/hot cache implemented with streaming Zstandard compression, framed XChaCha20-Poly1305, verification, LRU/pinning, and capacity controls; 4 cache tests passed.
- [x] New unique content stages into S3 Standard before archive upload, existing hot objects are authenticated before reuse, and unchanged backups require no staging upload (covered by the full suite). Bucket lifecycle rules remain an external administrative setting.

## Stage 6 — Virtual filesystem

- [x] Read-only snapshot FUSE adapter and two portable namespace tests implemented; hot/cold verified read-through and cold-read policies are coded.
- [ ] Linux FUSE type-check/mount test and writable COW mode (not claimed complete).

## Stage 7 — Cost optimization

- [x] Regional pricing overrides, UNKNOWN/conflict propagation, whole-file candidate simulation, restore workloads, early deletion, mirror costs, Pareto comparison, and recommendations: 9 cost tests passed.
- [x] AWS Price List `GetProducts` loader and explicit `--fetch-pricing` CLI implemented and compile-tested; no authorized live API call was made.

## Packet Compaction Engine / Record Evacuation

- [x] Economic candidate analysis covers obsolete bytes/fraction, live bytes, age, minimum duration, restore/upload/temporary-copy costs, replication, and UNKNOWN savings.
- [x] Surviving records retain complete-file atomicity and authenticated metadata while moving into verified immutable replacement packs.
- [x] Persistent job/move state supports crash resume and idempotent re-execution; conditional SQL migration rejects stale locations atomically.
- [x] Migrated catalog generations omit old packs while non-retained parent manifests remain namespace tombstones; retained-snapshot restore and clean reimport pass.
- [x] Guarded reclamation verifies replacements, retention, minimum duration/grace, and approval token, then removes primary/replica/capsule versions and delete markers. Obsolete content is marked pending and old packs remain failed audit records.
- [x] Three compaction integration tests cover early/UNKNOWN gating, exact negative-savings rejection and unpriced resume, injected-upload failure/resume, idempotency, historical restore, clean reimport, approval checks, version cleanup, and repeat deletion. Live AWS reclamation was not performed.

## Packet planner, integration, and compression

- [x] `packet-plan` supports full filesystem indexing, deduplication, shared type/size and sampled-SimHash ordering, per-pack metrics, and exact temporary encrypted builds without upload.
- [x] Conservative Decider / importance-scanner manifests drive both backup and planning, with source/capacity/class/path validation and explicit skipped-file/byte metrics.
- [x] Multi-stage non-root Docker packaging, ignore rules, Compose convenience configuration, and FUSE documentation added. The image was built through GitHub Actions and an isolated read-only/no-network smoke stack completed successfully through Portainer on x86_64 TrueNAS. Real source data and live AWS were not exercised.
- [x] Opt-in same-pack dictionary compression uses authenticated earlier-record references, measured size selection, bounded base dictionaries, catalog/compaction persistence, and dependent range restoration. Three dictionary integration tests pass alongside the full suite.

## Customization and large-dataset scaling

- [x] Git baseline committed on local `main` as `f63ebd5`; subsequent scalability work remains in the same checkout.
- [x] Optional Decider JSON manifest, read-only inventory DB, and DB + classification support added; DB-only mode preserves everything without inventing classifications.
- [x] Independent ordered text/JSON/CSV include/exclude rules and direct glob patterns added, with efficient prefix lookup and skip metrics.
- [x] Configurable bounded hashing, pack-building, and hot-upload parallelism added with deterministic multi-worker backup/restore tests.
- [x] New generations use bincode envelopes and immutable snapshot references with JSON decode compatibility and authenticated recovery hydration.

## Approved recovery and throughput improvements

- [x] Resumable backup checkpoints bind dataset, source, selection, catalog root, and resolved policy identity. Resume compares a fresh complete source scan before reusing matching pack artifacts; changed source or policy starts a new job. Filesystem checkpoint paths use byte storage.
- [x] Exact compaction previews measure replacement bytes and first-year savings before migration and persist the result in the job record.
- [x] Verified replica repair authenticates every record and full-pack hash, uploads an immutable replacement/capsule, resumes pending publication, cleans scratch on success/failure, and requires confirmed primary absence without `--force`. Completed snapshot commit timestamps are preserved.
- [x] Restore creates restricted directories with temporary owner access and applies final directory modes and mtimes deepest-first after all descendants are present.
- [x] `archive_upload_concurrency` adds bounded independent archive uploads with ordered catalog commits; the default remains `1`.

## Final optimization review

- [x] Full-pack verification now streams decrypted and decompressed data through temporary spools and a hashing sink instead of allocating both complete payloads per record.
- [x] Dictionary verification caches base dictionaries and avoids repeated graph validation; compaction uses one old-record map instead of a SQL query per moved record.
- [x] Cost simulation uses the configured type/size ordering instead of scan order and explicitly rejects SimHash simulation when no fingerprints were measured.
- [x] Dictionary compression reopens verified plaintext for dictionary encoding and is selected only after raw and independent-Zstandard comparisons. No optimization is allowed to weaken file atomicity, authentication, retention, or recovery.
- [ ] Production-scale benchmarks and profiling remain future validation; no claim of global optimality is made from unit-test evidence.

## Complete approved improvement batch

- [x] Recovery uses authenticated directory nodes with incremental import and on-demand Merkle-style path proofs; multipart resume is bound to full generation identity.
- [x] Five local recovery drills verify file/record counts, hashes, time, requests, and bytes with explicit `UNKNOWN` local cost. No live AWS drill was run.
- [x] Unix byte paths and symlink targets have lossless reversible encoding and collision tests; Linux filesystem execution is platform-gated on macOS.
- [x] Shared bounded compression spools, adaptive I/O controls, and coalesced verified restore ranges are measured in reports.
- [x] Classification streaming, persistent search indexes, opt-in periodically verified scan reuse, binary-index compression, SQLCipher page sizing, and record caps are implemented.
- [x] Deterministic benchmark profiles, exact-plan pricing, scheduled integrity budgets, and recoverable per-dataset profiles are implemented.
- [x] Versioned status envelopes and errors, S3-compatible endpoint configuration, optional OpenTelemetry, and hashed `config-explain` artifacts are implemented.

## XL multi-pack files

- [x] Configurable target-size splitting (20 GiB default) with deterministic ordered part manifests, forward/back references, per-part and whole-file hashes, and ordinary-file atomicity preserved.
- [x] XL manifests are embedded in encrypted binary indexes, SQLCipher inventories, catalog generations, and capsules. Complete part sets are required before content becomes archived-and-verified.
- [x] Restore assembles parts into a temporary spool and verifies the whole file before output; missing/corrupt parts produce no partial destination.
- [x] XL backup resume, deduplication, clean remote recovery, capsule-only recovery, and effective per-part compression pass. Individual XL part compaction is blocked to preserve the series invariant.

## Application and bundle naming

- [x] Application renamed to `glacierfs`; GlacierPack remains the bundle format with `glacierpack/v1` domains unchanged.
- [x] New archive objects use `.gcp`; existing `.gpk` objects remain readable through cataloged keys.
- [x] `GLACIERFS_*` environment names are preferred, with legacy variables and `.glacierpack` homes supported as fallbacks. CLI tests cover both naming generations.

## Resumable, cost-guarded bulk recovery

- [x] Persistent paged recovery planning, bounded namespace pagination with authoritative fallback, durable pack/record/content/XL/path state, duplicate-alias handling, and same-pack dictionary dependency selection implemented.
- [x] Nonblocking bounded cold scheduling, per-object claims with a budgeted pre-submission status recheck, conservative request accounting, fixed physical budgets, plan-specific approval, unknown-cost rejection, and default-deny remote CLI execution implemented. Remote repair/compaction cannot submit unbudgeted cold restores and wait for availability only in local tests.
- [x] Atomic no-clobber verified publication, per-path resume, durable XL parts/assemblies, symlink/directory reconciliation, final metadata and complete-output validation implemented. Canonical destination aliases share one active job, destination identity is revalidated at execution, and legacy remote restore/prefetch is rejected in favor of the guarded workflow.
- [x] Seven direct local recovery tests pass: all physical budget boundaries, unknown-cost denial, duplicate cold-request prevention, interrupted range resume, no-overwrite behavior, duplicate/XL aliases, dictionary-only selection, canonical destination aliases/identity checks, Unix symlinks/empty directories/metadata, and Linux-gated non-UTF-8 filesystem coverage. The real CLI cold/resume test and remote-maintenance fail-fast unit test also pass.
- [x] Full locked default-feature and no-default-feature suites, `cargo fmt --check`, and the documented Clippy gate pass on 2026-12-14.
- [ ] Live AWS recovery, real AWS charges, million-pack memory benchmarks, and clean-machine AWS disaster recovery remain unverified.

## Stage 8 — Final validation

- [x] Full debug suite passes: 151 tests, 0 failures on 2026-12-02, including the incremental hash-batch interruption/resume regression.
- [x] Optimized release suite passes: 151 tests, 0 failures on 2026-12-02. The optional `telemetry` feature also compiles.
- [x] Persistent progress snapshots report scan/hash/plan/backup/restore stages, processed items and bytes, totals, percentages, and completion/failure states. Packet planning has source/policy fingerprints and completed-pack replay with interruption tests. Fresh scan evidence commits atomically after every 32-file batch so unchanged committed hashes survive interruption.
- [x] Local dry-run journaling records object operations and intended multipart requests without source paths, suppresses deletes and annotation writes, and refuses non-local backends. Passphrase files enforce restrictive permissions and avoid persistent environment secrets.
- [x] The documented lint gate `cargo clippy --all-targets -- -D warnings -A clippy::pedantic` and `cargo fmt --check` pass on 2026-12-02. Additionally denying the pedantic group reports style/cast diagnostics and is not claimed clean.
- [ ] Large-data, millions-of-files, crash/concurrency, real Linux FUSE, security review, and live AWS cost/disaster-recovery validation completed.

## Environment limitations

Development is on macOS; Linux FUSE cannot be demonstrated or type-checked on this host because no Linux target is installed. No buckets, credentials, or explicit authorization for live AWS operations were supplied, so AWS calls must not be described as tested until separately run in an isolated test account/bucket. Current official AWS annotation, archive, metadata-table, and Price List documentation was reviewed; no live feature availability or pricing response is claimed. Full pedantic style linting is not warning-free; the enforced lint gate is `cargo clippy --all-targets -- -D warnings -A clippy::pedantic`.
