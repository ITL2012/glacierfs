# Operations guide

All commands support `--json`. Global options select `--config`, `--recovery-bundle`, and `--passphrase-env`. The default passphrase variable is `GLACIERFS_RECOVERY_PASSPHRASE`; legacy `GLACIERPACK_*` variables and an existing `.glacierpack` home are accepted as fallbacks. Secrets are not accepted as command-line values. `--passphrase-file PATH` instead reads the passphrase from a file that must not be accessible by group or other users on Unix; it takes precedence over environment variables. `--local-store PATH` selects an explicitly test-only object store and is never a production durability target. `--journal PATH` requires `--local-store` and refuses to construct an AWS backend.

## Initialize, profile, and packet planning

- `glacierfs init`: creates a vault, commented TOML configuration, SQLCipher catalog, and passphrase-wrapped offline recovery bundle. Existing initialization files are never overwritten.
- `glacierfs profile PATH [--output FILE]`: reads and hashes regular files without following symlinks or uploading data. Reports duplicates, file-size distributions, directory totals, and sizes used by the pack simulator.
- `glacierfs packet-plan PATH [--exact] [--dictionary] [--similarity POLICY]`: performs the same deduplication and shared whole-file grouping as backup, with per-pack file lists and size/savings/overhead metrics. Exact mode constructs and verifies temporary encrypted packs and deletes them; estimated mode approximates index overhead. The same Decider DB/manifest and generic include/exclude options apply to planning and backup.

- `glacierfs init`: creates a vault, commented TOML configuration, SQLCipher catalog, and passphrase-wrapped offline recovery bundle. Existing initialization files are never overwritten.
- `glacierfs profile PATH [--output FILE]`: reads and hashes regular files without following symlinks or uploading data. Reports duplicates, file-size distributions, directory totals, and sizes used by the pack simulator.

## Backup and snapshots

- `glacierfs backup PATH [--dataset NAME_OR_UUID]`: scans, hashes, deduplicates, optionally stages new content into the encrypted hot cache, builds and verifies packs, uploads packs/capsules, and commits an immutable snapshot. A named dataset is created on first use. Selection is optional: use `--decider-manifest`, `--decider-db` with optional `--decider-classifications`, or independent `--include-list`, `--exclude-list`, `--include`, and `--exclude` rules. Worker limits come from `[performance]`.
- **Resumable checkpoints:** scan entries, hashes, prepared snapshot, and pack build/upload state are persisted. After interruption, GlacierFS rescans the current source and compares the complete manifest and content identities before reusing matching pack artifacts. Changed/missing files, symlinks, directories, datasets, or resolved backup policies start a new job. A resume may therefore repeat source hashing, but avoids rebuilding and reuploading unchanged packs. Checkpoint filesystem paths are stored as bytes on supported platforms. A completed backup always creates a new job/snapshot; an interrupted identical one reuses its prepared snapshot.
- **Multipart generation identity:** resumable pack uploads persist object size, part geometry, full-pack SHA-256, capsule ID, and source snapshot ID. Any identity change rejects implicit resumption; it never silently starts a different generation under the same multipart state.
- `glacierfs snapshots [--dataset NAME]`: lists prepared and completed snapshots.
- `glacierfs find TEXT [--snapshot UUID | --dataset NAME]`: searches logical paths without restoring file contents.
- `glacierfs inspect --path PATH [--snapshot UUID | --dataset NAME]`: shows one logical entry and its metadata.
- `glacierfs dedup-audit [--snapshot UUID | --dataset NAME]`: compares logical files, unique contents, aliases, and required packs.

A changed file creates a new physical record in a new pack. A rename or metadata-only change reuses the existing content location. Old packs remain immutable and historical snapshots retain their original namespace.

## Local dry-run and action journal

Use a unique journal path for each run:

```sh
glacierfs --local-store /simulation/objects \
  --journal /reports/run-001.jsonl \
  backup /data --dataset observation \
  --include-list /selection/critical.txt \
  --include-list /selection/red.txt
```

The journal is create-new JSONL with mode `0600` on Unix and flushes every event. It records contiguous run/sequence IDs, timestamps/durations, object-store operations, intended multipart create/part/complete and verification requests, bytes/ranges, outcomes, and stable error codes. Parent actions and billable child requests are distinguished to avoid double counting. Local file paths, source data, annotation payloads, and secrets are not logged. Delete and annotation-write attempts are recorded as suppressed rather than executed. A journaling failure stops the operation rather than leaving an incomplete audit trail.

Simulation objects and their catalog are not production backups. A later AWS cutover must initialize a fresh production vault and prove current source content again; archived flags in a simulation catalog must never suppress real uploads. The current dry-run stack is a resumable one-shot workflow, not the complete month-long scheduler.

## Progress and interruption resume

`--progress-file PATH` enables a mode-`0600` progress snapshot for packet planning, backup, and restore. The JSON snapshot contains operation/stage, running/completed/failed state, run UUID, timestamps, processed items/bytes, totals when known, and a stage percentage. Absolute source paths and secrets are not included.

Packet planning also writes `<progress-file>.packs.jsonl`, an append-only journal of completed pack reports. On resume, GlacierFS scans and revalidates the current source and resolved policy, then skips only completed packs with the same fingerprint. Changed source or policy is rejected rather than replayed. Completed runs are idempotent, and an interrupted final output can be reconstructed from the completed-pack journal. Reuse the same progress file only for the same source and policy; use a new file for a different job.

With `performance.scan_reuse_enabled`, every completed 32-file hash batch is committed atomically to the local scan-evidence catalog before the next batch begins. After interruption, a full metadata walk still validates current source identities, but unchanged files from committed batches reuse their saved hashes. Only the active uncommitted batch and files with changed or expired evidence need fresh hashing. A file interrupted mid-hash restarts from its beginning; partial-file SHA-256 state is not persisted.

The snapshot updates at stage transitions and at most every five seconds during active work. Progress is per stage rather than a misleading whole-job percentage: initial traversal has no known total, while hashing and planning receive totals after the scan. Existing backup and restore checkpoints remain the durability authority; progress files are observation aids, not recovery metadata.

## XL multi-pack files

The default target is 20 GiB per pack; `packing.target_pack_size` changes it. Files larger than the target are split into independently encrypted/compressed parts, while ordinary files remain file-atomic. Every part pack contains a manifest in both the encrypted binary index and SQLCipher inventory with the whole-file identity, ordered part offsets, forward/back references, and every required pack UUID. Whole-file SHA-256 and per-part hashes are verified independently.

`backup` reports `xl_files_split`. `packet-plan` exposes part indices/counts and measures the same layout used by backup. `catalog-rebuild` and capsule-only recovery retain the manifests. Content becomes archived-and-verified only when all sibling packs are present and verified; incomplete series remain pending.

Restore downloads all required parts into a temporary assembly, checks every part and the assembled whole-file SHA-256, then creates the destination. Missing or corrupt parts never produce a partial destination. Individual XL part packs are ineligible for compaction because moving one part without the complete series would violate the recovery invariant. Whole-series migration remains a separate future operation.

## Packs and integrity

- `glacierfs pack-inspect PACK_UUID`: shows physical pack metadata, records, and capsule identity.
- `glacierfs protection PACK_UUID`: shows protection policy and independent replicas.
- `glacierfs repair-pack PACK_UUID --execute [--force]`: verifies every record and the full pack hash of an independent replica, uploads an immutable replacement and capsule, then publishes the new catalog generation. Pending repairs resume without re-uploading. `--force` is required when replacing a present but corrupt primary.
- `glacierfs pack-audit`: performs non-destructive metadata checks, authenticates capsules, and maps missing packs to affected retained-snapshot paths. It does not claim full byte-level verification.
- `glacierfs verify`: checks SQLCipher/COW catalog integrity and runs the pack metadata audit. Full cold-object byte verification requires restored objects and is not silently initiated.

If a primary pack is missing, restore planning can select a verified independent replica. Record authentication and full plaintext verification still run before output. `repair-pack` performs verified immutable replacement when an independent copy is available.

## Restore and prefetch

- `glacierfs restore-plan SNAPSHOT_UUID [--path PATH]`: consolidates files by pack and reports logical files, unique contents, full-pack restore bytes, record-range download bytes, and current restore state.
- `glacierfs restore SNAPSHOT_UUID --path PATH --destination DIR --execute`: restores one file or directory tree.
- `glacierfs restore SNAPSHOT_UUID --all --destination DIR --execute`: restores a complete snapshot.
- `glacierfs prefetch SNAPSHOT_UUID [--path PATH] [--tier TIER]`: requests the required whole-pack restores without downloading every record.

Supported tiers are Flexible Retrieval Bulk/Standard/Expedited and Deep Archive Bulk/Standard. Instant Retrieval bypasses restore requests. Restored copies expire; temporary-copy storage is chargeable. Restores never overwrite existing files and verify each output hash.

## Catalog recovery

- `glacierfs catalog-rebuild [--destination DB]`: downloads and authenticates the latest catalog generation, validates its pointer checksum, and reconstructs original dataset/snapshot/content UUIDs and COW manifests. New generations contain only snapshot references; encrypted content-addressed directory nodes are fetched and verified incrementally rather than hydrating every flat manifest up front. Legacy flat manifests remain readable. If the pointer is missing, it attempts capsule-only physical recovery.
- `glacierfs catalog-rebuild --capsules-only`: deliberately reconstructs physical pack inventory from encrypted capsules. Historical logical snapshots are not claimed.
- `glacierfs catalog-reconcile`: compares local pack health with remote catalog availability and reports discrepancies without mutating remote objects.

A physical pack index cannot invent historical paths or snapshots. Capsule aliases contain only the paths actually included when that capsule was written. Directory-node proofs authenticate each path hop against the snapshot root without trusting a separate catalog-wide plaintext index.

## Recovery drills

- `glacierfs recovery-drill ROOT [--output REPORT]`: creates isolated drill-owned fixtures under an empty `ROOT` and exercises local-catalog loss, remote-catalog loss, capsule loss, embedded-index loss, and replica loss. It restores and hashes real files, uses sequential scanning for the damaged-index case, and labels capsule-only recovery physical-only.
- Reports include recovered file/record counts, hash acceptance, elapsed time, attempted/failed requests, transferred bytes, and `UNKNOWN` cost for the test-only local backend. Deliberate capsule/replica damage produces expected failed metadata requests. The command refuses a nonempty root and never uses the configured production object store.

A live AWS drill requires separately authorized isolated buckets, test-only data, an explicit restore/request budget, and a cost estimate using current regional prices. Run the same scenarios with the AWS backend only after recording bucket names, expected request/retrieval charges, and cleanup approval. No live AWS drill was run in this batch.

## Cache and FUSE

- `glacierfs cache-stats`: reports local entries, bytes, capacity, and pinned entries.
- `glacierfs mount DATASET MOUNTPOINT [--snapshot UUID]`: on Linux with `--features fuse`, mounts a read-only immutable snapshot. Lookup/listing uses the catalog. Reads use verified local/hot cache content or whole-record cold restoration. Cold-read policy is `wait`, `fail-fast`, or `pending-error`.
- `glacierfs unmount MOUNTPOINT`: calls `fusermount -u` on Linux.

The mount is read-only. Writable COW sessions and their durability-state UI are not yet implemented, so no write is represented as staged or archived.

Local cache eviction never deletes archive data. Hot objects are compressed only when smaller and are encrypted in authenticated frames. Existing immutable hot objects are decrypted and verified before reuse.

## Costs

- `glacierfs cost-report --profile FILE [--pricing FILE | --fetch-pricing]`: evaluates the configured/provisional target.
- `glacierfs optimize-packing --profile FILE [--pricing FILE | --fetch-pricing]`: simulates 256 MiB, 512 MiB, 1/2/5/10/20 GiB candidates and reports cost/risk recommendations and a Pareto front.

Pricing JSON contains Region, currency, source, retrieval date, and explicit optional prices. CSV overrides use `storage_class,field,value`; for example, `DEEP_ARCHIVE,storage_gb_month,0.001`. Unknown/conflicting prices remain `UNKNOWN`. Simulation conservatively uses unique plaintext bytes rather than assuming compression savings.

## Garbage collection and packet compaction

`glacierfs gc --dry-run` reconstructs reachability from retained and prepared snapshots and reports eligible/blocked packs with grace-period, minimum-duration, and retention-reference reasons. It performs no deletion.

The Packet Compaction Engine provides two commands:

- `glacierfs compact [--pricing FILE]`: dry-run candidate and economic analysis. Use `--pack-id UUID --execute` to evacuate one eligible pack. `--allow-early-deletion` explicitly relaxes the minimum-duration gate; unknown or non-positive savings can also block execution. Before location migration, exact review builds and verifies replacements and records measured `replacement_bytes` and `measured_first_year_net_savings`; negative or UNKNOWN review results leave the original pack usable.
- `glacierfs compact-delete JOB_UUID`: dry-run deletion summary. Actual reclamation requires `--execute` and `GLACIERFS_GC_APPROVAL`, plus `retention.allow_gc_execute` and the matching configured token.

Record Evacuation copies every surviving complete record into verified replacement packs before updating any reference. Jobs resume after failures and repeated execution is idempotent. Original packs remain immutable and are never deleted before the migrated catalog root is published. Reclamation enumerates primary, replica, and capsule object versions and removes explicit versions and delete markers; a simple delete marker is never mistaken for reclaimed storage. No live AWS deletion was performed during development.

## Troubleshooting

- **Wrong passphrase/key**: authentication fails; no plaintext output is created. Check the bundle and vault UUID, not just the password.
- **Restore pending**: a cold pack has not finished restoration. Poll later or use an appropriate cold-read policy; do not treat pending data as damaged.
- **Missing pack**: run `pack-audit`. Check verified replicas before declaring files unrecoverable.
- **Corrupt cache**: invalidate only the cache entry and reread from the archive. Never delete the archival source as a cache repair.
- **Interrupted backup**: prepared snapshots are not complete. Uploaded orphan objects remain inert; retry and reconcile rather than manually marking completion.
- **Versioned deletion left storage behind**: a delete marker is not physical reclamation. Enumerate versions before GC.
- **UNKNOWN cost**: supply current regional pricing or an explicit override. Unknown charges are never silently replaced with zero.
