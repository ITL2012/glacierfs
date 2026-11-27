# Operations guide

All commands support `--json`. Global options select `--config`, `--recovery-bundle`, and `--passphrase-env`. The default passphrase variable is `GLACIERPACK_RECOVERY_PASSPHRASE`; secrets are not accepted as command-line values. `--local-store PATH` selects an explicitly test-only object store and is never a production durability target.

## Initialize, profile, and packet planning

- `glacierpack init`: creates a vault, commented TOML configuration, SQLCipher catalog, and passphrase-wrapped offline recovery bundle. Existing initialization files are never overwritten.
- `glacierpack profile PATH [--output FILE]`: reads and hashes regular files without following symlinks or uploading data. Reports duplicates, file-size distributions, directory totals, and sizes used by the pack simulator.
- `glacierpack packet-plan PATH [--exact] [--dictionary] [--similarity POLICY]`: performs the same deduplication and shared whole-file grouping as backup, with per-pack file lists and size/savings/overhead metrics. Exact mode constructs and verifies temporary encrypted packs and deletes them; estimated mode approximates index overhead. `--decider-manifest FILE` applies the same conservative include-list to planning and backup.

- `glacierpack init`: creates a vault, commented TOML configuration, SQLCipher catalog, and passphrase-wrapped offline recovery bundle. Existing initialization files are never overwritten.
- `glacierpack profile PATH [--output FILE]`: reads and hashes regular files without following symlinks or uploading data. Reports duplicates, file-size distributions, directory totals, and sizes used by the pack simulator.

## Backup and snapshots

- `glacierpack backup PATH [--dataset NAME_OR_UUID]`: scans, hashes, deduplicates, optionally stages new content into the encrypted hot cache, builds and verifies packs, uploads packs/capsules, and commits an immutable snapshot. A named dataset is created on first use.
- `glacierpack snapshots [--dataset NAME]`: lists prepared and completed snapshots.
- `glacierpack find TEXT [--snapshot UUID | --dataset NAME]`: searches logical paths without restoring file contents.
- `glacierpack inspect --path PATH [--snapshot UUID | --dataset NAME]`: shows one logical entry and its metadata.
- `glacierpack dedup-audit [--snapshot UUID | --dataset NAME]`: compares logical files, unique contents, aliases, and required packs.

A changed file creates a new physical record in a new pack. A rename or metadata-only change reuses the existing content location. Old packs remain immutable and historical snapshots retain their original namespace.

## Packs and integrity

- `glacierpack pack-inspect PACK_UUID`: shows physical pack metadata, records, and capsule identity.
- `glacierpack protection PACK_UUID`: shows protection policy and independent replicas.
- `glacierpack pack-audit`: performs non-destructive metadata checks, authenticates capsules, and maps missing packs to affected retained-snapshot paths. It does not claim full byte-level verification.
- `glacierpack verify`: checks SQLCipher/COW catalog integrity and runs the pack metadata audit. Full cold-object byte verification requires restored objects and is not silently initiated.

If a primary pack is missing, restore planning can select a verified independent replica. Record authentication and full plaintext verification still run before output. Automatic replica repair is not currently implemented.

## Restore and prefetch

- `glacierpack restore-plan SNAPSHOT_UUID [--path PATH]`: consolidates files by pack and reports logical files, unique contents, full-pack restore bytes, record-range download bytes, and current restore state.
- `glacierpack restore SNAPSHOT_UUID --path PATH --destination DIR --execute`: restores one file or directory tree.
- `glacierpack restore SNAPSHOT_UUID --all --destination DIR --execute`: restores a complete snapshot.
- `glacierpack prefetch SNAPSHOT_UUID [--path PATH] [--tier TIER]`: requests the required whole-pack restores without downloading every record.

Supported tiers are Flexible Retrieval Bulk/Standard/Expedited and Deep Archive Bulk/Standard. Instant Retrieval bypasses restore requests. Restored copies expire; temporary-copy storage is chargeable. Restores never overwrite existing files and verify each output hash.

## Catalog recovery

- `glacierpack catalog-rebuild [--destination DB]`: downloads and authenticates the latest catalog generation, validates its pointer checksum, and reconstructs original dataset/snapshot/content UUIDs and COW manifests. If the pointer is missing, it attempts capsule-only physical recovery.
- `glacierpack catalog-rebuild --capsules-only`: deliberately reconstructs physical pack inventory from encrypted capsules. Historical logical snapshots are not claimed.
- `glacierpack catalog-reconcile`: compares local pack health with remote catalog availability and reports discrepancies without mutating remote objects.

A physical pack index cannot invent historical paths or snapshots. Capsule aliases contain only the paths actually included when that capsule was written.

## Cache and FUSE

- `glacierpack cache-stats`: reports local entries, bytes, capacity, and pinned entries.
- `glacierpack mount DATASET MOUNTPOINT [--snapshot UUID]`: on Linux with `--features fuse`, mounts a read-only immutable snapshot. Lookup/listing uses the catalog. Reads use verified local/hot cache content or whole-record cold restoration. Cold-read policy is `wait`, `fail-fast`, or `pending-error`.
- `glacierpack unmount MOUNTPOINT`: calls `fusermount -u` on Linux.

The mount is read-only. Writable COW sessions and their durability-state UI are not yet implemented, so no write is represented as staged or archived.

Local cache eviction never deletes archive data. Hot objects are compressed only when smaller and are encrypted in authenticated frames. Existing immutable hot objects are decrypted and verified before reuse.

## Costs

- `glacierpack cost-report --profile FILE [--pricing FILE | --fetch-pricing]`: evaluates the configured/provisional target.
- `glacierpack optimize-packing --profile FILE [--pricing FILE | --fetch-pricing]`: simulates 256 MiB, 512 MiB, 1/2/5/10/20 GiB candidates and reports cost/risk recommendations and a Pareto front.

Pricing JSON contains Region, currency, source, retrieval date, and explicit optional prices. CSV overrides use `storage_class,field,value`; for example, `DEEP_ARCHIVE,storage_gb_month,0.001`. Unknown/conflicting prices remain `UNKNOWN`. Simulation conservatively uses unique plaintext bytes rather than assuming compression savings.

## Garbage collection and packet compaction

`glacierpack gc --dry-run` reconstructs reachability from retained and prepared snapshots and reports eligible/blocked packs with grace-period, minimum-duration, and retention-reference reasons. It performs no deletion.

The Packet Compaction Engine provides two commands:

- `glacierpack compact [--pricing FILE]`: dry-run candidate and economic analysis. Use `--pack-id UUID --execute` to evacuate one eligible pack. `--allow-early-deletion` explicitly relaxes the minimum-duration gate; unknown or non-positive savings can also block execution.
- `glacierpack compact-delete JOB_UUID`: dry-run deletion summary. Actual reclamation requires `--execute` and `GLACIERPACK_GC_APPROVAL`, plus `retention.allow_gc_execute` and the matching configured token.

Record Evacuation copies every surviving complete record into verified replacement packs before updating any reference. Jobs resume after failures and repeated execution is idempotent. Original packs remain immutable and are never deleted before the migrated catalog root is published. Reclamation enumerates primary, replica, and capsule object versions and removes explicit versions and delete markers; a simple delete marker is never mistaken for reclaimed storage. No live AWS deletion was performed during development.

## Troubleshooting

- **Wrong passphrase/key**: authentication fails; no plaintext output is created. Check the bundle and vault UUID, not just the password.
- **Restore pending**: a cold pack has not finished restoration. Poll later or use an appropriate cold-read policy; do not treat pending data as damaged.
- **Missing pack**: run `pack-audit`. Check verified replicas before declaring files unrecoverable.
- **Corrupt cache**: invalidate only the cache entry and reread from the archive. Never delete the archival source as a cache repair.
- **Interrupted backup**: prepared snapshots are not complete. Uploaded orphan objects remain inert; retry and reconcile rather than manually marking completion.
- **Versioned deletion left storage behind**: a delete marker is not physical reclamation. Enumerate versions before GC.
- **UNKNOWN cost**: supply current regional pricing or an explicit override. Unknown charges are never silently replaced with zero.
