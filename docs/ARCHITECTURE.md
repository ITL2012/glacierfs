# GlacierFS architecture

## Recovery invariants

1. A logical regular file is stored as one complete record in exactly one archive pack. No frame, compressed stream, or ordinary file continuation may point into another pack.
2. Deduplication is whole-file only, keyed by `(vault, plaintext SHA-256, original size)`. Paths and metadata remain independent logical entries.
3. Packs and snapshot manifests are immutable. Modifications create content, packs, directory nodes, and metadata generations; they never rewrite old packs.
4. No snapshot is committed until every required pack and its recovery metadata are durably uploaded and verified.
5. Plaintext paths, names, file metadata, indexes, capsules, and catalogs are never placed in S3 keys or user metadata.
6. Restoration authenticates every encrypted frame and checks the complete plaintext SHA-256 before exposing a destination as complete.
7. The local database, remote catalog, capsules, embedded indexes, and S3 annotations are independent aids; none alone is treated as a complete disaster-recovery guarantee.

## Format v1 (`.gpk`)

All integer fields are little-endian. UUIDs use their 16-byte network representation. Structural CRC-32 values detect framing mistakes, not adversarial tampering; SHA-256 and XChaCha20-Poly1305 provide cryptographic integrity.

```text
96-byte pack header
record 0: 224-byte header | encrypted metadata | encrypted compressed frames
record 1 ...
...
encrypted binary pack-index envelope
SQLCipher embedded inventory database
256-byte footer
```

The pack header identifies format version, pack and vault UUIDs, creation time, features, and encryption version. Each record header carries record/content UUIDs, plaintext and compressed sizes and SHA-256 values, encrypted length, metadata length, frame size/count, independent metadata/content nonces, algorithm versions, and key version. Record offsets are absolute and lengths include the complete record.

File data is streamed through Zstandard into a bounded temporary spool, then encrypted in independent 1 MiB (configurable) XChaCha20-Poly1305 frames. Frame AAD binds the complete record header, frame index, plaintext frame length, and final-frame marker. Compression is selected only when it saves space; already-compressed data can use an authenticated uncompressed record without changing file atomicity. A zero-length frame sequence is explicitly represented and verified. Optional same-pack dictionary records use a reserved authenticated record-header field and point only to an earlier non-dictionary record in the same pack. The dictionary is at most the base record's last 64 KiB and is used only when strictly smaller than raw and independent Zstandard. Restore planning downloads that base range before decoding a dependent record, so no dependency crosses a pack boundary.

The encrypted binary index is sufficient to enumerate record locations. The SQLCipher database contains `pack_info`, `file_records`, `pack_integrity`, and `pack_protection`, passes `PRAGMA integrity_check`, and is independently keyed. The footer locates the index and database using bounded offsets and lengths and stores hashes of the encrypted objects and of every preceding pack byte. Sequential record scanning reconstructs an index without trusting the embedded database. The index's record-region checksum is distinct from the footer's full-pack checksum; backup catalogs and capsules persist the latter. Decompression is capped at the authenticated original size before final plaintext verification.

## Keys

A random 256-bit vault master key is wrapped with XChaCha20-Poly1305 using an Argon2id key derived from the recovery passphrase. HKDF-SHA-256, salted by vault UUID and separated by purpose plus object UUID, derives record, pack-index, pack-SQLite, capsule, snapshot, catalog, and cache keys. The offline bundle contains only KDF parameters, salt, nonce, vault ID, and wrapped key. Configuration never contains AWS secret keys or the vault master key.

## Catalog and snapshots

SQLCipher protects the local catalog. Content-addressed immutable directory nodes provide persistent copy-on-write snapshots: unchanged directory IDs are reused, while changed ancestors receive new nodes. Snapshot manifests reference a root directory, parent, dataset, required packs, format version, and checksum. Remote catalog generations and root pointers are versioned; conditional writes prevent lost concurrent commits. New generations embed the target manifest and reference older immutable manifests by UUID, with current retention state carried separately in each reference. Envelopes use compact bincode plus optional Zstandard compression, while JSON decoding remains supported for older generations.

Content rows identify physical record locations. Snapshot reachability, reconstructed from directory trees,—not a mutable reference counter—is the garbage-collection authority. A pack is collectable only when unreachable, outside grace/retention and minimum-storage periods, all noncurrent object versions are accounted for, and an operator explicitly approves execution.

## Storage and commit

S3 keys are opaque UUIDs under logical prefixes. Archive, cache, and catalog buckets can differ. Small opaque user metadata is limited to format/version/UUID/checksum references. Multipart state and restore jobs are persisted locally. ETags are never used as content hashes. S3 checksums supplement, not replace, GlacierFS hashes.

PREPARE builds and validates packs, uploads and verifies packs, then uploads capsules, immutable directory/snapshot manifests, and a catalog generation. COMMIT writes the immutable commit record, conditionally publishes the root pointer, then commits local SQL state. Orphaned prepared objects remain inert and can be reconciled.

Mirror mode uploads and verifies an independent copy before reporting full protection. Cache objects are encrypted complete-file records with opaque content-addressed keys; they are replaceable and never the only copy of committed content. When enabled, new unique content is staged into S3 Standard before archive upload. Repeated staging authenticates the existing immutable hot object before reuse. Local cache eviction never removes archive data.

## Recovery tiers

- **A:** local SQLCipher logical catalog.
- **B:** immutable encrypted remote catalog generations and manifests in S3 Standard.
- **C:** immutable encrypted per-pack capsules in S3 Standard, optionally including current encrypted path aliases for physical/logical reconstruction.
- **D:** optional encrypted S3 object-annotation summary where accounts and Regions support it; sidecars remain authoritative fallback. Current AWS documentation confirms UTF-8 payloads up to 1 MiB and annotation APIs on Glacier/Deep Archive without restoration. Annotations are mutable, their deletions are permanent without independent version history, and annotation/table storage, requests, updates, and queries can add charges. AWS documents broad commercial/GovCloud/China availability with exceptions including Middle East (UAE) and Middle East (Bahrain). Neither annotations nor annotation tables are a required recovery tier, and the current SDK adapter reports annotation support as unimplemented rather than emulating it.

If B is lost, C reconstructs physical inventory and only those paths actually included in capsules. If C is lost, opaque S3 metadata locates packs; restored embedded indexes recover physical records but cannot invent historical names or snapshots. Reports distinguish complete logical recovery from incomplete physical inventory.

## Restore and cache

A restore plan consolidates requested complete files by pack. Cold reads request whole-object Glacier restoration (never partial-object restoration), persist jobs, poll restored-copy state, then use byte ranges to retrieve complete records. Each file is decrypted/decompressed and verified before atomic rename into cache or destination. Local LRU/pinning and optional S3 Standard hot content provide faster reads; eviction never deletes archive data.

## Cost optimizer

Profiling collects real file-size and duplicate distributions without uploading. Simulations benchmark 256 MiB through 20 GiB candidates while respecting whole-file packing. The AWS Price List `AmazonS3` `GetProducts` API (explicit `--fetch-pricing`) or JSON/CSV overrides drive storage, the 32 KiB archive plus 8 KiB Standard metadata split, requests, restore, temporary copies, transfer, cache, metadata, replication, and early-deletion calculations. Missing or conflicting prices remain `UNKNOWN`, never zero. Recommendations expose assumptions, minimum-duration exposure, failure blast radius, restore workload, and cost/risk tradeoffs; 2 GiB is only a provisional unprofiled default. Live API retrieval is implemented but has not been exercised against an authorized account in this environment.

## Platform boundaries

Linux FUSE is feature-gated. The implemented adapter mounts immutable read-only snapshots with catalog lookup, directory listing, symlinks, local/hot read-through, cold restore policies, and verified local reads. It rejects writes rather than claiming COW durability. Writable COW sessions remain future work. Portable namespace tests support development elsewhere, but the adapter could not be type-checked or exercised on Linux from the macOS development host. Real AWS integration also requires separate opt-in tests; no local test is represented as an AWS success.

## Current format and scale boundaries

Remote catalog and snapshot envelopes use authenticated, optionally Zstandard-compressed JSON with explicit size limits (512 MiB catalog plaintext, 128 MiB snapshot plaintext). This is safe for the current small-scale implementation but is not a completed millions-of-files streaming metadata design. Ordinary physical GC remains dry-run only. Reachability protects both retained completed snapshots and recoverable prepared snapshots. Non-retained snapshots remain namespace tombstones; only retained snapshots must have complete physical content after recovery.

## Packet Compaction Engine

Compaction identifies packs whose obsolete storage fraction and economic savings exceed configured limits. Surviving records are restored by whole-pack Glacier restore, downloaded as complete record ranges, decrypted with their original metadata, and repacked into one or more new immutable packs. Each replacement is fully verified and receives a new recovery capsule and any required mirror before migration.

`compaction_jobs`, `compaction_new_packs`, and `compaction_record_moves` persist evacuation state. The local migration is one conditional SQL transaction: every current location must still match its old pack and record ID, or the transaction rolls back. Only then is a new catalog root published. Resume handles failures before evacuation, after local migration, and after root publication; repeated execution does not create additional replacement packs once a job is published.

Original packs are not deleted automatically. Deletion requires a published migration, verified replacements, no retained/prepared references, no explicit retention holds, minimum-duration/grace approval, `retention.allow_gc_execute`, and the approval token. Reclamation enumerates primary, replica, and capsule versions and deletes explicit version IDs until no versions or delete markers remain. Obsolete content is marked pending and the old pack is retained as a failed historical audit record. Live replacement content is unaffected by partial deletion failures.
