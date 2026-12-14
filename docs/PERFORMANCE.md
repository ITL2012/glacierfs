# Performance and large datasets

## Cost model in practice

The largest costs are usually full-file reads, SHA-256, compression, S3 requests, temporary pack storage, Glacier full-pack restoration, and metadata generation—not the encrypted pack header itself. Optimize in this order:

1. Avoid unnecessary source selection and duplicate reads.
2. Measure deduplication and compression with `packet-plan`.
3. Choose pack sizes using a real workload and regional prices.
4. Keep hot metadata/cache in S3 Standard and consolidate restores by pack.
5. Use same-pack dictionaries only when exact measurements show savings.
6. Preserve independent recovery metadata even when it costs additional requests.

## Parallelism

Hashing is parallel across independent files. Pack construction is parallel across independent packs, and each pack is fully verified before upload. Hot uploads are bounded asynchronous operations. Catalog writes and conditional root commits remain ordered.

Worker settings are in `[performance]`; see [CUSTOMIZATION.md](CUSTOMIZATION.md). More workers are not automatically faster: rotational disks, network throttling, memory pressure, and temporary-disk bandwidth can dominate. `adaptive_io = true` adjusts workers between 32-file hashing batches using measured read latency, while `source_io_profile = "rotational"` or `"remote"` caps source concurrency. Separate source, scratch, and network byte-rate limits provide shared pacing across concurrent operations. Benchmark with the actual source and destination media.

With hot staging enabled, a bounded verified raw/Zstandard spool can feed both hot encryption and pack encryption. `shared_spool_plaintext_budget` caps eligible source bytes; larger remainders use the independent encoder. Backup reports `shared_compression_files` so reuse is measurable.

## Memory and I/O bounds

- Pack compression/encryption uses temporary spools and bounded frames, not complete-file plaintext allocations.
- Full-pack verification uses a temporary compressed spool and a hashing sink.
- Same-pack dictionaries use at most 64 KiB of verified base-record plaintext per distinct base.
- Decider DB-only selection does not enumerate all inventory rows; it includes the root conservatively. Classification JSON is parsed with a streaming Serde visitor, one result at a time, without a whole-document size cap.
- Generic prefix selection uses a sorted set and longest-prefix lookup rather than rescanning every include entry for every file.
- `packet-plan --exact` deliberately performs compression, encryption, and verification I/O. Estimated mode is cheaper but approximates index overhead and does not measure dictionary savings.
- Catalog generations reference small encrypted directory nodes rather than embedding every namespace. Clean recovery imports nodes incrementally, and per-path Merkle-style proofs can be fetched on demand.
- Transactional per-snapshot search indexes avoid directory traversal for `find`; they are derived accelerators, not independent recovery metadata.
- Optional scan-evidence reuse requires device/inode/size/mtime/ctime equality and a last-full-hash timestamp inside the configured verification window. It is disabled by default and always rehashes on mismatch or expiry.

The local COW namespace still contains logical paths, but recovery no longer needs to hydrate every remote namespace at once. Very large local catalogs and output reports still require memory benchmarking. Historical generations and the current target are both represented by references and encrypted directory nodes.

## Restore efficiency

An ordinary logical file belongs to exactly one pack, so an individual restore usually requires one archive object. Directory restores consolidate by pack and download complete record ranges only after whole-object Glacier restoration. Nearby ranges are coalesced under `restore.coalesce_gap_bytes` and `restore.coalesce_max_bytes`; each record is still decrypted and verified independently. Reports separate actual downloaded bytes, record bytes, gap bytes, and ranged requests. Dictionary-compressed files additionally fetch their same-pack base record when needed.

Bulk recovery persists namespace entries, physical records, cold state, usage, XL parts, and per-path commits in SQLCipher. Namespace planning is paged, object operations have bounded concurrency, and verified record/XL checkpoints avoid restarting the entire dataset after interruption. Duplicate aliases share physical downloads but are published and validated separately. The active-pack queue and one pack's record list are still materialized in memory, so million-pack jobs require a representative benchmark rather than an unbounded-scale claim.

More recovery concurrency can overlap status, submission, and range I/O, but it also increases request rate, scratch usage, destination I/O, and failure blast radius. Start with `restore.bulk_recovery_concurrency = 2`. Larger coalesced ranges reduce GET count but increase downloaded gap bytes and the conservative cost of a failed range; the planner uses the same dependency/coalescing logic as execution so these tradeoffs are visible before approval.

A larger pack can reduce object/request overhead but increases full-pack restore bytes, temporary-copy storage, failure blast radius, and latency. A smaller pack improves selective restore granularity but increases object count and per-object metadata. Use measured Pareto comparisons rather than a universal “optimal” size.

## Reliability constraints

Parallelism never changes these rules:

- Old packs are immutable.
- No snapshot is committed with an unverified required pack.
- A stale catalog writer cannot replace a newer root.
- Every output file passes full plaintext SHA-256 verification.
- Compaction does not delete a pack while retained or prepared references remain.
- More compression is never allowed to create a cross-pack recovery dependency.

## Benchmark checklist

`glacierfs benchmark ROOT [--profile tiny-files|large-files|duplicates|similar-json|random-data|all]` generates deterministic datasets and runs real local backup and sampled restore verification. Reports include phase timings, throughput, request counts, bytes, scratch remaining, and explicit `UNAVAILABLE` peak-scratch measurement. The backend is always `local-test-only`; no wall-clock threshold is used for correctness tests.

Before a large production rollout, measure:

- Source files/bytes, duplicate ratio, and file-size histogram.
- Hashing throughput by worker count and storage medium.
- Exact temporary pack sizes with and without dictionaries.
- Temporary-disk peak usage and available capacity.
- Hot-upload request rate and throttling behavior.
- Catalog generation size and clean-machine recovery time.
- Full-pack versus record-range restore traffic.
- Bulk-recovery active-pack memory, scratch capacity, range failure/retry usage, and resume throughput.
- Early-deletion exposure and compaction savings after minimum durations.
