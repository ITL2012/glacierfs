# Customization and integrations

GlacierFS is usable without Decider. Filesystem selection, pack sizing, compression, caching, and worker limits are independent options.

## Selection sources

`backup` and `packet-plan` accept the same selection options:

- `--decider-manifest backup-manifest.json`: optional Decider include-list.
- `--decider-db inventory.db`: optional Decider SQLite inventory.
- `--decider-classifications classifications.json`: optional decisions joined to `--decider-db`.
- `--include-list FILE`: ordered include patterns from text, JSON, or CSV.
- `--exclude-list FILE`: ordered exclude patterns.
- `--include PATTERN`: add a direct include rule; repeatable.
- `--exclude PATTERN`: add a direct exclude rule; repeatable.

A bare backup with none of these options includes every supported file. Direct include rules are applied first, then direct exclude rules. Use JSON for complete control over rule ordering. Later rules override earlier rules, and rules are applied after the Decider source, so an integration can explicitly add or remove paths.

Selection is evaluated before opening a file for hashing. Every skipped file and byte appears in `skipped_files` and `skipped_bytes` reports.

### Text lists

```text
# Include document and photo trees
+ documents
+ photos/**
# Exclude temporary data afterward
- **/*.tmp
- **/.cache/**
```

`+` means include; `-` or `!` means exclude. A bare line uses the list's default action (`--include-list` or `--exclude-list`). Prefixes match path components, not arbitrary strings: `documents` does not match `documents2`. `*` matches within one component, `**` can cross directories, and `?` matches one non-separator character.

### JSON rules

```json
{
  "version": 1,
  "default_include": false,
  "rules": [
    {"action": "include", "pattern": "documents/**"},
    {"action": "exclude", "pattern": "documents/private/**"},
    {"action": "include", "pattern": "documents/private/keep.txt"}
  ]
}
```

A JSON array of strings is also accepted as an include-list. `root` is optional and, when present, must match the source root.

### CSV rules

```csv
action,pattern
include,documents/**
exclude,**/*.tmp
```

## Decider is optional

Decider provides metadata and importance decisions, not content hashes or similarity measurements. Its `inventory.db` contains directory metadata, not AI classifications.

- `--decider-manifest` uses the ranked include-list, including capacity limits.
- `--decider-db` alone includes the whole inventory root conservatively. It does not invent importance decisions.
- `--decider-db ... --decider-classifications ...` applies Decider classes and excludes only confident exclusions that are not pending human review. Pending-review entries remain included.

To generate decisions offline, run Decider separately, for example `./decider classify inventory.db --offline`, then supply its generated classifications or backup manifest. GlacierFS does not invoke an AI service, send data to Decider, or require Python.

See [INTEGRATION.md](INTEGRATION.md) for an end-to-end example.

## Packing and compression

```toml
[packing]
target_pack_size = 21474836480
max_pack_size = 21474836480
compression_level = 3
compression_frame_size = 1048576
similarity_policy = "type-and-size"
dictionary_enabled = true
compress_binary_index = true
sqlite_page_size = 4096
max_records_per_pack = 100000
provisional_target = false
```

- `size-only`: preserve deterministic source order.
- `type-and-size`: group related formats, directories, and similar sizes.
- `content-simhash`: additionally sample first/middle/last file regions for content-aware ordering.
- `dictionary_enabled`: compare raw, independent Zstandard, and same-pack dictionary output. Use only the smallest. No dictionary reference crosses a pack boundary.
- `compress_binary_index`: compress the encrypted binary index only when smaller; legacy nonce-first indexes remain readable.
- `sqlite_page_size`: persist and verify the SQLCipher inventory page size (512–65536, power of two). The required encrypted SQLite inventory remains present.
- `max_records_per_pack`: lower the record cap based on measured metadata/request costs; the hard maximum remains 100,000.

The default target is 20 GiB. Files larger than the configured target become XL part series with complete sibling manifests and whole-file verification on restore; ordinary files are never split. Use `packet-plan --exact` to measure actual output before changing production settings.

## Recovery execution controls

Remote bulk recovery is default-deny. Review a local `bulk-restore-plan` before changing the existing `[restore]` section:

```toml
[restore]
allow_recovery_execute = false
bulk_recovery_concurrency = 2
# Existing tier, polling, restored-copy, and range-coalescing settings also
# become part of each recovery plan fingerprint.
```

`allow_recovery_execute` defaults to `false` and must be explicitly enabled for a non-local backend. It does not execute anything by itself: every run still requires `--execute`, the exact `--approve-plan` fingerprint, `--allow-unknown-costs` while pricing is unsupplied, and all five finite physical budgets. Budgets and policy are bound to the job and cannot be silently changed on resume. Remote repair and compaction are separately fail-closed: they use an already-available restored copy but never submit a new cold restore.

`bulk_recovery_concurrency` defaults to `2` and is limited to 1–64 concurrent status, submission, or range operations. `coalesce_gap_bytes` and `coalesce_max_bytes` change both planned and executed ranges, so changing them requires a new plan. `poll_seconds` and `maximum_wait_seconds` size the metadata/status allowance; execution itself remains nonblocking and returns `waiting` for later resume. Use `--scratch-directory` at planning time to place durable recovery scratch on suitable storage. See [OPERATIONS.md](OPERATIONS.md#guarded-bulk-recovery).

## Worker limits

```toml
[performance]
# 0 lets Rayon choose based on available parallelism.
hash_workers = 0
pack_workers = 1
hot_upload_concurrency = 4
archive_upload_concurrency = 1
adaptive_io = false
source_io_profile = "auto"
# source_read_limit_bytes_per_second = 104857600
# scratch_write_limit_bytes_per_second = 104857600
source_latency_target_ms = 20
network_latency_target_ms = 250
minimum_io_workers = 1
shared_spool_plaintext_budget = 268435456
scan_reuse_enabled = false
scan_reuse_full_hash_seconds = 86400
```

Omit optional byte-rate limits when no pacing is wanted; they default to `None` in Rust. `source_io_profile` may be `auto`, `local`, `rotational`, or `remote`. Adaptive workers change only between hashing batches; full hashes and deterministic aggregation are unchanged. Scan reuse is always opt-in and requires periodic full-SHA-256 verification.

- `hash_workers`: independent whole-file SHA-256 work. Use `1` for latency-sensitive or spinning-disk sources; increase for SSD/NVMe and CPU-bound hashing.
- `pack_workers`: independent pack construction and verification. More workers increase CPU use, open files, and temporary disk usage. One is the safe default.
- `hot_upload_concurrency`: bounded concurrent S3 Standard hot uploads. Tune for network bandwidth and S3 request throttling.
- `archive_upload_concurrency`: concurrent independent archive-pack uploads, default `1` to preserve sequential behavior. Pack artifacts are committed to the catalog in plan order after all required objects are verified.

Namespace aggregation, upload ordering, and catalog commits remain deterministic and sequential. Multi-worker behavior is tested for identical hashes, paths, and restored contents.

## Compact metadata generations

Catalog/snapshot envelopes use bincode with optional Zstandard compression; legacy JSON and flat-manifest decoding remain supported. Generations contain snapshot references rather than flattened namespaces. Each snapshot points to immutable encrypted content-addressed directory nodes, fetched incrementally during clean recovery. Per-path proofs recompute directory hops to the snapshot root.

Transactional per-snapshot search indexes accelerate `find` and normalized search without making the index an independent recovery authority. Per-dataset profiles are exported with catalog generations and restored after dataset identities.

## Per-dataset profiles

`dataset-profile DATASET --profile profile.json` stores optional overrides; `dataset-profile DATASET` shows the resolved result and `--clear` removes them. Profiles survive clean catalog recovery. Example:

```json
{
  "target_pack_size": 65536,
  "storage_class": "glacier-instant-retrieval",
  "cache_pinning": true,
  "maximum_snapshots": 12,
  "cold_read_policy": "FailFast",
  "compaction_minimum_obsolete_fraction": 0.4,
  "integrity": {
    "metadata_interval_seconds": 86400,
    "sample_interval_seconds": 604800,
    "full_interval_seconds": 0,
    "sample_ppm": 10000,
    "restore_budget_bytes": 0,
    "download_budget_bytes": 67108864,
    "request_budget": 100
  }
}
```

Unspecified fields inherit the vault configuration. `retention-plan [--dataset NAME]` is dry-run only. `integrity-audit [--dataset NAME] --mode scheduled|metadata|sampled|full` applies dataset intervals and budgets. Full verification requires an explicit cold-restore budget; deferred work is never marked complete.

## Status and policy explanation

`--status-schema` wraps command output in `{schema_version, generated_at_unix, data}`. `--status-events` emits JSON stage/durability transitions on stderr. Structured failures include stable error codes. `config-explain PATH [--dataset NAME] [--exact]` hashes the resolved configuration and reports selection, pack layout, costs with `UNKNOWN` preserved, restore assumptions, IAM actions, retention effects, and deletion exposure without changing buckets or deleting data.

`network.endpoint_url`, `force_path_style`, `signing_region`, and `backend_label` support S3-compatible services. HTTPS is required unless `allow_insecure_tls = true`; endpoints cannot contain credentials. Glacier behavior, IAM, and prices are explicitly non-portable. OpenTelemetry is disabled by default and requires both `--features telemetry` and `[telemetry] enabled = true` with a secure OTLP endpoint. Metric labels are whitelisted and exclude paths and keys.

## Library integration

Rust callers can use `backup_path_with_selection` and `plan_packets_with_selection` with `Selection::default`, Decider sources, or ordered `RuleSet` values. The selection engine is independent of AWS and of Decider.
