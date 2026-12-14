# GlacierFS

GlacierFS is a Rust backup filesystem for Amazon S3 Glacier. It stores ordinary files and recoverable XL series in immutable GlacierPack bundles (`.gcp` for new objects, with legacy `.gpk` objects still supported), deduplicates whole files by SHA-256 and size, encrypts data and metadata client-side, and keeps independent recovery metadata outside the local catalog.

## Safety model

- An ordinary logical file is one recovery unit and is never split across ordinary packs. Files larger than the configured target use an explicit XL series: every part has its own authenticated record, every part pack carries an encrypted manifest with all sibling pack IDs, and restore verifies the whole-file SHA-256 before exposing output.
- Packs and completed snapshot manifests are immutable; modifications create new records and packs.
- Interrupted backups rescan and compare the complete current source manifest before reusing matching pack checkpoints; dataset or policy changes start a new job. Independent replicas can be verified and used for immutable repair with `repair-pack --execute`. Compaction review measures replacement costs before migration.
- File data uses streaming Zstandard compression when it saves space and framed XChaCha20-Poly1305 encryption.
- Every pack includes an encrypted binary index and an encrypted SQLCipher inventory. A fixed footer supports bounded index discovery, and sequential record scanning can recover after index damage.
- Encrypted S3 Standard capsules, encrypted catalog generations, and conditional catalog-root commits provide independent recovery paths.
- Restores authenticate every frame and verify the complete plaintext SHA-256 before exposing a file.
- The archive writer is not intended to have delete permission. Physical GC execution is not enabled by the current CLI; `gc --dry-run` is non-destructive.

## Build

Stable Rust 1.94 or newer is required. SQLCipher and OpenSSL are built through vendored dependencies.

```sh
cargo build --release
cargo test
```

For the read-only Linux snapshot filesystem:

```sh
cargo build --release --features fuse
```

Linux FUSE requires a working `/dev/fuse`, permission to mount, and `fusermount` for unmounting. The current macOS development host cannot build or exercise the Linux FUSE adapter.

## Initialize

Use separate buckets for archive, hot content, and metadata in the same Region. Configure bucket versioning, encryption, Block Public Access, lifecycle rules, and optional Object Lock deliberately; `init` does not change bucket settings.

```sh
read -s GLACIERFS_RECOVERY_PASSPHRASE
export GLACIERFS_RECOVERY_PASSPHRASE

glacierfs init \
  --home "$HOME/.glacierfs" \
  --region us-east-1 \
  --archive-bucket my-archive \
  --cache-bucket my-hot-cache \
  --catalog-bucket my-recovery-metadata
```

Keep `offline-recovery-bundle.json` and its passphrase separately from the computer and from each other. The configuration and SQLCipher catalog do not contain AWS secret keys or the vault master key. AWS credentials come from named profiles, environment providers, IAM roles, or supported credential processes.

The application is named `glacierfs`; GlacierPack is the bundle format. New environment variables use `GLACIERFS_*`, while legacy `GLACIERPACK_*` variables and an existing `~/.glacierpack` home are accepted as fallbacks. New pack objects use `.gcp`; existing `.gpk` objects remain readable through their cataloged keys.

## Backup and restore

```sh
glacierfs profile /path/to/data --output /path/to/profile.json
glacierfs backup /path/to/data --dataset documents
glacierfs snapshots --dataset documents
glacierfs find report --dataset documents
glacierfs bulk-restore-plan SNAPSHOT_UUID \
  --path documents/report.pdf \
  --destination /path/to/new-restore-directory
```

The plan is local-only: it submits no restores and downloads no file data. Review its job ID, fingerprint, physical usage requirements, and explicit `UNKNOWN` cost. Real-backend execution additionally requires `restore.allow_recovery_execute = true`, `--execute`, `--approve-plan FINGERPRINT`, `--allow-unknown-costs`, and finite caps for cold restores, full-pack restore bytes, download bytes, range requests, and metadata/status requests. See [the guarded recovery workflow](docs/OPERATIONS.md#guarded-bulk-recovery) before enabling it.

Execution is nonblocking and resumable; a `waiting` result means Glacier restoration is still pending. Rerun the same approved command later. `bulk-restore-status JOB_ID` reads only local state. Duplicate files and XL parts share physical downloads, while every logical output is independently verified and committed. Existing mismatched paths are never overwritten.

Glacier Flexible Retrieval and Deep Archive require whole-pack restoration before complete-record range downloads. Instant Retrieval does not require a restore request. Physical usage caps are not a guaranteed AWS bill limit: temporary-copy storage, uncertain interrupted requests, external activity, and unpriced charges still require operator review.

Every command supports `--json`. See [operations](docs/OPERATIONS.md) for all commands, and [AWS setup](docs/AWS_SETUP.md) for IAM and bucket guidance.

## Packet planning and similarity

`packet-plan` indexes a filesystem without uploading and shows logical/unique bytes, duplicate savings, per-pack file lists, compressed/encrypted sizes, pack overhead, Glacier metadata, and net savings:

```sh
glacierfs packet-plan /path/to/data --exact --dictionary \
  --output /path/to/packet-plan.json
```

Files are ordered by the selected similarity policy and then accumulated into packs until the target byte/file limit. The default target is 20 GiB. Files larger than the target are split into XL parts with ordered offsets, forward/back references, per-part hashes, and a complete required-pack manifest in both the encrypted binary index and SQLCipher inventory. Ordinary files remain file-atomic. Estimated mode measures independent Zstandard output and approximates index overhead. Exact mode builds and verifies temporary encrypted packs and deletes them. `--similarity type-and-size` groups related formats and sizes; `--similarity content-simhash` adds bounded first/middle/last content sampling. `--dictionary` enables opt-in same-pack Zstandard dictionaries, used only when strictly smaller than independent compression. Dictionary references never cross pack boundaries or XL parts. Restore downloads every required part and verifies the assembled whole file before creating the destination.

A Decider / `importance-scanner` manifest can drive both planning and backup with `--decider-manifest`; see [the integration guide](docs/INTEGRATION.md). Docker instructions are in [docs/DOCKER.md](docs/DOCKER.md).

Zstandard compression runs over a complete ordinary file or XL part before the 1 MiB encryption frames are applied; compression does not reset at every frame. XL parts use independent compression rather than cross-pack dictionaries, so losing one part is detected rather than silently producing a partial file. Whole-series compaction is currently blocked: individual XL part packs are never evacuated as ordinary records.

## Custom selection and scaling

Decider is optional. Use independent text/JSON/CSV include/exclude lists, direct glob rules, a Decider JSON manifest, or Decider's read-only `inventory.db` with optional classifications. See [CUSTOMIZATION.md](docs/CUSTOMIZATION.md) for selection syntax and [PERFORMANCE.md](docs/PERFORMANCE.md) for worker tuning and large-dataset guidance.

```toml
[performance]
hash_workers = 0
pack_workers = 1
hot_upload_concurrency = 4
```

Hashing, pack construction, and hot uploads have bounded parallel workers. Namespace aggregation and catalog commits remain ordered and deterministic. Adaptive I/O can reduce workers on slow media, and bounded shared spools can reuse compression between hot staging and packs. New metadata generations contain references and encrypted directory nodes, so clean recovery imports namespaces incrementally rather than hydrating every flat manifest.

All 24 independently reviewed improvements have been implemented, including streaming recovery with path proofs, multipart identity manifests, measurable local recovery drills, lossless Unix byte paths, streamed classifications, indexed search, opt-in periodically verified scan reuse, metadata compression, deterministic benchmarks, exact-plan pricing, scheduled integrity budgets, per-dataset profiles, versioned status output, S3-compatible endpoints, optional OpenTelemetry, and hashed `config-explain` reports. See [FUTURE_IMPROVEMENTS.md](docs/FUTURE_IMPROVEMENTS.md), [OPERATIONS.md](docs/OPERATIONS.md), and [CUSTOMIZATION.md](docs/CUSTOMIZATION.md).

## Measurement and policy review

```sh
glacierfs benchmark /path/to/new-benchmark-root --profile all
glacierfs recovery-drill /path/to/new-drill-root
glacierfs integrity-audit --mode scheduled --dataset documents
glacierfs config-explain /path/to/data --dataset documents --exact
```

Benchmarks and recovery drills create only isolated fixtures and label their backend `local-test-only`. Full integrity verification requires an explicit restore budget. `config-explain` hashes the resolved configuration and reports selection, pack layout, costs with `UNKNOWN` preserved, restore assumptions, IAM actions, retention effects, and deletion exposure without changing buckets or deleting data. `--status-schema` adds a versioned output envelope, and `--status-events` emits stage/durability transitions on stderr.

## Costs

```sh
glacierfs optimize-packing --profile /path/to/profile.json
glacierfs optimize-packing \
  --profile /path/to/profile.json \
  --fetch-pricing
```

`--fetch-pricing` explicitly calls the AWS Price List Query API using the standard AWS provider chain. It needs `pricing:GetProducts`. A JSON pricing table or simple CSV overrides can be supplied with `--pricing`. Missing or conflicting prices remain `UNKNOWN`, never zero. Without a measured profile, the 2 GiB target is provisional.

## Recovery

On a clean computer, provide the non-secret vault configuration, AWS access, the offline recovery bundle, and its passphrase:

```sh
glacierfs catalog-rebuild
glacierfs snapshots --dataset documents
```

If the remote catalog pointer is unavailable, `catalog-rebuild` falls back to per-pack capsules. Capsule-only recovery is explicitly **physical inventory reconstruction**, not a claim of historical logical snapshot recovery. Use `--capsules-only` to request that mode deliberately.

## Current boundaries

- Local and CLI workflows are tested with an explicitly marked test-only filesystem object store. This does not represent successful live AWS operations.
- Real isolated-bucket AWS integration and clean-machine AWS recovery require separately authorized credentials and buckets.
- The Linux adapter currently mounts an immutable read-only snapshot. Copy-on-write writable mounts are not yet implemented; writes are rejected rather than being presented as backed up.
- S3 Annotations are documented as an optional future discovery tier. Encrypted sidecar capsules and embedded indexes do not depend on them.
- Packet Compaction Engine / Record Evacuation is implemented with persistent jobs, verified replacement packs, transactional location migration, resume/idempotency, economic gates, and version-aware deletion. Live AWS reclamation has not been exercised in this environment.
- Large-scale, crash-stress, security-review, and live cost-model validation remain incomplete. See [the verified progress report](docs/PROGRESS.md).

## Design

Read [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the pack format, key separation, snapshot protocol, recovery tiers, and cache behavior.
