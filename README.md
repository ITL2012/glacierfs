# GlacierPack

GlacierPack is a Rust backup filesystem for Amazon S3 Glacier. It stores complete files in immutable, independently recoverable `.gpk` packs, deduplicates whole files by SHA-256 and size, encrypts data and metadata client-side, and keeps independent recovery metadata outside the local catalog.

## Safety model

- A logical file is one recovery unit and is never split across ordinary packs.
- Packs and completed snapshot manifests are immutable; modifications create new records and packs.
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
read -s GLACIERPACK_RECOVERY_PASSPHRASE
export GLACIERPACK_RECOVERY_PASSPHRASE

glacierpack init \
  --home "$HOME/.glacierpack" \
  --region us-east-1 \
  --archive-bucket my-archive \
  --cache-bucket my-hot-cache \
  --catalog-bucket my-recovery-metadata
```

Keep `offline-recovery-bundle.json` and its passphrase separately from the computer and from each other. The configuration and SQLCipher catalog do not contain AWS secret keys or the vault master key. AWS credentials come from named profiles, environment providers, IAM roles, or supported credential processes.

## Backup and restore

```sh
glacierpack profile /path/to/data --output /path/to/profile.json
glacierpack backup /path/to/data --dataset documents
glacierpack snapshots --dataset documents
glacierpack find report --dataset documents
glacierpack restore-plan SNAPSHOT_UUID --path documents/report.pdf
glacierpack restore SNAPSHOT_UUID \
  --path documents/report.pdf \
  --destination /path/to/new-restore-directory \
  --execute
```

Restore refuses to overwrite existing paths. Glacier Flexible Retrieval and Deep Archive require whole-pack restoration before complete-record range downloads. Instant Retrieval does not require a restore request.

Every command supports `--json`. See [operations](docs/OPERATIONS.md) for all commands, and [AWS setup](docs/AWS_SETUP.md) for IAM and bucket guidance.

## Packet planning and similarity

`packet-plan` indexes a filesystem without uploading and shows logical/unique bytes, duplicate savings, per-pack file lists, compressed/encrypted sizes, pack overhead, Glacier metadata, and net savings:

```sh
glacierpack packet-plan /path/to/data --exact --dictionary \
  --output /path/to/packet-plan.json
```

Files are ordered by the selected similarity policy and then accumulated into packs until the target byte/file limit; oversized files receive dedicated packs. Estimated mode measures independent Zstandard output and approximates index overhead. Exact mode builds and verifies temporary encrypted packs and deletes them. `--similarity type-and-size` groups related formats and sizes; `--similarity content-simhash` adds bounded first/middle/last content sampling. `--dictionary` enables opt-in same-pack Zstandard dictionaries, used only when strictly smaller than independent compression. Similarity ordering improves the chance of a useful base dictionary but does not change whole-file atomicity. Dictionary references never cross pack boundaries, and restore downloads the required base record first.

A Decider / `importance-scanner` manifest can drive both planning and backup with `--decider-manifest`; see [the integration guide](docs/INTEGRATION.md). Docker instructions are in [docs/DOCKER.md](docs/DOCKER.md).

## Costs

```sh
glacierpack optimize-packing --profile /path/to/profile.json
glacierpack optimize-packing \
  --profile /path/to/profile.json \
  --fetch-pricing
```

`--fetch-pricing` explicitly calls the AWS Price List Query API using the standard AWS provider chain. It needs `pricing:GetProducts`. A JSON pricing table or simple CSV overrides can be supplied with `--pricing`. Missing or conflicting prices remain `UNKNOWN`, never zero. Without a measured profile, the 2 GiB target is provisional.

## Recovery

On a clean computer, provide the non-secret vault configuration, AWS access, the offline recovery bundle, and its passphrase:

```sh
glacierpack catalog-rebuild
glacierpack snapshots --dataset documents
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
